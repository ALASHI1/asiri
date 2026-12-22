import io
import json
import unittest
from unittest import mock

from asiri.hook import main as hook_main
from asiri.scan import scan

# Fake values built at runtime so this file never contains a real-looking key.
LIVE = "sk_" + "live_" + "51H" + "a" * 20
TEST = "sk_" + "test_" + "51H" + "b" * 20
ANTHROPIC = "sk-" + "ant-" + "api03-" + "c" * 30
OPENAI = "sk-" + "proj-" + "d" * 30
GH = "ghp_" + "e" * 36
AWS = "AKIA" + "F" * 16


class ScanTests(unittest.TestCase):
    def kinds(self, text):
        return [f.kind for f in scan(text)]

    def test_detects_live_stripe_key(self):
        self.assertEqual(self.kinds(f"key is {LIVE}"), ["stripe-live-key"])

    def test_allows_test_stripe_key(self):
        self.assertEqual(self.kinds(f"key is {TEST}"), [])

    def test_anthropic_key_is_not_reported_as_openai(self):
        self.assertEqual(self.kinds(ANTHROPIC), ["anthropic-key"])

    def test_openai_project_key(self):
        self.assertEqual(self.kinds(OPENAI), ["openai-key"])

    def test_github_and_aws(self):
        self.assertEqual(self.kinds(f"{GH} and {AWS}"), ["github-token", "aws-access-key"])

    def test_private_key_header(self):
        self.assertEqual(self.kinds("-----BEGIN RSA PRIVATE KEY-----"), ["private-key"])

    def test_generic_assignment_reports_value_not_name(self):
        value = "x" * 24
        findings = scan(f'API_KEY = "{value}"')
        self.assertEqual([f.kind for f in findings], ["generic-secret"])
        self.assertEqual(findings[0].start, len('API_KEY = "'))

    def test_snippet_never_contains_full_value(self):
        findings = scan(f"key {LIVE}")
        self.assertEqual(len(findings), 1)
        self.assertNotIn(LIVE, findings[0].snippet)
        self.assertIn("*", findings[0].snippet)

    def test_plain_text_is_clean(self):
        self.assertEqual(self.kinds("please fix the login bug in views.py"), [])

    def test_generic_rule_catches_prefixed_and_suffixed_names(self):
        value = "Q" * 24
        for name in ["STRIPE_SECRET_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "DB_PASSWORD"]:
            with self.subTest(name=name):
                self.assertEqual(self.kinds(f"{name}={value}"), ["generic-secret"])

    def test_generic_rule_reports_value_span_for_prefixed_name(self):
        value = "Q" * 24
        findings = scan(f"GITHUB_TOKEN={value}")
        self.assertEqual(findings[0].start, len("GITHUB_TOKEN="))

    def test_generic_rule_allows_test_key_as_value(self):
        self.assertEqual(self.kinds(f"STRIPE_SECRET_KEY={TEST}"), [])

    def test_encrypted_private_key_header(self):
        self.assertEqual(self.kinds("-----BEGIN ENCRYPTED PRIVATE KEY-----"), ["private-key"])

    def test_pgp_private_key_block_header(self):
        self.assertEqual(self.kinds("-----BEGIN PGP PRIVATE KEY BLOCK-----"), ["private-key"])

    def test_public_key_header_is_clean(self):
        self.assertEqual(self.kinds("-----BEGIN PUBLIC KEY-----"), [])


class HookTests(unittest.TestCase):
    def run_hook(self, prompt):
        stdin = io.StringIO(json.dumps({"prompt": prompt}))
        stderr = io.StringIO()
        with mock.patch("sys.stdin", stdin), mock.patch("sys.stderr", stderr):
            code = hook_main()
        return code, stderr.getvalue()

    def test_blocks_live_key(self):
        code, msg = self.run_hook(f"here: {LIVE}")
        self.assertEqual(code, 2)
        self.assertIn("stripe-live-key", msg)
        self.assertNotIn(LIVE, msg)

    def test_allows_clean_prompt(self):
        code, msg = self.run_hook("fix the tests")
        self.assertEqual(code, 0)
        self.assertEqual(msg, "")

    def test_malformed_input_fails_closed(self):
        with mock.patch("sys.stdin", io.StringIO("not json")), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(hook_main(), 2)

    def test_unexpected_error_fails_closed(self):
        with mock.patch("asiri.hook.check_prompt", side_effect=RuntimeError("boom")), \
                mock.patch("sys.stdin", io.StringIO('{"prompt": "hi"}')), \
                mock.patch("sys.stderr", io.StringIO()) as stderr:
            self.assertEqual(hook_main(), 2)
        self.assertIn("RuntimeError", stderr.getvalue())


class ImportTests(unittest.TestCase):
    def test_parses_common_dotenv_forms(self):
        from asiri.importers import parse_dotenv

        text = "\n".join([
            "# a comment",
            "STRIPE_SECRET_KEY=sk_test_abc",
            "export GITHUB_TOKEN=ghp_xyz",
            'QUOTED="hello world"',
            "SINGLE='it works'",
            "WITH_EQ=a=b=c",
            "INLINE=value # a note",
            "EMPTY=",
        ])
        pairs, problems = parse_dotenv(text)
        self.assertEqual(problems, [])
        self.assertEqual(dict(pairs), {
            "STRIPE_SECRET_KEY": "sk_test_abc",
            "GITHUB_TOKEN": "ghp_xyz",
            "QUOTED": "hello world",
            "SINGLE": "it works",
            "WITH_EQ": "a=b=c",
            "INLINE": "value",
            "EMPTY": "",
        })

    def test_reports_bad_lines_without_echoing_values(self):
        from asiri.importers import parse_dotenv

        pairs, problems = parse_dotenv('NOEQUALS\nBAD="unclosed secret-value')
        self.assertEqual(pairs, [])
        self.assertEqual(len(problems), 2)
        self.assertNotIn("secret-value", " ".join(problems))

    def test_import_env_stores_values_and_skips_existing(self):
        import tempfile
        from asiri import cli

        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("NEW_ONE=value-one\nOLD_ONE=value-two\n")
            path = fh.name
        stored = {}
        with mock.patch("asiri.store.list_names", return_value=["OLD_ONE"]), \
                mock.patch("asiri.store.set_secret", side_effect=lambda n, v: stored.__setitem__(n, v)), \
                mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(cli.main(["import", "env", path]), 0)
        self.assertEqual(stored, {"NEW_ONE": "value-one"})
        self.assertNotIn("value-one", out.getvalue())

    def test_dry_run_stores_nothing(self):
        import tempfile
        from asiri import cli

        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("A_KEY=abc\n")
            path = fh.name
        with mock.patch("asiri.store.list_names", return_value=[]), \
                mock.patch("asiri.store.set_secret") as setter, mock.patch("sys.stdout", io.StringIO()):
            cli.main(["import", "env", path, "--dry-run"])
        setter.assert_not_called()

    def test_aws_json_secret_becomes_one_entry_per_key(self):
        from asiri import cli

        raw = '{"STRIPE_SECRET_KEY": "sk_test_1", "DB_PASSWORD": "pw"}'
        stored = {}
        with mock.patch("asiri.importers.read_aws_secret", return_value=raw), \
                mock.patch("asiri.store.list_names", return_value=[]), \
                mock.patch("asiri.store.set_secret", side_effect=lambda n, v: stored.__setitem__(n, v)), \
                mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(cli.main(["import", "aws", "prod/app"]), 0)
        self.assertEqual(stored, {"STRIPE_SECRET_KEY": "sk_test_1", "DB_PASSWORD": "pw"})

    def test_gcp_plain_secret_needs_as_name(self):
        from asiri import cli

        with mock.patch("asiri.importers.read_gcp_secret", return_value="plain-value"), \
                mock.patch("asiri.store.list_names", return_value=[]), \
                mock.patch("asiri.store.set_secret") as setter, mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["import", "gcp", "my-secret"]), 1)
            setter.assert_not_called()
            self.assertEqual(cli.main(["import", "gcp", "my-secret", "--as", "my-secret"]), 0)
        setter.assert_called_once_with("my-secret", "plain-value")

    def test_cloud_cli_missing_is_a_clean_error(self):
        from asiri import importers

        with mock.patch("subprocess.run", side_effect=FileNotFoundError()):
            with self.assertRaises(importers.SourceError):
                importers.read_aws_secret("x")


class RunCommandTests(unittest.TestCase):
    VALUE = "s3cr3t-value-" + "z" * 16

    def test_child_gets_secret_as_env_var(self):
        import sys
        from asiri import cli

        code = f"import os,sys; sys.exit(0 if os.environ.get('STRIPE_TEST') == {self.VALUE!r} else 7)"
        with mock.patch("asiri.store.get_secret", return_value=self.VALUE):
            rc = cli.main(["run", "stripe-test", "--", sys.executable, "-c", code])
        self.assertEqual(rc, 0)

    def test_value_is_not_printed(self):
        import sys
        from asiri import cli

        out, err = io.StringIO(), io.StringIO()
        with mock.patch("asiri.store.get_secret", return_value=self.VALUE), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            cli.main(["run", "stripe-test", "--", sys.executable, "-c", "pass"])
        self.assertNotIn(self.VALUE, out.getvalue() + err.getvalue())

    def test_missing_secret_does_not_run_command(self):
        from asiri import cli

        with mock.patch("asiri.store.get_secret", return_value=None), \
                mock.patch("subprocess.run") as run, mock.patch("sys.stderr", io.StringIO()):
            rc = cli.main(["run", "nope", "--", "echo", "hi"])
        self.assertEqual(rc, 1)
        run.assert_not_called()

    def test_child_exit_code_is_passed_through(self):
        import sys
        from asiri import cli

        with mock.patch("asiri.store.get_secret", return_value=self.VALUE):
            rc = cli.main(["run", "stripe-test", "--", sys.executable, "-c", "import sys; sys.exit(4)"])
        self.assertEqual(rc, 4)

    def test_run_requires_a_command(self):
        from asiri import cli

        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main(["run", "stripe-test"])

    def test_other_commands_reject_trailing_command(self):
        from asiri import cli

        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main(["list", "--", "echo"])


class CodexHookTests(unittest.TestCase):
    def test_blocks_live_key_with_json_decision(self):
        from asiri.codex_hook import decide

        out = decide(json.dumps({"prompt": f"here: {LIVE}"}))
        self.assertEqual(out["decision"], "block")
        self.assertIn("stripe-live-key", out["reason"])
        self.assertNotIn(LIVE, out["reason"])

    def test_clean_prompt_returns_empty_object(self):
        from asiri.codex_hook import decide

        self.assertEqual(decide(json.dumps({"prompt": "fix the tests"})), {})

    def test_malformed_input_fails_closed(self):
        from asiri.codex_hook import decide

        out = decide("not json")
        self.assertEqual(out["decision"], "block")
        self.assertIn("JSONDecodeError", out["reason"])

    def test_self_test_codex_passes_for_working_hook(self):
        from asiri import install

        ok, detail = install.self_test_codex()
        self.assertTrue(ok, detail)

    def test_self_test_codex_fails_when_hook_lets_everything_through(self):
        from asiri import install

        ok, detail = install.self_test_codex(command="/usr/bin/true")
        self.assertFalse(ok)
        self.assertIn("live key", detail)

    def test_install_codex_writes_hook_and_keeps_other_hooks(self):
        import tempfile
        from pathlib import Path
        from asiri import install

        other = {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "other-tool"}]}]}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hooks.json"
            path.write_text(json.dumps(other))
            with mock.patch.object(install, "self_test_codex", return_value=(True, "")):
                install.install_codex(path)
            commands = [h["command"] for g in json.loads(path.read_text())["hooks"]["UserPromptSubmit"] for h in g["hooks"]]
            self.assertIn("other-tool", commands)
            self.assertEqual(sum("asiri.codex_hook" in c for c in commands), 1)

    def test_install_codex_restores_file_when_self_test_fails(self):
        import tempfile
        from pathlib import Path
        from asiri import install

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hooks.json"
            path.write_text('{"hooks": {}}')
            before = path.read_text()
            with mock.patch.object(install, "self_test_codex", return_value=(False, "forced failure")):
                with self.assertRaises(RuntimeError):
                    install.install_codex(path)
            self.assertEqual(path.read_text(), before)

    def test_uninstall_codex_removes_only_asiri_entry(self):
        import tempfile
        from pathlib import Path
        from asiri import install

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hooks.json"
            path.write_text(json.dumps({"hooks": {"UserPromptSubmit": [
                {"hooks": [{"type": "command", "command": "other-tool"}]},
                {"hooks": [{"type": "command", "command": "/x/python -m asiri.codex_hook"}]},
            ]}}))
            install.uninstall_codex(path)
            data = json.loads(path.read_text())
            self.assertEqual([g["hooks"][0]["command"] for g in data["hooks"]["UserPromptSubmit"]], ["other-tool"])


class SelfTestAndInstallTests(unittest.TestCase):
    def test_command_survives_interpreter_path_with_spaces(self):
        import shlex
        from asiri import install

        with mock.patch.object(install.sys, "executable", "/tmp/my dir/python"):
            parts = shlex.split(install._command())
        self.assertEqual(parts, ["/tmp/my dir/python", "-m", "asiri.hook"])

    def test_self_test_passes_for_working_hook(self):
        from asiri import install
        ok, detail = install.self_test()  # runs the real hook with the current interpreter
        self.assertTrue(ok, detail)

    def test_self_test_fails_when_hook_lets_everything_through(self):
        from asiri import install
        ok, detail = install.self_test(command="/usr/bin/true")
        self.assertFalse(ok)
        self.assertIn("live key", detail)

    def test_install_restores_settings_when_self_test_fails(self):
        import json
        import tempfile
        from pathlib import Path
        from asiri import install

        original = {"model": "x", "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "other-tool"}]}]}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps(original))
            before = path.read_text()
            with mock.patch.object(install, "self_test", return_value=(False, "forced failure")):
                with self.assertRaises(RuntimeError):
                    install.install(path)
            self.assertEqual(path.read_text(), before)

    def test_install_removes_new_settings_file_when_self_test_fails(self):
        import tempfile
        from pathlib import Path
        from asiri import install

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            with mock.patch.object(install, "self_test", return_value=(False, "forced failure")):
                with self.assertRaises(RuntimeError):
                    install.install(path)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
