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


class SelfTestAndInstallTests(unittest.TestCase):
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
