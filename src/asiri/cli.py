"""asiri command line: keep secrets out of AI chats."""

import argparse
import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

from asiri import importers, install, store
from asiri.scan import scan


def _cmd_set(args) -> int:
    value = getpass.getpass(f"Value for {args.name} (hidden): ")
    if not value:
        print("No value entered; nothing saved.", file=sys.stderr)
        return 1
    store.set_secret(args.name, value)
    print(f'Saved "{args.name}" to the keychain.')
    return 0


def _cmd_get_check(args) -> int:
    # Confirms a name exists without printing the value.
    if store.get_secret(args.name) is None:
        print(f'No secret named "{args.name}".', file=sys.stderr)
        return 1
    print(f'"{args.name}" is stored.')
    return 0


def _cmd_list(args) -> int:
    names = store.list_names()
    if not names:
        print("No secrets stored.")
    for n in names:
        print(n)
    return 0


def _cmd_rm(args) -> int:
    store.remove_secret(args.name)
    print(f'Removed "{args.name}".')
    return 0


def _cmd_scan(args) -> int:
    text = Path(args.file).read_text() if args.file else sys.stdin.read()
    findings = scan(text)
    if not findings:
        print("No secret-looking values found.")
        return 0
    for f in findings:
        print(f"{f.kind}: {f.snippet}")
    return 1


def _cmd_install(args) -> int:
    try:
        if args.target == "codex":
            install.install_codex()
        else:
            install.install()
    except RuntimeError as exc:
        print(f"asiri: {exc}", file=sys.stderr)
        return 1
    if args.target == "codex":
        print(
            f"Added the asiri hook to {install.CODEX_HOOKS} and self-tested it.\n"
            "Codex needs you to trust the new hook once: start Codex, run /hooks, and approve it."
        )
    else:
        print(f"Added the asiri hook to {install.SETTINGS} and self-tested it. Restart Claude Code to pick it up.")
    return 0


def _cmd_doctor(args) -> int:
    if args.target == "codex":
        ok, detail = install.self_test_codex()
        label = "Codex"
    else:
        ok, detail = install.self_test()
        label = "Claude"
    if ok:
        print(f"asiri {label} hook self-test passed: live keys are blocked and clean prompts pass.")
        return 0
    print(f"asiri {label} hook self-test FAILED: {detail}", file=sys.stderr)
    return 1


def _cmd_uninstall(args) -> int:
    if args.target == "codex":
        install.uninstall_codex()
        print(f"Removed the asiri hook from {install.CODEX_HOOKS}.")
    else:
        install.uninstall()
        print(f"Removed the asiri hook from {install.SETTINGS}.")
    return 0


def _env_name(secret_name: str) -> str:
    # stripe-test -> STRIPE_TEST
    return secret_name.upper().replace("-", "_")


def _cmd_run(args) -> int:
    env = dict(os.environ)
    for name in args.names:
        var = _env_name(name)
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", var):
            print(f'"{name}" cannot be used as an environment variable name.', file=sys.stderr)
            return 1
        value = store.get_secret(name)
        if value is None:
            print(f'No secret named "{name}".', file=sys.stderr)
            return 1
        env[var] = value
    # The value goes only into the child's environment. It is never printed by asiri.
    return subprocess.run(args.cmd, env=env).returncode


def _store_pairs(pairs, args) -> int:
    existing = set(store.list_names())
    new, skipped, stored = [], [], []
    for name, value in pairs:
        if not value:
            skipped.append(name)  # empty values are not worth storing
        elif name in existing and not args.overwrite:
            skipped.append(name)
        else:
            new.append((name, value))
    for name, value in new:
        if not args.dry_run:
            store.set_secret(name, value)
        stored.append(name)
    verb = "Would store" if args.dry_run else "Stored"
    if stored:
        print(f"{verb} {len(stored)}: " + ", ".join(stored))
    if skipped:
        print(f"Skipped {len(skipped)} (empty or already stored; use --overwrite to replace): " + ", ".join(skipped))
    if not stored and not skipped:
        print("Nothing to import.")
    return 0


def _cmd_import_env(args) -> int:
    try:
        pairs, problems = importers.read_env_file(args.path)
    except importers.SourceError as exc:
        print(f"asiri: {exc}", file=sys.stderr)
        return 1
    for p in problems:
        print(f"Could not parse {p}; skipped.", file=sys.stderr)
    rc = _store_pairs(pairs, args)
    if pairs and not args.dry_run:
        print(f"{args.path} still holds these values in plain text. Delete it once you have checked the import.")
    return rc


def _cmd_import_cloud(read, args) -> int:
    try:
        raw = read(args)
        pairs = importers.pairs_from_secret_string(raw, args.as_name)
    except importers.SourceError as exc:
        print(f"asiri: {exc}", file=sys.stderr)
        return 1
    del raw  # drop the reference once the values are parsed
    return _store_pairs(pairs, args)


def _cmd_import_aws(args) -> int:
    return _cmd_import_cloud(lambda a: importers.read_aws_secret(a.secret_id), args)


def _cmd_import_gcp(args) -> int:
    return _cmd_import_cloud(lambda a: importers.read_gcp_secret(a.secret_id, a.project), args)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = None
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1 :]

    p = argparse.ArgumentParser(prog="asiri", description="Keep secrets out of AI chats.")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("run", help="run a command with stored secrets in its environment")
    s.add_argument("names", nargs="+", help="secret names; each becomes an env var (stripe-test -> STRIPE_TEST)")
    s.set_defaults(func=_cmd_run)

    imp = sub.add_parser("import", help="move secrets from a .env file or a cloud secret manager into asiri")
    isub = imp.add_subparsers(dest="source", required=True)

    def _import_flags(parser):
        parser.add_argument("--overwrite", action="store_true", help="replace secrets that are already stored")
        parser.add_argument("--dry-run", action="store_true", help="show what would be stored, store nothing")

    s = isub.add_parser("env", help="import KEY=VALUE pairs from a .env file")
    s.add_argument("path")
    _import_flags(s)
    s.set_defaults(func=_cmd_import_env)

    s = isub.add_parser("aws", help="import from an AWS Secrets Manager secret (uses the aws CLI)")
    s.add_argument("secret_id")
    s.add_argument("--as", dest="as_name", help="store a non-JSON secret under this name")
    _import_flags(s)
    s.set_defaults(func=_cmd_import_aws)

    s = isub.add_parser("gcp", help="import from a Google Secret Manager secret (uses gcloud)")
    s.add_argument("secret_id")
    s.add_argument("--project", help="Google Cloud project, if not your gcloud default")
    s.add_argument("--as", dest="as_name", help="store a non-JSON secret under this name")
    _import_flags(s)
    s.set_defaults(func=_cmd_import_gcp)

    s = sub.add_parser("set", help="store a secret (value is prompted, never echoed)")
    s.add_argument("name")
    s.set_defaults(func=_cmd_set)

    s = sub.add_parser("check", help="confirm a secret name is stored")
    s.add_argument("name")
    s.set_defaults(func=_cmd_get_check)

    s = sub.add_parser("list", help="list secret names (values are never shown)")
    s.set_defaults(func=_cmd_list)

    s = sub.add_parser("rm", help="remove a stored secret")
    s.add_argument("name")
    s.set_defaults(func=_cmd_rm)

    s = sub.add_parser("scan", help="scan a file, or stdin, for secret-looking values")
    s.add_argument("file", nargs="?")
    s.set_defaults(func=_cmd_scan)

    s = sub.add_parser("install", help="install the Claude Code or Codex hook")
    s.add_argument("target", choices=["claude", "codex"])
    s.set_defaults(func=_cmd_install)

    s = sub.add_parser("uninstall", help="remove the Claude Code or Codex hook")
    s.add_argument("target", choices=["claude", "codex"])
    s.set_defaults(func=_cmd_uninstall)

    s = sub.add_parser("doctor", help="self-test the installed hook")
    s.add_argument("target", choices=["claude", "codex"])
    s.set_defaults(func=_cmd_doctor)

    args = p.parse_args(argv)
    if args.command == "run":
        if not cmd:
            p.error("run needs a command after --, e.g. asiri run stripe-test -- curl ...")
        args.cmd = cmd
    elif cmd is not None:
        p.error(f"'{args.command}' does not take a command after --")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
