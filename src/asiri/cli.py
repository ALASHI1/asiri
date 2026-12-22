"""asiri command line: keep secrets out of AI chats."""

import argparse
import getpass
import sys
from pathlib import Path

from asiri import install, store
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


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="asiri", description="Keep secrets out of AI chats.")
    sub = p.add_subparsers(dest="command", required=True)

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
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
