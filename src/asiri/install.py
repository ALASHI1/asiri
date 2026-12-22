"""Install and remove the asiri hooks for Claude Code and Codex.

Claude Code: ~/.claude/settings.json. Codex: ~/.codex/hooks.json.
Writes a timestamped backup before changing anything, and only touches
hook entries that point at asiri, so other hooks are left alone.
"""

import json
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

SETTINGS = Path.home() / ".claude" / "settings.json"
CODEX_HOOKS = Path.home() / ".codex" / "hooks.json"
EVENT = "UserPromptSubmit"
MARKER = "asiri.hook"
CODEX_MARKER = "asiri.codex_hook"
BLOCK = 2

LIVE_KEY = "sk_" + "live_" + "A" * 24  # built at runtime so this file never contains a real-looking secret
CLEAN_PROMPT = "fix the failing test"


def _command(module: str = MARKER) -> str:
    # Quote the interpreter path so a path containing spaces still parses as one argument.
    return f"{shlex.quote(sys.executable)} -m {module}"


def _run(command: str, prompt: str) -> subprocess.CompletedProcess | str:
    try:
        return subprocess.run(
            shlex.split(command),
            input=json.dumps({"prompt": prompt}),
            text=True,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)


def self_test(command: str | None = None) -> tuple[bool, str]:
    """Claude hook: a live-looking key must exit 2 (block); a clean prompt must exit 0."""
    command = command or _command()
    cases = [("live key", LIVE_KEY, BLOCK), ("clean prompt", CLEAN_PROMPT, 0)]
    for label, prompt, expected in cases:
        result = _run(command, prompt)
        if isinstance(result, str):
            return False, f"{label}: could not run the hook command ({result})"
        if result.returncode != expected:
            detail = (result.stderr or result.stdout).strip()[:200]
            return False, f"{label}: expected exit {expected}, got {result.returncode}. {detail}"
    return True, ""


def self_test_codex(command: str | None = None) -> tuple[bool, str]:
    """Codex hook: exit 0 with a JSON object. A live key must return a block decision; a clean prompt must not."""
    command = command or _command(CODEX_MARKER)
    cases = [("live key", LIVE_KEY, True), ("clean prompt", CLEAN_PROMPT, False)]
    for label, prompt, should_block in cases:
        result = _run(command, prompt)
        if isinstance(result, str):
            return False, f"{label}: could not run the hook command ({result})"
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[:200]
            return False, f"{label}: expected exit 0, got {result.returncode}. {detail}"
        try:
            out = json.loads(result.stdout)
        except ValueError:
            return False, f"{label}: hook output was not JSON: {result.stdout.strip()[:200]!r}"
        blocked = isinstance(out, dict) and out.get("decision") == "block"
        if blocked != should_block:
            want = "block" if should_block else "pass"
            got = "block" if blocked else "pass"
            return False, f"{label}: expected {want}, got {got}"
    return True, ""


def _load(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text() or "{}")


def _backup(path: Path) -> None:
    if path.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(path, path.with_name(f"{path.name}.asiri-backup-{stamp}"))


def _strip(groups: list, marker: str) -> list:
    kept = []
    for group in groups:
        hooks = [h for h in group.get("hooks", []) if marker not in h.get("command", "")]
        if hooks:
            kept.append({**group, "hooks": hooks})
    return kept


def _install(path: Path, marker: str, command: str, test) -> None:
    """Write the hook, then self-test it. If the test fails, restore the original file."""
    original = path.read_text() if path.exists() else None
    data = _load(path)
    _backup(path)
    hooks = data.setdefault("hooks", {})
    groups = _strip(hooks.get(EVENT, []), marker)
    groups.append({"hooks": [{"type": "command", "command": command}]})
    hooks[EVENT] = groups
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")

    ok, detail = test()
    if not ok:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(original)
        raise RuntimeError(f"hook self-test failed, settings were restored: {detail}")


def _uninstall(path: Path, marker: str) -> None:
    if not path.exists():
        return
    data = _load(path)
    _backup(path)
    hooks = data.get("hooks", {})
    if EVENT in hooks:
        remaining = _strip(hooks[EVENT], marker)
        if remaining:
            hooks[EVENT] = remaining
        else:
            del hooks[EVENT]
    path.write_text(json.dumps(data, indent=2) + "\n")


def install(path: Path = SETTINGS) -> None:
    _install(path, MARKER, _command(MARKER), lambda: self_test())


def uninstall(path: Path = SETTINGS) -> None:
    _uninstall(path, MARKER)


def install_codex(path: Path = CODEX_HOOKS) -> None:
    _install(path, CODEX_MARKER, _command(CODEX_MARKER), lambda: self_test_codex())


def uninstall_codex(path: Path = CODEX_HOOKS) -> None:
    _uninstall(path, CODEX_MARKER)
