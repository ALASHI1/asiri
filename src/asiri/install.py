"""Install and remove the asiri hook in ~/.claude/settings.json.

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
EVENT = "UserPromptSubmit"
MARKER = "asiri.hook"
BLOCK = 2


def _command() -> str:
    # Quote the interpreter path so a path containing spaces still parses as one argument.
    return f"{shlex.quote(sys.executable)} -m {MARKER}"


def self_test(command: str | None = None) -> tuple[bool, str]:
    """Run the hook command on a live-looking key (must block) and a clean prompt (must pass).

    The key is built at runtime so this file never contains a real-looking secret.
    """
    command = command or _command()
    live = "sk_" + "live_" + "A" * 24
    cases = [("live key", live, BLOCK), ("clean prompt", "fix the failing test", 0)]
    for label, prompt, expected in cases:
        try:
            result = subprocess.run(
                shlex.split(command),
                input=json.dumps({"prompt": prompt}),
                text=True,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"{label}: could not run the hook command ({exc})"
        if result.returncode != expected:
            detail = (result.stderr or result.stdout).strip()[:200]
            return False, f"{label}: expected exit {expected}, got {result.returncode}. {detail}"
    return True, ""


def _load(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text() or "{}")


def _backup(path: Path) -> None:
    if path.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(path, path.with_name(f"{path.name}.asiri-backup-{stamp}"))


def _strip(groups: list) -> list:
    kept = []
    for group in groups:
        hooks = [h for h in group.get("hooks", []) if MARKER not in h.get("command", "")]
        if hooks:
            kept.append({**group, "hooks": hooks})
    return kept


def install(path: Path = SETTINGS) -> None:
    """Install the hook, then self-test it. If the test fails, restore the original settings."""
    original = path.read_text() if path.exists() else None
    data = _load(path)
    _backup(path)
    hooks = data.setdefault("hooks", {})
    groups = _strip(hooks.get(EVENT, []))
    groups.append({"hooks": [{"type": "command", "command": _command()}]})
    hooks[EVENT] = groups
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")

    ok, detail = self_test()
    if not ok:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(original)
        raise RuntimeError(f"hook self-test failed, settings were restored: {detail}")


def uninstall(path: Path = SETTINGS) -> None:
    if not path.exists():
        return
    data = _load(path)
    _backup(path)
    hooks = data.get("hooks", {})
    if EVENT in hooks:
        remaining = _strip(hooks[EVENT])
        if remaining:
            hooks[EVENT] = remaining
        else:
            del hooks[EVENT]
    path.write_text(json.dumps(data, indent=2) + "\n")
