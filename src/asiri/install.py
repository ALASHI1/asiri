"""Install and remove the asiri hook in ~/.claude/settings.json.

Writes a timestamped backup before changing anything, and only touches
hook entries that point at asiri, so other hooks are left alone.
"""

import json
import shutil
import sys
import time
from pathlib import Path

SETTINGS = Path.home() / ".claude" / "settings.json"
EVENT = "UserPromptSubmit"
MARKER = "asiri.hook"


def _command() -> str:
    return f"{sys.executable} -m {MARKER}"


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
    data = _load(path)
    _backup(path)
    hooks = data.setdefault("hooks", {})
    groups = _strip(hooks.get(EVENT, []))
    groups.append({"hooks": [{"type": "command", "command": _command()}]})
    hooks[EVENT] = groups
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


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
