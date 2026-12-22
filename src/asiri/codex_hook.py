"""Codex CLI UserPromptSubmit hook.

Codex sends the prompt as JSON on stdin and reads a JSON decision from stdout.
Blocking is {"decision": "block", "reason": "..."}; an empty object lets the prompt through.
Like the Claude hook, it fails closed: if it can't read or check a prompt, it blocks.
"""

import json
import sys

from asiri.hook import check_prompt


def decide(raw: str) -> dict:
    try:
        findings = check_prompt(json.loads(raw))
    except Exception as exc:  # fail closed: an unchecked prompt must not go through
        return {
            "decision": "block",
            "reason": (
                f"asiri could not check this prompt ({type(exc).__name__}), so it was blocked. "
                "Run `asiri doctor codex` to diagnose the hook."
            ),
        }
    if not findings:
        return {}
    lines = ["asiri blocked this prompt: it contains secret-looking values:"]
    lines += [f"  - {f.kind}: {f.snippet}" for f in findings]
    lines.append("Store the value with `asiri set <name>` and refer to it by name instead.")
    return {"decision": "block", "reason": "\n".join(lines)}


def main() -> int:
    print(json.dumps(decide(sys.stdin.read())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
