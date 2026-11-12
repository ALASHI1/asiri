"""Claude Code UserPromptSubmit hook.

Claude Code sends the prompt as JSON on stdin. Exit code 2 blocks the prompt
and shows stderr to the user. Any other exit code lets it through.
"""

import json
import sys

from asiri.scan import scan

BLOCK = 2


def check_prompt(payload: dict) -> list:
    return scan(payload.get("prompt", ""))


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # never block on malformed input we don't understand
    findings = check_prompt(payload)
    if not findings:
        return 0
    lines = ["asiri blocked this prompt: it contains secret-looking values:"]
    for f in findings:
        lines.append(f"  - {f.kind}: {f.snippet}")
    lines.append("Store the value with `asiri set <name>` and refer to it by name instead.")
    print("\n".join(lines), file=sys.stderr)
    return BLOCK


if __name__ == "__main__":
    sys.exit(main())
