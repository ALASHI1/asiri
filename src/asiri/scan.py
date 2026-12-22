"""Find secret-shaped strings in text.

Rules are regexes for known key formats, plus one generic assignment rule.
Test-mode Stripe keys are allowed by default; everything else is a finding.
"""

import re
from dataclasses import dataclass

# Order matters: more specific patterns first. Overlapping matches are dropped.
RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}")),
    ("stripe-test-key", re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{16,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    (
        "generic-secret",
        re.compile(
            # The keyword may have a prefix or suffix inside a name, e.g. STRIPE_SECRET_KEY or GITHUB_TOKEN.
            r"(?i)(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]*(?:api[_-]?key|secret|token|password|passwd)[A-Za-z0-9_\-]*\s*[:=]\s*[\"']?([A-Za-z0-9_\-/+]{16,})"
        ),
    ),
]

# Test-mode keys are harmless to share and useful for local testing.
ALLOWED_KINDS = {"stripe-test-key"}
_TEST_KEY_VALUE = re.compile(r"(?:sk|rk)_test_")


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    snippet: str  # redacted preview, never the full value


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan(text: str, allowed: set[str] = frozenset(ALLOWED_KINDS)) -> list[Finding]:
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []
    for kind, pattern in RULES:
        if kind in allowed:
            continue
        for m in pattern.finditer(text):
            # For rules with a capture group, the secret is the group, not the key name.
            start, end = (m.span(1) if m.re.groups else m.span())
            if any(start < t_end and end > t_start for t_start, t_end in taken):
                continue
            # A generic assignment whose value is a test-mode key is allowed, like the key itself.
            if kind == "generic-secret" and _TEST_KEY_VALUE.match(text, start):
                continue
            taken.append((start, end))
            findings.append(Finding(kind, start, end, _redact(text[start:end])))
    return sorted(findings, key=lambda f: f.start)
