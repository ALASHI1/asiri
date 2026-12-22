"""Read secrets from .env files and cloud secret managers.

Cloud values are fetched with the AWS and gcloud CLIs you already have logged in,
so no cloud SDK or extra dependency is needed. Values are returned to the caller
and never printed here.
"""

import json
import re
import subprocess

_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")


class SourceError(Exception):
    """Raised when a source cannot be read. Messages never include secret values."""


def parse_dotenv(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Return (pairs, problems). problems lists line numbers that could not be parsed."""
    pairs: list[tuple[str, str]] = []
    problems: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            problems.append(f"line {lineno}: no '='")
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _KEY.fullmatch(key):
            problems.append(f"line {lineno}: unusual key name")
            continue
        value = value.strip()
        if value[:1] in ("'", '"'):
            quote = value[0]
            if len(value) < 2 or not value.endswith(quote):
                problems.append(f"line {lineno}: quoted value does not close on the same line")
                continue
            value = value[1:-1]
        else:
            # Unquoted values may end with an inline comment: KEY=value # note
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        pairs.append((key, value))
    return pairs, problems


def read_env_file(path: str) -> tuple[list[tuple[str, str]], list[str]]:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SourceError(f"could not read {path}: {exc.strerror}") from None
    return parse_dotenv(text)


def _run_cli(argv: list[str], what: str) -> str:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        raise SourceError(f"{argv[0]} is not installed or not on PATH") from None
    except subprocess.TimeoutExpired:
        raise SourceError(f"{argv[0]} timed out while reading {what}") from None
    if result.returncode != 0:
        # stderr from these CLIs describes the error; it does not contain the secret value.
        detail = result.stderr.strip().splitlines()[-1:] or ["unknown error"]
        raise SourceError(f"could not read {what}: {detail[0]}")
    return result.stdout


def read_aws_secret(secret_id: str) -> str:
    return _run_cli(
        [
            "aws",
            "secretsmanager",
            "get-secret-value",
            "--secret-id",
            secret_id,
            "--query",
            "SecretString",
            "--output",
            "text",
        ],
        f"AWS secret {secret_id}",
    ).rstrip("\n")


def read_gcp_secret(secret_name: str, project: str | None = None) -> str:
    argv = ["gcloud", "secrets", "versions", "access", "latest", f"--secret={secret_name}"]
    if project:
        argv.append(f"--project={project}")
    return _run_cli(argv, f"Google secret {secret_name}")


def pairs_from_secret_string(raw: str, as_name: str | None) -> list[tuple[str, str]]:
    """A JSON object becomes one entry per key. Anything else is stored as a single value under as_name."""
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
        return [(str(k), v) for k, v in data.items()]
    if not as_name:
        raise SourceError("the secret is not a JSON object of strings; pass --as NAME to store it as one value")
    return [(as_name, raw)]
