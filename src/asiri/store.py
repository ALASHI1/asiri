"""Named secret storage backed by the OS keychain (keyring).

Values never go into project files. `list` returns names only.
"""

import keyring

SERVICE = "asiri"
_INDEX_KEY = "__index__"


def _names() -> list[str]:
    raw = keyring.get_password(SERVICE, _INDEX_KEY) or ""
    return [n for n in raw.split("\n") if n]


def _save_names(names: list[str]) -> None:
    keyring.set_password(SERVICE, _INDEX_KEY, "\n".join(sorted(set(names))))


def set_secret(name: str, value: str) -> None:
    keyring.set_password(SERVICE, name, value)
    _save_names(_names() + [name])


def get_secret(name: str) -> str | None:
    return keyring.get_password(SERVICE, name)


def list_names() -> list[str]:
    return _names()


def remove_secret(name: str) -> None:
    try:
        keyring.delete_password(SERVICE, name)
    except keyring.errors.PasswordDeleteError:
        pass
    _save_names([n for n in _names() if n != name])
