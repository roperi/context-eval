"""Read ``.env`` key names and values without ever printing a value.

The notebook calls ``load_env()`` in its first code cell.  It prints only the
names, never the values.  A value already present in the process environment
wins, so a shell export is not silently replaced by a file.
"""

from __future__ import annotations

import os
import re

from . import paths
from .errors import LiveError

_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DEFAULT_ENV = ".env"


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_env(text: str) -> dict[str, str]:
    """Parse the small ``KEY=VALUE`` form used by this repository."""
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise LiveError(
                "Line %d of .env is not KEY=VALUE." % number,
                "Fix that line in .env, then run this cell again.",
            )
        key, value = line.split("=", 1)
        key = key.strip()
        if not _KEY.match(key):
            raise LiveError(
                "Line %d of .env has an unusable key name." % number,
                "Use a name like OPENCODE_API_KEY, then run this cell again.",
            )
        values[key] = _unquote(value)
    return values


def load_env(path=None, *, override: bool = False) -> list[str]:
    """Load ``.env`` into ``os.environ`` and return the names found.

    The file is read but its values are never logged.  A missing file is a
    plain refusal, not a traceback.
    """
    # The keys live in one place: the .env file at the checkout root, whatever
    # folder the notebook kernel started in.  Nothing is ever copied.
    target = paths.resolve(path if path is not None else DEFAULT_ENV)
    if target.is_symlink():
        raise LiveError(
            "I refuse a symlinked .env file at %s." % target,
            "Use an ordinary .env file, or export the key names in your shell.",
        )
    if not target.is_file():
        raise LiveError(
            "I cannot find the .env file at %s." % target,
            "Copy .env.example to .env in the repository root (not in notebooks/), fill in "
            "your keys, then run this cell again.",
        )
    try:
        values = parse_env(target.read_text(encoding="utf-8"))
    except OSError as exc:
        raise LiveError(
            "I cannot read %s." % target,
            "Make sure the file is readable by you, then run this cell again.",
        ) from exc
    for key, value in values.items():
        if override or key not in os.environ:
            os.environ[key] = value
    return sorted(values)


def require(names, *, env=None) -> None:
    """Refuse when any named key is absent; values are only checked for presence."""
    source = os.environ if env is None else env
    missing = [name for name in names if not source.get(name)]
    if missing:
        raise LiveError(
            "The environment is missing %s." % ", ".join(missing),
            "Add those names to the .env file in the repository root, then run the first cell again.",
        )


def value(name: str) -> str:
    """Return one value for in-process use (never printed by this module)."""
    found = os.environ.get(name)
    if not found:
        raise LiveError(
            "The environment is missing %s." % name,
            "Add it to .env, then run the first cell again.",
        )
    return found
