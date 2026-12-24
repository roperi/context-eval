"""Find the checkout root, so the notebook works wherever Jupyter starts it.

Jupyter starts a notebook's kernel in the folder that holds the notebook
(``notebooks/``), VS Code may start it elsewhere.  The notebook must not depend
on that.  Everything the live path reads or writes (the ``.env`` file with your
keys, the ``tasks/`` folder, the notebook file itself and the ``runs/`` results)
is resolved from the checkout root found here.
"""

from __future__ import annotations

import re
from pathlib import Path

from .errors import LiveError

MARKER = Path("tasks") / "marshmallow-pr-2902" / "seal.json"


def _holds_marker(base: Path) -> bool:
    return (base / MARKER).is_file()


def root(start=None) -> Path:
    """The checkout root: the nearest folder above here that holds ``tasks/``."""
    here = Path(start if start is not None else Path.cwd()).resolve()
    for base in (here, *here.parents):
        if _holds_marker(base):
            return base
    # An editable install lives inside the checkout, so this file finds it too.
    candidate = Path(__file__).resolve().parents[3]
    if _holds_marker(candidate):
        return candidate
    raise LiveError(
        "I cannot find the context-eval checkout from %s." % here,
        "Open the notebook from inside your clone of this repository "
        "(Jupyter or VS Code started in the clone or in its notebooks folder).",
    )


def resolve(path, *, base=None) -> Path:
    """An absolute path: an absolute input stays, a relative one hangs off the root."""
    target = Path(path)
    if target.is_absolute():
        return target
    return (Path(base) if base is not None else root()) / target


def slug(name: str) -> str:
    """A folder name for an experiment name: letters, digits, dash, underscore."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", str(name)).strip("-_")
    if not cleaned:
        raise LiveError(
            "The experiment name %r has no letters or digits." % (name,),
            "Give the experiment a short name such as 'enum-deserialization'.",
        )
    if len(cleaned) <= 60:
        return cleaned
    # A long name is cut, with a short fingerprint so two long names never share a folder.
    import hashlib

    return cleaned[:50] + "-" + hashlib.sha256(cleaned.encode()).hexdigest()[:8]


def runs_root() -> Path:
    return root() / "runs"


def run_dir(name: str) -> Path:
    """The folder for one experiment's plan, attempts and report."""
    return runs_root() / slug(name)
