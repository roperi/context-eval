"""What is inside the image the sandboxes start from, read from committed files."""

from __future__ import annotations

import json

from . import plan as frozen
from . import task as sealed
from .errors import LiveError

LOCKS = (
    ("OpenCode", "opencode-2.0.26.lock.json"),
    ("Codex", "codex-0.164.0.lock.json"),
)


def describe(task=None, image=None) -> str:
    """Plain words and committed facts about the image: what is in it, how it was built."""
    base = sealed.task_root(task)
    image = {**frozen.DEFAULT_IMAGE, **(image or {})}
    lines = [
        " The image: %s" % image["name"],
        "",
        "   stored in Daytona, region %s, platform %s" % (image["region"], image["platform"]),
        "   id %s" % image["id"],
        "",
        " An image is a saved copy of a computer's disk. Every sandbox in this notebook",
        " starts as a fresh copy of it, so every attempt begins from the same place.",
        "",
        " What is in it (read from the committed version files, so it is checkable):",
    ]
    for label, name in LOCKS:
        path = base / "runtime" / name
        try:
            lock = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise LiveError(
                "I cannot read the version record %s." % name,
                "Restore tasks/marshmallow-pr-2902/runtime from the repository.",
            ) from exc
        version = lock.get("version") if isinstance(lock, dict) else None
        binary = lock.get("binary_sha256") if isinstance(lock, dict) else None
        if not (isinstance(lock, dict) and isinstance(version, str) and version
                and isinstance(binary, str) and len(binary) == 64
                and all(c in "0123456789abcdef" for c in binary)):
            raise LiveError(
                "The version record %s is missing its version or fingerprint." % name,
                "Restore tasks/marshmallow-pr-2902/runtime from the repository.",
            )
        lines.append("   %-9s version %-8s program fingerprint (sha256) %s…"
                     % (label, version, binary[:16]))
    lines += [
        "   Python 3 and the small helper programs this project runs inside a sandbox",
        "   (they start the harness, apply the agent's change and run the hidden test).",
        "   Empty working folders: /task (the agent's files), /verifier and /inspection",
        "   (the grader's), /native (the harness's own records).",
        "",
        " How it was built: once, ahead of time, by the project's maintainer from a written",
        " recipe (a base Python system plus the pinned program versions above), then saved",
        " in Daytona. This notebook never builds, changes or deletes it. The check step",
        " confirms it exists and is ready.",
        "",
        " The first operation of an attempt asks the new sandbox which program version it",
        " really has and compares it with the fingerprint above.",
    ]
    return "\n".join(lines)
