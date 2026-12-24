"""Measure the committed sealed task and prove it still matches its seal.

The task, sealed checks and verifier pack are ordinary files under
``tasks/marshmallow-pr-2902``.  This module measures them with the same
convention the contained request uses, so the digest a plan freezes is the
digest admission later sees:

``sha256(json.dumps(members, sort_keys=True, separators=(",", ":")))``

where each member is ``path, type, mode, nlink, link_target, size, sha256`` and
task/check members also carry ``role``.
"""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path

from context_eval.contained.safety import assert_no_link_ancestors, safe_relative

from . import paths
from .errors import LiveError

DEFAULT_TASK = "tasks/marshmallow-pr-2902"
SEAL_SCHEMA = "context-eval-sealed-task/v1"


def _short(value) -> str:
    return str(value)[:16] + "…" if value else "<missing>"


def repo_root(start=None) -> Path:
    """The checkout root (see :mod:`context_eval.live.paths`)."""
    return paths.root(start)


def task_root(root=None) -> Path:
    """The absolute sealed-task folder; a relative path hangs off the checkout root.

    A Harbor-layout task folder resolves to its derived runner folder."""
    base = (repo_root() / DEFAULT_TASK) if root is None else paths.resolve(root)
    base = base.resolve()
    # A task built in the notebook is a Harbor-layout folder; the runner reads the
    # sealed-format folder derived from it (see harbor.py).
    from . import harbor

    if harbor.is_harbor(base):
        return harbor.compile_task(base)
    return base


def _read_seal(root: Path) -> dict:
    path = root / "seal.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read the sealed task record %s." % path,
            "Restore tasks/marshmallow-pr-2902/seal.json from the repository.",
        ) from exc
    if not isinstance(value, dict) or value.get("schema") != SEAL_SCHEMA:
        raise LiveError(
            "The sealed task record has the wrong shape.",
            "Restore tasks/marshmallow-pr-2902/seal.json from the repository.",
        )
    return value


def measure_tree(root, role: str | None = None) -> list[dict]:
    """Measure every ordinary file under ``root``; refuse links and specials."""
    path = Path(root)
    try:
        assert_no_link_ancestors(path)
    except ValueError as exc:
        raise LiveError(
            "A folder on the way to the sealed task crosses a symbolic link.",
            "Use an ordinary checkout of the repository; do not replace the task folder with a link.",
        ) from exc
    if path.is_symlink() or not path.is_dir():
        raise LiveError(
            "The sealed task member %s is not an ordinary folder." % path.name,
            "Restore the committed folder from the repository.",
        )
    members: list[dict] = []
    for item in sorted(path.rglob("*")):
        info = item.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        relative = safe_relative(item.relative_to(path).as_posix())
        if relative is None or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LiveError(
                "A sealed task member is a link or a special file: %s."
                % item.relative_to(path),
                "Restore the committed file from the repository.",
            )
        data = item.read_bytes()
        member = {
            "path": relative.as_posix(),
            "type": "file",
            "mode": info.st_mode & 0o777,
            "nlink": 1,
            "link_target": None,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if role:
            member["role"] = role
        members.append(member)
    if not members:
        raise LiveError(
            "The sealed task member %s is empty." % path.name,
            "Restore the committed folder from the repository.",
        )
    return members


def tree_digest(members: list[dict]) -> str:
    payload = json.dumps(members, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def measure_sealed(root=None) -> dict:
    """Measure the live bytes under a sealed-task folder (no seal comparison)."""
    base = task_root(root)
    measured = {
        "task": measure_tree(base / "task", "task"),
        "checks": measure_tree(base / "checks", "checks"),
        "pack": measure_tree(base / "pack"),
    }
    brief = base / "brief.md"
    try:
        info = brief.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) \
                or info.st_nlink != 1:
            raise LiveError(
                "The committed brief is a link or a special file.",
                "Restore tasks/marshmallow-pr-2902/brief.md as an ordinary file.",
            )
        brief_bytes = brief.read_bytes()
    except OSError as exc:
        raise LiveError(
            "The committed brief is missing from the sealed task folder.",
            "Restore tasks/marshmallow-pr-2902/brief.md from the repository.",
        ) from exc
    runtime = {}
    runtime_root = base / "runtime"
    if not runtime_root.is_dir() or runtime_root.is_symlink():
        raise LiveError(
            "The committed runtime descriptors are missing.",
            "Restore tasks/marshmallow-pr-2902/runtime from the repository.",
        )
    for item in sorted(runtime_root.iterdir()):
        if item.is_file() and not item.is_symlink():
            runtime[item.name] = hashlib.sha256(item.read_bytes()).hexdigest()
    return {
        "base": base,
        "members": measured,
        "brief_bytes": brief_bytes,
        "brief_sha256": hashlib.sha256(brief_bytes).hexdigest(),
        "brief_bytes_count": len(brief_bytes),
        "runtime": runtime,
    }


def verify_seal(root=None) -> dict:
    """Compare the live task bytes with the committed seal.

    Returns the seal plus the measured members.  Raises ``LiveError`` naming the
    first changed item, so a run never spends money on a task that drifted.
    """
    base = task_root(root)
    seal = _read_seal(base)
    brief_seal = seal.get("brief")
    if not isinstance(brief_seal, dict) or not isinstance(brief_seal.get("sha256"), str):
        raise LiveError(
            "The sealed task record has no usable brief digest.",
            "Restore tasks/marshmallow-pr-2902/seal.json from the repository.",
        )
    measured = measure_sealed(base)
    differences: list[str] = []
    for name, key in (("task", "task"), ("checks", "checks"), ("pack", "pack")):
        members = measured["members"][key]
        digest = tree_digest(members)
        declared = seal.get(key) or {}
        if declared.get("digest") != digest:
            differences.append(
                "%s digest is %s, the seal says %s"
                % (name, digest[:16] + "…", _short(declared.get("digest")))
            )
        if declared.get("files") != len(members):
            differences.append(
                "%s has %d files, the seal says %s"
                % (name, len(members), declared.get("files"))
            )
    if brief_seal.get("sha256") != measured["brief_sha256"]:
        differences.append(
            "brief sha256 is %s, the seal says %s"
            % (measured["brief_sha256"][:16] + "…", _short(brief_seal.get("sha256")))
        )
    if brief_seal.get("bytes") is not None \
            and brief_seal.get("bytes") != measured["brief_bytes_count"]:
        differences.append(
            "brief is %d bytes, the seal says %s"
            % (measured["brief_bytes_count"], brief_seal.get("bytes"))
        )
    declared_runtime = seal.get("runtime")
    if not isinstance(declared_runtime, dict):
        raise LiveError(
            "The sealed task record has no usable runtime hashes.",
            "Restore tasks/marshmallow-pr-2902/seal.json from the repository.",
        )
    for name in sorted(set(declared_runtime) | set(measured["runtime"])):
        declared_digest = declared_runtime.get(name)
        measured_digest = measured["runtime"].get(name)
        if declared_digest != measured_digest:
            differences.append(
                "runtime %s digest is %s, the seal says %s"
                % (name, _short(measured_digest), _short(declared_digest))
            )
    if differences:
        raise LiveError(
            "The committed task no longer matches its seal: " + "; ".join(differences) + ".",
            "Restore the task, checks, pack or brief from git; do not edit a sealed task.",
        )
    return {**seal, "base": str(base), "measured": measured}


def digests(root=None) -> dict:
    """The short digest map a plan and a notebook summary use."""
    seal = verify_seal(root)
    return {
        "task_id": seal["task_id"],
        "base_revision": seal["base_revision"],
        "task": seal["task"]["digest"],
        "checks": seal["checks"]["digest"],
        "pack": seal["pack"]["digest"],
        "brief": seal["brief"]["sha256"],
        "task_files": seal["task"]["files"],
        "check_files": seal["checks"]["files"],
        "pack_files": seal["pack"]["files"],
    }


ORIGINS = {
    "marshmallow-pr-2902": {
        "project": "marshmallow (a Python library for turning objects into data and back)",
        "pull_request": "https://github.com/marshmallow-code/marshmallow/pull/2902",
        "fix_commit": "024b5d09e9f0",
        "what": "fields.Enum looked names up with getattr, so class attributes such as "
                "'mro' or '__class__' were accepted as if they were enum members.",
    },
}


def _test_source(text: str, node_id: str) -> str | None:
    """The source of one test function, found by the last part of its node id."""
    import ast

    name = node_id.split("::")[-1]
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            lines = text.splitlines()
            start = (node.decorator_list[0].lineno if node.decorator_list else node.lineno) - 1
            return "\n".join(lines[start:node.end_lineno])
    return None


class SealedTask:
    """Read-only view of the committed task for a notebook step.

    Every view reads the committed bytes, so what you see is what the run uses.
    """

    def __init__(self, root=None):
        self.root = task_root(root)
        self.seal = verify_seal(self.root)
        self.measured = self.seal["measured"]
        self._prepared = None

    # -- helpers ----------------------------------------------------------------- #
    def _prepared_record(self) -> dict:
        if self._prepared is None:
            path = self.root / "prepared-opencode.json"
            try:
                self._prepared = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise LiveError(
                    "I cannot read the prepared task record %s." % path,
                    "Restore tasks/marshmallow-pr-2902 from the repository.",
                ) from exc
        return self._prepared

    def _brief_text(self) -> str:
        try:
            return self.measured["brief_bytes"].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LiveError(
                "The committed brief is not UTF-8.",
                "Restore tasks/marshmallow-pr-2902/brief.md from the repository.",
            ) from exc

    def _checks_text(self, name: str) -> str:
        try:
            return (self.root / "checks" / name).read_text(encoding="utf-8")
        except OSError as exc:
            raise LiveError(
                "I cannot read the hidden check file %s." % name,
                "Restore tasks/marshmallow-pr-2902/checks from the repository.",
            ) from exc

    def _ids(self, name: str) -> list[str]:
        return [line.strip() for line in self._checks_text(name).splitlines() if line.strip()]

    # -- views ------------------------------------------------------------------- #
    def summary(self) -> str:
        seal = self.seal
        return "\n".join([
            " The task: %s" % seal["task_id"],
            "",
            "   starting commit   %s" % seal["base_revision"],
            "   files the agent gets   %d" % seal["task"]["files"],
            "   hidden check files     %d  (never put in the agent's sandbox)"
            % seal["checks"]["files"],
            "   grader helper files    %d  (only the grader's sandbox sees them)"
            % seal["pack"]["files"],
            "",
            " The bytes on disk match the committed record of them (the seal): a changed",
            " byte stops the run before any sandbox is created.",
        ])

    def files(self) -> str:
        """Every file the agent receives, with sizes."""
        members = self.measured["members"]["task"]
        lines = [" The %d files put in the agent's sandbox, from commit %s:" % (
            len(members), self.seal["base_revision"][:12]), ""]
        for member in members:
            lines.append("   %-52s %7d bytes" % (member["path"], member["size"]))
        lines += ["", " The hidden test and its helpers are not in this list."]
        return "\n".join(lines)

    def brief(self) -> str:
        """Exactly what the agent is told."""
        record = self._prepared_record()
        turns = record.get("turns")
        if not (isinstance(turns, list) and turns and isinstance(turns[0], str)):
            raise LiveError(
                "The prepared task record has no message for the agent.",
                "Restore tasks/marshmallow-pr-2902 from the repository.",
            )
        turn = turns[0]
        text = self._brief_text()
        lines = [" What the agent is told (its first and only message):", ""]
        lines += ["   " + line for line in turn.splitlines()]
        lines += [
            "",
            " The first part is the brief, byte for byte (%d bytes, sha256 %s…);" % (
                len(text.encode()), self.seal["brief"]["sha256"][:12]),
            " the last sentence is the harness instruction. The agent works in its own copy",
            " of the files above and hands back its change as a diff.",
        ]
        return "\n".join(lines)

    def hidden_test(self) -> str:
        """The test that decides pass or fail, which the agent never sees."""
        module = self._checks_text("test_deserialization.py")
        lines = [" The hidden test that decides pass or fail:", ""]
        for node_id in self._ids("selector.txt"):
            lines.append("   " + node_id)
            source = _test_source(module, node_id)
            if source:
                lines += ["", *("     " + row for row in source.splitlines()), ""]
        lines += [
            " It comes from the upstream fix. It is sent only to the grader's sandbox, together",
            " with the agent's change. No model judges: the test passes or it does not.",
        ]
        return "\n".join(lines)

    def nearby_checks(self) -> str:
        """Checks next to the hidden test that must still pass (they guard against breakage)."""
        module = self._checks_text("test_deserialization.py")
        lines = [" Checks next to it that must still pass (so a fix cannot break its neighbours):", ""]
        for name in ("nearby-a.txt", "nearby-b.txt"):
            for node_id in self._ids(name):
                lines.append("   " + node_id)
                source = _test_source(module, node_id)
                if source:
                    lines += ["", *("     " + row for row in source.splitlines()), ""]
        return "\n".join(lines)

    def allowed_paths(self) -> str:
        """Which files the agent may change."""
        submission = self._prepared_record().get("submission") or {}
        return "\n".join([
            " Which files the agent may change:",
            "",
            "   allowed    " + ", ".join(submission.get("allowed_paths") or ["(none listed)"]),
            "   protected  " + ", ".join(submission.get("protected_paths") or ["(none listed)"]),
            "",
            " A change that touches a protected file is rejected at the admission check and is",
            " never graded.",
        ])

    def origin(self) -> str:
        """Where this task came from."""
        info = ORIGINS.get(self.seal["task_id"])
        if info is None:
            return " This task has no recorded origin."
        return "\n".join([
            " Where this task came from:",
            "",
            "   project       %s" % info["project"],
            "   upstream fix  %s" % info["pull_request"],
            "   fix commit    %s" % info["fix_commit"],
            "   starting      %s  (the code as it was before the fix)" % self.seal["base_revision"],
            "   the bug       %s" % info["what"],
            "",
            " The task is a copy of the starting commit's files plus a brief written like a user's",
            " bug report. Building a task like this from nothing is the next slice of work.",
        ])


def sealed_task(root=None) -> SealedTask:
    """Notebook step: open and verify the committed task."""
    return SealedTask(root)
