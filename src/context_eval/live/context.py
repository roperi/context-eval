"""Context packages: a file or folder a setup adds to the agent's workspace.

Plain summary: a team keeps an ``AGENTS.md`` or a skill folder and wants to know whether it
helps.  A package is placed in the agent's workspace before the agent starts, so the agent can
use it.  It is never part of the agent's patch, the agent cannot change it (its paths are
protected like the task's protected files), and the hidden test never sees it.  The package is
fingerprinted and frozen with the plan: change a byte afterwards and the run refuses.

``into`` says where the item lands: ``"repo"`` is the repository root, keeping the item's name;
``"skills"`` is the harness's own skills folder, keeping the item's name; any other value is
the exact path inside the repository (for example ``"AGENTS.md"``).  ``"config"`` (MCP servers,
commands) is not supported yet.

Where a skill goes was found by running each pinned harness version offline, so
``skills`` is refused for any other version rather than assumed.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from context_eval.contained import patch_syntax

from . import paths
from .errors import LiveError

# A package is small by design (a skill, an AGENTS.md, a few notes).  These are this slice's
# policy, not a provider limit: raise them when a real consumer needs more.
MAX_FILES = 256
MAX_BYTES = 1024 * 1024

# Where each pinned harness version looks for a repository's skills.  Found by running the
# pinned binary offline on 2026-11-08, and for OpenCode confirmed in a live attempt.
SKILLS_DIRS = {
    ("opencode", "2.0.26"): ".opencode/skills",
    ("codex", "0.164.0"): ".agents/skills",
}
SKILLS_VERSIONS = ("OpenCode 2.0.26", "Codex 0.164.0")

WORDS = ("repo", "skills", "config")
_RESERVED_FIRST = frozenset({".git", patch_syntax.CONTROLLER_FILE, patch_syntax.CONTROLLER_DIRECTORY})
_FRONT_MATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.S)


def _digest(value) -> str:
    from .plan import digest_of

    return digest_of(value)


def _ignored_by_the_patch(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    return (any(part in patch_syntax.EXCLUDED_DIRECTORIES for part in parts)
            or relative.endswith(patch_syntax.EXCLUDED_SUFFIXES))


def _front_matter(text: str) -> dict:
    found = _FRONT_MATTER.match(text)
    values = {}
    for line in (found.group(1).splitlines() if found else []):
        key, _, value = line.partition(":")
        if _ and key.strip() and not line.startswith((" ", "\t")):
            values[key.strip()] = value.strip().strip("\"'")
    return values


def _clean_into(into) -> str:
    if not isinstance(into, str) or not into.strip():
        raise LiveError(
            "A context package must say where it goes.",
            "Set into=\"repo\" (the repository root), into=\"skills\", or a path inside the "
            "repository such as into=\"AGENTS.md\".",
        )
    into = into.strip()
    if into == "config":
        raise LiveError(
            "Putting context in the harness's configuration (into=\"config\") is not "
            "supported yet: MCP servers and commands come later.",
            "Use into=\"repo\", a path in the repository, or into=\"skills\".",
        )
    if into in ("repo", "skills"):
        return into
    inside = PurePosixPath(into.replace("\\", "/"))
    if inside.is_absolute() or ".." in inside.parts or "" in into.split("/")[:-1] \
            or str(inside) in ("", "."):
        raise LiveError(
            "The destination %r is not a path inside the repository." % into,
            "Use a relative path without \"..\", for example into=\"AGENTS.md\" or "
            "into=\"docs/guide\".",
        )
    if inside.parts[0] in _RESERVED_FIRST or _ignored_by_the_patch(inside.as_posix()):
        raise LiveError(
            "The destination %r is reserved: the run keeps %s for itself and ignores generated "
            "folders." % (into, ", ".join(sorted(_RESERVED_FIRST))),
            "Choose another path inside the repository.",
        )
    return inside.as_posix()


@dataclass
class Staged:
    """A setup's packages copied into one folder, in the paths the agent will see."""

    root: Path
    manifest: list
    protected: list
    descriptors: list
    digests: list


@dataclass(frozen=True)
class Context:
    """One item of context: a file or a folder and where it lands in the workspace."""

    kind: str
    source: str
    into: str = "repo"
    replace: bool = False

    # -- construction ------------------------------------------------------- #
    @classmethod
    def file(cls, path, into="repo", *, replace=False) -> "Context":
        return cls._make("file", path, into, replace)

    @classmethod
    def folder(cls, path, into="repo", *, replace=False) -> "Context":
        return cls._make("folder", path, into, replace)

    @classmethod
    def _make(cls, kind, path, into, replace) -> "Context":
        into = _clean_into(into)
        source = paths.resolve(path)
        item = cls(kind=kind, source=str(source), into=into, replace=bool(replace))
        if into == "repo" and (item.name in _RESERVED_FIRST or _ignored_by_the_patch(item.name)):
            raise LiveError(
                "%r is reserved: the run keeps %s for itself and ignores generated folders, so "
                "it cannot be put at the repository root." % (
                    item.name, ", ".join(sorted(_RESERVED_FIRST))),
                "Rename it, or choose a path with into=\"some/path\".",
            )
        if into == "skills":
            if kind != "folder":
                raise LiveError(
                    "A skill is a folder with a SKILL.md, so %s is not one." % source.name,
                    "Use Context.folder(path, into=\"skills\") with the skill's folder.",
                )
        item._scan()                       # refuses links, missing paths, size, a bad skill
        if into == "skills":
            item._check_skill()
        return item

    # -- reading the item --------------------------------------------------- #
    @property
    def name(self) -> str:
        return Path(self.source).name

    def _scan(self) -> list[tuple[str, Path, int]]:
        """``[(path inside the item, source file, size)]``, read from disk now."""
        root = Path(self.source)
        try:
            info = os.lstat(root)
        except OSError as exc:
            raise LiveError(
                "The context path %s does not exist." % root,
                "Check the path; a relative path is read from the repository root.",
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise LiveError(
                "%s is a symbolic link, which a context package cannot be." % root.name,
                "Point at the real file or folder.",
            )
        found: list[tuple[str, Path, int]] = []
        if self.kind == "file":
            if not stat.S_ISREG(info.st_mode):
                raise LiveError("%s is not an ordinary file." % root.name,
                                "Use Context.folder for a folder.")
            found.append((root.name, root, info.st_size))
        else:
            if not stat.S_ISDIR(info.st_mode):
                raise LiveError("%s is not a folder." % root.name,
                                "Use Context.file for a single file.")
            for here, folders, files in os.walk(root, followlinks=False):
                folders.sort()
                for name in sorted(files + [d for d in folders
                                            if os.path.islink(os.path.join(here, d))]):
                    path = Path(here) / name
                    meta = os.lstat(path)
                    relative = path.relative_to(root).as_posix()
                    if stat.S_ISLNK(meta.st_mode):
                        raise LiveError(
                            "%s inside the package is a symbolic link." % relative,
                            "Replace it with the real file.")
                    if not stat.S_ISREG(meta.st_mode):
                        raise LiveError(
                            "%s inside the package is not an ordinary file." % relative,
                            "Remove it from the package folder.")
                    found.append((relative, path, meta.st_size))
        found.sort(key=lambda item: item[0])
        if not found:
            raise LiveError("The context folder %s holds no files." % root.name,
                            "Put at least one file in it.")
        if len(found) > MAX_FILES or sum(size for _, _, size in found) > MAX_BYTES:
            raise LiveError(
                "The package %s is larger than a context package may be: at most %d files and "
                "%d KiB in all." % (root.name, MAX_FILES, MAX_BYTES // 1024),
                "Keep a package small, or split it in two.")
        for relative, _, _ in found:
            if _ignored_by_the_patch(relative):
                raise LiveError(
                    "%s inside the package is a generated or tool-owned name that the run "
                    "ignores." % relative,
                    "Remove it from the package folder.")
        return found

    def _check_skill(self) -> None:
        entries = {relative: path for relative, path, _ in self._scan()}
        if "SKILL.md" not in entries:
            raise LiveError(
                "The skill folder %s has no SKILL.md at its top." % self.name,
                "A skill is a folder whose top holds SKILL.md.")
        meta = _front_matter(entries["SKILL.md"].read_text(encoding="utf-8", errors="replace"))
        if not meta.get("name") or not meta.get("description"):
            raise LiveError(
                "%s/SKILL.md needs a name and a description in its front matter." % self.name,
                "Start SKILL.md with --- name: ... description: ... --- lines.")
        if meta["name"] != self.name:
            raise LiveError(
                "The skill's name (%s) must match the folder (%s)." % (meta["name"], self.name),
                "Rename the folder or the name line so they are the same.")

    # -- where it lands ----------------------------------------------------- #
    def destination(self, setup) -> str:
        """The workspace path of this item for ``setup``."""
        if self.into == "repo":
            return self.name
        if self.into == "skills":
            folder = SKILLS_DIRS.get((setup.harness, setup.version))
            if folder is None:
                raise LiveError(
                    "Setup %s uses %s %s, and I have only checked where %s look for skills." % (
                        setup.id, setup.harness, setup.version, " and ".join(SKILLS_VERSIONS)),
                    "Use one of those versions, or put the item in the repository with "
                    "into=\"repo\".",
                )
            return "%s/%s" % (folder, self.name)
        return self.into

    def placements(self, setup, start_files=None) -> list[tuple[str, Path, bool]]:
        """``[(workspace path, source file, replaces a file the task starts with)]``.

        With ``start_files`` (the task's starting files) a path that already exists there is
        refused unless the item was created with ``replace=True``: nothing is overwritten
        silently.
        """
        base = self.destination(setup)
        start = set(start_files or ())
        out = []
        for relative, path, _ in self._scan():
            target = base if self.kind == "file" else "%s/%s" % (base, relative)
            clash = None
            for existing in start:
                if existing == target or existing.startswith(target + "/") \
                        or target.startswith(existing + "/"):
                    clash = existing
                    break
            exact = target in start
            if clash and not (self.replace and exact):
                raise LiveError(
                    "The task already has %s at its starting commit, so %s cannot be put at %s."
                    % (clash, self.name, target),
                    "Choose another destination, or create the item with replace=True to say "
                    "the package's version replaces that file.")
            out.append((target, path, exact))
        return out

    def protected(self, setup) -> str:
        """The workspace path (file or folder) the agent may not change."""
        return self.destination(setup)

    # -- fingerprint -------------------------------------------------------- #
    def _fingerprint_of(self, read: list[tuple[str, bytes]]) -> dict:
        files = [{"path": relative, "sha256": hashlib.sha256(data).hexdigest(),
                  "size": len(data)} for relative, data in read]
        value = {"kind": self.kind, "into": self.into, "replace": self.replace,
                 "name": self.name, "files": files}
        value["sha256"] = _digest(dict(value))
        return value

    def fingerprint(self) -> dict:
        """What identifies this package: read from the bytes on disk at this moment."""
        return self._fingerprint_of(
            [(relative, path.read_bytes()) for relative, path, _ in self._scan()])

    def show(self, setup=None, log=print) -> None:
        """Print every file of the package, as the agent will find it."""
        for relative, path, size in self._scan():
            where = (self.destination(setup) if setup is not None else self.into)
            name = relative if self.kind == "folder" else self.name
            log("-" * 78)
            log(" %s  (%d bytes)%s" % (name, size, "" if setup is None else "  -> " + where))
            log("-" * 78)
            text = path.read_text(encoding="utf-8", errors="replace")
            log(text if text.endswith("\n") else text + "\n")

    def leaks(self, task) -> list[str]:
        """What this package gives away about ``task``'s hidden test or known fix (may be empty)."""
        return _leaks_in(self, _hidden_facts(task))

    def check(self, task, log=print) -> list[str]:
        """Print the leak check for ``task``: warnings, never a refusal.  Returns the warnings."""
        found = self.leaks(task)
        if not found:
            log(" ok  package %s on task %s: no hidden test name, line of the known fix, hidden-test input "
                "or fix file name found (this does not judge whether it hints at the answer)"
                % (self.name, Path(str(task)).name))
            return found
        for warning in found:
            log("   WARNING: " + warning)
        log("   A package that hands the agent the answer or the hidden test measures that, not "
            "the package. Decide whether that is what you want; nothing was refused.")
        return found

    def describe(self, setup=None) -> str:
        where = self.destination(setup) if setup is not None else self.into
        return "%s %s -> %s" % (self.kind, self.name, where)


def check_experiment(experiment, log=print) -> None:
    """The experiment check for context: refuse a clash, warn about a leak."""
    from . import task as sealed

    for setup in experiment.setups:
        for item in setup.context:
            log(" ok  setup %s adds %s" % (setup.id, item.describe(setup)))
            for label, task in experiment.tasks.items():
                start = [m["path"] for m in sealed.measure_tree(sealed.task_root(task) / "task")]
                item.placements(setup, start)
                if experiment.multi:
                    log("     task %s:" % label)
                item.check(task, log=log)


# -- staging: one copy per attempt, checked against the frozen fingerprint --------------- #


def stage(setup, start_files, folder) -> Staged | None:
    """Copy a setup's packages into ``folder`` at their workspace paths (``None`` if none).

    Refuses a clash with the task's starting files before anything is written.  The returned
    fingerprints are computed from the bytes just copied, so they describe exactly what the
    agent will be given.
    """
    from . import task as sealed

    if not setup.context:
        return None
    planned = [(item, item.placements(setup, start_files)) for item in setup.context]
    root = Path(folder)
    root.mkdir(parents=True, exist_ok=False)
    replaced: set[str] = set()
    descriptors, digests, protected = [], [], []
    for item, placements in planned:
        base = item.destination(setup)
        read = []
        for target, source, replaces in placements:
            data = source.read_bytes()
            destination = root / target
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            read.append((item.name if item.kind == "file" else target[len(base) + 1:], data))
            if replaces:
                replaced.add(target)
        fingerprint = item._fingerprint_of(read)
        digests.append(fingerprint["sha256"])
        protected.append(item.protected(setup))
        descriptors.append({"into": item.into, "kind": item.kind, "name": item.name,
                            "path": base, "files": len(read), "replace": item.replace,
                            "sha256": fingerprint["sha256"]})
    manifest = sealed.measure_tree(root, "context")
    for member in manifest:
        if member["path"] in replaced:
            member["replaces"] = True
    return Staged(root=root, manifest=manifest, protected=protected,
                  descriptors=descriptors, digests=digests)


def verify_staged(setup, staged, frozen_entries) -> None:
    """Refuse an attempt whose staged package is not the one frozen in the plan."""
    entries = list(frozen_entries or [])
    if len(entries) != len(setup.context) or len(staged.digests) != len(entries):
        raise LiveError(
            "Setup %s has a different number of context packages than the frozen plan." % setup.id,
            "Freeze the experiment again before spending money.")
    for item, digest, entry in zip(setup.context, staged.digests, entries):
        if digest != entry.get("sha256"):
            raise LiveError(
                "The context package %s of setup %s changed after the plan was frozen "
                "(the copy for this attempt is %s…, the plan says %s…)." % (
                    item.name, setup.id, digest[:12], str(entry.get("sha256"))[:12]),
                "Put the package back as it was, or give the experiment a new name and freeze "
                "it again; nothing was started.")


# -- the leak warning -------------------------------------------------------------------- #


def _hidden_facts(task) -> dict:
    """What the hidden test and the known fix would give away, for a built or a sealed task."""
    from . import harbor, selfcheck
    from . import task as sealed

    folder = harbor.source_folder(task)
    if folder is not None:
        spec = harbor.read_task(folder)
        try:
            solution = (folder / "solution" / "solution.patch").read_bytes()
        except OSError:
            solution = b""
        return {
            "names": [node.split("::")[-1] for node in spec["fail_to_pass"]],
            "lines": selfcheck.fix_lines(solution),
            "inputs": selfcheck._test_inputs(folder, spec),
            "files": selfcheck.fix_files(solution),
        }
    selector = sealed.task_root(task) / "checks" / "selector.txt"
    try:
        nodes = [line.strip() for line in selector.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
    except OSError:
        nodes = []
    return {"names": [node.split("::")[-1] for node in nodes], "lines": [], "inputs": [],
            "files": []}


def _leaks_in(item: Context, facts: dict) -> list[str]:
    from .selfcheck import _appears

    found = []
    for relative, path, _ in item._scan():
        text = path.read_text(encoding="utf-8", errors="replace")
        label = "%s (in package %s)" % (relative, item.name) if item.kind == "folder" \
            else "%s" % relative
        for kind, values in (
                ("the hidden test's name", facts["names"]),
                ("a line of the known fix", facts["lines"]),
                ("an input the hidden test uses", facts["inputs"]),
                ("a file the fix changes", facts["files"])):
            for value in values:
                if value and _appears(value, text):
                    found.append("%s mentions %s: %r" % (label, kind, value))
    return found
