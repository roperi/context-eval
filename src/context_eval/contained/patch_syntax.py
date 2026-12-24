"""One shared interpretation of patch filenames and hunk intervals (T302/R1).

Local admission (``safety.validate_patch``) and trusted application
(``verifier.apply_patch_files``, ``verifier._patch_targets``) must resolve the
same bytes to the same target file and the same hunk positions. Each used to
carry its own header lexer and coordinate arithmetic, so a patch could name one
file to the policy check and change a different file when it was applied. These
dependency-free helpers are the single source of that meaning.

The module imports neither ``safety`` nor ``verifier`` (there is no cycle), and
it deliberately keeps only pure string/integer work: filesystem containment,
policy ownership, hunk-body matching and grading stay in their existing layers.

It also holds the inverse operation the controller needs for a native harness that
edits the workspace in place: ``derive_patch`` builds the submitted ``utf8-text-patch``
from the pristine and final trees (see the section at the end). It lives here, rather
than in a new module, because the deployment inventory binds the contained package
as a closed set of files.
"""
from __future__ import annotations

import difflib
import re


class PatchSyntaxError(ValueError):
    """A header field or hunk coordinate that no supported patch may use."""


def header_target(field: str) -> str | None:
    """Resolve a ``---``/``+++`` filename field to its relative target.

    ``field`` is the text after the ``--- ``/``+++ `` marker with only the
    transport line ending removed. Everything before the first tab is the
    filename: a space is a filename character, never a timestamp separator, so
    ``answer.py neighbor.py`` is one name and is never truncated to
    ``answer.py``. A tab begins the already supported timestamp suffix and is
    discarded from the identity.

    Exactly one conventional ``a/`` or ``b/`` diff prefix is removed; the rest
    is the real relative path, so a genuine ``a/`` directory component survives
    a second look. The exact ``/dev/null`` is the null side and yields ``None``.
    An empty or prefix-only field is malformed and raises, rather than being
    silently treated as ``/dev/null`` or as some shorter alias.
    """
    if not isinstance(field, str):
        raise PatchSyntaxError("header field is not text")
    name = field.split("\t", 1)[0]
    if name == "/dev/null":
        return None
    for prefix in ("a/", "b/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    if name == "":
        raise PatchSyntaxError("empty patch target")
    return name


def hunk_index(start: int, count: int) -> int:
    """Return a hunk coordinate's first affected zero-based line index.

    A unified-diff coordinate is one-based. For a nonzero ``count`` the hunk
    covers lines ``start..start+count-1``; for a zero-count insertion it names
    the line after which the inserted text begins. The two cases therefore use
    different origins:

    * ``count > 0``: ``index = start - 1`` (``start`` must be at least 1);
    * ``count == 0``: ``index = start`` (a valid insertion point, ``0`` meaning
      before the first line).

    Invalid negative coordinates or a non-positive start for a nonzero count
    raise ``PatchSyntaxError`` rather than wrapping into an out-of-range index.
    """
    if not isinstance(start, int) or not isinstance(count, int):
        raise PatchSyntaxError("non-integer hunk coordinate")
    if start < 0 or count < 0:
        raise PatchSyntaxError("negative hunk coordinate")
    if count == 0:
        return start
    if start < 1:
        raise PatchSyntaxError("non-positive hunk start")
    return start - 1


def hunk_interval(start: int, count: int) -> tuple[int, int]:
    """Return the half-open ``[index, index + count)`` interval of a hunk.

    Two intervals are compared on their resolved indices, so equality at the
    previous end is adjacency (allowed) rather than overlap. This is the shared
    admission-side interpretation of ordered, nonoverlapping hunks.
    """
    index = hunk_index(start, count)
    return index, index + count


# --------------------------------------------------------------------------- #
# Controller-side derivation of the submitted patch from the final workspace tree
# --------------------------------------------------------------------------- #
# The patch that gets graded must not be built by, or from state writable by, the
# model's own sandbox. The controller fetches the final tree and diffs it against its
# own pristine copy of the admitted task. The output is the supported
# ``utf8-text-patch``: ``--- a/``/``+++ b/`` headers, ``/dev/null`` for created and
# deleted files, unified hunks and the ``\\ No newline at end of file`` marker. A
# change this format cannot carry (a binary or non-UTF-8 file, an empty created or
# deleted file, a link) is refused with a stable code, never decoded lossily.

# Generated or tool-owned names that are never part of the answer, by rule.
EXCLUDED_DIRECTORIES = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "node_modules", ".venv", ".cache", ".bun",
})
EXCLUDED_SUFFIXES = (".pyc", ".pyo")
# Controller-owned names at the workspace root: the declared answer file and the
# native capture destination (a whole directory).
CONTROLLER_FILE = "answer.patch"
CONTROLLER_DIRECTORY = "native"

MARKER = "\\ No newline at end of file"


class AnswerDerivationError(ValueError):
    """The change cannot be carried as a supported text patch."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def exclusion_rules():
    """The exclusion rules in a stable, recordable form."""
    return {
        "directories": sorted(EXCLUDED_DIRECTORIES),
        "suffixes": list(EXCLUDED_SUFFIXES),
        "controller_paths": [CONTROLLER_FILE, CONTROLLER_DIRECTORY + "/"],
    }


def is_excluded(rel: str) -> bool:
    """True when a workspace-relative path is excluded by rule."""
    parts = rel.split("/")
    if rel == CONTROLLER_FILE or parts[0] == CONTROLLER_DIRECTORY:
        return True
    if any(part in EXCLUDED_DIRECTORIES for part in parts[:-1]):
        return True
    leaf = parts[-1]
    return leaf in EXCLUDED_DIRECTORIES or leaf.endswith(EXCLUDED_SUFFIXES)


def is_excluded_directory(rel: str) -> bool:
    """True when a whole directory is excluded, so it need not be fetched."""
    return rel == CONTROLLER_DIRECTORY or rel.split("/")[-1] in EXCLUDED_DIRECTORIES


def _text(rel: str, data: bytes) -> list[str]:
    if b"\0" in data:
        raise AnswerDerivationError("answer-binary-change", "binary content cannot be carried: " + rel)
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AnswerDerivationError("answer-binary-change", "non-UTF-8 content cannot be carried: " + rel) from exc
    return decoded.splitlines(True)


def _body(lines):
    """Hunk lines, each newline-terminated, with the no-newline marker where due."""
    out = []
    for line in lines:
        if line.endswith("\n"):
            out.append(line)
        else:
            out.append(line + "\n" + MARKER + "\n")
    return out


def _file_patch(rel, old, new):
    if old is None:
        left, right = [], _text(rel, new)
        if not right:
            raise AnswerDerivationError("answer-empty-file", "an empty created file cannot be carried: " + rel)
        header = ["--- /dev/null\n", "+++ b/%s\n" % rel]
    elif new is None:
        left, right = _text(rel, old), []
        if not left:
            raise AnswerDerivationError("answer-empty-file", "an empty deleted file cannot be carried: " + rel)
        header = ["--- a/%s\n" % rel, "+++ /dev/null\n"]
    else:
        left, right = _text(rel, old), _text(rel, new)
        header = ["--- a/%s\n" % rel, "+++ b/%s\n" % rel]
    hunks = list(difflib.unified_diff(left, right, n=3, lineterm="\n"))[2:]
    if not hunks:
        return []
    return header + _body(hunks)


def restrict_patch(data: bytes, protected_paths) -> tuple[bytes, list[str]]:
    """Drop every file section whose target is a protected path (A1/V112).

    This is the controller-side secondary diagnostic: it answers "would the
    source change alone pass the sealed check". The primary admission verdict is
    unchanged; the caller records the result as secondary only.

    The parser walks the canonical ``derive_patch`` shape (``--- a/``/``+++ b/``
    headers, unified hunks). It consumes each hunk's declared body counts so a
    removed source line that itself starts with ``---`` is never mistaken for a
    new file section. Returns ``(restricted_bytes, dropped_targets)``.
    """
    if not data:
        return b"", []
    text = data.decode("utf-8")
    lines = text.splitlines(True)
    protected = [p.rstrip("/") for p in (protected_paths or ()) if isinstance(p, str) and p]

    def is_protected(target):
        return any(target == p or target.startswith(p + "/") for p in protected)

    kept: list[str] = []
    dropped: list[str] = []
    index = 0
    count = len(lines)
    while index < count:
        if not lines[index].startswith("--- "):
            # Outside a file section only blank separation is expected.
            index += 1
            continue
        start = index
        old_field = lines[index][4:].rstrip("\r\n")
        index += 1
        if index >= count or not lines[index].startswith("+++ "):
            raise PatchSyntaxError("file section has no new-file header")
        new_field = lines[index][4:].rstrip("\r\n")
        index += 1
        target = header_target(new_field)
        if target is None:
            target = header_target(old_field)
        while index < count and not lines[index].startswith("@@ "):
            if lines[index].startswith("--- "):
                raise PatchSyntaxError("file section has no hunk")
            index += 1
        while index < count and lines[index].startswith("@@ "):
            header = lines[index].rstrip("\r\n")
            match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", header)
            if not match:
                raise PatchSyntaxError("malformed hunk header")
            old_count = int(match.group(2) if match.group(2) is not None else "1")
            new_count = int(match.group(4) if match.group(4) is not None else "1")
            index += 1
            old_left, new_left = old_count, new_count
            while index < count and (old_left > 0 or new_left > 0):
                body = lines[index]
                if body.startswith("\\"):
                    index += 1
                    continue
                marker = body[:1]
                if marker == " ":
                    old_left -= 1
                    new_left -= 1
                elif marker == "-":
                    old_left -= 1
                elif marker == "+":
                    new_left -= 1
                else:
                    raise PatchSyntaxError("unexpected hunk body line")
                index += 1
            # A trailing no-newline marker belongs to the hunk just consumed.
            if index < count and lines[index].startswith("\\"):
                index += 1
        section = lines[start:index]
        if target is not None and is_protected(target):
            dropped.append(target)
        else:
            kept.extend(section)
    return "".join(kept).encode("utf-8"), dropped


def derive_patch(base: dict, final: dict) -> bytes:
    """Diff ``final`` against ``base``; both map relative path to bytes.

    Excluded paths are ignored on both sides. Output order is by path, so equal
    trees always give equal bytes.
    """
    base = {k: v for k, v in base.items() if not is_excluded(k)}
    final = {k: v for k, v in final.items() if not is_excluded(k)}
    out = []
    for rel in sorted(set(base) | set(final)):
        old, new = base.get(rel), final.get(rel)
        if old is not None and new is not None and old == new:
            continue
        out.extend(_file_patch(rel, old, new))
    return "".join(out).encode("utf-8")
