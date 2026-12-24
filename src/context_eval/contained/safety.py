"""Path containment, secure writes and submitted-patch rules (F6, F7, F10).

The controller never trusts a workload-supplied path or patch. Every received
object is written only under a controller-chosen private parent, with the
relative path validated against absolute/traversing/link spellings, and the
whole ancestor chain (not only the supplied parent) checked so a planted
intermediate link cannot redirect a write outside the attempt root (R5). The
leaf is created with ``O_CREAT|O_EXCL|O_NOFOLLOW`` so an existing ordinary or
linked target is never overwritten. Every submitted patch is a bounded UTF-8
unified diff over declared ordinary text files with an exact old/new target
grammar (R10).
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath

from context_eval.contained import patch_syntax

_MAX_PATCH_BYTES = 1 << 20
_NO_NEWLINE_MARKER = "\\ No newline at end of file"
# The whole filename field (before the first tab) is captured, not the first
# whitespace-delimited token: a space is a filename character and must never
# truncate the identity (F01/T302). ``patch_syntax.header_target`` owns the
# per-field interpretation shared with the application side.
_NEW_FILE = re.compile(r"^\+\+\+ (.*)$")
_OLD_FILE = re.compile(r"^--- (.*)$")
_DIFF_GIT = re.compile(r"^diff --git (\S+) (\S+)$")
_HUNK = re.compile(r"^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?$")
_UNSAFE_MODES = ("120000", "160000")  # symlink, submodule
_METADATA_PREFIXES = ("index ", "old mode ", "new mode ", "new file mode ",
                      "deleted file mode ", "similarity index ", "dissimilarity index ",
                      "rename from ", "rename to ", "copy from ", "copy to ")


def _is_metadata(line: str) -> bool:
    return line.startswith(_METADATA_PREFIXES)


def _unsafe_mode_line(line: str) -> bool:
    stripped = line.strip()
    return any(stripped.startswith(("new file mode " + unsafe, "new mode " + unsafe,
                                    "old mode " + unsafe)) for unsafe in _UNSAFE_MODES)


def safe_relative(rel) -> PurePosixPath | None:
    """Return a safe relative ``PurePosixPath`` or ``None``.

    Rejects absolute paths, drive/UNC spellings, backslashes, empty/``.``/``..``
    components, and any component that is not a plain name.
    """
    if not isinstance(rel, str) or not rel:
        return None
    if "\\" in rel or rel.startswith("/") or rel.startswith("~"):
        return None
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return PurePosixPath(*parts)


def _assert_ordinary_ancestors(parent: Path, parts: tuple[str, ...]) -> None:
    """Walk every existing component below ``parent`` and refuse a link/leaf.

    ``parent`` must itself be an ordinary directory. Every existing intermediate
    component must be an ordinary directory (never a symlink), so a workload
    cannot plant ``nested -> /outside`` and redirect a later write (R5). The
    check uses ``lstat`` so a link is observed, not silently traversed.
    """
    current = parent
    for part in parts:
        current = current / part
        try:
            current.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError("unsafe path component: " + str(current)) from exc
        if os.path.islink(str(current)):
            raise ValueError("path crosses a link: " + repr(part))
        # The final component may be an ordinary file; intermediates must be dirs.
        if not os.path.isdir(str(current)):
            raise ValueError("path component is not a directory: " + repr(part))


def assert_no_link_ancestors(path) -> None:
    """Refuse a path whose existing ancestors cross a symbolic link (B6).

    ``contained_path`` only validated below its supplied parent; a caller that
    hands in a path under a linked ancestor could still escape the intended
    tree. Walking every existing component from the filesystem root with
    ``lstat`` observes a planted link instead of silently traversing it.
    """
    node = Path(path)
    if not node.is_absolute():
        node = Path(os.path.abspath(str(node)))
    parts = node.parts
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        try:
            info = os.lstat(str(current))
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError("unsafe path ancestor: " + str(current)) from exc
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("path crosses a link: " + str(current))


def contained_path(parent, rel) -> Path:
    """Join a validated relative path under ``parent``.

    Raises ``ValueError`` when ``rel`` escapes or crosses an existing link; never
    returns a path outside ``parent``. Every existing ancestor and the leaf are
    checked with ``lstat`` so a lexical common-path check is not the only
    defense, and the supplied parent's own ancestry is validated (R5/B6).
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parent = Path(parent)
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("unsafe parent directory: " + str(parent))
    assert_no_link_ancestors(parent)
    parts = safe.parts
    _assert_ordinary_ancestors(parent, parts[:-1])
    target = parent.joinpath(*parts)
    if target.is_symlink():
        raise ValueError("path is an existing link: " + repr(rel))
    # Defense in depth: lexical containment (no resolution of untrusted links).
    parent_real = os.path.realpath(parent)
    target_lexical = os.path.normpath(os.path.join(parent_real, *parts))
    if os.path.commonpath([parent_real, target_lexical]) != parent_real:
        raise ValueError("path escapes parent: " + repr(rel))
    return target


def _descend_dirs(dir_fd: int, parts, *, create: bool) -> int:
    """Descend ``parts`` from an already-trusted descriptor, never following a link.

    The incoming descriptor anchors the whole chain; every component is opened
    with ``O_DIRECTORY | O_NOFOLLOW`` relative to its trusted parent, so a
    component swapped for a link between an ancestry check and the open fails
    rather than redirecting the walk. The returned descriptor is owned by the
    caller and replaces the incoming one.
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    for part in parts:
        try:
            next_fd = os.open(part, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(part, 0o700, dir_fd=dir_fd)
            next_fd = os.open(part, flags, dir_fd=dir_fd)
        os.close(dir_fd)
        dir_fd = next_fd
    return dir_fd


def _walk_dirs(parent: Path, parts, *, create: bool) -> int:
    """Open a directory chain under ``parent`` from the filesystem root (B6).

    ``parent`` is anchored to the filesystem root with ``O_NOFOLLOW`` at every
    component, so a linked ancestor of the supplied parent cannot redirect the
    walk to another tree.
    """
    dir_fd = open_dir_nofollow(parent)
    try:
        return _descend_dirs(dir_fd, parts, create=create)
    except BaseException:
        os.close(dir_fd)
        raise


def safe_write_bytes(parent, rel, data: bytes, *, mode: int = 0o600) -> Path:
    """Create one new ordinary file under ``parent`` without following links.

    The parent's full ancestry is validated (B6) and every intermediate
    directory is opened relative to its parent with ``O_NOFOLLOW`` so a planted
    link cannot redirect the write between the check and the create. The leaf is
    opened with ``O_CREAT|O_EXCL|O_NOFOLLOW`` so an existing file or link is
    refused rather than overwritten.
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parent = Path(parent)
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("unsafe parent directory: " + str(parent))
    assert_no_link_ancestors(parent)
    parts = safe.parts
    dir_fd = _walk_dirs(parent, parts[:-1], create=True)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(parts[-1], flags, mode, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)
    return parent.joinpath(*parts)


def open_dir_nofollow(path) -> int:
    """Open an absolute directory from the root with ``O_NOFOLLOW`` (C6).

    Opening a supplied parent by absolute path lets a planted earlier-ancestor
    link redirect every component after the check. Walking from the filesystem
    root with ``O_NOFOLLOW`` at each component anchors the whole chain to a
    trusted descriptor, so a component swapped for a link between the ancestry
    check and the open fails rather than being followed. Returns a directory
    descriptor the caller owns.
    """
    node = Path(path)
    if not node.is_absolute():
        node = Path(os.path.abspath(str(node)))
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    dir_fd = os.open(node.anchor or "/", flags)
    try:
        for part in node.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def open_in_dir(dir_fd: int, name: str, flags: int, mode: int = 0o600) -> int:
    """Open a leaf relative to a trusted directory descriptor (C6)."""
    return os.open(name, flags, mode, dir_fd=dir_fd)


def read_bounded(path, max_bytes) -> bytes:
    """Read an ordinary file through a no-follow descriptor, capped (C6).

    The whole parent chain is anchored to the filesystem root with
    ``O_DIRECTORY | O_NOFOLLOW`` and the leaf is opened relative to that trusted
    descriptor, so a linked ancestor swapped in before the read cannot redirect
    it to another tree. The file is refused if it is a link, not a regular file,
    or larger than the declared bound, so an oversized/tampered object is never
    fully read before its identity is checked.
    """
    node = Path(path)
    if not node.is_absolute():
        node = Path(os.path.abspath(str(node)))
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    parent_fd = open_dir_nofollow(node.parent)
    try:
        fd = os.open(node.name, os.O_RDONLY | nofollow | nonblock, dir_fd=parent_fd)
    except BaseException:
        os.close(parent_fd)
        raise
    else:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("not an ordinary file: " + str(path))
        remaining = None if max_bytes is None else int(max_bytes) + 1
        if remaining is not None and info.st_size > remaining - 1:
            raise ValueError("file exceeds read bound: " + str(path))
        chunks = []
        while remaining is None or remaining > 0:
            want = 65536 if remaining is None else min(65536, remaining)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            if remaining is not None:
                remaining -= len(chunk)
        data = b"".join(chunks)
        if max_bytes is not None and len(data) > int(max_bytes):
            raise ValueError("file exceeds read bound: " + str(path))
        return data
    finally:
        os.close(fd)


def create_anchored(parent, rel, data: bytes, *, mode: int = 0o600):
    """Create one new ordinary file, write it and fsync the exact descriptor (R4).

    Unlike ``safe_write_bytes`` (which closes the created descriptor and returns
    a path), this keeps the created descriptor and performs the durability
    ``fsync`` through it, then fsyncs the containing directory. The leaf is never
    reopened by path name, so a rename/symlink replacement interposed between
    creation and the fsync cannot be fsynced as authority. Returns
    ``(path, os.stat_result)`` where the stat is the created descriptor's own
    ``fstat``; the caller can bind device/inode/link identity to it.
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parent = Path(parent)
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("unsafe parent directory: " + str(parent))
    assert_no_link_ancestors(parent)
    parts = safe.parts
    dir_fd = _walk_dirs(parent, parts[:-1], create=True)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(parts[-1], flags, mode, dir_fd=dir_fd)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("created leaf is not an ordinary file")
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
            after = os.fstat(fd)
            if (after.st_dev, after.st_ino, after.st_nlink) \
                    != (before.st_dev, before.st_ino, before.st_nlink):
                raise ValueError("created file identity changed during write")
            # The final directory entry, not only the descriptor, must still
            # name the created inode: a rename/symlink swap interposed around the
            # fsync must not be returned as the durable leaf (F04).
            entry = os.stat(parts[-1], dir_fd=dir_fd, follow_symlinks=False)
            if (entry.st_dev, entry.st_ino) != (after.st_dev, after.st_ino):
                raise ValueError("created leaf was replaced during fsync")
        finally:
            os.close(fd)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return parent.joinpath(*parts), after


def read_regular_anchored(path, max_bytes, *, require_single_link: bool = False):
    """Read an ordinary file anchored to the filesystem root; return ``(data, stat)``.

    Every ancestor is opened from the root with ``O_DIRECTORY | O_NOFOLLOW`` and
    the leaf with ``O_NOFOLLOW`` relative to its trusted parent descriptor, so a
    swapped ancestor or a linked leaf cannot redirect the read. A non-regular
    leaf (including a symlink or FIFO) is refused without a blocking open. When
    ``require_single_link`` is set, a hardlinked leaf (nlink != 1) is refused so a
    replacement with an identical-byte link is not accepted as the original.
    """
    node = Path(path)
    if not node.is_absolute():
        node = Path(os.path.abspath(str(node)))
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    parent_fd = open_dir_nofollow(node.parent)
    try:
        # ``O_NONBLOCK`` makes a swapped FIFO/special-file leaf fail immediately
        # instead of blocking the controller in a hostile open (F04).
        fd = os.open(node.name, os.O_RDONLY | nofollow | nonblock, dir_fd=parent_fd)
    except BaseException:
        os.close(parent_fd)
        raise
    else:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("not an ordinary file: " + str(path))
        if require_single_link and info.st_nlink != 1:
            raise ValueError("file has multiple links: " + str(path))
        remaining = None if max_bytes is None else int(max_bytes) + 1
        if remaining is not None and info.st_size > remaining - 1:
            raise ValueError("file exceeds read bound: " + str(path))
        chunks = []
        while remaining is None or remaining > 0:
            want = 65536 if remaining is None else min(65536, remaining)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            if remaining is not None:
                remaining -= len(chunk)
        data = b"".join(chunks)
        if max_bytes is not None and len(data) > int(max_bytes):
            raise ValueError("file exceeds read bound: " + str(path))
        return data, info
    finally:
        os.close(fd)


def safe_mkdir(parent, rel) -> Path:
    """Create an ordinary directory chain under ``parent`` without links (R5)."""
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parent = Path(parent)
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("unsafe parent directory: " + str(parent))
    current = parent
    for part in safe.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("path crosses a link: " + repr(part))
        current.mkdir(exist_ok=True)
        if current.is_symlink() or not current.is_dir():
            raise ValueError("unsafe directory component: " + repr(part))
    return current


def _clean_target(path: str) -> str | None:
    """Normalize one patch header target; ``/dev/null`` yields ``None``.

    Delegates to the single shared interpretation in ``patch_syntax`` so the
    admission-side lexer and the application-side lexer cannot diverge. A
    malformed (empty/prefix-only) field raises ``PatchSyntaxError`` and is
    turned into an explicit rejection by the caller.
    """
    return patch_syntax.header_target(path)


def validate_patch(data: bytes, *, allowed_paths, protected_paths) -> tuple[bool, str]:
    """Validate one bounded UTF-8 unified diff submission.

    Returns ``(True, "")`` for an admissible patch, otherwise ``(False, reason)``.
    The complete file-section grammar is parsed: each section has an ordered
    ``---``/``+++`` header pair (optionally preceded by ``diff --git``) and at
    least one syntactically valid ``@@`` hunk with body lines. Repeated or
    out-of-order headers, hunk-less sections, invalid effects, non-UTF-8/binary
    content, absolute/traversing targets, duplicate targets, git
    binary/symlink/submodule changes and protected or non-admitted targets are
    all rejected. An empty patch is a complete possible answer.
    """
    if len(data) > _MAX_PATCH_BYTES:
        return False, "patch exceeds bound"
    if not data:
        return True, ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False, "patch is not valid utf-8"
    if "\x00" in text:
        return False, "patch contains NUL (binary)"
    if "GIT binary patch" in text or "Binary files " in text:
        return False, "binary patch not admitted"
    allowed = set(allowed_paths or ())
    protected = set(protected_paths or ())

    lines = text.splitlines()
    count = len(lines)

    def is_section_header(index: int) -> bool:
        line = lines[index].rstrip("\r")
        if line.startswith("diff --git "):
            return True
        return line.startswith("--- ") and index + 1 < count \
            and lines[index + 1].startswith("+++ ")

    sections: list[dict] = []
    i = 0
    while i < count:
        line = lines[i].rstrip("\r")
        if _unsafe_mode_line(line):
            return False, "symlink/submodule mode not admitted"
        git_old = git_new = None
        if line.startswith("diff --git "):
            match = _DIFF_GIT.match(line)
            if not match:
                return False, "malformed diff --git header"
            try:
                git_old = _clean_target(match.group(1))
                git_new = _clean_target(match.group(2))
            except patch_syntax.PatchSyntaxError:
                return False, "malformed diff --git header"
            i += 1
            # Conventional git metadata (index/mode lines) precedes the unified
            # ---/+++ pair; recognize and skip it rather than requiring the pair
            # immediately after the diff header (C10).
            while i < count and _is_metadata(lines[i].rstrip("\r")):
                if _unsafe_mode_line(lines[i].rstrip("\r")):
                    return False, "symlink/submodule mode not admitted"
                i += 1
            if i >= count:
                return False, "file section has no body"
            line = lines[i].rstrip("\r")
        old_match = _OLD_FILE.match(line)
        if not old_match:
            return False, "unexpected line outside a file section: " + line[:48]
        try:
            old = _clean_target(old_match.group(1))
        except patch_syntax.PatchSyntaxError:
            return False, "malformed old-file header"
        i += 1
        if i >= count or not lines[i].startswith("+++ "):
            return False, "missing new-file header"
        new_match = _NEW_FILE.match(lines[i].rstrip("\r"))
        if not new_match:
            return False, "malformed new-file header"
        try:
            new = _clean_target(new_match.group(1))
        except patch_syntax.PatchSyntaxError:
            return False, "malformed new-file header"
        i += 1
        # Header interior: only recognized metadata until the first hunk.
        while i < count and not lines[i].startswith("@@ "):
            candidate = lines[i].rstrip("\r")
            if _is_metadata(candidate):
                if _unsafe_mode_line(candidate):
                    return False, "symlink/submodule mode not admitted"
                i += 1
                continue
            if is_section_header(i):
                return False, "file section has no hunk"
            return False, "unexpected line in file section: " + candidate[:48]
        hunks = 0
        previous_old_end = None
        previous_new_end = None
        while i < count and not is_section_header(i):
            candidate = lines[i].rstrip("\r")
            if candidate.startswith("@@ "):
                match = _HUNK.match(candidate)
                if not match:
                    return False, "malformed hunk header"
                # The header grammar admits any run of digits, but Python's
                # integer-string conversion guard refuses a field longer than
                # its limit. Keep that conversion inside the parse/admission
                # boundary and reject the patch with the ordinary false verdict
                # rather than letting the guard's ValueError escape (F01/T302).
                try:
                    old_start = int(match.group(1))
                    old_count = int(match.group(2)) if match.group(2) is not None else 1
                    new_start = int(match.group(3))
                    new_count = int(match.group(4)) if match.group(4) is not None else 1
                except ValueError:
                    return False, "invalid hunk coordinates"
                # Hunks must be ordered and leave no overlap in either the old
                # or the new line space. The shared interval conversion treats a
                # zero-count insertion at ``start`` and a replacement at
                # ``start - 1``, so a valid insertion after the previous hunk is
                # adjacency, not overlap (F02/T302).
                try:
                    old_index, old_end = patch_syntax.hunk_interval(old_start, old_count)
                    new_index, new_end = patch_syntax.hunk_interval(new_start, new_count)
                except patch_syntax.PatchSyntaxError:
                    return False, "invalid hunk coordinates"
                if previous_old_end is not None:
                    if old_index < previous_old_end or new_index < previous_new_end:
                        return False, "hunk ranges overlap or are not increasing"
                i += 1
                # Consume exactly the declared number of old/new lines; a body
                # that is short (including empty) or long is a grammar error
                # rather than an admitted impossible effect (C10).
                seen_old = seen_new = 0
                while seen_old < old_count or seen_new < new_count:
                    if i >= count or lines[i].startswith("@@ ") or is_section_header(i):
                        return False, "hunk line counts do not match its header"
                    body = lines[i].rstrip("\r")
                    if body.startswith("\\"):
                        # A no-newline marker may follow any content line, not
                        # only the final one, and must be the exact git marker;
                        # it is never counted as old/new content (C10).
                        if body != _NO_NEWLINE_MARKER:
                            return False, "invalid no-newline marker"
                        i += 1
                        continue
                    if not body:
                        return False, "empty hunk body line"
                    prefix = body[0]
                    if prefix == " ":
                        seen_old += 1
                        seen_new += 1
                    elif prefix == "-":
                        seen_old += 1
                    elif prefix == "+":
                        seen_new += 1
                    else:
                        return False, "invalid hunk body line"
                    i += 1
                # The body must supply exactly the declared counts, not merely
                # at least them (a context line for a zero old count is a
                # malformed effect) (C10).
                if seen_old != old_count or seen_new != new_count:
                    return False, "hunk line counts do not match its header"
                if seen_old == 0 and seen_new == 0:
                    return False, "hunk has no body"
                # An optional exact no-newline marker may also trail the final
                # content line.
                while i < count and lines[i].rstrip("\r").startswith("\\"):
                    if lines[i].rstrip("\r") != _NO_NEWLINE_MARKER:
                        return False, "invalid no-newline marker"
                    i += 1
                hunks += 1
                previous_old_end = old_end
                previous_new_end = new_end
                continue
            if _is_metadata(candidate):
                i += 1
                continue
            return False, "unexpected line in file section: " + candidate[:48]
        if hunks == 0:
            return False, "file section has no hunk"
        sections.append({"old": old, "new": new, "git_old": git_old, "git_new": git_new})

    if not sections:
        return False, "patch declares no target file"

    seen: set[str] = set()
    for section in sections:
        targets = [t for t in (section.get("old"), section.get("new"),
                               section.get("git_old"), section.get("git_new")) if t]
        if not targets:
            return False, "patch declares no target file"
        # Git-header paths and the unified old/new paths must agree on the base
        # name when both are present; a mismatched pair is ambiguous (B10).
        if section.get("git_old") and section.get("old") \
                and section["git_old"] != section["old"]:
            return False, "inconsistent git old target"
        if section.get("git_new") and section.get("new") \
                and section["git_new"] != section["new"]:
            return False, "inconsistent git new target"
        for target in targets:
            safe = safe_relative(target)
            if safe is None:
                return False, "unsafe patch target: " + str(target)
            norm = safe.as_posix()
            if norm in protected or any(norm == p or norm.startswith(p + "/") for p in protected):
                return False, "protected patch target: " + norm
            if allowed and norm not in allowed:
                return False, "unadmitted patch target: " + norm
        identity = section.get("new") or section.get("git_new") \
            or section.get("old") or section.get("git_old")
        norm_identity = safe_relative(identity).as_posix()
        if norm_identity in seen:
            return False, "duplicate patch target: " + norm_identity
        seen.add(norm_identity)
    return True, ""
