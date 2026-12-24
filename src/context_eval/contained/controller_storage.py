"""Controller-owned durable storage for sealing, retention and participant closure (R4).

T305 keeps the local filesystem duties at the controller. This module performs
real local I/O with no-follow anchoring: it seals the received candidate
(exclusive create, fsync file and directory through the created descriptor),
writes the retained manifest and a bounded retention receipt last, and
reopens/rehashes the exact admitted inventory from durable bytes. It also owns
the bounded pinned writer participant lifecycle (close the write channel before
triggering, then read/reap under one monotonic deadline). It never calls a
remote boundary and never treats a sandbox observation as host authority.

The durable retention receipt is the single authority for acknowledgment,
recovery and deletion. ``receipt_blocker`` reopens the receipt and the retained
manifest through the trusted attempt root and requires every mandatory field to
bind the independently recomputed inventory; acceptance, reconcile and every
owned deletion share it instead of trusting an in-memory hash string.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import threading
import time
from pathlib import Path

from context_eval.contained.journal import canonical_bytes
from context_eval.contained.safety import (
    contained_path,
    create_anchored,
    open_dir_nofollow,
    safe_relative,
)

CANDIDATE_DIR = "candidate"
CANDIDATE_NAME = "candidate.patch"
RETAINED_MANIFEST = "retained-manifest.json"
RETENTION_RECEIPT = "retention-receipt.json"

# Mandatory durable receipt fields. A receipt missing any of these is not an
# acknowledgment of the attempt's bytes (R4/C9).
_RECEIPT_FIELDS = ("scan_policy", "destination", "completeness", "disposition")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def valid_root_identity(value) -> bool:
    """Whether ``value`` is an exact ``{dev, ino}`` directory identity (F04).

    A missing/``None``/malformed shape is not authority: recovery and cleanup
    must never treat an absent root identity as matching (no None-driven
    optional validation).
    """
    return (isinstance(value, dict) and _is_int(value.get("dev"))
            and _is_int(value.get("ino")))


def valid_capture_identity(value) -> bool:
    """Whether ``value`` is one complete capture-time leaf identity (F03)."""
    if not isinstance(value, dict):
        return False
    if not (isinstance(value.get("path"), str) and value.get("path")):
        return False
    if not _is_int(value.get("size")) or value["size"] < 0:
        return False
    sha = value.get("sha256")
    if not (isinstance(sha, str) and len(sha) == 64
            and all(c in "0123456789abcdef" for c in sha.lower())):
        return False
    return all(_is_int(value.get(key)) for key in ("dev", "ino", "nlink"))


def valid_admitted_identities(value) -> bool:
    """Whether ``value`` is a nonempty list of well-formed leaf identities."""
    return (isinstance(value, list) and bool(value)
            and all(isinstance(item, dict)
                    and isinstance(item.get("path"), str) and item.get("path")
                    and _is_int(item.get("dev")) and _is_int(item.get("ino"))
                    and _is_int(item.get("nlink"))
                    for item in value))


def fsync_path(path) -> None:
    """Fsync one existing ordinary file and its directory without following a link.

    Kept for callers that already have a durable leaf; the read is anchored to
    the filesystem root with ``O_NOFOLLOW`` at every component.
    """
    node = Path(path)
    fd = os.open(str(node), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    dir_fd = open_dir_nofollow(node.parent)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def fsync_relative(root, rel) -> None:
    """Fsync an existing admitted artifact and its directory chain under ``root``.

    The leaf and its parent chain are opened from the root with ``O_NOFOLLOW``
    and a hardlinked/non-regular leaf is refused, so manifest/receipt durability
    also establishes that the exact admitted bytes (not a replacement) are
    durable before resource cleanup (R4/F02). A newly created entry is durable
    only when the directory that holds it, and every ancestor directory whose
    entry link is new, are fsynced too, so the full chain from the deepest
    containing directory up to the trusted root is fsynced after the leaf.
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    chain = _open_chain(root, safe.parts[:-1])
    try:
        # ``O_NONBLOCK`` makes a swapped FIFO/special-file leaf fail immediately
        # instead of blocking the controller in a hostile open (F04).
        fd = os.open(safe.parts[-1], os.O_RDONLY | _nofollow() | _nonblock(),
                     dir_fd=chain[-1])
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not an ordinary file: " + repr(rel))
            if info.st_nlink != 1:
                raise ValueError("file has multiple links: " + repr(rel))
            os.fsync(fd)
        finally:
            os.close(fd)
        # Deepest directory first so the containing-directory entry and every
        # ancestor link are persisted before the caller commits the receipt.
        for dir_fd in reversed(chain):
            os.fsync(dir_fd)
    finally:
        for dir_fd in chain:
            os.close(dir_fd)


def _nofollow() -> int:
    return getattr(os, "O_NOFOLLOW", 0)


def _nonblock() -> int:
    return getattr(os, "O_NONBLOCK", 0)


def _open_chain(root, parts) -> list[int]:
    """Open ``parts`` as a directory chain below ``root``; return owned descriptors.

    The returned list runs from the trusted root descriptor down to the deepest
    requested directory. Every component is opened relative to its trusted
    parent with ``O_DIRECTORY | O_NOFOLLOW`` so a component swapped for a link
    fails rather than redirecting the walk. The caller owns and closes every fd.
    """
    fds = [open_dir_nofollow(root)]
    try:
        for part in parts:
            fds.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | _nofollow(),
                               dir_fd=fds[-1]))
        return fds
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def _open_chain_in_dir(root_fd, parts, *, create: bool = False, validate_directory=None) -> list[int]:
    """Open ``parts`` as a directory chain below ``root_fd``; return owned fds.

    The returned list runs from the borrowed root descriptor down to the deepest
    requested directory. Every component is opened relative to its trusted parent
    with ``O_DIRECTORY | O_NOFOLLOW`` so a component swapped for a link fails
    rather than redirecting the walk; the absolute attempt-root pathname is never
    reopened. The caller owns and closes every fd.
    """
    nofollow = _nofollow()
    flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    fds = [os.dup(root_fd)]
    try:
        if validate_directory is not None:
            validate_directory(fds[-1])
        for part in parts:
            try:
                nxt = os.open(part, flags, dir_fd=fds[-1])
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fds[-1])
                nxt = os.open(part, flags, dir_fd=fds[-1])
            fds.append(nxt)
            if validate_directory is not None:
                validate_directory(nxt)
        return fds
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise


def create_in_dir(root_fd, rel, data: bytes, *, mode: int = 0o600, validate_directory=None):
    """Create one new ordinary file relative to a trusted attempt-root descriptor.

    Mirrors :func:`create_anchored` (exclusive no-follow create, write and fsync
    through the created descriptor, then fsync the containing directory) but
    anchors the whole walk at ``root_fd`` instead of the absolute pathname, so an
    attempt root replaced at the pathname after the descriptor was opened cannot
    receive the write (F04). Returns the created descriptor's own ``fstat``.
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parts = safe.parts
    chain = _open_chain_in_dir(root_fd, parts[:-1], create=True, validate_directory=validate_directory)
    dir_fd = chain[-1]
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow()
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
            entry = os.stat(parts[-1], dir_fd=dir_fd, follow_symlinks=False)
            if (entry.st_dev, entry.st_ino) != (after.st_dev, after.st_ino):
                raise ValueError("created leaf was replaced during fsync")
        finally:
            os.close(fd)
        os.fsync(dir_fd)
    finally:
        for fd in chain:
            os.close(fd)
    return after


def safe_write_in_dir(root_fd, rel, data: bytes, *, mode: int = 0o600, validate_directory=None) -> str:
    """Create one new ordinary file relative to a trusted root descriptor (F04)."""
    create_in_dir(root_fd, rel, data, mode=mode, validate_directory=validate_directory)
    return rel


def capture_leaf_in_dir(root_fd, rel, data: bytes, *, mode: int = 0o600, validate_directory=None):
    """Durably write one admitted native leaf below ``root_fd``; return identity.

    Same capture-time identity contract as :func:`capture_leaf`, anchored at the
    borrowed attempt-root descriptor so a replaced root cannot receive the write
    (F04).
    """
    info = create_in_dir(root_fd, rel, data, mode=mode, validate_directory=validate_directory)
    return rel, {"size": len(data), "sha256": sha256_bytes(data),
                 "dev": info.st_dev, "ino": info.st_ino, "nlink": info.st_nlink}


def stat_leaf_in_dir(root_fd, parts):
    """Return the no-follow ``fstat`` of a leaf below ``root_fd``, or ``None``.

    Used for the retention present-bytes guard: a component swapped for a link or
    a missing leaf yields ``None`` rather than being followed (F04).
    """
    try:
        chain = _open_chain_in_dir(root_fd, parts[:-1], create=False)
    except OSError:
        return None
    try:
        try:
            fd = os.open(parts[-1], os.O_RDONLY | _nofollow() | _nonblock(),
                         dir_fd=chain[-1])
        except OSError:
            return None
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)
    finally:
        for fd in chain:
            os.close(fd)


def fsync_relative_in_dir(root_fd, rel) -> None:
    """Fsync an admitted artifact and its directory chain below ``root_fd`` (F04).

    Mirrors :func:`fsync_relative` (leaf and full ancestor chain, no-follow,
    single-link regular leaf) but anchored at the borrowed attempt-root
    descriptor so a replaced root cannot redirect the durability walk.
    """
    safe = safe_relative(rel)
    if safe is None:
        raise ValueError("unsafe relative path: " + repr(rel))
    parts = safe.parts
    chain = _open_chain_in_dir(root_fd, parts[:-1], create=False)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | _nofollow() | _nonblock(),
                     dir_fd=chain[-1])
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not an ordinary file: " + repr(rel))
            if info.st_nlink != 1:
                raise ValueError("file has multiple links: " + repr(rel))
            os.fsync(fd)
        finally:
            os.close(fd)
        for dir_fd in reversed(chain):
            os.fsync(dir_fd)
    finally:
        for fd in chain:
            os.close(fd)


def durable_write_bytes(parent, name, data: bytes, *, mode: int = 0o600,
                        root_fd: int | None = None, validate_directory=None) -> Path:
    """Create one new ordinary file and fsync the created descriptor (R4).

    The fsync uses the descriptor that was used to write the bytes, and the
    containing directory is fsynced before the descriptor is released, so a
    rename/symlink swap interposed around the create cannot be fsynced in place
    of the written leaf (F04). When ``root_fd`` is supplied the write is anchored
    at that borrowed attempt-root descriptor instead of the absolute pathname
    (F04); the additive keyword preserves the existing fault-injection seams.
    """
    if root_fd is not None:
        create_in_dir(root_fd, name, data, mode=mode, validate_directory=validate_directory)
        return Path(parent) / name
    path, _info = create_anchored(parent, name, data, mode=mode)
    return path


def capture_leaf(parent, name, data: bytes, *, mode: int = 0o600):
    """Durably write one admitted native leaf; return ``(path, identity)``.

    The identity is the created descriptor's own ``fstat`` (device/inode/link)
    plus the written size/digest, so retention compares the bytes it admitted
    (with the identity observed at capture) instead of rebaselining whatever
    file currently sits at the pathname (F03). Same anchored, exclusive,
    fsync-through-the-created-descriptor discipline as ``durable_write_bytes``.
    """
    path, info = create_anchored(parent, name, data, mode=mode)
    return path, {"size": len(data), "sha256": sha256_bytes(data),
                  "dev": info.st_dev, "ino": info.st_ino, "nlink": info.st_nlink}


def read_leaf_in_dir(root_fd, parts, max_bytes, *, require_single_link: bool = False):
    """Read one ordinary leaf relative to a trusted attempt-root descriptor.

    Every ancestor is opened below ``root_fd`` with ``O_DIRECTORY|O_NOFOLLOW``
    and the leaf with ``O_NOFOLLOW|O_NONBLOCK``, so a component swapped for a
    link, or a special/FIFO leaf, fails instead of redirecting or blocking.
    Returns ``(data, stat)``. The borrowed ``root_fd`` is duplicated, so the
    caller's descriptor ownership is unaffected.
    """
    nofollow = _nofollow()
    nonblock = _nonblock()
    dirs: list[int] = []
    fd: int | None = None
    try:
        current = os.dup(root_fd)
        dirs.append(current)
        for part in parts[:-1]:
            current = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow,
                              dir_fd=current)
            dirs.append(current)
        fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=current)
    except BaseException:
        if fd is not None:
            os.close(fd)
        for other in dirs:
            os.close(other)
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not an ordinary file: " + "/".join(parts))
        if require_single_link and info.st_nlink != 1:
            raise ValueError("file has multiple links: " + "/".join(parts))
        bound = None if max_bytes is None else int(max_bytes)
        if bound is not None and info.st_size > bound:
            raise ValueError("file exceeds bound: " + "/".join(parts))
        chunks: list[bytes] = []
        remaining = bound
        while remaining is None or remaining > 0:
            want = 65536 if remaining is None else min(65536, remaining)
            chunk = os.read(fd, want)
            if not chunk:
                break
            chunks.append(chunk)
            if remaining is not None:
                remaining -= len(chunk)
        data = b"".join(chunks)
        if bound is not None and len(data) > bound:
            raise ValueError("file exceeds bound: " + "/".join(parts))
        return data, info
    finally:
        if fd is not None:
            os.close(fd)
        for other in dirs:
            os.close(other)


def ensure_dir(path) -> Path:
    """Create an ordinary directory chain, refusing a linked/leaf component."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("unsafe directory: " + str(path))
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("unsafe directory: " + str(path))
    return path


def seal_candidate(root, data: bytes):
    """Durably seal the received bytes as the read-only candidate copy.

    The candidate directory is created as an ordinary directory, the leaf is
    written with ``O_CREAT|O_EXCL|O_NOFOLLOW`` and fsynced through the created
    descriptor, and its device/inode/link identity is returned so a later
    replacement (including an identical-byte hardlink) can be refused.
    """
    root = ensure_dir(root)
    candidate_dir = ensure_dir(root / CANDIDATE_DIR)
    target = contained_path(candidate_dir, CANDIDATE_NAME)
    if target.exists() or target.is_symlink():
        raise ValueError("candidate destination already exists")
    path, info = create_anchored(candidate_dir, CANDIDATE_NAME, data, mode=0o444)
    return {"path": CANDIDATE_DIR + "/" + CANDIDATE_NAME, "size": len(data),
            "sha256": sha256_bytes(data), "dev": info.st_dev, "ino": info.st_ino,
            "nlink": info.st_nlink}


def seal_candidate_in_dir(root_fd, data: bytes, *, validate_directory=None):
    """Durably seal the received bytes relative to a trusted attempt-root descriptor.

    The candidate directory and leaf are created below the caller-owned
    ``root_fd`` with ``O_DIRECTORY|O_NOFOLLOW`` and ``O_CREAT|O_EXCL|O_NOFOLLOW``
    and the bytes are fsynced through the created descriptor. The absolute root
    pathname is never reopened, so an attempt root replaced at the pathname after
    the descriptor was opened cannot receive the write, and a rename/symlink swap
    around the create cannot be fsynced in place of the written leaf (F04).
    Returns the same identity shape as :func:`seal_candidate`.
    """
    nofollow = _nofollow()
    root = os.dup(root_fd)
    candidate_fd: int | None = None
    created_dir = False
    try:
        if validate_directory is not None:
            validate_directory(root)
        try:
            candidate_fd = os.open(CANDIDATE_DIR,
                                   os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=root)
        except FileNotFoundError:
            os.mkdir(CANDIDATE_DIR, 0o700, dir_fd=root)
            candidate_fd = os.open(CANDIDATE_DIR,
                                   os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=root)
            created_dir = True
        try:
            if validate_directory is not None:
                validate_directory(candidate_fd)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
            try:
                fd = os.open(CANDIDATE_NAME, flags, 0o444, dir_fd=candidate_fd)
            except FileExistsError as exc:
                # A pre-existing file or symlink at the destination is not a
                # usable seal target, matching :func:`seal_candidate`.
                raise ValueError("candidate destination already exists") from exc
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
                # name the created inode: a rename/symlink swap interposed around
                # the fsync must not be returned as the durable leaf (F04).
                entry = os.stat(CANDIDATE_NAME, dir_fd=candidate_fd, follow_symlinks=False)
                if (entry.st_dev, entry.st_ino) != (after.st_dev, after.st_ino):
                    raise ValueError("created leaf was replaced during fsync")
            finally:
                os.close(fd)
            os.fsync(candidate_fd)
        finally:
            os.close(candidate_fd)
        if created_dir:
            os.fsync(root)
    finally:
        os.close(root)
    return {"path": CANDIDATE_DIR + "/" + CANDIDATE_NAME, "size": len(data),
            "sha256": sha256_bytes(data), "dev": after.st_dev, "ino": after.st_ino,
            "nlink": after.st_nlink}


def reopen_inventory(root, manifest):
    """Recompute the canonical retained-manifest digest from durable bytes.

    Returns the digest, or ``None`` when the manifest is malformed or any entry
    is duplicated, foreign, missing, linked/non-regular, hardlinked, oversized
    or changed. Deleting sole safe copies must never rely on a stored digest
    that no longer matches the bytes on disk.
    """
    try:
        fd = open_dir_nofollow(root)
    except OSError:
        return None
    try:
        return reopen_inventory_in_dir(fd, manifest)
    finally:
        os.close(fd)


def reopen_inventory_in_dir(root_fd, manifest):
    """Recompute the retained-manifest digest reading below ``root_fd`` (F04).

    Same contract as :func:`reopen_inventory` but every entry is read relative to
    the borrowed attempt-root descriptor, so a root replaced at the pathname
    cannot redirect the recomputation.
    """
    recomputed = []
    seen = set()
    for entry in manifest:
        if not isinstance(entry, dict):
            return None
        safe = safe_relative(entry.get("path"))
        if safe is None:
            return None
        norm = safe.as_posix()
        if norm in seen:
            return None
        seen.add(norm)
        try:
            data, _info = read_leaf_in_dir(root_fd, safe.parts, entry.get("size"),
                                           require_single_link=True)
        except (ValueError, OSError):
            return None
        digest = sha256_bytes(data)
        if entry.get("size") != len(data) or entry.get("sha256") != digest:
            return None
        recomputed.append({"path": norm, "size": len(data), "sha256": digest})
    return sha256_bytes(canonical_bytes(recomputed))


def load_receipt(root):
    """Open and parse the durable retention receipt through the trusted root."""
    try:
        fd = open_dir_nofollow(root)
    except OSError:
        return None
    try:
        return load_receipt_in_dir(fd)
    finally:
        os.close(fd)


def load_receipt_in_dir(root_fd):
    """Parse the durable retention receipt reading below ``root_fd`` (F04)."""
    try:
        data, _info = read_leaf_in_dir(root_fd, (RETENTION_RECEIPT,), 1 << 20)
        value = json.loads(data)
    except (ValueError, OSError):
        return None
    return value if isinstance(value, dict) else None


def root_identity(root):
    """Return the trusted attempt root's ``{dev, ino}`` identity, or ``None``.

    A later owner requires the named root to still identify the directory it
    originally opened rather than a replacement created at the same pathname.
    """
    try:
        fd = open_dir_nofollow(root)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    return {"dev": info.st_dev, "ino": info.st_ino}


def admitted_identities(root, manifest):
    """Return the current device/inode/link identity of every manifest entry.

    Reopened through the trusted root with no-follow single-link checks, so a
    replacement (including an identical-byte leaf with a new inode) is observable
    as a changed identity rather than accepted because the bytes still match
    (F01/F04). Returns ``None`` when any entry is missing, linked or special.
    """
    try:
        fd = open_dir_nofollow(root)
    except OSError:
        return None
    try:
        return admitted_identities_in_dir(fd, manifest)
    finally:
        os.close(fd)


def admitted_identities_in_dir(root_fd, manifest):
    """Return every manifest entry's identity reading below ``root_fd`` (F04)."""
    out = []
    for entry in manifest:
        if not isinstance(entry, dict):
            return None
        safe = safe_relative(entry.get("path"))
        if safe is None:
            return None
        try:
            _data, info = read_leaf_in_dir(root_fd, safe.parts, entry.get("size"),
                                           require_single_link=True)
        except (ValueError, OSError):
            return None
        out.append({"path": safe.as_posix(), "dev": info.st_dev,
                    "ino": info.st_ino, "nlink": info.st_nlink})
    return out


def receipt_blocker(root, expected):
    """Return a rejection reason when the durable receipt is not valid authority.

    The durable receipt is opened through the trusted attempt root and must
    assert ``acknowledged``, name the attempt, bind the independently recomputed
    retained-manifest digest and the current scan policy, destination,
    completeness and persisted disposition, carry a nonempty source and be
    clean. ``expected`` supplies the current binding (attempt_id, scan_policy,
    destination, completeness, disposition) plus, when supplied, the
    journal-accepted manifest digest, the admitted root/leaf identities and the
    attempt-root identity; a mismatch is not authority.
    """
    expected_root = expected.get("root_identity")
    # The attempt root identity, the admitted artifact identities and the
    # journal's acknowledgment are mandatory: an absent/None/empty value is not
    # "no constraint" but no authority (R4/F03). This is checked before the
    # manifest walk so a missing binding never reaches an acceptance path.
    if not valid_root_identity(expected_root):
        return "retention has no valid attempt root identity"
    try:
        fd = open_dir_nofollow(root)
    except OSError:
        return "attempt root identity changed"
    try:
        return receipt_blocker_in_dir(fd, expected)
    finally:
        os.close(fd)


def receipt_blocker_in_dir(root_fd, expected):
    """Return a rejection reason reading the durable receipt below ``root_fd``.

    Same authority contract as :func:`receipt_blocker`, but the attempt root is
    the caller's borrowed descriptor (never the absolute pathname), so a root
    replaced at the pathname cannot redirect the receipt/manifest read or make a
    foreign tree look like authority (F04).
    """
    expected_root = expected.get("root_identity")
    if not valid_root_identity(expected_root):
        return "retention has no valid attempt root identity"
    try:
        info = os.fstat(root_fd)
    except OSError:
        return "attempt root identity changed"
    if {"dev": info.st_dev, "ino": info.st_ino} != expected_root:
        return "attempt root identity changed"
    if expected.get("acknowledged") is not True:
        return "durable retention is not acknowledged"
    if not valid_admitted_identities(expected.get("identities")):
        return "retention has no admitted artifact identities"
    try:
        manifest_data, _info = read_leaf_in_dir(root_fd, (RETAINED_MANIFEST,), 1 << 20)
    except (ValueError, OSError):
        return "retained manifest unavailable"
    try:
        manifest = json.loads(manifest_data)
    except ValueError:
        return "retained manifest unreadable"
    if not isinstance(manifest, list):
        return "retained manifest malformed"
    digest = reopen_inventory_in_dir(root_fd, manifest)
    if digest is None:
        return "retained inventory missing, unsafe or changed"
    accepted = expected.get("manifest_sha256")
    if accepted is not None and digest != accepted:
        return "retained inventory differs from the journal-accepted capture"
    current_ids = admitted_identities_in_dir(root_fd, manifest)
    if current_ids is None or current_ids != expected.get("identities"):
        return "retained artifact identity changed"
    receipt = load_receipt_in_dir(root_fd)
    if receipt is None:
        return "retention receipt missing or unreadable"
    if receipt.get("acknowledged") is not True:
        return "retention receipt not acknowledged"
    if receipt.get("attempt_id") != expected.get("attempt_id"):
        return "receipt attempt identity mismatch"
    if receipt.get("manifest_sha256") != digest:
        return "receipt manifest identity mismatch"
    if accepted is not None and receipt.get("manifest_sha256") != accepted:
        return "receipt manifest differs from the journal-accepted capture"
    for field in _RECEIPT_FIELDS:
        if receipt.get(field) != expected.get(field):
            return "receipt " + field + " mismatch"
    if receipt.get("disposition") != "clean":
        return "retention disposition is not clean"
    source = receipt.get("source")
    if not (isinstance(source, str) and source):
        return "receipt has no source"
    if expected.get("source") is not None and source != expected.get("source"):
        return "receipt source mismatch"
    return None


def run_writer_participant(argv, *, timeout: float, max_stderr: int = 4096):
    """Own one pinned harmless writer participant through closure and reap (F05).

    The controller closes the participant's stdout read channel *before*
    triggering its single write, so a delivered write is impossible and the
    child observes EPIPE. One monotonic deadline is computed before the trigger
    and drives the stdin write, the bounded non-blocking stderr read and the
    reap; on expiry the child is terminated and reaped and the timeout is
    reported. Every descriptor is closed before returning. No target or root
    descriptor is inherited (``close_fds``, no ``pass_fds``). Returns
    ``(participant, closed, reaped)`` where ``participant`` is the child's own
    JSON result.
    """
    deadline = time.monotonic() + max(0.05, float(timeout))
    process = subprocess.Popen(
        list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    chunks: list[bytes] = []
    reader = None
    try:
        # Close the write capability before the trigger; the child can only
        # observe EPIPE if its stdout read channel is already gone.
        process.stdout.close()
        writer_closed = True

        def _drain(stream, sink, cap):
            total = 0
            try:
                while total < cap:
                    chunk = stream.read(min(4096, cap - total))
                    if not chunk:
                        break
                    sink.append(chunk)
                    total += len(chunk)
            except Exception:  # closing a killed pipe is expected cleanup
                pass

        # Read the bounded stderr through its own stream object (so any
        # independent recorder wrapping the descriptor observes the bytes) in a
        # worker thread; the single deadline below bounds the trigger, the
        # reader and the reap. The reader is never joined while a live child
        # still holds the pipe open (F05).
        reader = threading.Thread(target=_drain,
                                  args=(process.stderr, chunks, max_stderr),
                                  daemon=True)
        reader.start()
        if deadline - time.monotonic() > 0:
            try:
                process.stdin.write(b"attempt-write\n")
                process.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
        try:
            process.stdin.close()
        except Exception:
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # An already-expired deadline (launch/scheduler delay) is a timeout
            # here; the shared error route below terminates and reaps before any
            # potentially blocking reader/stream cleanup.
            raise subprocess.TimeoutExpired(list(argv), float(timeout))
        process.wait(timeout=remaining)
        writer_reaped = process.returncode is not None
        reader.join(timeout=max(0.1, deadline - time.monotonic()))
        process.stderr.close()
        text = b"".join(chunks).decode("utf-8", "replace").strip()
        participant: dict = {}
        if text:
            try:
                value = json.loads(text.splitlines()[-1])
                if isinstance(value, dict):
                    participant = value
            except ValueError:
                participant = {}
        return participant, writer_closed, writer_reaped
    except BaseException:
        # Terminate and reap the child *before* joining the reader or closing any
        # stream: joining a reader whose pipe is still held open by a live child
        # can wait out the deadline, and closing a buffered stream can block on a
        # blocking read. On every timeout/error route the child is killed and
        # reaped first, then the reader is joined under the remaining budget.
        if process.poll() is None:
            try:
                process.kill()
            except Exception:
                pass
        try:
            process.wait(timeout=2.0)
        except Exception:
            pass
        if reader is not None:
            reader.join(timeout=max(0.1, deadline - time.monotonic()))
        for stream in (process.stdin, process.stdout, process.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        raise
