"""A laptop controller that satisfies the contained workflow's storage contract.

The production controller host enforces a systemd service, a cgroup and an
ext4 project quota.  A laptop has none of those.  This controller therefore
enforces what it can honestly observe and own:

* one owned storage root, resolved once and then opened with ``O_NOFOLLOW``
  from the filesystem root at every component;
* every writable destination and every create confined to that root;
* a hard attempt lifetime and a finite reservation against the controller's
  own outstanding counters (not an observation of aggregate on-disk usage);
* a private (0600) receipt written only after destination admission.

It records, in ``posture()``, that host CPU/memory/process containment is not
enforced.  The Daytona sandbox TTL remains the residual sandbox safety net.
``ExecuteWorkflow`` and every image-pinned module are unchanged.
"""

from __future__ import annotations

import errno
import os
import stat
import time
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.errors import IncompleteError
from context_eval.contained.safety import open_dir_nofollow, safe_relative

LOCAL_STORAGE_KIND = "local-nofollow-v1"
DEFAULT_HARD_BYTES = 256 * 1024 * 1024
DEFAULT_HARD_INODES = 4096
RESERVED_BYTES = 8192
_BLOCK = 4096


class LocalControllerError(IncompleteError):
    """The laptop controller cannot enforce or did not admit the request."""


class LocalController:
    """Owned storage, lifetime and admission for one live attempt."""

    def __init__(self, limits: dict, *, root, lifetime_seconds=None, budget=None):
        self.limits = dict(limits)
        self._root_path = Path(root).resolve()
        self._start = time.monotonic()
        self._lifetime = float(
            lifetime_seconds
            if lifetime_seconds is not None
            else self.limits.get("lifetime_seconds") or 0.0
        )
        self._storage = dict(self.limits.get("controller_storage") or {})
        self._budget = budget
        self._root_fd: int | None = None
        self._root_identity: tuple[int, int] | None = None
        self._destination_reservation: dict | None = None
        self._admitted_staging_bound: int | None = None
        self._outstanding = (0, 0)
        self._enforceable = False

    # -- posture ----------------------------------------------------------- #
    def posture(self) -> dict:
        """What this controller enforces, and what it cannot."""
        storage = self._storage
        return {
            "kind": storage.get("kind", LOCAL_STORAGE_KIND),
            "storage_root": str(self._root_path),
            "enforced": [
                "the owned storage tree (no links, no path escape)",
                "a finite attempt lifetime",
                "a finite storage reservation",
                "receipts written privately (0600)",
                "deletion is the workflow's own owned-identity check",
            ],
            "not_enforced": [
                "host CPU, memory and process limits (a laptop has no cgroup duty here)",
                "aggregate on-disk usage under the root (the reservation uses the "
                "controller's own outstanding counters, not an ext4 project quota)",
            ],
            "host_containment": "not-enforced",
            "sandbox_safety_net": "the Daytona sandbox TTL",
            "hard_bytes": storage.get("hard_bytes"),
            "hard_inodes": storage.get("hard_inodes"),
            "lifetime_seconds": self._lifetime,
            "budget": self._budget,
        }

    # -- lifetime ---------------------------------------------------------- #
    def remaining(self) -> float:
        return self._lifetime - (time.monotonic() - self._start)

    def check(self) -> None:
        if self._lifetime and self.remaining() <= 0:
            raise LocalControllerError(
                "lifetime-exceeded",
                "the attempt ran out of its admitted lifetime; the plan's cap is a hard stop",
            )

    # -- storage root ------------------------------------------------------ #
    def storage_root(self):
        root = self._storage.get("root")
        return root if isinstance(root, str) else None

    def _ensure_root(self) -> int:
        root = self._root_path
        if self._storage.get("root") != str(root):
            raise LocalControllerError(
                "controller-storage-demand",
                "the admitted storage root is not this controller's root",
            )
        if self._root_fd is None:
            if root.is_symlink() or not root.is_dir():
                raise LocalControllerError(
                    "controller-storage-demand",
                    "the controller root is missing or is a link",
                )
            try:
                self._root_fd = open_dir_nofollow(root)
            except OSError as exc:
                raise LocalControllerError(
                    "controller-storage-demand",
                    "the controller root cannot be opened without following links",
                ) from exc
            info = os.fstat(self._root_fd)
            self._root_identity = (info.st_dev, info.st_ino)
        try:
            named = os.stat(root, follow_symlinks=False)
            held = os.fstat(self._root_fd)
        except OSError as exc:
            raise LocalControllerError(
                "controller-storage-root-changed",
                "the controller root cannot be re-identified",
            ) from exc
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise LocalControllerError(
                "controller-storage-root-changed",
                "the named controller root no longer matches the held directory",
            )
        return self._root_fd

    def require_enforceable(self) -> None:
        """Observe the owned contract before any mutation."""
        self.check()
        root = self._root_path
        if not root.is_absolute():
            raise LocalControllerError(
                "controller-storage-demand",
                "the controller root must be an absolute path",
            )
        if self._storage.get("kind") != LOCAL_STORAGE_KIND:
            raise LocalControllerError(
                "controller-storage-demand",
                "the controller storage descriptor is not %s" % LOCAL_STORAGE_KIND,
            )
        for key in ("hard_bytes", "hard_inodes"):
            value = self._storage.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise LocalControllerError(
                    "controller-storage-demand",
                    "the controller storage needs a positive %s" % key,
                )
        if not self._lifetime or self._lifetime <= 0:
            raise LocalControllerError(
                "controller-storage-demand",
                "the controller needs a positive lifetime",
            )
        self._ensure_root()
        self.check()
        self._enforceable = True

    # -- directory helpers ------------------------------------------------- #
    def _validate_storage_directory(self, fd: int) -> None:
        self.check()
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise LocalControllerError(
                "controller-storage-demand",
                "a storage component is not an ordinary directory",
            )
        if self._root_identity is not None and info.st_dev != self._root_identity[0]:
            raise LocalControllerError(
                "controller-storage-demand",
                "a storage component is on a foreign device",
            )

    def create_under_root(self, rel) -> int:
        """Create/open one confined directory chain; return a descriptor."""
        self.check()
        safe = safe_relative(rel)
        if safe is None:
            raise LocalControllerError(
                "controller-storage-demand",
                "unsafe under-root path",
            )
        root_fd = self._ensure_root()
        fd = os.dup(root_fd)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            for part in safe.parts:
                self._validate_storage_directory(fd)
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=fd
                )
                previous, fd = fd, child
                os.close(previous)
                self._validate_storage_directory(fd)
            self._ensure_root()
            return fd
        except OSError as exc:
            os.close(fd)
            raise LocalControllerError(
                "controller-storage-demand",
                "the anchored directory create failed",
            ) from exc
        except BaseException:
            os.close(fd)
            raise

    def _resolve_demand(self, rel):
        """Open every existing ancestor without following links.

        Returns the leaf ``stat`` when it exists, else ``None``.  A linked or
        special leaf, an escape, or a linked ancestor is refused.
        """
        safe = safe_relative(rel)
        if safe is None:
            raise LocalControllerError(
                "controller-storage-demand",
                "unsafe relative storage demand path",
            )
        root_fd = self._ensure_root()
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.dup(root_fd)
        try:
            parts = safe.parts
            for index, part in enumerate(parts):
                self._validate_storage_directory(dir_fd)
                last = index == len(parts) - 1
                if last:
                    try:
                        info = os.stat(part, dir_fd=dir_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        return None
                    if not (
                        stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
                    ) or stat.S_ISLNK(info.st_mode):
                        raise LocalControllerError(
                            "controller-storage-demand",
                            "the storage demand leaf is an existing link or special file",
                        )
                    if stat.S_ISDIR(info.st_mode):
                        leaf = os.open(
                            part,
                            os.O_RDONLY | os.O_DIRECTORY | nofollow,
                            dir_fd=dir_fd,
                        )
                        try:
                            self._validate_storage_directory(leaf)
                        finally:
                            os.close(leaf)
                    return info
                try:
                    child = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | nofollow,
                        dir_fd=dir_fd,
                    )
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise LocalControllerError(
                            "controller-storage-demand",
                            "the storage demand escapes the owned root",
                        ) from exc
                    raise
                os.close(dir_fd)
                dir_fd = child
        finally:
            os.close(dir_fd)

    @staticmethod
    def _confined_relative(path) -> bool:
        if not isinstance(path, str) or not path or path.startswith("/"):
            return False
        parts = path.replace("\\", "/").split("/")
        return all(part not in ("", ".", "..") for part in parts)

    def relative_destination(self, path) -> str:
        root = self.storage_root()
        if not isinstance(root, str) or not os.path.isabs(root):
            raise LocalControllerError(
                "controller-storage-demand",
                "no absolute storage root is admitted",
            )
        if not isinstance(path, (str, os.PathLike)) or not str(path):
            raise LocalControllerError(
                "controller-storage-demand",
                "a destination must be a non-empty path",
            )
        if not os.path.isabs(str(path)):
            raise LocalControllerError(
                "controller-storage-demand",
                "destinations must be absolute",
            )
        rel = os.path.relpath(str(path), root)
        if not self._confined_relative(rel):
            raise LocalControllerError(
                "controller-storage-demand",
                "the destination is outside the owned root",
            )
        return rel

    # -- reservation ------------------------------------------------------- #
    def reserve_storage(self, demands, *, journal_bytes=0, terminal_bytes=0, hold=False):
        """Block-round and check every simultaneous live copy before a write."""
        self.check()
        if not self._enforceable:
            self.require_enforceable()
        if self._storage.get("kind") != LOCAL_STORAGE_KIND:
            raise LocalControllerError(
                "controller-storage-demand",
                "the controller storage descriptor is not %s" % LOCAL_STORAGE_KIND,
            )
        self._ensure_root()
        demand_bytes = 0
        copies_total = 0
        for item in demands or []:
            if not self._confined_relative(item.get("path")):
                raise LocalControllerError(
                    "controller-storage-demand",
                    "an unsafe or unbounded storage demand path",
                )
            self._resolve_demand(item["path"])
            size = int(item.get("bytes") or 0)
            copies = int(item.get("copies") or 1)
            if size < 0 or copies <= 0:
                raise LocalControllerError(
                    "controller-storage-demand",
                    "an invalid storage demand",
                )
            blocks = (size + _BLOCK - 1) // _BLOCK if size else 0
            demand_bytes += blocks * _BLOCK * copies
            copies_total += copies
        reserved = max(int(journal_bytes), int(self._storage.get("journal_reserve_bytes") or 0)) + \
            max(int(terminal_bytes), int(self._storage.get("terminal_reserve_bytes") or 0))
        outstanding_bytes, outstanding_inodes = self._outstanding
        if outstanding_bytes + demand_bytes + reserved > int(self._storage["hard_bytes"]):
            raise LocalControllerError(
                "controller-quota-headroom",
                "the aggregate storage demand exceeds the controller's hard byte limit",
            )
        if outstanding_inodes + copies_total + 2 > int(self._storage["hard_inodes"]):
            raise LocalControllerError(
                "controller-quota-headroom",
                "the aggregate storage inodes exceed the controller's hard limit",
            )
        self.check()
        if hold:
            self._outstanding = (
                outstanding_bytes + demand_bytes,
                outstanding_inodes + copies_total,
            )
        return {"demand_bytes": demand_bytes, "reserved_bytes": reserved}

    def admit_destinations(self, request, receipt_path):
        """Admit the attempt tree and the receipt before any create."""
        self.require_enforceable()
        attempt = os.path.join(
            request["retained_state"]["root"], request["attempt_id"]
        )
        rel = self.relative_destination(attempt)
        receipt = self.relative_destination(receipt_path)
        bound = int((request.get("limits") or {}).get("staging_retention_bytes") or 0)
        if bound <= 0:
            raise LocalControllerError(
                "controller-storage-demand",
                "a finite staging retention bound is required",
            )
        demands = [
            {"path": rel, "bytes": bound, "copies": 2},
            {"path": receipt, "bytes": bound, "copies": 2},
        ]
        for path in (request.get("controller_paths") or {}).values():
            demands.append(
                {"path": self.relative_destination(path), "bytes": 4096, "copies": 1}
            )
        if self._destination_reservation is not None:
            raise LocalControllerError(
                "controller-storage-demand",
                "destinations were already reserved",
            )
        # Check the receipt destination and the metadata overlap *before* taking
        # the hold, so a refused admission leaves the outstanding counters at
        # their previous values and a retry is not wrongly refused.
        if self._resolve_demand(receipt) is not None:
            raise LocalControllerError(
                "controller-storage-demand",
                "the receipt destination already exists",
            )
        if 32 + len(demands) + 2 > int(self._storage["hard_inodes"]):
            raise LocalControllerError(
                "controller-quota-headroom",
                "the metadata inode overlap exceeds the controller's hard limit",
            )
        reservation = self.reserve_storage(demands, hold=True)
        self._admitted_staging_bound = bound
        self._destination_reservation = reservation
        return reservation

    # -- receipts ---------------------------------------------------------- #
    def write_receipt(self, path, payload: bytes) -> None:
        self.check()
        if self._destination_reservation is None:
            raise LocalControllerError(
                "controller-storage-demand",
                "the receipt was not admitted",
            )
        reserve = int(
            self._admitted_staging_bound
            if self._admitted_staging_bound is not None
            else self.limits.get("staging_retention_bytes") or 0
        )
        if len(payload) > reserve:
            raise LocalControllerError(
                "controller-storage-demand",
                "the receipt exceeds the admitted staging allowance",
            )
        root_fd = self._ensure_root()
        rel = self.relative_destination(path)
        if self._resolve_demand(rel) is not None:
            raise LocalControllerError(
                "controller-storage-demand",
                "the receipt destination already exists",
            )
        try:
            controller_storage.create_in_dir(
                root_fd,
                rel,
                payload,
                validate_directory=self._validate_storage_directory,
            )
        except OSError as exc:
            raise LocalControllerError(
                "controller-storage-demand",
                "the receipt could not be created privately",
            ) from exc
        self._ensure_root()

    def write_refusal_receipt(self, path, payload: bytes) -> None:
        self.check()
        terminal = int(self._storage.get("terminal_reserve_bytes") or 0)
        if terminal <= 0 or len(payload) > terminal:
            raise LocalControllerError(
                "controller-storage-demand",
                "the refusal receipt exceeds the terminal reserve",
            )
        root_fd = self._ensure_root()
        rel = self.relative_destination(path)
        if self._resolve_demand(rel) is not None:
            raise LocalControllerError(
                "controller-storage-demand",
                "the refusal receipt destination already exists",
            )
        try:
            controller_storage.create_in_dir(
                root_fd,
                rel,
                payload,
                validate_directory=self._validate_storage_directory,
            )
        except OSError as exc:
            raise LocalControllerError(
                "controller-storage-demand",
                "the refusal receipt could not be created privately",
            ) from exc
        self._ensure_root()

    # -- lifecycle --------------------------------------------------------- #
    def close(self) -> None:
        if self._root_fd is not None:
            try:
                os.close(self._root_fd)
            finally:
                self._root_fd = None


def controller_storage_descriptor(root, *, hard_bytes=DEFAULT_HARD_BYTES,
                                  hard_inodes=DEFAULT_HARD_INODES) -> dict:
    """The request's local storage contract (a plain JSON object)."""
    return {
        "kind": LOCAL_STORAGE_KIND,
        "root": str(Path(root).resolve()),
        "hard_bytes": int(hard_bytes),
        "hard_inodes": int(hard_inodes),
        "journal_reserve_bytes": RESERVED_BYTES,
        "terminal_reserve_bytes": RESERVED_BYTES,
    }
