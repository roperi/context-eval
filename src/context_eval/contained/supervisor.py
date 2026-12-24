"""Controller-side resource supervisor for the maintained attempt (B3/R5).

The maintained controller must run inside an owned, observed service with a
durable quota-limited attempt root before it performs any durable mutation or
outbound request. This module binds the *observed* effective service/cgroup and
project-quota contract: it never infers enforcement from an unreadable group,
never falls back to ``/proc`` PID snapshots or per-file size caps, and refuses an
unsupported host rather than claiming success.

Two low-level external observation seams are consumed (R5/SR01):

- a service manager whose ``observe(unit, invocation_id)`` returns the admitted
  request hash, unit/invocation/cgroup identity, effective
  ``cpu_max``/``memory_max``/``memory_swap_max``/``pids_max``/``runtime_max_seconds``/
  ``timeout_stop_seconds``/``kill_mode`` and the cumulative group counters
  ``usage_usec``/``memory_current``/``pids_current``/``populated``/``leader_exited``/
  ``stop_result``; and whose ``stop(unit, invocation_id, timeout)`` stops the exact
  owned unit.
- a read-only project-quota probe whose ``observe(root)`` returns the anchored
  root/device/project identity, inheritance, enforcement, hard block/inode limits
  and current use.

The production launcher supplies real systemd/ext4 observers; the protected
oracle injects finite observation doubles. Absent or mismatched observations and
failed stop/reader paths fail closed with ``SupervisorError``.
"""
from __future__ import annotations

import math
import os
import resource
import signal
import stat
import subprocess
import threading
import time

from context_eval.contained.errors import IncompleteError
from context_eval.contained.safety import open_dir_nofollow, safe_relative

REQUIRED_LIMITS = ("controller_cpu", "controller_memory_bytes",
                   "controller_processes", "lifetime_seconds")

# Aggregate controller caps applied across the whole supervised process group,
# not only per-process RLIMIT values (C3).
_AGGREGATE_STORAGE_KEY = "staging_retention_bytes"

# One cgroup CPU bandwidth period, in microseconds, for the v2 cpu.max pair.
_CPU_PERIOD_USEC = 100000


class SupervisorError(IncompleteError):
    """The host cannot enforce the admitted controller bounds."""


def _rlimit_actions(limits: dict):
    """Apply bounded per-process RLIMIT fallbacks to the supervised child.

    These are defence-in-depth only; the effective memory/pids/CPU contract is
    the observed service/cgroup, so no invented CPU-seconds timer is derived
    here (R5).
    """
    memory = limits.get("controller_memory_bytes")
    processes = limits.get("controller_processes")
    storage = limits.get(_AGGREGATE_STORAGE_KEY)

    def apply():
        if processes:
            value = int(processes)
            resource.setrlimit(resource.RLIMIT_NPROC, (value, value))
        if memory:
            value = int(memory)
            resource.setrlimit(resource.RLIMIT_AS, (value, value))
        if storage and hasattr(resource, "RLIMIT_FSIZE"):
            value = int(storage)
            resource.setrlimit(resource.RLIMIT_FSIZE, (value, value))

    return apply


class Supervisor:
    """Bind observed controller service/quota state to the admitted limits."""

    def __init__(self, limits, *, manager=None, quota=None, deadline=None):
        self.limits = limits or {}
        self.lifetime = float(self.limits.get("lifetime_seconds") or 0.0)
        self._start = time.monotonic() if deadline is None else float(deadline)-self.lifetime
        self._manager = manager
        self._quota = quota
        self._output_used = 0
        self._output_lock = threading.Lock()
        self._enforceable = False
        # The manager observation that satisfied admission, so the shutdown
        # reserve is known without an extra observation that would disturb a
        # finite double's row cadence.
        self._validated_manager = None
        # The pinned project-quota root descriptor, opened once with no-follow
        # ancestry and held until the attempt completes so writable-path demands
        # are resolved relative to the observed object, not reopened by pathname
        # (R3/F4).
        self._quota_root_fd = None

    @classmethod
    def from_observers(cls, limits, *, manager, quota, deadline=None):
        """Construct a supervisor over the two low-level observation seams."""
        return cls(limits, manager=manager, quota=quota, deadline=deadline)

    # -- contract accessors ------------------------------------------------- #
    def _service(self):
        value = self.limits.get("controller_service")
        return value if isinstance(value, dict) else None

    def _storage(self):
        value = self.limits.get("controller_storage")
        return value if isinstance(value, dict) else None

    def remaining(self) -> float:
        return self.lifetime - (time.monotonic() - self._start)

    def _deadline(self):
        """Absolute monotonic end for this supervisor, or ``None`` if unbounded."""
        return (self._start + self.lifetime) if self.lifetime else None

    def _remaining(self):
        """Remaining allowance until the shared deadline, or ``None`` if unbounded."""
        deadline = self._deadline()
        if deadline is None:
            return None
        return max(0.0, deadline - time.monotonic())

    def check(self) -> None:
        if self.lifetime and self.remaining() <= 0:
            raise SupervisorError("lifetime-exceeded", "supervisor deadline exhausted")

    # -- observation seams -------------------------------------------------- #
    def _observe_manager(self):
        service = self._service()
        if self._manager is None or service is None:
            raise SupervisorError("supervisor-unobserved",
                                  "no observed controller service")
        try:
            reply = self._manager.observe(service.get("unit"),
                                          service.get("invocation_id"))
        except SupervisorError:
            raise
        except (IncompleteError, OSError, ValueError, TypeError) as exc:
            raise SupervisorError("controller-observation-failed",
                                  "manager observation failed: " + type(exc).__name__) from exc
        if not isinstance(reply, dict):
            raise SupervisorError("controller-observation-malformed",
                                  "manager reply not an object")
        return reply

    def _observe_quota(self):
        storage = self._storage()
        if self._quota is None or storage is None:
            raise SupervisorError("supervisor-unobserved",
                                  "no observed controller project quota")
        try:
            if hasattr(type(self._quota), 'observe_fd'):
                self._ensure_quota_root(storage.get('root'))
                reply = self._quota.observe_fd(storage.get('root'), self._quota_root_fd)
            else:
                reply = self._quota.observe(storage.get("root"))
        except SupervisorError:
            raise
        except (IncompleteError, OSError, ValueError, TypeError) as exc:
            raise SupervisorError("controller-quota-observation-failed",
                                  "quota observation failed: " + type(exc).__name__) from exc
        if not isinstance(reply, dict):
            raise SupervisorError("controller-quota-malformed",
                                  "quota reply not an object")
        return reply

    def _validate_manager(self, reply) -> None:
        materials = dict(self.limits.get("controller_service") or {})
        cpu = float(self.limits.get("controller_cpu") or 0)
        expected = {
            "unit": materials.get("unit"),
            "invocation_id": materials.get("invocation_id"),
            "cgroup": materials.get("cgroup"),
            "request_sha256": self.limits.get("request_sha256"),
            # One fixed cgroup period; only the quota scales with the admitted
            # cores. ``[x, x]`` would silently accept a one-core ratio for any
            # request (F4).
            "cpu_max": [int(cpu * _CPU_PERIOD_USEC), _CPU_PERIOD_USEC],
            "memory_max": self.limits.get("controller_memory_bytes"),
            "memory_swap_max": 0,
            "pids_max": self.limits.get("controller_processes"),
            "kill_mode": "control-group",
        }
        for key, value in expected.items():
            if reply.get(key) != value:
                raise SupervisorError("controller-mismatch",
                                      "effective " + key + " mismatch")
        runtime = reply.get("runtime_max_seconds")
        stop = reply.get("timeout_stop_seconds")
        if (isinstance(runtime, bool) or not isinstance(runtime, (int, float))
                or isinstance(stop, bool) or not isinstance(stop, (int, float))):
            raise SupervisorError("controller-mismatch",
                                  "external runtime/stop reserve missing")
        if not math.isfinite(float(runtime)) or not math.isfinite(float(stop)) \
                or float(runtime) <= 0 or float(stop) <= 0:
            raise SupervisorError('controller-deadline', 'runtime and shutdown reserve must be finite positive')
        if float(runtime) + float(stop) > self.lifetime:
            raise SupervisorError("controller-deadline",
                                  "external runtime plus stop reserve exceeds admitted lifetime")
        if type(reply.get("populated")) is not bool:
            raise SupervisorError("controller-mismatch", "populated not boolean")

    def _validate_quota(self, reply) -> None:
        storage = self._storage()
        for key in ("root", "device", "project_id", "hard_bytes", "hard_inodes"):
            if reply.get(key) != storage.get(key):
                raise SupervisorError("controller-quota-mismatch", key)
        if reply.get("inherit") is not True:
            raise SupervisorError("controller-quota-mismatch",
                                  "project inheritance not active")
        if reply.get("enforced") is not True:
            raise SupervisorError("controller-quota-mismatch",
                                  "kernel project quota not enforced")
        temp = dict(storage)
        reserve = int(temp.get("journal_reserve_bytes") or 0) + \
            int(temp.get("terminal_reserve_bytes") or 0)
        used_bytes = reply.get("used_bytes")
        used_inodes = reply.get("used_inodes")
        if isinstance(used_bytes, bool) or not isinstance(used_bytes, int):
            raise SupervisorError("controller-quota-malformed", "used_bytes missing")
        if used_bytes + reserve > int(storage.get("hard_bytes")):
            raise SupervisorError("controller-quota-headroom",
                                  "insufficient reserved byte headroom")
        if isinstance(used_inodes, bool) or not isinstance(used_inodes, int):
            raise SupervisorError("controller-quota-malformed", "used_inodes missing")
        if used_inodes + 2 > int(storage.get("hard_inodes")):
            raise SupervisorError("controller-quota-headroom",
                                  "insufficient inode headroom")

    def require_enforceable(self) -> None:
        """Observe the owned service/quota contract before any mutation."""
        self.check()
        service = self._service()
        storage = self._storage()
        if (self._manager is None or self._quota is None
                or service is None or storage is None):
            raise SupervisorError("supervisor-unobserved",
                                  "controller service/quota observation unavailable")
        missing = [key for key in REQUIRED_LIMITS if not self.limits.get(key)]
        if missing:
            raise SupervisorError("supervisor-limits-missing",
                                  "unadmitted controller limits: " + ", ".join(missing))
        manager = self._observe_manager()
        quota = self._observe_quota()
        self._validate_manager(manager)
        self._validate_quota(quota)
        self.check()
        self._validated_manager = manager
        self._enforceable = True

    def observe_resources(self):
        """Read the current cumulative group usage/identity (R5/RC21)."""
        reply = self._observe_manager()
        self._require_owned_identity(reply, "manager identity")
        return reply

    def _require_owned_identity(self, reply, context) -> None:
        """Refuse a foreign/reused unit identity before any mutation (F5)."""
        service = self._service() or {}
        for key in ("unit", "invocation_id", "cgroup"):
            if reply.get(key) != service.get(key):
                raise SupervisorError("controller-identity-mismatch",
                                      context + " " + key + " mismatch")

    def _stop_timeout(self, observed) -> float:
        """Use the observed finite shutdown reserve; never a fixed floor (R6)."""
        declared = observed.get("timeout_stop_seconds")
        if (isinstance(declared, bool) or not isinstance(declared, (int, float))
                or not math.isfinite(float(declared)) or float(declared) <= 0):
            raise SupervisorError("controller-stop-allowance",
                                  "no finite observed shutdown reserve")
        return float(declared)

    def stop_owned(self):
        """Stop the exact owned unit and read the final empty group (R5/RC21)."""
        service = self._service()
        if self._manager is None or service is None:
            raise SupervisorError("supervisor-unobserved",
                                  "no owned controller service to stop")
        observed = self._observe_manager()
        # Validate the owned identity *before* issuing any stop mutation: a
        # reused unit name must never be stopped on a cached-argument match (F5).
        self._require_owned_identity(observed, "pre-stop identity")
        timeout = self._stop_timeout(observed)
        # The stop consumes the shared deadline rather than a fixed reserve: a
        # stop that cannot fit the remaining allowance is refused before mutation
        # (R6/R7).
        remaining = self._remaining()
        if remaining is not None:
            if remaining <= 0:
                raise SupervisorError("supervisor-deadline",
                                      "supervisor deadline exhausted before stop")
            timeout = min(timeout, remaining)
        try:
            reply = self._manager.stop(service.get("unit"),
                                       service.get("invocation_id"), timeout)
        except SupervisorError:
            raise
        except (IncompleteError, OSError, ValueError, TypeError) as exc:
            raise SupervisorError("controller-stop-failed",
                                  "manager stop failed: " + type(exc).__name__) from exc
        if not isinstance(reply, dict) or reply.get("result") != "stopped":
            raise SupervisorError("controller-stop-failed",
                                  "owned service did not report a completed stop")
        final = self._observe_manager()
        expected = dict(service)
        for key in ("unit", "invocation_id", "cgroup"):
            if final.get(key) != expected.get(key):
                raise SupervisorError("controller-identity-mismatch",
                                      "final group " + key + " mismatch")
        if final.get("populated") is not False:
            raise SupervisorError("controller-group-not-empty",
                                  "owned group still populated after stop")
        # A still-present group must report zero pids. A released group cannot:
        # systemd removed the raw counter, so its emptiness rests on the observed
        # release plus the retained invocation, and pids stays unavailable.
        if not final.get("group_released") and final.get("pids_current") != 0:
            raise SupervisorError("controller-group-not-empty",
                                  "owned group still populated after stop")
        if final.get("stop_result") != "stopped":
            raise SupervisorError("controller-stop-failed",
                                  "final stop result not observed")
        return final

    @staticmethod
    def _confined_relative(path) -> bool:
        """True only for an ordinary attempt-root-relative writable path (F7)."""
        if not isinstance(path, str) or not path or path.startswith("/"):
            return False
        parts = path.replace("\\", "/").split("/")
        return all(part not in ("", ".", "..") for part in parts)

    def _open_quota_root(self, root):
        """Open the admitted project-quota root with no-follow ancestry (R3).

        The launch-plumbing seam: production supplies the real anchored open;
        tests may inject. Returns a directory descriptor the supervisor owns.
        """
        return open_dir_nofollow(root)

    def _ensure_quota_root(self, root):
        """Hold the project-quota root descriptor and detect a replaced root.

        The named root is opened once, and every later reservation re-checks that
        the name still identifies the held object, so an ordinary replacement
        root is detected rather than silently reopened (F4).
        """
        if self._quota_root_fd is None:
            self._quota_root_fd = self._open_quota_root(root)
            return
        try:
            named = os.stat(root, follow_symlinks=False)
            held = os.fstat(self._quota_root_fd)
        except OSError as exc:
            raise SupervisorError("controller-storage-root-changed",
                                  "cannot re-identify the pinned quota root: "
                                  + type(exc).__name__) from exc
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise SupervisorError("controller-storage-root-changed",
                                  "the named quota root no longer matches the held object")

    def storage_root(self):
        """The admitted controller storage root path (or ``None``)."""
        storage = self._storage()
        return storage.get("root") if isinstance(storage, dict) else None

    def create_under_root(self, rel):
        """Create/open one confined directory chain under the held root (R3/F4).

        Returns a descriptor the caller owns. The chain is created relative to
        the held project-quota descriptor with ``O_NOFOLLOW`` at every component,
        so a linked ancestor cannot redirect the create into another tree.
        """
        if self._quota_root_fd is None:
            raise SupervisorError("controller-storage-demand",
                                  "no held quota root to create under")
        safe = safe_relative(rel)
        if safe is None:
            raise SupervisorError("controller-storage-demand",
                                  "unsafe under-root path")
        self._ensure_quota_root(self.storage_root())
        fd = os.dup(self._quota_root_fd)
        try:
            for part in safe.parts:
                self._validate_storage_directory(fd)
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
                self._validate_storage_directory(fd)
            self._ensure_quota_root(self.storage_root())
            return fd
        except OSError as exc:
            os.close(fd)
            raise SupervisorError('controller-storage-demand', 'anchored directory create failed') from exc
        except Exception:
            os.close(fd)
            raise

    def _validate_storage_directory(self, fd):
        self.check()
        validate = getattr(type(self._quota), 'validate_directory', None)
        if validate is not None:
            self._quota.validate_directory(fd)
        elif os.fstat(fd).st_dev != os.fstat(self._quota_root_fd).st_dev:
            raise SupervisorError('controller-storage-demand', 'foreign mount directory')

    def _resolve_demand(self, rel) -> None:
        """Resolve a writable demand under the held root, rejecting links (R3).

        Every *existing* ancestor is opened relative to the held descriptor with
        ``O_DIRECTORY | O_NOFOLLOW``; the leaf, if it exists, must not be a link.
        A non-existent suffix is prospective (reservation precedes the write) and
        is permitted. A linked ancestor, a foreign type or an escape rejects.
        """
        safe = safe_relative(rel)
        if safe is None:
            raise SupervisorError("controller-storage-demand",
                                  "unsafe relative storage demand path")
        root_fd = self._quota_root_fd
        if root_fd is None:
            raise SupervisorError("controller-storage-demand",
                                  "no held quota root to resolve demands")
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
                        return
                    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) or stat.S_ISLNK(info.st_mode):
                        raise SupervisorError("controller-storage-demand",
                                              "storage demand leaf is an existing link")
                    if stat.S_ISDIR(info.st_mode):
                        leaf_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=dir_fd)
                        try:
                            self._validate_storage_directory(leaf_fd)
                        finally:
                            os.close(leaf_fd)
                    return info
                try:
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow,
                                      dir_fd=dir_fd)
                except FileNotFoundError:
                    # The remaining chain does not exist yet; nothing below it can
                    # be a planted link.
                    return
                except OSError as exc:
                    raise SupervisorError(
                        "controller-storage-demand",
                        "storage demand escapes the pinned root") from exc
                os.close(dir_fd)
                dir_fd = next_fd
        finally:
            os.close(dir_fd)

    def reserve_storage(self, demands, *, journal_bytes=0, terminal_bytes=0, hold=False):
        """Reserve block-rounded simultaneous live copies against the quota (R5/RC23).

        Every reservation charges at least the admitted emergency reserves, so a
        defaulted/underspecified request can never spend the journal/terminal
        headroom (F7). The fresh project-quota identity/enforcement is re-read and
        each declared demand path must be confined to the attempt root.
        """
        self.check()
        storage = self._storage()
        if storage is None:
            raise SupervisorError("supervisor-unobserved",
                                  "no observed controller project quota")
        quota = self._observe_quota()
        self._validate_quota(quota)
        block = int(quota.get("block_bytes") or 4096)
        demand_bytes = 0
        copies_total = 0
        root = storage.get("root")
        if not isinstance(root, str) or not root:
            raise SupervisorError("controller-storage-demand",
                                  "no observed storage root to anchor demands")
        # Pin the project-quota root once and re-check it each reservation, then
        # resolve every demand relative to the held descriptor (R3/F4).
        self._ensure_quota_root(root)
        for item in demands or []:
            if not self._confined_relative(item.get("path")):
                raise SupervisorError("controller-storage-demand",
                                      "unsafe or unbounded storage demand path")
            self._resolve_demand(item["path"])
            size = int(item.get("bytes") or 0)
            copies = int(item.get("copies") or 1)
            if size < 0 or copies <= 0:
                raise SupervisorError("controller-storage-demand",
                                      "invalid storage demand")
            blocks = (size + block - 1) // block if size else 0
            demand_bytes += blocks * block * copies
            copies_total += copies
        admitted_journal = int(storage.get("journal_reserve_bytes") or 0)
        admitted_terminal = int(storage.get("terminal_reserve_bytes") or 0)
        reserved_bytes = max(int(journal_bytes), admitted_journal) + \
            max(int(terminal_bytes), admitted_terminal)
        used_bytes = int(quota.get("used_bytes") or 0)
        used_inodes = int(quota.get("used_inodes") or 0)
        outstanding_bytes, outstanding_inodes = getattr(self, '_outstanding_storage', (0, 0))
        if used_bytes + outstanding_bytes + demand_bytes + reserved_bytes > int(storage.get("hard_bytes")):
            raise SupervisorError("controller-quota-headroom",
                                  "aggregate storage demand exceeds project quota")
        if used_inodes + outstanding_inodes + copies_total + 2 > int(storage.get("hard_inodes")):
            raise SupervisorError("controller-quota-headroom",
                                  "aggregate storage inodes exceed project quota")
        self.check()
        if hold:
            self._outstanding_storage = (outstanding_bytes+demand_bytes, outstanding_inodes+copies_total)
        return {"demand_bytes": demand_bytes, "reserved_bytes": reserved_bytes}

    def relative_destination(self, path):
        root = self.storage_root()
        if not isinstance(root, str) or not os.path.isabs(root) or not os.path.isabs(str(path)):
            raise SupervisorError('controller-storage-demand', 'absolute quota/destination required')
        rel = os.path.relpath(str(path), root)
        if not self._confined_relative(rel):
            raise SupervisorError('controller-storage-demand', 'destination outside quota root')
        return rel

    def admit_destinations(self, request, receipt_path):
        """Reserve the simultaneous attempt/copy/metadata high water before creates.

        The project hard quota remains the ongoing aggregate backstop. This
        reservation is held for the controller lifetime, never reused as free
        capacity by a second destination admission.
        """
        self.require_enforceable()
        rel = self.relative_destination(os.path.join(request['retained_state']['root'], request['attempt_id']))
        receipt = self.relative_destination(receipt_path)
        limits = request['limits']
        bound = int(limits.get('staging_retention_bytes') or 0)
        if bound <= 0:
            raise SupervisorError('controller-storage-demand', 'finite staging bound required')
        demands = [{'path':rel, 'bytes':bound, 'copies':2},
                   {'path':receipt, 'bytes':bound, 'copies':2}]
        # Local optional scratch/cache destinations must be explicit and confined.
        for path in (request.get('controller_paths') or {}).values():
            demands.append({'path':self.relative_destination(path), 'bytes':4096, 'copies':1})
        if getattr(self, '_destination_reservation', None) is not None:
            raise SupervisorError('controller-storage-demand', 'destinations already reserved')
        reservation = self.reserve_storage(demands, hold=True)
        if self._resolve_demand(receipt) is not None:
            raise SupervisorError('controller-storage-demand', 'receipt destination already exists')
        # Include directory, lock, rewrite-temp, manifest and evidence inode overlap.
        quota = self._observe_quota()
        if int(quota['used_inodes']) + 32 + len(demands) + 2 > int(self._storage()['hard_inodes']):
            raise SupervisorError('controller-quota-headroom', 'metadata inode overlap exceeds quota')
        self._destination_reservation = reservation
        return reservation

    def write_receipt(self, path, payload):
        from context_eval.contained.controller_storage import create_in_dir
        self.check()
        if getattr(self, '_destination_reservation', None) is None:
            raise SupervisorError('controller-storage-demand', 'receipt not admitted')
        reserve = int(self.limits.get('staging_retention_bytes') or 0)
        if len(payload) > reserve:
            raise SupervisorError('controller-storage-demand', 'receipt exceeds terminal allowance')
        self._ensure_quota_root(self.storage_root())
        rel = self.relative_destination(path)
        self._resolve_demand(rel)
        create_in_dir(self._quota_root_fd, rel, payload, validate_directory=self._validate_storage_directory)
        self._ensure_quota_root(self.storage_root())

    def write_refusal_receipt(self, path, payload):
        """Write one small refusal receipt from the terminal reserve (P6).

        Used only when destination admission itself is refused for lack of
        project-quota headroom: the staging allowance could not be reserved, but
        the admitted terminal reserve is, by construction, still free, so the
        refusal can still be reported durably. The payload must fit that reserve.
        """
        from context_eval.contained.controller_storage import create_in_dir
        self.check()
        terminal = int((self._storage() or {}).get('terminal_reserve_bytes') or 0)
        if terminal <= 0 or len(payload) > terminal:
            raise SupervisorError('controller-storage-demand', 'refusal receipt exceeds terminal reserve')
        self._ensure_quota_root(self.storage_root())
        rel = self.relative_destination(path)
        if self._resolve_demand(rel) is not None:
            raise SupervisorError('controller-storage-demand', 'receipt destination already exists')
        create_in_dir(self._quota_root_fd, rel, payload, validate_directory=self._validate_storage_directory)
        self._ensure_quota_root(self.storage_root())

    # -- bounded output readers -------------------------------------------- #
    def _read_bounded(self, stream, limit, collected, errors):
        """Read one captured stream under the shared aggregate output bound (C3/RC24).

        Both captured streams draw on the *same* admitted output allowance; the
        check-and-charge is atomic so a finite two-stream schedule can never
        deliver more than the cap. A read failure fails closed.
        """
        while True:
            try:
                chunk = stream.read(65536)
            except Exception:
                errors.append(("controller-output-unreadable", None))
                return
            if not chunk:
                return
            with self._output_lock:
                if limit is not None and self._output_used + len(chunk) > int(limit):
                    errors.append(("controller-output-exceeded",
                                   self._output_used + len(chunk)))
                    return
                self._output_used += len(chunk)
            collected.append(chunk)

    # -- process lifetime --------------------------------------------------- #
    def _terminate_group(self, process) -> None:
        pid = getattr(process, "pid", None)
        if pid is not None:
            try:
                pgid = os.getpgid(pid)
            except (ProcessLookupError, OSError):
                pgid = None
            # Only signal a group this supervisor itself created as leader.
            if pgid is not None and pgid == pid:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
        kill = getattr(process, "kill", None)
        if callable(kill):
            try:
                kill()
            except (OSError, ValueError):
                pass
        allowance = self._remaining()
        try:
            process.wait(timeout=2.0 if allowance is None else max(0.0, allowance))
        except (subprocess.TimeoutExpired, OSError, AttributeError):
            pass

    def run_supervised(self, argv, *, capture_output=False, env=None, pass_fds=()):
        """Run one controller child under the observed owned contract (B3/R5).

        Admission is the observed service/quota contract, not a ``/proc`` sample.
        Captured output is read through one shared aggregate bound; a reader
        failure stops the owned group promptly, reaps the child, joins the reader
        threads and raises ``SupervisorError`` rather than waiting for the child
        to finish. On success the owned unit is stopped and its final empty group
        independently observed before returning. ``pass_fds`` carries the sealed
        read-only request descriptor to the controller (R2).
        """
        self.require_enforceable()
        self.check()
        # Begin owned shutdown early enough to leave the OBSERVED finite shutdown
        # reserve inside the one absolute deadline; never wait until D and then
        # discover no time remains to stop the owned group (R6/R7).
        stop_reserve = self._stop_timeout(self._validated_manager or {})
        self._output_used = 0
        process = subprocess.Popen(
            list(argv), preexec_fn=_rlimit_actions(self.limits),
            start_new_session=True, env=env, pass_fds=tuple(pass_fds),
            stdout=subprocess.PIPE if capture_output else None,
            stderr=subprocess.PIPE if capture_output else None)
        out_chunks: list = []
        err_chunks: list = []
        output_errors: list = []
        readers: list = []
        if capture_output:
            limit = self.limits.get(_AGGREGATE_STORAGE_KEY)
            readers = [
                threading.Thread(target=self._read_bounded,
                                 args=(process.stdout, limit, out_chunks, output_errors),
                                 daemon=True),
                threading.Thread(target=self._read_bounded,
                                 args=(process.stderr, limit, err_chunks, output_errors),
                                 daemon=True),
            ]
            for reader in readers:
                reader.start()
        deadline = (self._start + self.lifetime) if self.lifetime else None
        deadline_exceeded = False
        while True:
            if output_errors:
                break
            if process.poll() is not None:
                break
            if deadline is not None and time.monotonic() >= deadline - stop_reserve:
                deadline_exceeded = True
                break
            time.sleep(0.005)
        failure = None
        try:
            # Stop the owned unit before reading the final empty group. This is
            # required on every exit path so no worker survives the call.
            self.stop_owned()
            if output_errors:
                failure = output_errors[0][0]
            elif deadline_exceeded:
                failure = "supervisor-deadline"
        finally:
            if process.poll() is None:
                self._terminate_group(process)
            else:
                reap_allowance = self._remaining()
                try:
                    process.wait(timeout=1.0 if reap_allowance is None
                                 else max(0.0, reap_allowance))
                except (subprocess.TimeoutExpired, OSError, AttributeError):
                    pass
            # Reader joins draw on the *same* shared deadline and recompute the
            # remaining allowance for each join; a fixed per-reader allowance
            # would let two readers each spend the full remainder (R7). An
            # exhausted allowance leaves readers unresolved and fails closed.
            for reader in readers:
                allowance = self._remaining()
                reader.join(timeout=1.0 if allowance is None else max(0.0, allowance))
        # Reader state is only trustworthy after the joins: a fault discovered by
        # a join, or a reader that never ended, must fail the run rather than
        # returning success on a partially drained child (F6).
        if failure is None and output_errors:
            failure = output_errors[0][0]
        if failure is None and any(reader.is_alive() for reader in readers):
            failure = "controller-reader-unresolved"
        if failure is None and self._deadline() is not None \
                and time.monotonic() >= self._deadline():
            # Success is only trustworthy with drained readers before the shared
            # deadline; stop/reap/join that consumed it is not a success (R7).
            failure = "supervisor-deadline"
        if failure == "controller-output-unreadable":
            raise SupervisorError("controller-output-unreadable",
                                  "captured controller output reader failed")
        if failure == "controller-reader-unresolved":
            raise SupervisorError("controller-reader-unresolved",
                                  "captured controller output reader did not terminate")
        if failure:
            raise SupervisorError(failure, "supervised child exceeded an admitted bound")
        return (process.returncode,
                b"".join(out_chunks) if capture_output else None,
                b"".join(err_chunks) if capture_output else None)
