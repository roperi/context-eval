"""Read-only controller resource probes for the supported Linux profile (R5).

The maintained real path supports exactly one controller profile: a systemd
transient unit on cgroup v2 plus an owner-provisioned ext4 project-quota attempt
root. These helpers observe that profile *read-only*. They never configure
mounts, quotas or services, never fall back to ``/proc`` PID snapshots or
per-file size caps, and refuse a host whose project-quota enforcement or owned
unit identity is not established.

Observations are raw: effective service limits and cumulative counters are read
from the owned cgroup's own cgroup-v2 files, and project-quota limits/use come
from a read-only ``quotactl`` query and the directory's own project-inheritance
flag. The admitted request values are comparison inputs only; they are never
echoed back as if they had been observed (F1/F2/F4).

The selected host has ext4 and systemd 252 but no active project quota, so real
execution refuses here; the read-only probe reports that honestly instead of
claiming enforcement. Actual kernel enforcement needs a bounded, separately
supported environment and remains explicitly unestablished until observed.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import math
import os
import struct
import subprocess
import time

from context_eval.contained.errors import IncompleteError
from context_eval.contained.supervisor import Supervisor

# Linux ``fsxattr`` project-id ioctl (read-only). Layout:
# __u32 fsx_xflags, fsx_extsize, fsx_nextents, fsx_projid, fsx_cowextsize ...
FS_IOC_FSGETXATTR = 0x801C581F
_FSXATTR_BYTES = 28
_FSXATTR_XFLAGS_OFFSET = 0
_FSXATTR_PROJID_OFFSET = 12

# The directory-level project-inheritance flag (FS_XFLAG_PROJINHERIT).
FS_XFLAG_PROJINHERIT = 0x00000200

# One cgroup CPU bandwidth period, in microseconds, for the v2 ``cpu.max`` pair.
CPU_PERIOD_USEC = 100000

# Linux quota command/type encoding and the read-only project-quota opcode.
# ``Q_GETQUOTA`` is 0x800007 in include/uapi/linux/quota.h; 0x800008 is the
# mutating ``Q_SETQUOTA`` and must never be issued by this reader.
Q_GETQUOTA = 0x800007
PRJQUOTA = 2
# A project-quota hard block limit is expressed in 1024-byte blocks.
QUOTA_BLOCK_BYTES = 1024

# systemd span suffixes used by ``systemctl show`` time properties.
_SPAN_UNITS = {"us": 1e-6, "ms": 1e-3, "s": 1.0, "min": 60.0, "h": 3600.0,
               "d": 86400.0, "w": 604800.0}

# The cgroup-v2 mount point for the unified hierarchy.
_CGROUP_ROOT = "/sys/fs/cgroup"


class ResourcePrerequisiteError(IncompleteError):
    """The host cannot establish the supported controller resource contract."""


class _DqBlk(ctypes.Structure):
    """Linux ``struct dqblk`` returned by ``quotactl(Q_GETQUOTA)``."""

    _fields_ = [
        ("dqb_bhardlimit", ctypes.c_uint64),
        ("dqb_bsoftlimit", ctypes.c_uint64),
        ("dqb_curspace", ctypes.c_uint64),
        ("dqb_ihardlimit", ctypes.c_uint64),
        ("dqb_isoftlimit", ctypes.c_uint64),
        ("dqb_curinodes", ctypes.c_uint64),
        ("dqb_btime", ctypes.c_uint64),
        ("dqb_itime", ctypes.c_uint64),
        ("dqb_valid", ctypes.c_uint32),
        ("dqb_pad", ctypes.c_uint32),
    ]


def _mount_options(fields, entry):
    """Combine a mountinfo line's per-mount and superblock option fields.

    In Linux ``/proc/self/mountinfo`` the field after the mount point
    (``fields[5]``) holds only the VFS per-mount flags (``rw,nosuid,nodev``);
    filesystem-specific options such as ``prjquota`` are emitted after the
    `` - fstype source `` separator (``entry[2]`` and beyond). A mount is only
    project-quota enforced when the superblock options say so, so both are
    required: reading ``fields[5]`` alone never detects ``prjquota`` on Linux.
    """
    per_mount = fields[5] if len(fields) > 5 else ""
    superblock = ",".join(entry[2:]) if len(entry) > 2 else ""
    return ",".join(option for option in (per_mount, superblock) if option)


def _containing_mount(path):
    """Return ``(mount_point, fstype, options, source)`` for ``path`` read-only."""
    target = os.path.realpath(str(path))
    best = None
    try:
        with open("/proc/self/mountinfo") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ResourcePrerequisiteError("controller-storage-unreadable",
                                        "cannot read mount table: " + type(exc).__name__) from exc
    for line in lines:
        left, _, right = line.partition(" - ")
        fields = left.split()
        if len(fields) < 6:
            continue
        mount_point = fields[4].replace("\\040", " ")
        stripped = mount_point.rstrip("/") or "/"
        prefix = stripped if stripped == "/" else stripped + "/"
        if not (target == stripped or target.startswith(prefix)):
            continue
        if best is None or len(stripped) > len(best[0]):
            entry = right.split()
            fstype = entry[0] if entry else ""
            source = entry[1] if len(entry) > 1 else ""
            best = (stripped, fstype, _mount_options(fields, entry), source)
    if best is None:
        raise ResourcePrerequisiteError("controller-storage-unmounted",
                                        "attempt root is not on a mounted filesystem")
    return best


def _fsxattr_of(path):
    """Read the directory's raw ``fsxattr`` block through the read-only ioctl."""
    try:
        fd = os.dup(path) if isinstance(path, int) else os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        raise ResourcePrerequisiteError("controller-storage-unreadable",
                                        "cannot open attempt root: " + type(exc).__name__) from exc
    try:
        try:
            buffer = fcntl.ioctl(fd, FS_IOC_FSGETXATTR, b"\x00" * _FSXATTR_BYTES)
        except OSError as exc:
            raise ResourcePrerequisiteError(
                "controller-storage-unreadable",
                "project id ioctl unavailable: " + type(exc).__name__) from exc
    finally:
        os.close(fd)
    return buffer


def project_id_of(path):
    """Read the directory's project id through the read-only ioctl."""
    return struct.unpack_from("<I", _fsxattr_of(path), _FSXATTR_PROJID_OFFSET)[0]


def project_inherit_of(path):
    """Read the directory's own FS_XFLAG_PROJINHERIT state, not a proxy."""
    xflags = struct.unpack_from("<I", _fsxattr_of(path), _FSXATTR_XFLAGS_OFFSET)[0]
    return bool(xflags & FS_XFLAG_PROJINHERIT)


def _read_project_quota(device, project_id):
    """Read the project quota record for ``project_id`` on ``device`` (read-only).

    Any unsupported, unprivileged or inactive quota state raises instead of
    returning a requested/default value (F1).
    """
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        func = libc.quotactl
    except (OSError, AttributeError) as exc:
        raise ResourcePrerequisiteError("controller-quota-unreadable",
                                        "quotactl unavailable: " + type(exc).__name__) from exc
    func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    func.restype = ctypes.c_int
    record = _DqBlk()
    ctypes.set_errno(0)
    rc = func((Q_GETQUOTA << 8) | PRJQUOTA, str(device).encode(),
              int(project_id), ctypes.byref(record))
    if rc != 0:
        reason = os.strerror(ctypes.get_errno()) if ctypes.get_errno() else "unknown"
        raise ResourcePrerequisiteError("controller-quota-unreadable",
                                        "project quota read failed: " + reason)
    return record


def _cgroup_file(cgroup, name):
    """Read one file from the owned cgroup's raw (read-only) directory."""
    base = os.path.join(_CGROUP_ROOT, str(cgroup or "").lstrip("/"))
    path = os.path.join(base, name)
    try:
        with open(path, "r") as handle:
            return handle.read().strip()
    except OSError as exc:
        raise ResourcePrerequisiteError("controller-observation-failed",
                                        "cannot read " + name + ": " + type(exc).__name__) from exc


def _parse_int(value, name):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ResourcePrerequisiteError("controller-observation-malformed",
                                        name + " is not an integer") from exc


def _parse_span_usec(value, name):
    """Parse a systemd span (e.g. ``1.500000s``, ``90s``) into seconds."""
    text = str(value or "").strip()
    if not text or text == "infinity":
        return None
    total = 0.0
    for part in text.split():
        number = part
        unit = ""
        for suffix in sorted(_SPAN_UNITS, key=len, reverse=True):
            if part.endswith(suffix):
                number, unit = part[: -len(suffix)], suffix
                break
        try:
            total += float(number) * _SPAN_UNITS.get(unit, 1.0)
        except ValueError as exc:
            raise ResourcePrerequisiteError("controller-observation-malformed",
                                            name + " is not a finite span") from exc
    return total


class Ext4ProjectQuotaProbe:
    """Read-only ext4 project-quota probe bound to the admitted storage contract.

    ``observe(root)`` reports the anchored root's filesystem/device identity,
    project id, project inheritance, active kernel enforcement and the *observed*
    hard block/inode limits and current use. A non-ext4 mount, an inactive or
    unassigned project quota, a project id mismatch, an unavailable quota read or
    an unreadable root raises ``ResourcePrerequisiteError`` rather than reporting
    an empty, requested or assumed group.
    """

    def __init__(self, limits):
        self.storage = dict((limits or {}).get("controller_storage") or {})

    def observe(self, root):
        from context_eval.contained.safety import open_dir_nofollow
        fd = open_dir_nofollow(root)
        try:
            return self.observe_fd(root, fd)
        finally:
            os.close(fd)

    def validate_directory(self, fd):
        info = os.fstat(fd)
        root = getattr(self, '_root_identity', None)
        if root is None or info.st_dev != root[0] or project_id_of(fd) != self.storage.get('project_id') \
                or not project_inherit_of(fd):
            raise ResourcePrerequisiteError('controller-quota-mismatch', 'foreign mount/project directory')

    def observe_fd(self, root, fd):
        storage = self.storage
        named, held = os.stat(root, follow_symlinks=False), os.fstat(fd)
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise ResourcePrerequisiteError('controller-quota-mismatch', 'quota root replaced')
        self._root_identity = (held.st_dev, held.st_ino)
        if str(root) != str(storage.get("root")):
            raise ResourcePrerequisiteError("controller-quota-mismatch",
                                            "project quota root identity mismatch")
        mount_point, fstype, options, source = _containing_mount(root)
        if fstype != "ext4":
            raise ResourcePrerequisiteError("controller-storage-unsupported",
                                            "attempt root filesystem is not ext4")
        active = "prjquota" in options.split(",")
        project_id = project_id_of(fd)
        inherit = project_inherit_of(fd)
        if not active:
            raise ResourcePrerequisiteError("controller-quota-unenforced",
                                            "filesystem is not mounted with prjquota")
        record = _read_project_quota(source, project_id)
        hard_bytes = int(record.dqb_bhardlimit) * QUOTA_BLOCK_BYTES
        hard_inodes = int(record.dqb_ihardlimit)
        if hard_bytes <= 0 or hard_inodes <= 0:
            raise ResourcePrerequisiteError("controller-quota-unenforced",
                                            "project quota has no hard limit")
        return {
            "kind": storage.get("kind"),
            "root": str(root),
            "device": source,
            "project_id": project_id,
            # Observed from the kernel quota record and the directory's own
            # project-inheritance flag; never the requested values (F1).
            "hard_bytes": hard_bytes,
            "hard_inodes": hard_inodes,
            "used_bytes": int(record.dqb_curspace),
            "used_inodes": int(record.dqb_curinodes),
            "block_bytes": QUOTA_BLOCK_BYTES,
            "inherit": inherit,
            "enforced": True,
            "observed_at": time.monotonic(),
        }


class LaunchContext:
    """The trusted launch binding observed for one owned controller (R2).

    Carries the manager-observed unit/invocation/cgroup/MainPID, the canonical
    digest of the original frozen request (sealed at launch) and the held kill
    handle. It is the controller's admission barrier input: no transport, journal
    or artifact write is permitted before membership beneath ``cgroup`` is
    confirmed and the sealed digest matches.
    """

    __slots__ = ("unit", "invocation_id", "cgroup", "main_pid",
                 "sealed_request_sha256", "attempt_id", "kill")

    def __init__(self, *, unit, invocation_id, cgroup, main_pid,
                 sealed_request_sha256, attempt_id, kill):
        self.unit = unit
        self.invocation_id = invocation_id
        self.cgroup = cgroup
        self.main_pid = main_pid
        self.sealed_request_sha256 = sealed_request_sha256
        self.attempt_id = attempt_id
        self.kill = kill

    def as_dict(self):
        return {"unit": self.unit, "invocation_id": self.invocation_id,
                "cgroup": self.cgroup, "main_pid": self.main_pid,
                "sealed_request_sha256": self.sealed_request_sha256,
                "attempt_id": self.attempt_id}


class SystemdUnitObserver:
    """Read-only observer for the owned systemd transient unit (cgroup v2).

    ``observe(unit, invocation_id)`` binds the admitted request hash, unit and
    invocation identity and reads the effective limits and cumulative counters
    from the unit's own cgroup-v2 files. ``stop(unit, invocation_id, timeout)``
    stops the exact owned unit. Unreadable, unlimited or mismatched state raises
    rather than being treated as an empty or requested group (F2/F4).
    """

    def __init__(self, limits, *, deadline=None, scope=None, retainer=None):
        self.deadline = deadline
        service = dict((limits or {}).get("controller_service") or {})
        self.unit = service.get("unit")
        self.invocation_id = service.get("invocation_id")
        # The accepted controller deployment uses the system manager; the legacy
        # user-manager profile is retained for ordinary tests and older records.
        self.scope = scope or service.get("manager_scope", "user")
        # The finite persistent-bus owner holds AddRef references on the owned
        # units so their records survive until final observation. A released
        # group is stopped from that retained record; without an owner the
        # released case fails closed rather than assuming an empty group.
        self._retainer = retainer
        # The sealed launch digest is carried by the trusted launch context and
        # installed at ``anchor_launch`` time; it is never copied from the
        # (untrusted) request limits, so an arbitrary self-declared
        # ``request_sha256`` is not identity proof (R2/F4). Until a launch is
        # anchored there is no observed launch binding.
        self.request_sha256 = None
        self.limits = dict(limits or {})
        # A completed owned stop is recorded once, scoped to this handle's own
        # invocation, and only after the mutation is independently observed
        # (R4/R5). ``_last_live`` retains the last live row so the saved
        # completed-stop observation can carry the cumulative counters even if
        # the group is collected during shutdown.
        self._stop_evidence = None
        self._last_live = None
        # Retained final observation when a mandatory counter is unreadable: kept
        # for evidence with its original provenance, but never treated as a
        # completed stop (R4).
        self._incomplete_stop = None
        # The launch-anchored owned kill handle: ``{unit, invocation_id, cgroup,
        # fd, identity}`` opened at admitted launch and bound to the observed
        # invocation/cgroup object. Stopping targets this held descriptor, never
        # a unit/cgroup name reopened after the identity check (R5).
        self._kill = None
        # The trusted launch binding observed by ``admit_launch`` (R2).
        self._launch_context = None

    def _show(self, unit, properties, timeout=5.0):
        observation_end = time.monotonic() + timeout
        if self.deadline is not None:
            observation_end = min(observation_end, self.deadline)
        timeout = observation_end - time.monotonic()
        if timeout <= 0:
            raise ResourcePrerequisiteError("controller-deadline", "deadline before observation")
        if self._retainer is not None:
            row = self._retainer.properties(unit, properties, observation_end)
            # D-Bus returns uint64 microseconds; systemctl show returns spans.
            # Normalize only these duration fields for the shared span parser.
            for name in ('RuntimeMaxUSec', 'TimeoutStopUSec'):
                if row.get(name) is not None:
                    row[name] = str(int(row[name]) / 1e6) + 's'
            return row
        argv = ["systemctl", "--user", "show", "--no-pager", unit]
        if self.scope != "user":
            argv = ["systemctl", "show", "--no-pager", unit]
        for prop in properties:
            argv += ["-p", prop]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=float(timeout))
        except (OSError, subprocess.SubprocessError) as exc:
            raise ResourcePrerequisiteError("controller-observation-failed",
                                            "systemctl show unavailable: " + type(exc).__name__) from exc
        if proc.returncode != 0:
            raise ResourcePrerequisiteError("controller-observation-failed",
                                            "owned unit is not observable")
        values = {}
        for line in proc.stdout.splitlines():
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
        return values

    def validate_aggregate(self, cgroup):
        """Compare raw slice limits; neither sibling gets an extra aggregate budget."""
        expected = [int(float(self.limits.get('controller_cpu') or 0)*100000), 100000]
        if self._cpu_max(cgroup) != expected:
            raise ResourcePrerequisiteError('controller-mismatch', 'aggregate cpu.max mismatch')
        for name, value in (('memory.max', self.limits.get('controller_memory_bytes')),
                            ('memory.swap.max', 0), ('pids.max', self.limits.get('controller_processes'))):
            if self._bounded_max(cgroup, name) != value:
                raise ResourcePrerequisiteError('controller-mismatch', 'aggregate '+name+' mismatch')

    def _cpu_max(self, cgroup):
        raw = _cgroup_file(cgroup, "cpu.max").split()
        if len(raw) != 2 or raw[0] == "max":
            raise ResourcePrerequisiteError("controller-unenforced",
                                            "owned unit has no effective CPU quota")
        quota = _parse_int(raw[0], "cpu.max quota")
        period = _parse_int(raw[1], "cpu.max period")
        if quota <= 0 or period <= 0:
            raise ResourcePrerequisiteError("controller-unenforced",
                                            "owned unit has no effective CPU quota")
        return [quota, period]

    def _bounded_max(self, cgroup, name):
        raw = _cgroup_file(cgroup, name)
        if raw == "max":
            raise ResourcePrerequisiteError("controller-unenforced",
                                            "owned unit has no effective " + name)
        value = _parse_int(raw, name)
        if value < 0:
            raise ResourcePrerequisiteError("controller-unenforced",
                                            "owned unit has no effective " + name)
        return value

    def observe(self, unit, invocation_id):
        if unit != self.unit or invocation_id != self.invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "observation unit/invocation mismatch")
        # A completed owned stop is consumed from the saved, invocation-scoped
        # observation rather than re-reading a group that may already be gone
        # (R4). It is never synthesized: only a real owned stop records it.
        if self._stop_evidence is not None:
            return dict(self._stop_evidence)
        properties = ("InvocationID", "ActiveState", "MainPID", "ControlGroup",
                      "RuntimeMaxUSec", "TimeoutStopUSec", "KillMode")
        values = self._show(unit, properties)
        if values.get("InvocationID") != invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "unit invocation identity mismatch")
        cgroup = values.get("ControlGroup") or ""
        if not cgroup:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "owned unit has no control group")
        # Effective limits and counters come from the owned group's own cgroup-v2
        # files, not from the requested values or unit activity alone (F2/F4).
        aggregate = (self.limits.get('controller_service') or {}).get('aggregate_cgroup', cgroup)
        cpu_max = self._cpu_max(aggregate)
        memory_max = self._bounded_max(aggregate, "memory.max")
        memory_swap_max = self._bounded_max(aggregate, "memory.swap.max")
        pids_max = self._bounded_max(aggregate, "pids.max")
        usage_usec = _parse_int(self._cgroup_file_value(cgroup, "cpu.stat", "usage_usec"),
                                "cpu.stat usage_usec")
        memory_current = _parse_int(_cgroup_file(cgroup, "memory.current"), "memory.current")
        pids_current = _parse_int(_cgroup_file(cgroup, "pids.current"), "pids.current")
        aggregate_usage = self.aggregate_usage(aggregate)
        kill_mode = values.get("KillMode")
        if kill_mode != "control-group":
            raise ResourcePrerequisiteError("controller-unenforced",
                                            "owned unit is not KillMode=control-group")
        # A missing, infinite, nonfinite, negative or zero external deadline or
        # stop reserve must reject; it is never invented as a default (R6).
        runtime = _parse_span_usec(values.get("RuntimeMaxUSec"), "RuntimeMaxUSec")
        stop = _parse_span_usec(values.get("TimeoutStopUSec"), "TimeoutStopUSec")
        for label, span in (("RuntimeMaxUSec", runtime), ("TimeoutStopUSec", stop)):
            if span is None or not math.isfinite(span) or span <= 0:
                raise ResourcePrerequisiteError(
                    "controller-unenforced",
                    "owned unit has no finite " + label)
        main_pid = _parse_int(values.get("MainPID") or 0, "MainPID")
        row = {
            "unit": unit,
            "invocation_id": invocation_id,
            "cgroup": cgroup,
            "request_sha256": self.request_sha256,
            "aggregate_usage": aggregate_usage,
            "cpu_max": cpu_max,
            "memory_max": memory_max,
            "memory_swap_max": memory_swap_max,
            "pids_max": pids_max,
            "runtime_max_seconds": runtime,
            "timeout_stop_seconds": stop,
            "kill_mode": kill_mode,
            "usage_usec": usage_usec,
            "memory_current": memory_current,
            "pids_current": pids_current,
            # Group population is the observed pids counter, not unit activity.
            "populated": pids_current > 0,
            "leader_exited": main_pid == 0,
            "stop_result": None,
            "observed_at": time.monotonic(),
        }
        self._last_live = row
        return row

    def aggregate_usage(self, cgroup):
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise ResourcePrerequisiteError("controller-deadline", "deadline before aggregate sample")
        row = {"cgroup": cgroup, "scope": "aggregate", "observed_at": time.monotonic(),
                "usage_usec": _parse_int(self._cgroup_file_value(cgroup, "cpu.stat", "usage_usec"),
                                         "aggregate cpu.stat usage_usec"),
                "memory_current": _parse_int(_cgroup_file(cgroup, "memory.current"), "aggregate memory.current"),
                "pids_current": _parse_int(_cgroup_file(cgroup, "pids.current"), "aggregate pids.current")}
        if any(row[key] < 0 for key in ("usage_usec", "memory_current", "pids_current")):
            raise ResourcePrerequisiteError("controller-observation-malformed", "negative aggregate counter")
        return row

    @staticmethod
    def _cgroup_file_value(cgroup, name, key):
        for line in _cgroup_file(cgroup, name).splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[0] == key:
                return fields[1]
        raise ResourcePrerequisiteError("controller-observation-malformed",
                                        name + " lacks " + key)

    def _open_cgroup_kill(self, cgroup):
        """Open (and hold) the owned cgroup's ``cgroup.kill`` for writing (R5).

        Reused as the launch-plumbing seam: the production launcher opens this
        descriptor during admitted launch; tests inject a finite handle. An
        unavailable/permission-denied descriptor is an explicit unsupported
        profile, never a fallback to stopping by unit/cgroup name.
        """
        path = os.path.join(_CGROUP_ROOT, str(cgroup or "").lstrip("/"), "cgroup.kill")
        try:
            return os.open(path, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
        except OSError as exc:
            raise ResourcePrerequisiteError(
                "controller-kill-unavailable",
                "cannot hold cgroup.kill: " + type(exc).__name__) from exc

    def _cgroup_object_identity(self, fd):
        """The held descriptor's own object identity (device, inode)."""
        try:
            info = os.fstat(fd)
        except OSError as exc:
            raise ResourcePrerequisiteError(
                "controller-kill-unavailable",
                "cannot identify the held kill descriptor: " + type(exc).__name__) from exc
        return {"device": int(info.st_dev), "inode": int(info.st_ino)}

    def anchor_launch(self, unit, invocation_id, cgroup, sealed_request_sha256=None):
        """Anchor the owned kill descriptor for an admitted launch (R5).

        Binds ``cgroup.kill`` to the observed unit/invocation/cgroup identity so
        the stop mutation targets this held object, not a name that could be
        reused between the identity check and the mutation. ``sealed_request_sha256``
        is the trusted launch context's canonical request digest (computed from
        the original frozen request bytes), installed here as the observed launch
        binding; it is never read from the request limits.
        """
        if unit != self.unit or invocation_id != self.invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "launch unit/invocation mismatch")
        if not isinstance(cgroup, str) or not cgroup:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "no owned control group to anchor")
        if self._kill is not None:
            self.release_kill()
        directory = None
        if (self.limits.get('controller_service') or {}).get('aggregate_cgroup'):
            directory = self._open_cgroup_dir(cgroup)
        try:
            fd = self._open_cgroup_kill(cgroup) if directory is None else os.open(
                'cgroup.kill', os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
        except Exception:
            if directory is not None:
                os.close(directory)
            raise
        self._kill = {"unit": unit, "invocation_id": invocation_id, "cgroup": cgroup,
                      "fd": fd, "identity": self._cgroup_object_identity(fd),
                      'dir_fd':directory, 'dir_identity':None if directory is None else self._cgroup_object_identity(directory)}
        self.request_sha256 = sealed_request_sha256
        return dict(self._kill)

    def _open_cgroup_dir(self, cgroup):
        from context_eval.contained.safety import open_dir_nofollow
        return open_dir_nofollow(os.path.join(_CGROUP_ROOT, cgroup.lstrip('/')))

    def _held_cgroup_file(self, cgroup, name):
        held = self._kill or {}
        directory = held.get('dir_fd')
        if directory is None:
            return _cgroup_file(cgroup, name)
        if cgroup != held.get('cgroup') or self._cgroup_object_identity(directory) != held.get('dir_identity'):
            raise ResourcePrerequisiteError('controller-identity-mismatch', 'held cgroup object changed')
        try:
            fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
            try:
                return os.read(fd, 4096).decode().strip()
            finally:
                os.close(fd)
        except (OSError, UnicodeError) as exc:
            raise ResourcePrerequisiteError('controller-observation-failed', 'held final observation unavailable') from exc

    def _held_value(self, cgroup, name, key):
        for line in self._held_cgroup_file(cgroup, name).splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == key:
                return parts[1]
        raise ResourcePrerequisiteError('controller-observation-malformed', 'held final counter missing')

    def release_kill(self):
        """Release the held launch-anchored kill descriptor, if any."""
        held = self._kill
        self._kill = None
        if held is not None:
            for key in ('fd', 'dir_fd'):
                fd = held.get(key)
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def _self_cgroup(self) -> str:
        """This process's cgroup-v2 path from ``/proc/self/cgroup`` (seam)."""
        try:
            with open("/proc/self/cgroup", "r") as handle:
                line = handle.read().strip()
        except OSError as exc:
            raise ResourcePrerequisiteError(
                "controller-membership-unreadable",
                "cannot read /proc/self/cgroup: " + type(exc).__name__) from exc
        path = line.split("::", 1)[1] if "::" in line else ""
        return "/" + path.strip("/") if path.strip("/") else "/"

    def admit_launch(self, request, *, sealed_request_sha256=None):
        """Bind the actual observed launch identity and seal the request (R2).

        The launcher calls this after the controller is started: it observes the
        manager's *actual* InvocationID/MainPID/ControlGroup, matches the expected
        invocation, anchors the held kill descriptor and installs the canonical
        digest of the original frozen request as the sealed launch binding. A
        mismatch, a missing identity or an unanchored descriptor fails closed
        before any durable mutation or outbound request.
        """
        values = self._show(self.unit, ("InvocationID", "MainPID", "ControlGroup",
                                        "ActiveState"))
        if values.get("InvocationID") != self.invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "launch invocation identity mismatch")
        cgroup = values.get("ControlGroup") or ""
        if not cgroup:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "owned launch has no control group")
        main_pid = _parse_int(values.get("MainPID") or 0, "MainPID")
        if main_pid <= 0:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "owned launch has no main process")
        if sealed_request_sha256 is None:
            from context_eval.contained.journal import canonical_bytes
            sealed_request_sha256 = hashlib.sha256(canonical_bytes(request)).hexdigest()
        self.anchor_launch(self.unit, self.invocation_id, cgroup,
                           sealed_request_sha256=sealed_request_sha256)
        context = LaunchContext(
            unit=self.unit, invocation_id=self.invocation_id, cgroup=cgroup,
            main_pid=main_pid, sealed_request_sha256=sealed_request_sha256,
            attempt_id=(request.get("attempt_id") if isinstance(request, dict) else None),
            kill=dict(self._kill))
        self._launch_context = context
        return context

    def verify_membership(self, context):
        """Confirm this controller runs beneath the observed owned cgroup (R2).

        Run by the controller as its trusted admission barrier: no transport,
        journal or artifact write may occur before membership beneath the
        launch-observed cgroup is confirmed.
        """
        current = self._self_cgroup()
        owned = "/" + str(context.cgroup).strip("/")
        if not (current == owned or current.startswith(owned + "/")):
            raise ResourcePrerequisiteError(
                "controller-membership-mismatch",
                "controller cgroup " + current + " is not beneath " + owned)
        return {"cgroup": current, "owned": owned}

    def stop(self, unit, invocation_id, timeout, *, wait_terminal=False):
        if unit != self.unit or invocation_id != self.invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "stop unit/invocation mismatch")
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0):
            raise ResourcePrerequisiteError("controller-stop-allowance",
                                            "invalid stop allowance")
        # One cumulative stop budget, shared by the pre-check, the mutation and the
        # post-check: no timeout floor and no fresh allowance per phase (R6). Once
        # the budget is spent no further helper is launched or mutation attempted.
        budget = float(timeout)
        started = time.monotonic()
        stop_end = started + budget
        if self.deadline is not None:
            stop_end = min(stop_end, self.deadline)

        def remaining_allowance():
            return stop_end - time.monotonic()

        # Re-read the owned identity immediately before the mutation: a reused or
        # foreign invocation must not be stopped on a cached-argument match (R5).
        pre_allowance = remaining_allowance()
        if pre_allowance <= 0:
            raise ResourcePrerequisiteError("controller-stop-allowance",
                                            "stop allowance exhausted before pre-check")
        pre = self._show(unit, ("InvocationID", "ActiveState", "MainPID", "ControlGroup"), timeout=pre_allowance)
        if pre.get("InvocationID") != invocation_id:
            raise ResourcePrerequisiteError("controller-identity-mismatch",
                                            "owned invocation changed before stop")
        held = self._kill
        if held is None or held.get("unit") != unit \
                or held.get("invocation_id") != invocation_id:
            raise ResourcePrerequisiteError(
                "controller-kill-unheld",
                "no launch-anchored owned cgroup.kill descriptor")
        identity = getattr(self, 'launch_identity', None)
        if identity is not None:
            from context_eval.contained.launch import LaunchError, process_identity
            pid = _parse_int(pre.get('MainPID') or 0, 'MainPID')
            terminal = pre.get('ActiveState') in ('inactive', 'failed')
            released = pre.get('ControlGroup') in ('', None)
            if wait_terminal and pid == 0 and terminal and released:
                # The owned controller already exited and released its group
                # before this stop request. Complete it from the retained manager
                # record instead of failing the pre-check on the reaped PID (B5).
                return self._retained_stop(unit, invocation_id, held, deadline=stop_end)
            reaped = False
            missing = False
            if pid != 0:
                try:
                    reaped = process_identity(pid) != identity or pid != identity['pid']
                except LaunchError:
                    # ESRCH/unreadable procfs: the owned process left between the
                    # pre-check snapshot and this proc read. Disappearance is not
                    # by itself the release proof, and it is distinct from a *live*
                    # process whose identity changed (a reuse, never an exit).
                    missing = True
            if reaped:
                # A live process with a different identity is reuse, never exit.
                raise ResourcePrerequisiteError('controller-identity-mismatch',
                                                'owned PID/start/cgroup changed before stop')
            if missing:
                if not wait_terminal:
                    raise ResourcePrerequisiteError('controller-identity-mismatch',
                                                    'owned PID/start/cgroup changed before stop')
                # Normal-exit interleaving: the pre-check observed the owned
                # invocation active, but its process exited before the identity
                # read, and the manager's exit/release transition may still be
                # pending. Keep observing the *exact* owned invocation until it
                # is terminal with its group released, bounded by the remaining
                # cumulative stop allowance *and* the original observer deadline
                # (B5). An expired budget, a mismatched invocation, a persistently
                # active record or observation loss stays unknown/failed, never a
                # synthesized stop.
                if remaining_allowance() <= 0:
                    return {"result": "unknown", "unit": unit,
                            "invocation_id": invocation_id}
                return self._retained_stop(unit, invocation_id, held,
                                           deadline=stop_end, wait=True)
            if not released and pre.get('ControlGroup') != held.get('cgroup'):
                raise ResourcePrerequisiteError('controller-identity-mismatch',
                                                'owned PID/start/cgroup changed before stop')
        mut_allowance = remaining_allowance()
        if mut_allowance <= 0:
            raise ResourcePrerequisiteError("controller-stop-allowance",
                                            "stop allowance exhausted before mutation")
        if wait_terminal and pre.get('MainPID') == '0' and pre.get('ActiveState') in ('inactive', 'failed'):
            if pre.get('ControlGroup') == '':
                return self._retained_stop(unit, invocation_id, held, deadline=stop_end)
        # Stop through the launch-anchored held descriptor, never by reopening a
        # unit/cgroup name after the identity check (R5). If reuse happened after
        # the final identity check, the held descriptor still targets the old
        # object; a stale/deleted handle is failure, never a name fallback.
        try:
            if self._cgroup_object_identity(held['fd']) != held['identity']:
                return {"result":"unknown", "unit":unit, "invocation_id":invocation_id}
            os.write(held["fd"], b"1")
        except OSError as exc:
            # The unit exited and systemd removed/released its cgroup before this
            # request: ENODEV/ESRCH/ENOENT on the held descriptor is not a failed
            # stop. Fall through to the post-check, which completes an already
            # terminal unit from the retained record (B5).
            if wait_terminal and exc.errno in (errno.ENODEV, errno.ESRCH, errno.ENOENT):
                pass
            else:
                return {"result": "failed", "unit": unit, "invocation_id": invocation_id}
        except ResourcePrerequisiteError:
            return {"result": "failed", "unit": unit, "invocation_id": invocation_id}
        # Observe the completed stop from the unit's own identity and its empty
        # own group; never from the command exit status alone. An unreadable,
        # foreign or still-populated post-state is unknown/failed, never a
        # synthesized stopped/empty group (R4/R5). A spent budget also yields
        # unknown: no late observation is launched after the allowance (R6).
        post_allowance = remaining_allowance()
        if post_allowance <= 0:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        try:
            values = self._show(unit, ("InvocationID", "ActiveState", "MainPID",
                                       "ControlGroup"), timeout=post_allowance)
        except ResourcePrerequisiteError:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        if wait_terminal:
            while values.get('ActiveState') not in ('inactive', 'failed'):
                if values.get('InvocationID') != invocation_id or remaining_allowance() <= 0:
                    return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
                time.sleep(min(.01, max(0, remaining_allowance())))
                try:
                    values = self._show(unit, ('InvocationID', 'ActiveState', 'MainPID', 'ControlGroup'),
                                        timeout=remaining_allowance())
                except ResourcePrerequisiteError:
                    return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        observed = values.get("InvocationID")
        if observed not in ("", invocation_id):
            return {"result": "failed", "unit": unit, "invocation_id": invocation_id}
        if values.get("ActiveState") not in ("inactive", "failed"):
            return {"result": "failed", "unit": unit, "invocation_id": invocation_id}
        if _parse_int(values.get("MainPID") or 0, "MainPID") != 0:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        raw_cgroup = values.get("ControlGroup")
        if raw_cgroup is None:
            # A property missing from the reply is not the release proof: only an
            # *observed empty* ControlGroup means systemd dropped the path after
            # the group became empty. A partial reply stays unknown.
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        cgroup = raw_cgroup
        if not cgroup:
            # The owned cgroup was released (empty): systemd only drops the path
            # after the group is empty. Complete the stop from the retained
            # manager record instead of re-reading a group that no longer exists.
            return self._retained_stop(unit, invocation_id, held, deadline=stop_end)
        if cgroup != held['cgroup']:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        try:
            if (self.limits.get('controller_service') or {}).get('aggregate_cgroup'):
                if self._held_value(cgroup, 'cgroup.events', 'populated') != '0':
                    return {"result":"unknown", "unit":unit, "invocation_id":invocation_id}
            pids_current = _parse_int(self._held_cgroup_file(cgroup, "pids.current"), "pids.current")
        except ResourcePrerequisiteError:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        if pids_current != 0:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        # Final cumulative counters are mandatory evidence for a completed stop.
        # Each is read *independently*: an unreadable final CPU or memory counter
        # keeps completion unconfirmed instead of synthesizing a fresh-looking
        # success, and a successfully read final CPU counter is not discarded
        # because a later memory read failed (R4).
        base = dict(self._last_live or {})
        usage_usec = None
        memory_current = None
        cpu_observed = False
        memory_observed = False
        try:
            usage_usec = _parse_int(self._held_value(cgroup, "cpu.stat", "usage_usec"),
                                    "cpu.stat usage_usec")
            cpu_observed = True
        except ResourcePrerequisiteError:
            usage_usec = base.get("usage_usec")
        try:
            memory_current = _parse_int(self._held_cgroup_file(cgroup, "memory.current"),
                                        "memory.current")
            memory_observed = True
        except ResourcePrerequisiteError:
            memory_current = base.get("memory_current")
        if not (cpu_observed and memory_observed):
            # The mandatory final observation is incomplete: never record this as a
            # completed stop. Preserve any last-known sample with its original
            # timestamp/source and an explicit incompleteness marker, then report
            # unknown so the caller cannot treat it as owned empty-group success.
            self._incomplete_stop = {
                **base,
                "unit": unit, "invocation_id": invocation_id, "cgroup": cgroup,
                "request_sha256": self.request_sha256,
                "usage_usec": usage_usec, "memory_current": memory_current,
                "usage_source": "final" if cpu_observed else (
                    "last-live" if "usage_usec" in base else "unavailable"),
                "memory_source": "final" if memory_observed else (
                    "last-live" if "memory_current" in base else "unavailable"),
                "pids_current": 0, "populated": False, "leader_exited": True,
                "stop_result": "unknown",
                "counters_complete": False,
                "final_observed_at": time.monotonic(),
            }
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        aggregate = (self.limits.get('controller_service') or {}).get('aggregate_cgroup', cgroup)
        try:
            base["aggregate_usage"] = self.aggregate_usage(aggregate)
        except ResourcePrerequisiteError:
            self._incomplete_stop = {**base, "stop_result": "unknown",
                                     "aggregate_sample_complete": False}
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        if remaining_allowance() <= 0:
            return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        self._incomplete_stop = None
        row = base
        row.update({
            "unit": unit, "invocation_id": invocation_id, "cgroup": cgroup,
            "request_sha256": self.request_sha256,
            "usage_usec": usage_usec, "memory_current": memory_current,
            "pids_current": 0, "populated": False, "leader_exited": True,
            "stop_result": "stopped",
            "counters_complete": True,
            "usage_source": "final", "memory_source": "final",
            "observed_at": time.monotonic(),
        })
        self._stop_evidence = row
        return {"result": "stopped", "unit": unit, "invocation_id": invocation_id}

    def _retained_stop(self, unit, invocation_id, held, deadline=None, *,
                       wait=False):
        """Complete an owned stop whose raw cgroup systemd already released.

        The empty ``ControlGroup`` is the emptiness proof (systemd releases the
        path only when the group was empty). The exact retained invocation and
        its cached CPU counter come from the persistent-bus owner; final
        memory/pids are recorded unavailable, never zero. Without a retained
        owner the released case fails closed rather than assuming an empty group.

        ``deadline`` bounds the retained observation; the caller passes the
        remaining cumulative stop allowance when completing a normal-exit
        interleaving so a late or spent allowance refuses instead of observing
        after the budget (B5). With ``wait`` set (a process that disappeared after
        the active pre-check) the exact invocation is re-read until the manager's
        pending exit/release transition is observable, so one active reply is not
        mistaken for a persistent live unit.
        """
        unknown = {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
        if self._retainer is None:
            return unknown
        from context_eval.contained.systemd_bus import (
            BusError,
            released_group_evidence,
            retained_terminal_record,
        )
        bound = self.deadline if deadline is None else deadline
        if self.deadline is not None:
            bound = self.deadline if bound is None else min(bound, self.deadline)
        if wait and bound is None:
            return unknown
        try:
            while True:
                if bound is not None and time.monotonic() >= bound:
                    return unknown
                try:
                    record = retained_terminal_record(
                        self._retainer, unit, invocation_id, bound,
                        require_terminal=not wait)
                    if wait:
                        # Validate ownership and observation before deciding that
                        # an incomplete transition is merely pending. Never wait
                        # through foreign or missing evidence and later call it
                        # the owned process's normal exit.
                        group = record.get('ControlGroup')
                        pid = record.get('MainPID')
                        state = record.get('ActiveState')
                        if group not in ('', held['cgroup']) or pid is None or state not in (
                                'active', 'activating', 'deactivating', 'reloading', 'inactive', 'failed'):
                            return unknown
                        launched = getattr(self, 'launch_identity', None)
                        if launched is not None and pid not in ('0', str(launched['pid'])):
                            return unknown
                        terminal = state in ('inactive', 'failed') and pid == '0'
                        if not (terminal and group == ''):
                            if group != held['cgroup']:
                                return unknown
                            raise BusError('retained-completion-pending',
                                           'owned terminal state and group release not yet observed')
                    evidence = released_group_evidence(record, held['cgroup'])
                    break
                except BusError as exc:
                    # A single lookup bounds one read; it does not wait for a
                    # pending exit/release transition. Retry only the explicitly
                    # observed owned pending state, until the whole predicate is
                    # true; other errors remain observation loss or refusal.
                    if not wait or exc.code != "retained-completion-pending":
                        raise
                    remaining = None if bound is None else bound - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        raise BusError("bus-deadline",
                                       "retained record did not become terminal") from exc
                    time.sleep(min(0.01, remaining) if remaining is not None else 0.01)
        except BusError:
            return unknown
        if bound is not None and time.monotonic() >= bound:
            return unknown
        # A released controller record alone cannot rule out an unexpected sibling
        # in the aggregate. The trusted launcher legitimately remains alive inside
        # that slice while it stages this controller, so the aggregate is allowed to
        # contain exactly the known launcher subtree -- no more. Any aggregate read
        # failure (permission, corruption, loss) is *not* proof of release and
        # refuses. The launcher's own group, however, may already have been pruned
        # by the very release this stop confirms; that is acceptable only when the
        # aggregate has no remaining member at all (B5).
        aggregate = (self.limits.get('controller_service') or {}).get(
            'aggregate_cgroup', held['cgroup'])
        launcher_cgroup = (self.limits.get('controller_service') or {}).get('launcher_cgroup')
        aggregate_usage = None
        if aggregate and aggregate != held['cgroup']:
            if not launcher_cgroup:
                return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
            try:
                aggregate_pids = _parse_int(_cgroup_file(aggregate, 'pids.current'),
                                            'pids.current')
            except ResourcePrerequisiteError:
                # Observation loss is not aggregate release: refuse.
                return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
            if held['cgroup'] == launcher_cgroup:
                # Completing the launcher's own stop: the launcher group *is* the
                # unit being stopped, so it may already be released. Only an empty
                # aggregate is acceptable.
                if aggregate_pids != 0:
                    return {"result": "unknown", "unit": unit, "invocation_id": invocation_id}
            else:
                try:
                    launcher_pids = _parse_int(_cgroup_file(launcher_cgroup, 'pids.current'),
                                               'pids.current')
                except ResourcePrerequisiteError:
                    # The trusted launcher group was already pruned by its own
                    # release. Accept it only when the aggregate holds no member,
                    # so an unexpected sibling still fails closed.
                    if aggregate_pids != 0:
                        return {"result": "unknown", "unit": unit,
                                "invocation_id": invocation_id}
                else:
                    if aggregate_pids != launcher_pids:
                        # An unexpected member (or the known launcher absent): refuse.
                        return {"result": "unknown", "unit": unit,
                                "invocation_id": invocation_id}
            try:
                aggregate_usage = self.aggregate_usage(aggregate)
            except ResourcePrerequisiteError:
                aggregate_usage = None
        if bound is not None and time.monotonic() >= bound:
            return unknown
        row = {
            **dict(self._last_live or {}),
            **evidence,
            "unit": unit,
            "invocation_id": invocation_id,
            "request_sha256": self.request_sha256,
            "stop_result": "stopped",
            "aggregate_usage": aggregate_usage,
            # Final memory/pids are unavailable by construction; the cached CPU
            # counter is retained when present. Neither is inferred as zero.
            "counters_complete": False,
        }
        self._incomplete_stop = None
        self._stop_evidence = row
        return {"result": "stopped", "unit": unit, "invocation_id": invocation_id}


def build_supervisor(limits):
    """Build the real observed controller supervisor or refuse the host (R5).

    The read-only probes observe the owned unit and project-quota root; a host
    without active project-quota enforcement (this host) is refused by
    ``require_enforceable`` before any allocation or outbound request.
    """
    observer = SystemdUnitObserver(limits)
    probe = Ext4ProjectQuotaProbe(limits)
    supervisor = Supervisor.from_observers(limits, manager=observer, quota=probe)
    return supervisor
