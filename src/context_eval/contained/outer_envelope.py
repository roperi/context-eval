"""Observe the operator-installed outer service before any allocation.

The immutable manifest is a deployment prerequisite, never an enforcement claim.
Live manager, procfs, effective cgroup ancestors and project quota must agree.
"""

from __future__ import annotations

import json
import math
import os
import stat
import time
from pathlib import Path

from context_eval.contained.dispatch import _request_sha
from context_eval.contained.launch import LaunchError, beneath, process_identity
from context_eval.contained.quota import Ext4ProjectQuotaProbe, _cgroup_file
from context_eval.contained.supervisor import Supervisor


def immutable_bytes(path, cap=65536):
    absolute = Path(path)
    if not absolute.is_absolute():
        raise ValueError("absolute immutable manifest path required")
    for parent in (*reversed(absolute.parents), absolute):
        info = parent.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError("operator-owned immutable manifest ancestry required")
    fd = os.open(absolute, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > cap:
            raise ValueError("bounded regular manifest required")
        data = os.read(fd, cap + 1)
        if len(data) > cap:
            raise ValueError("manifest capacity")
        return data
    finally:
        os.close(fd)


def immutable_json(path, cap=65536):
    return json.loads(immutable_bytes(path, cap))


def verify_source_manifest(manifest, cli):
    import hashlib

    import context_eval.contained

    package = Path(context_eval.contained.__file__).resolve().parent
    required = {str(Path(cli).resolve()), str(package.parent / "__init__.py")}
    required.update(str(p) for p in package.glob("*.py"))
    if set(manifest["source_sha256"]) != required:
        raise ValueError("deployment source inventory is not the closed maintained path")
    for path, digest in manifest["source_sha256"].items():
        if hashlib.sha256(immutable_bytes(path, 1048576)).hexdigest() != digest:
            raise ValueError("deployed source binding mismatch")


def _read(group, name):
    return _cgroup_file(group, name)


def observe_outer(
    owner,
    request,
    manifest,
    entered,
    *,
    identity=process_identity,
    read=_read,
    quota_factory=Ext4ProjectQuotaProbe,
    now=time.monotonic,
):
    limits = request["limits"]
    expected = limits["controller_service"]["outer"]
    for key in ("cpu", "memory_bytes", "processes", "storage_bytes"):
        if type(expected.get(key)) is not int or expected[key] <= 0:
            raise ValueError("finite integer outer " + key + " required")
    if manifest["request_sha256"] != _request_sha(request) or manifest["envelope"] != expected:
        raise ValueError("deployment manifest/request mismatch")
    pid = os.getpid()
    observed = identity(pid)
    unit = manifest["unit"]
    if not unit.endswith(".service"):
        raise ValueError("outer must be a service")
    # Admission is already within the original request lifetime, including probes.
    deadline = entered + limits["lifetime_seconds"]
    fields = (
        "InvocationID",
        "MainPID",
        "ControlGroup",
        "ActiveState",
        "RuntimeMaxUSec",
        "TimeoutStopUSec",
        "ExecMainStartTimestampMonotonic",
        "KillMode",
        "Restart",
        "MemoryMax",
        "MemorySwapMax",
        "TasksMax",
        "CPUQuotaPerSecUSec",
        "CPUQuotaPeriodUSec",
        "ProtectSystem",
        "NoNewPrivileges",
    )
    row = owner.properties(unit, fields, deadline)
    if (
        row.get("MainPID") != str(pid)
        or row.get("ControlGroup") != observed["cgroup"]
        or row.get("ActiveState") != "active"
        or not row.get("InvocationID")
        or row.get("KillMode") != "control-group"
        or row.get("Restart") != "no"
        or row.get("ProtectSystem") != "strict"
        or row.get("NoNewPrivileges") != "yes"
    ):
        raise LaunchError("outer-unobserved", "outer service identity/sandbox mismatch")
    runtime = int(row["RuntimeMaxUSec"]) / 1e6
    stop = int(row["TimeoutStopUSec"]) / 1e6
    start = int(row["ExecMainStartTimestampMonotonic"]) / 1e6
    if (
        not all(math.isfinite(x) and x > 0 for x in (runtime, stop, start))
        or runtime != manifest["runtime_seconds"]
        or stop != manifest["stop_seconds"]
        or deadline > start + runtime - stop
        or now() >= deadline
    ):
        raise LaunchError("outer-watchdog", "original deadline exceeds observed service watchdog")
    comparisons = {
        "MemoryMax": expected["memory_bytes"],
        "MemorySwapMax": 0,
        "TasksMax": expected["processes"],
        "CPUQuotaPeriodUSec": 100000,
        "CPUQuotaPerSecUSec": expected["cpu"] * 1000000,
    }
    for key, value in comparisons.items():
        if int(row[key]) != value:
            raise LaunchError("outer-unenforced", "outer manager limit mismatch: " + key)
    group = observed["cgroup"]
    # Require finite controls at the service and inspect every ancestor. Stricter
    # ancestor limits are allowed, but a nonzero ancestor swap allowance cannot
    # weaken the service's zero-swap limit. No observed values come from request.
    effective = {"cpu": float("inf"), "memory_bytes": float("inf"), "processes": float("inf")}
    ancestry = []
    while group != "/":
        values = {
            name: read(group, name)
            for name in ("cpu.max", "memory.max", "memory.swap.max", "pids.max")
        }
        cpu = values["cpu.max"].split()
        if len(cpu) != 2 or int(cpu[1]) <= 0:
            raise ValueError("malformed effective outer CPU")
        for name, field in (("memory_bytes", "memory.max"), ("processes", "pids.max")):
            if values[field] != "max":
                effective[name] = min(effective[name], int(values[field]))
        if cpu[0] != "max":
            effective["cpu"] = min(effective["cpu"], int(cpu[0]) / int(cpu[1]))
        if group == observed["cgroup"]:
            if (
                cpu != [str(expected["cpu"] * 100000), "100000"]
                or values["memory.max"] != str(expected["memory_bytes"])
                or values["pids.max"] != str(expected["processes"])
                or values["memory.swap.max"] != "0"
            ):
                raise LaunchError("outer-unenforced", "raw outer limits mismatch or unlimited")
        ancestry.append({"cgroup": group, **values})
        if group == "/":
            break
        group = str(Path(group).parent)
    if any(not math.isfinite(v) or v <= 0 or v > expected[k] for k, v in effective.items()):
        raise LaunchError("outer-unenforced", "effective outer envelope missing")
    if beneath(observed["cgroup"], limits["controller_service"]["slice"]):
        raise ValueError("outer inside attempt aggregate")
    # Quota bypass is forbidden for every writer, including administrative owner.
    with open("/proc/self/status") as handle:
        status = dict(line.split(":", 1) for line in handle if ":" in line)
    if int(status["CapEff"].strip(), 16) & (1 << 24):
        raise LaunchError("outer-quota-bypass", "CAP_SYS_RESOURCE must be absent")
    probe = quota_factory(limits)
    quota = probe.observe(limits["controller_storage"]["root"])
    Supervisor(limits, quota=probe)._validate_quota(quota)
    if quota["hard_bytes"] > expected["storage_bytes"]:
        raise ValueError("outer storage not covered by declared project bound")
    if identity(pid) != observed:
        raise ValueError("outer process identity changed during admission")
    return deadline, {
        "unit": unit,
        "invocation_id": row["InvocationID"],
        **observed,
        "ancestors": ancestry,
        "effective": effective,
        "quota": quota,
        "source": "manager/procfs/cgroup-v2/quotactl",
    }


def outer_usage(observation, *, read=_read, identity=process_identity):
    """Separate observed owner cost before publication; no parent double count."""
    current = identity(os.getpid())
    if any(current[k] != observation[k] for k in ("pid", "start_ticks", "cgroup")):
        raise ValueError("outer identity changed before accounting")
    group = current["cgroup"]
    rows = [line.split() for line in read(group, "cpu.stat").splitlines()]
    cpu = [int(row[1]) for row in rows if len(row) == 2 and row[0] == "usage_usec"]
    if len(cpu) != 1:
        raise ValueError("outer CPU snapshot unavailable")
    memory, tasks = int(read(group, "memory.current")), int(read(group, "pids.current"))
    if min(cpu[0], memory, tasks) < 0:
        raise ValueError("invalid outer accounting")
    return {
        "scope": "outer-service-only",
        "usage_usec": cpu[0],
        "memory_current": memory,
        "pids_current": tasks,
        "observed_at": time.monotonic(),
        "source": "cgroup-v2",
        "boundary": "before response/output/final guard",
        "final_forwarding_cost": "unavailable",
        "included_in_attempt_total": False,
    }
