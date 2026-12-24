"""One maintained system-manager lifecycle, including provider-free qualification.

Only this finite administrative owner creates services or holds stop descriptors.
Service code uses control.py and the same staging/completion contract. Offline
verification substitutes manager/kernel primitives, never these lifecycle steps.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import selectors
import socket
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.control import Channel, WireBudget, authenticate
from context_eval.contained.dispatch import _request_sha
from context_eval.contained.errors import IncompleteError
from context_eval.contained.launch import LaunchError, beneath, process_identity, process_uid
from context_eval.contained.quota import Ext4ProjectQuotaProbe, SystemdUnitObserver
from context_eval.contained.safety import open_dir_nofollow
from context_eval.contained.service_stage import FAILURE_NOTE_MAX_BYTES, FAILURE_NOTE_NAME
from context_eval.contained.systemd_bus import CreationRejectedError, retained_terminal_record


@dataclass
class Resource:
    role: str
    unit: str
    nonce: str
    argv: list
    state: str = "not-created"
    job: str | None = None
    binding: dict | None = None
    observer: object = None
    outcome: object = "not-created"
    exit_facts: dict | None = None

    def evidence(self):
        row = {
            "role": self.role,
            "unit": self.unit,
            "nonce": self.nonce,
            "state": self.state,
            "job": self.job,
            "binding": self.binding,
            "outcome": self.outcome,
        }
        if self.exit_facts is not None:
            row["exit_facts"] = self.exit_facts
        return row


_SAFE_FAILURE_FIELD = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")


def _bounded_service_failure(role, frame):
    """Validate a service failure frame without retaining message values."""
    def field(name, default):
        value = frame.get(name)
        return value if isinstance(value, str) and _SAFE_FAILURE_FIELD.fullmatch(value) else default
    errno = frame.get("errno")
    if type(errno) is not int:
        errno = None
    locations = []
    for item in frame.get("locations") or []:
        if len(locations) >= 8 or not isinstance(item, list) or len(item) != 3:
            break
        filename, line, function = item
        if (isinstance(filename, str) and len(filename) <= 64
                and isinstance(function, str) and len(function) <= 64
                and type(line) is int and line >= 0):
            locations.append([filename, line, function])
    return {
        "role": role,
        "code": field("code", "service-failure"),
        "phase": field("phase", "service"),
        "exception": field("exception", "other"),
        "errno": errno,
        "locations": locations,
    }


_EXIT_PROPERTIES = ("InvocationID", "ActiveState", "MainPID", "Result", "ExecMainCode",
                    "ExecMainStatus")
_EXIT_VALUE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EXIT_COUNTERS = (("memory.events", ("oom", "oom_kill")), ("pids.events", ("max",)))


def _exit_value(value):
    """One bounded systemd property value; anything else is ``invalid``."""
    if value is None:
        return None
    text = str(value)
    return text if _EXIT_VALUE.fullmatch(text) else "invalid"


def _terminal_row(row):
    return row.get("ActiveState") in ("inactive", "failed") and str(row.get("MainPID") or "0") == "0"


class Lifecycle:
    def __init__(
        self,
        owner,
        request,
        receipt,
        *,
        deadline,
        manifest,
        cli,
        observer_factory=SystemdUnitObserver,
        quota_factory=Ext4ProjectQuotaProbe,
        identity=process_identity,
        uid_of=process_uid,
        peer=authenticate,
    ):
        self.owner, self.request, self.receipt = owner, request, str(receipt)
        self.deadline, self.manifest, self.cli = deadline, manifest, str(cli)
        self.limits = request["limits"]
        self.service = self.limits["controller_service"]
        self.storage = self.limits["controller_storage"]
        self.observer_factory, self.quota_factory = observer_factory, quota_factory
        self.identity, self.uid_of, self.peer = identity, uid_of, peer
        self.resources, self.trace, self.channels, self.listeners = {}, [], {}, {}
        self.binding = None
        self.diagnostic = manifest["diagnostic"]
        if self.diagnostic and not Path(manifest["foreign_probe"]).is_absolute():
            raise ValueError("fixed absolute diagnostic foreign marker required")
        self.diagnostic_control = manifest.get("diagnostic_control", "normal")
        if self.diagnostic_control not in ("normal", "hang") or (
            not self.diagnostic and self.diagnostic_control != "normal"
        ):
            raise ValueError("unsupported diagnostic control")
        self.stage_done = False
        self.controller_result = None
        self.identity_token = None
        self.root_fd = None
        self.control_fd = None
        self.directory = None
        self.evidence_saved = False
        self.budget = WireBudget(self.service["channel_bytes"])
        self.output = {"stdout": bytearray(), "stderr": bytearray()}
        self.work_end = deadline - 2 * float(self.service["stop_reserve_seconds"])
        self.finalized = False
        self.reconciled = False

    def note(self, event, **data):
        if len(self.trace) >= 128:
            raise LaunchError("trace-capacity", "lifecycle trace exhausted")
        self.trace.append({"event": event, **data})

    def check(self):
        if time.monotonic() >= self.deadline:
            raise LaunchError("launch-deadline", "original outer deadline exhausted")

    def _properties(self, role, argv):
        uid = self.manifest[role + "_uid"]
        remaining = self.deadline - time.monotonic()
        reserve = self.service["stop_reserve_seconds"]
        if remaining <= 2 * reserve:
            raise LaunchError("launch-deadline", "no service activation allowance")
        write_root = str(self.directory / role)
        values = [
            ("User", ("s", str(uid))),
            ("Group", ("s", str(self.manifest[role + "_gid"]))),
            ("SupplementaryGroups", ("as", [])),
            ("Slice", ("s", self.service["slice_unit"])),
            # Type=exec makes systemd report ActiveState="active" only after the
            # (sd-executor) child has finished namespace setup and setresuid and
            # execve() has replaced it. Without it, PID 1 marks the unit active
            # right after fork() while the process is still UID 0, so _anchor
            # could observe the transient UID 0 before the service identity.
            ("Type", ("s", "exec")),
            ("ExecStart", ("a(sasb)", [(argv[0], argv, False)])),
            ("AddRef", ("b", True)),
            ("CPUAccounting", ("b", True)),
            ("CPUQuotaPerSecUSec", ("t", int(self.limits["controller_cpu"] * 1e6))),
            ("CPUQuotaPeriodUSec", ("t", 100000)),
            ("MemoryMax", ("t", self.limits["controller_memory_bytes"])),
            ("MemorySwapMax", ("t", 0)),
            ("TasksMax", ("t", self.limits["controller_processes"])),
            ("RuntimeMaxUSec", ("t", int((remaining - reserve) * 1e6))),
            ("TimeoutStopUSec", ("t", int(reserve * 1e6))),
            ("KillMode", ("s", "control-group")),
            ("Restart", ("s", "no")),
            ("NoNewPrivileges", ("b", True)),
            ("ProtectControlGroups", ("b", True)),
            ("Delegate", ("b", False)),
            ("CapabilityBoundingSet", ("t", 0)),
            ("ProtectSystem", ("s", "strict")),
            ("ProtectHome", ("s", "yes")),
            ("ReadWritePaths", ("as", [write_root])),
            ("ReadOnlyPaths", ("as", [str(self.directory / (role + ".sock"))])),
            ("InaccessiblePaths", ("as", ["/tmp", "/var/tmp", "/home", "/root"])),
            ("PrivateDevices", ("b", True)),
            ("UMask", ("u", 0o077)),
            ("StandardOutput", ("s", "null")),
            ("StandardError", ("s", "null")),
            (
                "Environment",
                (
                    "as",
                    [
                        "PYTHONDONTWRITEBYTECODE=1",
                        "TMPDIR=" + write_root,
                        "HOME=" + write_root,
                        "XDG_CACHE_HOME=" + write_root,
                    ],
                ),
            ),
        ]
        if role == "controller":
            # All controller destinations must be under this exact writable tree.
            root = Path(self.storage["root"])
            for path in self._controller_destinations():
                if not Path(path).is_relative_to(self.directory / "controller"):
                    raise ValueError(
                        "controller destination outside admitted service tree: " + str(path)
                    )
            if not self.directory.is_relative_to(root):
                raise ValueError("service directory outside project")
        if role == "launcher":
            values.append(("SuccessExitStatus", ("(aiai)", ([3], []))))
        return values

    def _controller_destinations(self):
        # Diagnostic has no external/task destinations. Native requests keep the
        # existing Supervisor destination admission and must live under this tree.
        if self.diagnostic:
            return [self.provisional]
        return [self.provisional, self.request["retained_state"]["root"]]

    def _prepare(self):
        self.check()
        if len(json.dumps(self.request).encode()) > 24576:
            raise ValueError("request leaves no bounded release-frame headroom")
        reserve = self.service["stop_reserve_seconds"]
        if (
            type(reserve) not in (int, float)
            or not __import__("math").isfinite(reserve)
            or reserve <= 0
        ):
            raise ValueError("finite positive stop reserve required")
        for role in ("launcher", "controller"):
            uid, gid = self.manifest[role + "_uid"], self.manifest[role + "_gid"]
            if type(uid) is not int or type(gid) is not int or uid <= 0 or gid <= 0:
                raise ValueError("dedicated nonroot numeric service UID/GID required")
        if self.manifest["launcher_uid"] == self.manifest["controller_uid"]:
            raise ValueError("distinct service users required")
        self.quota = self.quota_factory(self.limits)
        self.root_fd = open_dir_nofollow(self.storage["root"])
        self.quota.observe_fd(self.storage["root"], self.root_fd)
        # Operator manifest supplies the pre-admitted per-invocation directory;
        # never retry a collision with another directory/name.
        name = self.manifest["run_directory"]
        if not name or Path(name).name != name or name in (".", ".."):
            raise ValueError("one admitted run directory required")
        self.directory = Path(self.storage["root"]) / name
        self.quota.validate_directory(self.root_fd)
        os.mkdir(name, 0o755, dir_fd=self.root_fd)
        self.control_fd = open_dir_nofollow(self.directory)
        self.quota.validate_directory(self.control_fd)
        # The deployed outer uses UMask=0077. The shared attempt root is made
        # readable-and-traversable (0755) so the unprivileged service users can
        # open it with O_RDONLY|O_DIRECTORY; the private role subtrees and socket
        # nodes stay 0700/0600 and are never listable or writable by them.
        os.fchmod(self.control_fd, 0o755)
        self.provisional = str(self.directory / "controller" / "receipt.json")
        self.staged = str(self.directory / "launcher" / "receipt.json")
        if self.receipt != self.staged:
            raise ValueError("receipt must be in admitted launcher sealed area")
        for role in ("launcher", "controller"):
            self.quota.validate_directory(self.control_fd)
            os.mkdir(role, 0o700, dir_fd=self.control_fd)
            os.chown(
                role,
                self.manifest[role + "_uid"],
                self.manifest[role + "_gid"],
                dir_fd=self.control_fd,
                follow_symlinks=False,
            )
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            path = str(self.directory / (role + ".sock"))
            listener.bind(path)
            os.chown(path, self.manifest[role + "_uid"], self.manifest[role + "_gid"])
            os.chmod(path, 0o600)
            listener.listen(1)
            listener.setblocking(False)
            self.listeners[role] = listener
        self.note(
            "storage-admitted",
            root_identity=[os.fstat(self.root_fd).st_dev, os.fstat(self.root_fd).st_ino],
        )

    def _create(self, role):
        unit = "ce29-" + role + "-" + uuid.uuid4().hex + ".service"
        nonce = uuid.uuid4().hex
        argv = [
            sys.executable,
            self.cli,
            "service-stage",
            "--role",
            role,
            "--channel",
            str(self.directory / (role + ".sock")),
            "--nonce",
            nonce,
            "--deadline",
            repr(self.deadline),
        ]
        resource = Resource(role, unit, nonce, argv)
        self.resources[role] = resource
        props = self._properties(role, argv)
        resource.state, resource.outcome = "uncertain", "creation-unconfirmed"
        try:
            resource.job = self.owner.start_transient(unit, props, self.deadline, mode="fail")
        except CreationRejectedError:
            resource.state, resource.outcome = "rejected", "not-owned"
            self.note("creation-rejected", role=role, unit=unit)
            raise
        # AddRef belongs to this connection atomically with the accepted create.
        if unit not in self.owner._retained:
            self.owner._retained.append(unit)
        self.note("create-requested", role=role, unit=unit, job=resource.job)
        self._anchor(resource, props)

    def _anchor(self, resource, props):
        names = (
            "InvocationID",
            "MainPID",
            "ControlGroup",
            "ActiveState",
            "ExecStart",
            "User",
            "NoNewPrivileges",
            "ProtectControlGroups",
            "Delegate",
            "CapabilityBoundingSet",
            "ReadWritePaths",
            "RuntimeMaxUSec",
            "TimeoutStopUSec",
            "KillMode",
            "Restart",
        )
        # Activation can lag the non-replacing creation reply. Barrier is held.
        while True:
            self.check()
            if time.monotonic() >= self.work_end:
                raise LaunchError(
                    "activation-uncertain", "service did not activate inside original D"
                )
            row = self.owner.properties(resource.unit, names, self.deadline)
            state = row.get("ActiveState")
            # Wait while the unit is still activating, and also while it is
            # momentarily "inactive" with no MainPID because the start job has not
            # yet been dispatched by the run queue. Breaking early here previously
            # observed the unit before (sd-executor) and setresuid completed.
            if state == "activating" or (state == "inactive" and int(row.get("MainPID") or 0) == 0):
                time.sleep(min(0.01, max(0, self.work_end - time.monotonic())))
                continue
            break
        pid = int(row.get("MainPID") or 0)
        identity = self.identity(pid)
        command = row.get("ExecStart")
        # systemd's ExecStart is a(sasbttttuii); compare executable + exact argv.
        if (
            not isinstance(command, (list, tuple))
            or len(command) != 1
            or command[0][0] != resource.argv[0]
            or list(command[0][1]) != resource.argv
            or not row.get("InvocationID")
            or row.get("ActiveState") != "active"
            or identity["cgroup"] != row.get("ControlGroup")
            or not beneath(identity["cgroup"], self.service["slice"])
            or self.uid_of(pid) != self.manifest[resource.role + "_uid"]
            or row.get("User") != str(self.manifest[resource.role + "_uid"])
            or row.get("NoNewPrivileges") != "yes"
            or row.get("ProtectControlGroups") != "yes"
            or row.get("Delegate") != "no"
            or row.get("CapabilityBoundingSet") != "0"
            or list(row.get("ReadWritePaths") or []) != [str(self.directory / resource.role)]
        ):
            raise LaunchError(
                "activation-uncertain", "service command/identity/permission mismatch"
            )
        expected = dict(props)
        if (
            int(row["RuntimeMaxUSec"]) != expected["RuntimeMaxUSec"][1]
            or int(row["TimeoutStopUSec"]) != expected["TimeoutStopUSec"][1]
            or row.get("KillMode") != "control-group"
            or row.get("Restart") != "no"
        ):
            raise ValueError("service lifetime/watchdog differs from creation")
        bound_limits = dict(
            self.limits,
            controller_service={
                **self.service,
                "unit": resource.unit,
                "invocation_id": row["InvocationID"],
                "cgroup": row["ControlGroup"],
                "aggregate_cgroup": self.service["slice"],
            },
        )
        observer = self.observer_factory(
            bound_limits, deadline=self.deadline, scope="system", retainer=self.owner
        )
        try:
            observer.anchor_launch(
                resource.unit, row["InvocationID"], row["ControlGroup"], _request_sha(self.request)
            )
            again = self.owner.properties(resource.unit, names, self.deadline)
            if again != row or self.identity(pid) != identity:
                raise ValueError("service changed across object anchoring")
            observer.validate_aggregate(self.service["slice"])
            observer.observe(resource.unit, row["InvocationID"])
        except Exception:
            observer.release_kill()
            raise
        observer.launch_identity = identity
        resource.binding = {
            "unit": resource.unit,
            "invocation_id": row["InvocationID"],
            "cgroup": row["ControlGroup"],
            "main_pid": pid,
            "start_ticks": identity["start_ticks"],
            "uid": self.manifest[resource.role + "_uid"],
        }
        resource.observer, resource.state, resource.outcome = (
            observer,
            "owned-active",
            "barrier-held",
        )
        self.note("activation-owned", role=resource.role, **resource.binding)

    def _accept(self, role):
        sock, _ = self.listeners[role].accept()
        try:
            self.peer(sock, self.resources[role].binding)
            self.channels[role] = Channel(sock, self.deadline, self.budget)
        except Exception:
            sock.close()
            raise
        self.listeners[role].close()
        del self.listeners[role]

    def _make_binding(self):
        controller = self.resources["controller"]
        launcher = self.resources["launcher"]
        group = launcher.observer._kill
        # SystemdUnitObserver exposes dir_identity as {"device": int, "inode": int};
        # older/finite observers store [dev, ino]. Normalize both into the integer
        # [dev, ino] pair completion._final_group compares against, instead of
        # iterating a dict and emitting its string keys.
        identity = group["dir_identity"]
        if isinstance(identity, dict):
            cgroup_identity = [identity["device"], identity["inode"]]
        else:
            cgroup_identity = list(identity)
        aggregate_fd = launcher.observer._open_cgroup_dir(self.service["slice"])
        try:
            a = os.fstat(aggregate_fd)
            aggregate_identity = [a.st_dev, a.st_ino]
        finally:
            os.close(aggregate_fd)
        # Existing completion validators consume the same binding shape.
        self.binding = {
            **controller.binding,
            "attempt_id": self.request["attempt_id"],
            "sealed_request_sha256": _request_sha(self.request),
            "slice_cgroup": self.service["slice"],
            "deadline": self.deadline,
            "stop_reserve": self.service["stop_reserve_seconds"],
            "manager": "system",
            "launcher": {
                **launcher.binding,
                "pid": launcher.binding["main_pid"],
                "manager_scope": "system",
                "bus_retention": True,
                "cgroup_identity": cgroup_identity,
                "aggregate_identity": aggregate_identity,
            },
        }
        for resource in (controller, launcher):
            resource.observer.limits["controller_service"]["launcher_cgroup"] = launcher.binding[
                "cgroup"
            ]
        if controller.binding["cgroup"] == launcher.binding["cgroup"]:
            raise ValueError("services share a group")

    def _handle(self, role, frame):
        resource = self.resources[role]
        if frame.keys() != {"verb"} and frame.get("verb") not in ("hello", "output", "result"):
            raise ValueError("targeted or unknown administrative frame")
        verb = frame.get("verb")
        if verb == "hello":
            if frame != {"verb": "hello", "nonce": resource.nonce}:
                raise ValueError("creation nonce mismatch")
            resource.outcome = "authenticated"
            return None
        if not self.binding or resource.outcome == "barrier-held":
            raise ValueError("work before both authenticated barriers")
        if verb == "quota":
            observation = self.quota.observe_fd(self.storage["root"], self.root_fd)
            info = os.fstat(self.root_fd)
            return {
                "verb": "quota",
                "observation": observation,
                "root_identity": [info.st_dev, info.st_ino],
            }
        if verb == "resources":
            controller = self.resources["controller"]
            return {
                "verb": "resources",
                "observation": controller.observer.observe(
                    controller.unit, controller.binding["invocation_id"]
                ),
            }
        if verb == "stop-controller" and role == "launcher":
            result = self._stop(self.resources["controller"])
            self._seal_provisional()
            return {"verb": "stop-controller", "terminal": result}
        if verb == "output" and role == "controller":
            if set(frame) != {"verb", "stream", "hex"} or frame["stream"] not in self.output:
                raise ValueError("invalid output frame")
            data = bytes.fromhex(frame["hex"])
            if (
                sum(map(len, self.output.values())) + len(data)
                > self.limits["controller_output_bytes"]
            ):
                raise ValueError("aggregate output cap")
            self.output[frame["stream"]].extend(data)
            return {"verb": "output"}
        if verb == "result" and role == "controller":
            if set(frame) != {"verb", "rc"} or type(frame["rc"]) is not int:
                raise ValueError("invalid controller result")
            if self.controller_result is not None:
                raise ValueError("duplicate controller result")
            self.controller_result = frame["rc"]
            self.note("controller-result", rc=frame["rc"])
            return {"verb": "result"}
        if verb == "staged" and role == "launcher":
            if self.stage_done:
                raise ValueError("duplicate stage")
            self.stage_done = True
            self.note("receipt-staged")
            return {"verb": "staged"}
        raise ValueError("verb not admitted for service role")

    def _seal_provisional(self):
        # Outer reads the fixed controller leaf only after observed termination;
        # controller has no access to the launcher-owned destination.
        self.check()
        source = open_dir_nofollow(self.directory / "controller")
        destination = open_dir_nofollow(self.directory / "launcher")
        try:
            self.quota.validate_directory(source)
            self.quota.validate_directory(destination)
            payload = controller_storage.read_leaf_in_dir(
                source,
                ("receipt.json",),
                self.limits["staging_retention_bytes"],
                require_single_link=True,
            )[0]
            self.quota.observe_fd(self.storage["root"], self.root_fd)
            controller_storage.create_in_dir(
                destination,
                "receipt.json",
                payload,
                validate_directory=self.quota.validate_directory,
            )
            os.chown(
                "receipt.json",
                self.manifest["launcher_uid"],
                self.manifest["launcher_gid"],
                dir_fd=destination,
                follow_symlinks=False,
            )
            os.fsync(destination)
            self.note("receipt-sealed", sha256=hashlib.sha256(payload).hexdigest())
        finally:
            os.close(source)
            os.close(destination)

    def _exit_facts(self, resource, point, *, only_terminal=False):
        """Record how the role unit ended; best effort, never changes control flow.

        Unit ``Result``/``ExecMainCode``/``ExecMainStatus`` come from the retained
        record of the admitted invocation. The cgroup ``memory.events`` and
        ``pids.events`` counters come from the held group when still readable. The
        first terminal reading is kept; ``point`` marks which observation it was.
        """
        if resource.exit_facts is not None or resource.binding is None:
            return
        facts = {"read": point}
        try:
            row = self.owner.properties(resource.unit, _EXIT_PROPERTIES, self.deadline)
            if row.get("InvocationID") != resource.binding["invocation_id"]:
                facts["error"] = "invocation-mismatch"
            else:
                if only_terminal and not _terminal_row(row):
                    return
                facts["active_state"] = _exit_value(row.get("ActiveState"))
                facts["result"] = _exit_value(row.get("Result"))
                facts["exec_main_code"] = _exit_value(row.get("ExecMainCode"))
                facts["exec_main_status"] = _exit_value(row.get("ExecMainStatus"))
        except Exception:
            if only_terminal:
                return
            facts["error"] = "properties-unavailable"
        for name, keys in _EXIT_COUNTERS:
            try:
                held = getattr(resource.observer, "_held_cgroup_file")
                values = {}
                for line in held(resource.binding["cgroup"], name).splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[0] in keys and parts[1].isdecimal():
                        values[parts[0]] = int(parts[1])
                facts[name.replace(".", "_")] = (
                    values if set(values) == set(keys) else "unavailable")
            except Exception:
                facts[name.replace(".", "_")] = "unavailable"
        resource.exit_facts = facts

    def _failure_note(self, resource):
        """Collect the role's bounded failure note once the role is terminal."""
        facts = resource.exit_facts
        if facts is None or "failure_note" in facts or self.control_fd is None:
            return
        try:
            data = controller_storage.read_leaf_in_dir(
                self.control_fd, (resource.role, FAILURE_NOTE_NAME),
                FAILURE_NOTE_MAX_BYTES, require_single_link=True)[0]
            frame = json.loads(data)
            if not isinstance(frame, dict) or frame.get("schema") != "ce29-service-failure/v1":
                raise ValueError("not a service failure note")
            facts["failure_note"] = _bounded_service_failure(resource.role, frame)
        except FileNotFoundError:
            facts["failure_note"] = "absent"
        except Exception:
            facts["failure_note"] = "invalid"

    def _stop(self, resource):
        if resource.state not in ("owned-active", "owned-terminal"):
            return {"confirmed": False, "state": resource.state}
        if resource.state == "owned-terminal":
            return resource.outcome
        self.check()
        self._exit_facts(resource, "before-stop", only_terminal=True)
        result = resource.observer.stop(
            resource.unit,
            resource.binding["invocation_id"],
            self.deadline - time.monotonic(),
            wait_terminal=True,
        )
        self._exit_facts(resource, "after-stop")
        if result.get("result") != "stopped":
            resource.outcome = {"confirmed": False, "observation": result}
            raise LaunchError("cleanup-unconfirmed", "held-object stop not observed")
        self._failure_note(resource)
        self.check()
        resource.state = "owned-terminal"
        resource.outcome = {
            "confirmed": True,
            "observation": resource.observer.observe(
                resource.unit, resource.binding["invocation_id"]
            ),
        }
        self.note("owned-terminal", role=resource.role, unit=resource.unit)
        return resource.outcome

    def _pump(self):
        # At most one privileged observation executes at a time on the retained
        # connection. Socket I/O remains pumped while a stop awaits termination.
        worker = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        jobs, greeted, released, stage_released = {}, set(), False, False
        try:
            while True:
                self.check()
                if time.monotonic() >= self.work_end and self.controller_result is None:
                    raise LaunchError(
                        "controller-timeout",
                        "work interval exhausted; original stop reserve retained",
                    )
                selector = selectors.DefaultSelector()
                try:
                    for role, listener in self.listeners.items():
                        selector.register(listener, selectors.EVENT_READ, ("listen", role))
                    for role, channel in self.channels.items():
                        if not channel.eof:
                            selector.register(
                                channel.sock,
                                selectors.EVENT_READ
                                | (selectors.EVENT_WRITE if channel.outgoing else 0),
                                ("channel", role),
                            )
                    for key, mask in selector.select(
                        min(0.01, max(0, self.deadline - time.monotonic()))
                    ):
                        kind, role = key.data
                        if kind == "listen":
                            self._accept(role)
                            continue
                        channel = self.channels[role]
                        frames = channel.step(mask)
                        if frames and role in jobs:
                            raise ValueError("service pipelined requests")
                        if len(frames) > 1:
                            raise ValueError("only one outstanding frame per service")
                        for frame in frames:
                            if frame.get("verb") == "failure":
                                self.note("service-failure", **_bounded_service_failure(role, frame))
                                raise LaunchError("service-failure", "bounded service failure reported")
                            if frame.get("verb") == "hello":
                                if role in greeted:
                                    raise ValueError("duplicate handshake")
                                self._handle(role, frame)
                                greeted.add(role)
                            else:
                                if role not in greeted or not released:
                                    raise ValueError("request before release")
                                jobs[role] = worker.submit(self._handle, role, frame)
                        if channel.eof and not (
                            role == "controller"
                            and self.controller_result is not None
                            or role == "launcher"
                            and self.stage_done
                        ):
                            if not jobs:  # one privileged observation at a time
                                self._exit_facts(self.resources[role], "eof", only_terminal=True)
                            raise ValueError("service EOF before terminal protocol")
                finally:
                    selector.close()
                for role, job in list(jobs.items()):
                    if job.done():
                        reply = job.result()
                        self.channels[role].queue(reply)
                        del jobs[role]
                if len(greeted) == 2 and not released:
                    self.note("both-barriers-held")
                    self.channels["controller"].queue(
                        {
                            "verb": "release",
                            "request": self.request,
                            "binding": self.binding,
                            "diagnostic": self.diagnostic,
                            "diagnostic_control": self.diagnostic_control,
                            "foreign_probe": self.manifest.get("foreign_probe"),
                            "receipt": self.provisional,
                            "work_end": self.work_end,
                        }
                    )
                    released = True
                    self.note("controller-released")
                if self.controller_result is not None and not stage_released and not jobs:
                    self.channels["launcher"].queue(
                        {
                            "verb": "release",
                            "request": self.request,
                            "binding": self.binding,
                            "diagnostic": self.diagnostic,
                            "diagnostic_control": self.diagnostic_control,
                            "foreign_probe": self.manifest.get("foreign_probe"),
                            "receipt": self.staged,
                            "provisional": self.provisional,
                            "controller_rc": self.controller_result,
                            "stdout_hex": self.output["stdout"].hex(),
                            "stderr_hex": self.output["stderr"].hex(),
                        }
                    )
                    stage_released = True
                if (
                    self.stage_done
                    and not jobs
                    and all(not c.outgoing for c in self.channels.values())
                ):
                    return
        finally:
            # All tasks carry original D; do not acquire a new wait allowance.
            worker.shutdown(wait=False, cancel_futures=True)
            self.jobs = jobs

    def run(self):
        self.identity_token = self.owner.manager_identity(self.deadline)
        if not self.owner.subscribe_reloading(self.deadline):
            raise ValueError("manager subscription required")
        self.owner.retain(self.service["slice_unit"], self.deadline)
        self._prepare()
        try:
            self._create("launcher")
            self._create("controller")
            self._make_binding()
            self._pump()
            # Stage protocol alone is not proof of the service's exit.
            launcher = self.resources["launcher"]
            self.owner.wait_inactive(launcher.unit, self.deadline, poll=0.01)
            record = retained_terminal_record(
                self.owner, launcher.unit, launcher.binding["invocation_id"], self.deadline
            )
            if (
                record.get("Result") != "success"
                or record.get("ExecMainStatus") != "3"
                or record.get("ExecMainCode") != "1"
            ):
                raise ValueError("launcher did not exit with staged status")
            self._exit_facts(launcher, "retained-exit")
            launcher.outcome = {
                "confirmed": False,
                "terminal_confirmed": True,
                "source": "retained staged exit; group proof still required",
                "record": record,
            }
            self.note("launcher-stage-exit", unit=launcher.unit)
            return self.binding
        except Exception:
            self.reconcile()
            raise

    def reconcile(self):
        if self.reconciled:
            return
        self.reconciled = True
        # Stop the controller (the writer) before the launcher. The launcher owns
        # the aggregate coverage proof a released controller stop reads, so
        # stopping the launcher first would prune its group out from under the
        # controller's retained stop (B5).
        for resource in reversed(list(self.resources.values())):
            if resource.state == "owned-active":
                if time.monotonic() >= self.deadline:
                    resource.outcome = {"confirmed": False, "reason": "original deadline exhausted"}
                elif any(not j.done() for j in getattr(self, "jobs", {}).values()):
                    resource.outcome = {"confirmed": False, "reason": "observation still in flight"}
                else:
                    try:
                        self._stop(resource)
                    except Exception as exc:
                        resource.outcome = {"confirmed": False, "reason": str(exc)[:256]}
        self.note("reconciled", resources=[r.evidence() for r in self.resources.values()])

    def complete(self):
        from context_eval.contained.completion import complete_launch

        result, deadline = complete_launch(
            self.request, self.receipt, owner=self.owner, runtime_binding=self.binding
        )
        if deadline != self.deadline:
            raise ValueError("completion renewed original deadline")
        controller = self.resources["controller"]
        retained_terminal_record(
            self.owner, controller.unit, controller.binding["invocation_id"], self.deadline
        )
        launcher = self.resources["launcher"]
        launcher.state = "owned-terminal"
        launcher.outcome = {
            "confirmed": True,
            "source": "external completion and exact final group proof",
            "observation": result["record"]["launcher_completion"],
        }
        result["record"]["owned_resources"] = [r.evidence() for r in self.resources.values()]
        self.note("completion-observed")
        return result

    def save_evidence(self):
        """Bounded private evidence is always provisional, never public success."""
        if self.evidence_saved or self.control_fd is None or time.monotonic() >= self.deadline:
            return
        evidence = {
            "status": "incomplete",
            "request_sha256": _request_sha(self.request),
            "deadline": self.deadline,
            "trace": self.trace,
            "resources": [r.evidence() for r in self.resources.values()],
        }
        payload = (json.dumps(evidence, allow_nan=False) + "\n").encode()
        if len(payload) > self.limits["staging_retention_bytes"]:
            raise ValueError("lifecycle evidence exceeds reserved terminal capacity")
        self.quota.observe_fd(self.storage["root"], self.root_fd)
        controller_storage.create_in_dir(
            self.control_fd,
            "outer-evidence.json",
            payload,
            validate_directory=self.quota.validate_directory,
        )
        os.fsync(self.control_fd)
        self.evidence_saved = True

    def publish(self, envelope, stream):
        from context_eval.contained.terminal import forward_output

        try:
            self.check()
            self.save_evidence()
            envelope["record"]["lifecycle_trace"] = list(self.trace)
            payload = (json.dumps(envelope, allow_nan=False) + "\n").encode()
            if len(payload) > self.limits["staging_retention_bytes"]:
                raise ValueError("response capacity exceeded")
            if self.owner.manager_identity(
                self.deadline
            ) != self.identity_token or self.owner.reloading_observed(self.deadline):
                raise ValueError("manager observation withdrawn before output")
            forward_output(((stream, payload),), self.deadline)
            self.owner.final_guard(self.identity_token, self.deadline)
            self.owner.release_all(self.deadline)  # local disconnect only
            self.finalized = True
            self.note("publication-committed", authority="response plus exit zero")
        except Exception:
            self.reconcile()
            raise

    def close(self):
        if not self.finalized:
            self.reconcile()
            try:
                self.save_evidence()
            except (OSError, ValueError, IncompleteError):
                pass  # existing provisional bytes survive; no replacement/retry
        for channel in self.channels.values():
            channel.close()
        for listener in self.listeners.values():
            listener.close()
        for resource in self.resources.values():
            if resource.observer is not None:
                resource.observer.release_kill()
        for name in ("control_fd", "root_fd"):
            fd = getattr(self, name, None)
            if fd is not None:
                os.close(fd)
                setattr(self, name, None)
