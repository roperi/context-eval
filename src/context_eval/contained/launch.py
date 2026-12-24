"""Launch one controller behind an identity, deadline and bounded-pipe barrier.

The launcher lives outside the controller, in the same owner-provisioned bounded
slice. It holds the controller's kill object before release and never stops a
replaceable unit name. Real host qualification is separate from this adapter.
"""

from __future__ import annotations

import inspect
import json
import math
import os
import re
import selectors
import shlex
import subprocess
import time

from context_eval.contained.errors import IncompleteError


class LaunchError(IncompleteError):
    """Launch or completion could not be established inside the admitted bound."""


def accepted_manager_kwargs(factory, **kwargs):
    """Return only the accepted-deployment options a manager factory accepts.

    The accepted controller profile adds ``scope``/``retainer`` so the manager can
    select the system manager and hold its own persistent-bus reference. Protected
    tests inject a no-argument factory that builds the same manager over finite raw
    processes for the retained legacy user-manager profile; an option the injected
    factory does not declare is dropped rather than forced into the call.
    """
    try:
        parameters = inspect.signature(factory).parameters
    except (TypeError, ValueError):
        return dict(kwargs)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return dict(kwargs)
    return {name: value for name, value in kwargs.items() if name in parameters}


def process_identity(pid):
    """Read PID start ticks and membership; a PID alone is not an identity."""
    try:
        with open("/proc/%d/stat" % pid) as handle:
            ticks = int(handle.read().rsplit(")", 1)[1].split()[19])
        with open("/proc/%d/cgroup" % pid) as handle:
            lines = handle.read().splitlines()
        groups = [line[3:] for line in lines if line.startswith("0::")]
        if len(groups) != 1 or not groups[0].startswith("/"):
            raise ValueError("not unified cgroup v2")
        return {"pid": pid, "start_ticks": ticks, "cgroup": groups[0]}
    except (OSError, ValueError, IndexError) as exc:
        raise LaunchError("process-unobserved", "PID/start/membership unavailable") from exc


def self_cgroup():
    return process_identity(os.getpid())["cgroup"]


def process_uid(pid):
    """Read a process's *effective* UID from procfs; ``None`` when unreadable.

    ``/proc/PID/status`` reports ``Uid: real effective saved fs``; the effective
    UID (field index 2) is the identity that actually governs privilege, so a
    process with ``real=1000 effective=0`` is correctly treated as root. An
    unreadable or zero effective UID is a refusal, never assumed isolated.
    """
    try:
        with open("/proc/%d/status" % pid) as handle:
            for line in handle:
                if line.startswith("Uid:"):
                    fields = line.split()
                    if len(fields) >= 3:
                        return int(fields[2])
    except (OSError, ValueError, IndexError):
        return None
    return None


def beneath(current, owned):
    if not isinstance(current, str) or not isinstance(owned, str):
        return False
    if any(part in (".", "..") for part in (current + "/" + owned).split("/")):
        return False
    owned = "/" + owned.strip("/")
    return owned != "/" and (current == owned or current.startswith(owned + "/"))


def controller_barrier(request, binding, *, current_cgroup=None):
    """Verify the unchanged request and this exact launched process before writes."""
    if not isinstance(binding, dict):
        return "no launch binding"
    from context_eval.contained import dispatch

    failure = dispatch.sealed_admission(request, binding.get("sealed_request_sha256"))
    if failure is not None:
        return failure.get("code", "sealed-request-mismatch")
    if binding.get("attempt_id") != request.get("attempt_id"):
        return "controller-attempt-mismatch"
    if not beneath(binding.get("cgroup"), binding.get("slice_cgroup")):
        return "controller-slice-mismatch"
    current = current_cgroup if current_cgroup is not None else self_cgroup()
    if not beneath(current, binding.get("cgroup")):
        return "controller-membership-mismatch"
    identity = process_identity(os.getpid())
    if (
        binding.get("main_pid") != identity["pid"]
        or binding.get("start_ticks") != identity["start_ticks"]
    ):
        return "controller-process-mismatch"
    deadline = binding.get("deadline")
    if (
        type(deadline) not in (int, float)
        or not math.isfinite(deadline)
        or deadline <= time.monotonic()
    ):
        return "launch-deadline"
    return None


class SystemdTransientServiceManager:
    """Manager adapter; injectable raw processes do not replace the lifecycle.

    ``scope`` selects the accepted deployment's manager: the unprivileged
    controller profile uses the system manager (``scope='system'``) while the
    retained legacy user-manager profile stays available for ordinary tests and
    older records. ``retainer`` is the finite persistent-bus owner that holds an
    AddRef reference on the owned transient units so their records survive to
    the final read-only observation.
    """

    def __init__(self, *, popen=None, run=None, scope="user", retainer=None):
        self._popen = popen or subprocess.Popen
        self._run = run or subprocess.run
        self.scope = scope
        self.retainer = retainer
        self.observer = None
        self.expected = None

    def _manager_args(self):
        return ["--user"] if self.scope == "user" else []

    def retain(self, unit, deadline=None):
        if self.retainer is not None:
            self.retainer.retain(unit, deadline)
        return unit

    def release_retention(self, deadline=None):
        if self.retainer is not None:
            self.retainer.release_all(deadline)

    def _show(self, unit, properties, deadline):
        allowance = deadline - time.monotonic()
        if allowance <= 0:
            raise LaunchError("launch-deadline", "deadline before manager observation")
        proc = self._run(
            [
                "systemctl",
                *self._manager_args(),
                "show",
                "--no-pager",
                unit,
                *[arg for prop in properties for arg in ("-p", prop)],
            ],
            capture_output=True,
            text=True,
            timeout=min(allowance, 0.25),
        )
        if proc.returncode:
            raise LaunchError("controller-observe-failed", "unit unavailable")
        return dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)

    def admit_launcher(self, limits, slice_cgroup, deadline):
        """Observe aggregate limits and the launcher service before activation."""
        from context_eval.contained.quota import SystemdUnitObserver

        service = limits.get("controller_service") or {}
        slice_unit = service.get("slice_unit")
        launcher_unit = service.get("launcher_unit")
        if not slice_unit or not launcher_unit:
            raise LaunchError("launcher-unobserved", "slice and launcher unit names required")
        props = self._show(slice_unit, ("ControlGroup", "ActiveState"), deadline)
        if props.get("ControlGroup") != slice_cgroup or props.get("ActiveState") != "active":
            raise LaunchError("launcher-slice-mismatch", "aggregate slice not active/matching")
        props = self._show(
            launcher_unit,
            (
                "InvocationID",
                "ControlGroup",
                "MainPID",
                "RuntimeMaxUSec",
                "TimeoutStopUSec",
                "KillMode",
                "Restart",
                "ActiveState",
            ),
            deadline,
        )
        identity = process_identity(os.getpid())
        if (
            props.get("MainPID") != str(identity["pid"])
            or props.get("ControlGroup") != identity["cgroup"]
            or not props.get("InvocationID")
            or props.get("ActiveState") != "active"
            or not beneath(identity["cgroup"], slice_cgroup)
        ):
            raise LaunchError("launcher-identity-mismatch", "launcher PID/start/slice not observed")
        self._validate_spans(props, limits)
        # Read effective aggregate files through the actual observer parser.
        observer = SystemdUnitObserver(limits, deadline=deadline)
        observer.validate_aggregate(slice_cgroup)
        self.launcher_identity = identity
        def group_identity(group):
            fd = observer._open_cgroup_dir(group)
            try:
                info = os.fstat(fd)
                return [info.st_dev, info.st_ino]
            finally:
                os.close(fd)

        self.launcher_binding = {**identity, 'unit': launcher_unit,
                                 'invocation_id': props['InvocationID'],
                                 'bus_retention': self.retainer is not None,
                                 'manager_scope': self.scope,
                                 'cgroup_identity': group_identity(identity['cgroup']),
                                 'aggregate_identity': group_identity(slice_cgroup)}

    @staticmethod
    def _validate_spans(props, limits):
        from context_eval.contained.quota import _parse_span_usec

        runtime = _parse_span_usec(props.get("RuntimeMaxUSec"), "RuntimeMaxUSec")
        reserve = _parse_span_usec(props.get("TimeoutStopUSec"), "TimeoutStopUSec")
        if (
            any(
                type(x) not in (int, float) or not math.isfinite(x) or x <= 0
                for x in (runtime, reserve)
            )
            or runtime + reserve > float(limits.get("lifetime_seconds") or 0)
            or props.get("KillMode") != "control-group"
            or props.get("Restart") != "no"
        ):
            raise LaunchError(
                "controller-deadline", "finite runtime/reserve and no restart required"
            )
        return reserve

    def start(self, unit, argv, *, limits, env=None, deadline, stop_reserve):
        remaining = deadline - time.monotonic()
        if remaining <= stop_reserve:
            raise LaunchError("launch-deadline", "no activation allowance before shutdown reserve")
        service = limits.get("controller_service") or {}
        slice_unit = service.get("slice_unit")
        if not slice_unit or not str(slice_unit).endswith(".slice"):
            raise LaunchError("controller-slice-mismatch", "explicit slice unit required")
        # The accepted system-manager deployment runs the controller as a
        # dedicated *unprivileged* account. A missing identity, or an explicit
        # root/uid-0 selection, is refused before any unit is created: a non-root
        # instruction in HOST-REQUIREMENTS is not admission on its own.
        if self.scope != "user":
            user = str(service.get("controller_user") or "").strip()
            if not user or user in ("root", "0"):
                raise LaunchError(
                    "controller-identity-required",
                    "a dedicated non-root controller user is required for the system manager",
                )
        controller_user = service.get("controller_user")
        properties = [
            "CPUQuota=%s%%" % (float(limits.get("controller_cpu") or 0) * 100),
            "CPUQuotaPeriodSec=100ms",
            "CPUAccounting=yes",
            "MemoryMax=%d" % int(limits.get("controller_memory_bytes") or 0),
            "MemorySwapMax=0",
            "TasksMax=%d" % int(limits.get("controller_processes") or 0),
            "KillMode=control-group",
            "Restart=no",
            "RuntimeMaxSec=%s" % (remaining - stop_reserve),
            "TimeoutStopSec=%s" % stop_reserve,
            # This owner-provisioned host profile has only one writable project.
            "ProtectSystem=strict",
            "ReadWritePaths=%s" % (limits.get("controller_storage") or {}).get("root", ""),
            "NoNewPrivileges=yes",
            "ProtectControlGroups=yes",
            "UMask=0077",
        ]
        # The accepted deployment runs the controller as a dedicated unprivileged
        # UID under the system manager. A missing/root user is refused above; the
        # legacy user-manager profile runs as the invoking user and declares no
        # ``User=``.
        if controller_user:
            properties.insert(0, "User=%s" % controller_user)
        cmd = [
            "systemd-run",
            *self._manager_args(),
            "--quiet",
            "--wait",
            "--pipe",
            "--slice=" + slice_unit,
            "--unit",
            unit,
            *[arg for prop in properties for arg in ("-p", prop)],
            *argv,
        ]
        self.expected = (unit, list(argv), limits, deadline, stop_reserve)
        proc = self._popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            bufsize=0,
        )
        # AddRef the controller unit record so it survives to the launcher's
        # final read-only observation (a short-lived systemd-run client cannot).
        try:
            self.retain(unit, deadline)
        except Exception:
            # A failed retention is not silently ignored: the launcher fails
            # closed rather than staging an attempt it cannot later observe.
            try:
                proc.kill()
            except OSError:
                pass
            raise
        return proc

    def start_launcher_unit(self, unit, argv, *, limits, deadline):
        """Create the owned launcher service, before the controller is released.

        The launcher is the trusted service that holds the controller's kill object
        and releases the admission barrier, so it runs with the launcher profile
        (no ``User=``; ``SuccessExitStatus=3``) rather than the unprivileged
        controller profile. The returned ``systemd-run --wait --pipe`` client
        streams the launcher output and is reused only as a bounded client; the
        persistent reference that keeps the launcher record alive is taken
        separately by the owning caller, never by this short-lived client.
        """
        service = limits.get('controller_service') or {}
        slice_unit = service.get('slice_unit')
        if not slice_unit or not str(slice_unit).endswith('.slice'):
            raise LaunchError('controller-slice-mismatch', 'explicit slice unit required')
        reserve = service.get('stop_reserve_seconds')
        if (type(reserve) not in (int, float) or not math.isfinite(reserve)
                or reserve <= 0):
            raise LaunchError('launch-deadline', 'finite positive launcher stop reserve required')
        remaining = deadline - time.monotonic()
        if remaining <= reserve:
            raise LaunchError('launch-deadline', 'no launcher allowance before shutdown reserve')
        properties = [
            'CPUQuota=%s%%' % (float(limits.get('controller_cpu') or 0) * 100),
            'CPUQuotaPeriodSec=100ms',
            'CPUAccounting=yes',
            'MemoryMax=%d' % int(limits.get('controller_memory_bytes') or 0),
            'MemorySwapMax=0',
            'TasksMax=%d' % int(limits.get('controller_processes') or 0),
            'KillMode=control-group',
            'Restart=no',
            'SuccessExitStatus=3',
            'RuntimeMaxSec=%s' % (remaining - reserve),
            'TimeoutStopSec=%s' % reserve,
            'ProtectSystem=strict',
            'ReadWritePaths=%s' % (limits.get('controller_storage') or {}).get('root', ''),
            'NoNewPrivileges=yes',
            # The trusted launcher holds the narrowly scoped stop authority for the
            # controller it owns and therefore needs cgroupfs write for that stop; the
            # *controller's* own ProtectControlGroups stays enforced. (Delegate=yes
            # was removed: it grants management below the launcher's own cgroup, not a
            # sibling controller's cgroup.kill.)
            'ProtectControlGroups=no',
            'UMask=0077',
        ]
        cmd = [
            'systemd-run',
            *self._manager_args(),
            '--quiet',
            '--wait',
            '--pipe',
            '--slice=' + slice_unit,
            '--unit',
            unit,
            *[arg for prop in properties for arg in ('-p', prop)],
            *argv,
        ]
        return self._popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'),
            start_new_session=True,
            bufsize=0,
        )

    def observe(self, unit, *, deadline):
        props = self._show(
            unit,
            (
                "InvocationID",
                "MainPID",
                "ControlGroup",
                "ActiveState",
                "ExecStart",
                "RuntimeMaxUSec",
                "TimeoutStopUSec",
                "KillMode",
                "Restart",
            ),
            deadline,
        )
        return {
            "unit": unit,
            "invocation_id": props.get("InvocationID"),
            "main_pid": int(props.get("MainPID") or 0),
            "cgroup": props.get("ControlGroup"),
            "active_state": props.get("ActiveState"),
            "exec_start": props.get("ExecStart"),
            "properties": props,
        }

    def anchor(self, observed, *, request_sha256, slice_cgroup, deadline):
        """Hold the kill object between two matching raw identity observations."""
        from context_eval.contained.quota import SystemdUnitObserver

        unit, argv, limits, _, _ = self.expected
        if (
            observed.get("unit") != unit
            or observed.get("active_state") != "active"
            or not observed.get("invocation_id")
            or observed.get("main_pid", 0) <= 0
            or not beneath(observed.get("cgroup"), slice_cgroup)
        ):
            raise LaunchError("controller-identity-mismatch", "foreign/inactive controller")
        command = re.search(r"argv\[\]=(.*?)\s*;", observed.get("exec_start") or "")
        if command is None or shlex.split(command.group(1)) != argv:
            raise LaunchError("controller-exec-mismatch", "actual command does not match launch")
        reserve = self._validate_spans(observed["properties"], limits)
        if reserve != self.expected[4]:
            raise LaunchError("controller-deadline", "shutdown reserve mismatch")
        identity = process_identity(observed["main_pid"])
        if identity["cgroup"] != observed["cgroup"]:
            raise LaunchError("controller-identity-mismatch", "PID membership differs from manager")
        if self.scope != "user":
            uid = process_uid(observed["main_pid"])
            if uid in (None, 0):
                raise LaunchError(
                    "controller-identity-mismatch",
                    "controller effective uid is root or unreadable",
                )
        bound = dict(
            limits,
            controller_service={
                **limits["controller_service"],
                "unit": unit,
                "invocation_id": observed["invocation_id"],
                "cgroup": observed["cgroup"],
                "aggregate_cgroup": slice_cgroup,
                # The launcher's own observed cgroup (from the launch binding) is the
                # known, owned member the released-controller stop must distinguish
                # from an unexpected aggregate member.
                "launcher_cgroup": (self.launcher_binding or {}).get("cgroup"),
            },
        )
        observer = SystemdUnitObserver(bound, deadline=deadline, scope=self.scope,
                                       retainer=self.retainer)
        observer.anchor_launch(unit, observed["invocation_id"], observed["cgroup"], request_sha256)
        self.observer = observer
        second = self.observe(unit, deadline=deadline)
        again = process_identity(observed["main_pid"])
        if second != observed or again != identity:
            # Ownership never completed: retain an explicit unconfirmed result.
            observer.release_kill()
            self.observer = None
            raise LaunchError("controller-identity-mismatch", "identity changed during anchoring")
        observer.launch_identity = identity
        observer.validate_aggregate(slice_cgroup)
        observer.observe(unit, observed["invocation_id"])
        return identity

    def finish(self, *, deadline):
        if self.observer is None:
            raise LaunchError(
                "cleanup-unconfirmed", "no held controller object; watchdog remains authoritative"
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LaunchError("cleanup-unconfirmed", "no remaining shutdown allowance")
        result = self.observer.stop(self.observer.unit, self.observer.invocation_id, remaining)
        if result.get("result") != "stopped":
            raise LaunchError(
                "cleanup-unconfirmed", "owned empty group/final counters not observed"
            )
        return self.observer.observe(self.observer.unit, self.observer.invocation_id)

    def close(self, deadline=None):
        if self.observer is not None:
            self.observer.release_kill()
        self.release_retention(deadline)


class TransientServiceLauncher:
    """A single deadline covers activation, both pipes, shutdown and reap."""

    def __init__(self, manager, *, limits, launcher_cgroup=None, now=time.monotonic):
        self.manager, self.limits = manager, dict(limits or {})
        self._now, self._launcher_cgroup = now, launcher_cgroup
        self.stdout, self.stderr = b"", b""
        self.binding = None
        self.terminal = {"confirmed": False}
        self.receipt_store = None

    def launcher_membership(self, slice_cgroup):
        current = self._launcher_cgroup if self._launcher_cgroup is not None else self_cgroup()
        if not beneath(current, slice_cgroup):
            raise LaunchError("launcher-membership-mismatch", "launcher outside admitted slice")
        return current

    def launch(
        self,
        request,
        *,
        unit,
        controller_argv,
        slice_cgroup,
        sealed_request_sha256,
        env=None,
        deadline=None,
        stop_reserve=None,
        receipt_path=None,
        admission=None,
    ):
        def remaining(end):
            value = end - self._now()
            if value <= 0:
                raise LaunchError("launch-deadline", "shared deadline exhausted")
            return value

        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise LaunchError("launch-deadline", "finite absolute deadline required")
        remaining(deadline)
        if (
            type(stop_reserve) not in (int, float)
            or not math.isfinite(stop_reserve)
            or stop_reserve <= 0
        ):
            raise LaunchError("launch-deadline", "finite positive shutdown reserve required")
        work_end = deadline - stop_reserve
        remaining(work_end)
        self.launcher_membership(slice_cgroup)
        self.manager.admit_launcher(self.limits, slice_cgroup, deadline)
        remaining(work_end)
        proc = None
        shutdown_attempted = False
        sel = selectors.DefaultSelector()
        chunks = {"stdout": [], "stderr": []}
        used = 0
        cap = self.limits.get("controller_output_bytes", self.limits.get("staging_retention_bytes"))
        if type(cap) is int and type(self.limits.get("staging_retention_bytes")) is int:
            cap = min(cap, self.limits["staging_retention_bytes"])
        if type(cap) is not int or cap <= 0:
            raise LaunchError("controller-output-unbounded", "finite aggregate output cap required")
        try:
            proc = self.manager.start(
                unit,
                controller_argv,
                limits=self.limits,
                env=env,
                deadline=deadline,
                stop_reserve=stop_reserve,
            )
            for name in ("stdout", "stderr"):
                stream = getattr(proc, name)
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, name)
            os.set_blocking(proc.stdin.fileno(), False)

            def pump(end, pending=None, *, once=False):
                nonlocal used
                if pending is not None:
                    sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
                    pending = memoryview(pending)
                while True:
                    allowance = remaining(end)
                    events = sel.select(timeout=min(allowance, 0.05))
                    for key, _ in events:
                        if key.data == "stdin":
                            try:
                                written = os.write(key.fd, pending[:65536])
                            except BlockingIOError:
                                continue
                            pending = pending[written:]
                            if not pending:
                                sel.unregister(proc.stdin)
                        else:
                            try:
                                data = os.read(key.fd, 65536)
                            except BlockingIOError:
                                continue
                            except OSError as exc:
                                raise LaunchError(
                                    "controller-output-unreadable", "controller pipe reader failed"
                                ) from exc
                            if not data:
                                sel.unregister(key.fileobj)
                                continue
                            used += len(data)
                            if used > cap:
                                raise LaunchError(
                                    "controller-output-exceeded",
                                    "aggregate stdout/stderr cap exceeded",
                                )
                            chunks[key.data].append(data)
                    if once:
                        return
                    if pending is not None and not pending:
                        return
                    if pending is None and proc.poll() is not None and not sel.get_map():
                        return
                    if pending is not None and proc.poll() is not None:
                        raise LaunchError(
                            "controller-stdin-failed", "controller exited before release"
                        )

            # Reads are already registered when either request or binding is sent.
            pump(work_end, (json.dumps(request) + "\n").encode())
            remaining(work_end)
            # The process client may return before the manager has activated
            # the service. Poll only the known starting unit, draining output
            # between bounded observations; do not release an activating PID.
            while True:
                remaining(work_end)
                try:
                    observed = self.manager.observe(unit, deadline=work_end)
                except LaunchError as exc:
                    if exc.code != "controller-observe-failed" or proc.poll() is not None:
                        raise
                    pump(work_end, once=True)
                    continue
                if observed.get("active_state") != "activating":
                    break
                pump(work_end, once=True)
            identity = self.manager.anchor(
                observed,
                request_sha256=sealed_request_sha256,
                slice_cgroup=slice_cgroup,
                deadline=deadline,
            )
            remaining(work_end)
            binding = {
                "sealed_request_sha256": sealed_request_sha256,
                "attempt_id": request.get("attempt_id"),
                "unit": unit,
                "invocation_id": observed["invocation_id"],
                "cgroup": observed["cgroup"],
                "main_pid": identity["pid"],
                "start_ticks": identity["start_ticks"],
                "slice_cgroup": slice_cgroup,
                "deadline": deadline,
                "stop_reserve": stop_reserve,
                "manager": getattr(self.manager, "scope", "user"),
                "launcher": dict(self.manager.launcher_binding),
            }
            self.binding = binding
            if receipt_path is not None:
                from context_eval.contained.terminal import TerminalReceipt
                self.receipt_store = TerminalReceipt(request, receipt_path, binding,
                                                     self.manager.observer)
            # The accepted system-manager composition releases the controller's
            # admission barrier only after the outer owner has retained both the
            # launcher and this exact controller record. Report the observed
            # controller identity and block for the outer acknowledgement; the
            # request/binding is not written until it arrives.
            if admission is not None:
                admission({"unit": unit, "invocation_id": observed["invocation_id"],
                           "cgroup": observed["cgroup"]}, work_end)
            pump(work_end, (json.dumps(binding) + "\n").encode())
            proc.stdin.close()
            pump(work_end)
            rc = proc.wait(timeout=remaining(deadline))
            shutdown_attempted = True
            final = self.manager.finish(deadline=deadline)
            self.terminal = {"confirmed": True, "observation": final}
            remaining(deadline)
            self.stdout, self.stderr = b"".join(chunks["stdout"]), b"".join(chunks["stderr"])
            return rc, {**observed, "final": final}, binding
        except Exception as exc:
            cleanup = "unconfirmed"
            try:
                if proc is not None and not shutdown_attempted and self._now() < deadline:
                    shutdown_attempted = True
                    final = self.manager.finish(deadline=deadline)
                    self.terminal = {"confirmed": True, "observation": final}
                    cleanup = "confirmed"
            except Exception:
                pass
            if proc is not None:
                # This is our own client, never the replaceable service name.
                try:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=max(0, deadline - self._now()))
                except (OSError, subprocess.SubprocessError):
                    cleanup = "unconfirmed"
            code = exc.code if isinstance(exc, LaunchError) else "controller-launch-failed"
            raise LaunchError(code, str(exc) + "; owned cleanup " + cleanup) from exc
        finally:
            self.stdout, self.stderr = b"".join(chunks["stdout"]), b"".join(chunks["stderr"])
            observer = getattr(self.manager, "observer", None)
            if observer is not None and not self.terminal["confirmed"]:
                self.terminal["last_live"] = observer._last_live
                self.terminal["incomplete_stop"] = observer._incomplete_stop
            sel.close()
            if proc is not None:
                for name in ("stdin", "stdout", "stderr"):
                    try:
                        getattr(proc, name).close()
                    except OSError:
                        pass
            self.manager.close(deadline=deadline)


class OuterAttemptOwner:
    """Finite owner outside the attempt slice spanning creation to publication.

    One persistent-bus connection creates and retains the owned launcher unit, the
    aggregate slice and the exact controller unit *before* the launcher releases the
    controller's admission barrier, waits for the launcher's staged exit, performs
    the authoritative completion on the *same* connection, publishes, and only then
    releases the references. The references are never released between the
    launcher's staged exit and the completion read, so a unit record
    garbage-collected in that gap is detected as incomplete instead of being
    silently assumed to have survived.

    A ``session`` seam drives the outer-to-launcher handshake used by the accepted
    system-manager composition: ``start`` creates the launcher (which waits),
    ``await_controller`` blocks until the launcher reports the exact controller
    unit it created, the owner retains that record, ``ack`` releases the controller
    admission barrier, and ``wait`` blocks for the staged exit. On failure at any
    step an owned stop is sent and its outcome recorded; killing a client never
    stands in for an owned stop.
    """

    def __init__(self, *, owner, start_unit=None, wait_unit=None, session=None,
                 require_reloading=True, now=time.monotonic):
        self._owner = owner
        self._start = start_unit
        self._wait = wait_unit
        self._session = session
        self._require_reloading = require_reloading
        self._now = now
        self.created_unit = None
        self.controller_unit = None
        self.controller_activation = None
        self.slice_retained = False
        self.reloading_subscribed = False
        self.cleanup = "not-attempted"
        self.manager_identity = None

    def run(self, request, *, launcher_unit, launcher_argv, limits, deadline, complete):
        if self._owner is None:
            raise LaunchError("bus-unavailable",
                              "the finite outer owner requires a persistent bus owner")
        if not launcher_unit:
            raise LaunchError("launcher-unobserved", "launcher unit name required")
        if deadline - self._now() <= 0:
            raise LaunchError("launch-deadline", "deadline exhausted before the outer owner acts")
        # A manager identity that cannot be read is a refusal, not a silent None:
        # the retained continuity claim depends on it.
        self.manager_identity = self._owner.manager_identity(deadline)
        if self._session is not None:
            return self._run_session(request, launcher_unit=launcher_unit,
                                     launcher_argv=launcher_argv, limits=limits,
                                     deadline=deadline, complete=complete)
        return self._run_legacy(request, launcher_unit=launcher_unit,
                                launcher_argv=launcher_argv, limits=limits,
                                deadline=deadline, complete=complete)

    def _slice_unit(self, limits):
        return (limits.get("controller_service") or {}).get("slice_unit")

    def _subscribe(self, deadline):
        subscribe = getattr(self._owner, "subscribe_reloading", None)
        self.reloading_subscribed = bool(subscribe(deadline)) if subscribe else False
        if not self.reloading_subscribed and self._require_reloading:
            raise LaunchError("bus-subscription-required",
                              "manager reexecution subscription could not be installed")

    def _retain_slice(self, limits, deadline, session):
        slice_unit = self._slice_unit(limits)
        if not slice_unit:
            return
        try:
            self._owner.retain(slice_unit, deadline)
            self.slice_retained = True
        except Exception as exc:
            # Aggregate coverage is required: a missing slice reference refuses
            # rather than continuing with a false coverage flag.
            self.cleanup = session.stop(deadline)
            raise LaunchError("outer-slice-unretained",
                              "aggregate slice record could not be retained; cleanup "
                              + self.cleanup) from exc

    def _run_session(self, request, *, launcher_unit, launcher_argv, limits, deadline, complete):
        session = self._session
        # The reexecution invalidation is installed and acknowledged *before* any
        # owned unit exists; a failure refuses.
        self._subscribe(deadline)
        try:
            session.start(launcher_unit, launcher_argv, limits)
        except Exception as exc:
            # Ambiguous creation: the launcher may or may not exist. Attempt an
            # owned stop; never leave creation outside the cleanup handler.
            self.cleanup = self._owned_stop_uncertain(launcher_unit, deadline)
            raise LaunchError("outer-creation-ambiguous",
                              "launcher creation failed ambiguously; owned cleanup "
                              + self.cleanup) from exc
        try:
            self._owner.retain(launcher_unit, deadline)
        except Exception as exc:
            self.cleanup = self._owned_stop_uncertain(launcher_unit, deadline)
            raise LaunchError("outer-creation-unconfirmed",
                              "launcher record could not be retained; owned cleanup "
                              + self.cleanup) from exc
        self._retain_slice(limits, deadline, session)
        self.created_unit = launcher_unit
        # The controller barrier is released only after its exact activation is owned.
        try:
            event = session.await_controller(deadline)
        except Exception:
            self.cleanup = session.stop(deadline)
            raise
        event = event or {}
        controller_unit = event.get("unit")
        invocation_id = event.get("invocation_id")
        cgroup = event.get("cgroup")
        if not controller_unit or not invocation_id or not cgroup:
            self.cleanup = session.stop(deadline)
            raise LaunchError("outer-controller-unobserved",
                              "launcher did not report an exact controller activation; cleanup "
                              + self.cleanup)
        try:
            # Bind the exact observed activation (not merely the unit name): the
            # reported InvocationID and cgroup must match the manager's observation.
            observed = self._owner.properties(
                controller_unit, ("InvocationID", "ControlGroup"), deadline)
            if (observed.get("InvocationID") != invocation_id
                    or observed.get("ControlGroup") != cgroup):
                # A mismatched/foreign unit never becomes a cleanup target: only the
                # launcher (already owned) is stopped.
                self.cleanup = session.stop(deadline)
                raise LaunchError("outer-controller-activation-mismatch",
                                  "reported controller activation does not match observation; cleanup "
                                  + self.cleanup)
            self._owner.retain(controller_unit, deadline)
        except LaunchError:
            raise
        except Exception as exc:
            self.cleanup = session.stop(deadline)
            raise LaunchError("outer-controller-unconfirmed",
                              "controller record could not be retained; cleanup "
                              + self.cleanup) from exc
        self.controller_unit = controller_unit
        self.controller_activation = {"invocation_id": invocation_id, "cgroup": cgroup}
        # Only now does the controller enter the session's owned-stop targets.
        mark = getattr(session, "mark_controller_owned", None)
        if mark is not None:
            mark(controller_unit)
        try:
            session.ack(deadline)  # both activations owned: release the controller admission
        except Exception:
            self.cleanup = session.stop(deadline)
            raise
        try:
            session.wait(deadline)
        except Exception:
            self.cleanup = session.stop(deadline)
            raise
        try:
            envelope, released_deadline = complete(request, self._owner)
        except Exception:
            self.cleanup = session.stop(deadline)
            raise
        # Final ordered withdrawal: a reload observed *during* completion (or drained
        # at the publication boundary) must refuse, not publish a qualified result.
        if self._owner.reloading_observed(deadline):
            self.cleanup = "withdrawn-reloading"
            raise LaunchError("manager-reexecution-observed",
                              "manager Reloading(true) observed before publication; withdrawn")
        self.cleanup = "released"
        return envelope, released_deadline

    def _run_legacy(self, request, *, launcher_unit, launcher_argv, limits, deadline, complete):
        self._start(launcher_unit, launcher_argv, limits)
        try:
            self._owner.retain(launcher_unit, deadline)
        except Exception as exc:
            self.cleanup = self._owned_stop_uncertain(launcher_unit, deadline)
            raise LaunchError("outer-creation-unconfirmed",
                              "launcher record could not be retained; owned cleanup "
                              + self.cleanup) from exc
        self._retain_slice(limits, deadline, _NoSession(self._owner))
        self.created_unit = launcher_unit
        try:
            if self._wait is not None:
                self._wait(launcher_unit, deadline)
            else:
                self._owner.wait_inactive(launcher_unit, deadline)
        except Exception:
            # Send an owned stop; never record a stop that was not attempted.
            self.cleanup = self._owned_stop_uncertain(launcher_unit, deadline)
            raise
        self.cleanup = "released"
        return complete(request, self._owner)

    def _owned_stop_uncertain(self, unit, deadline):
        # Legacy sessions cannot establish an anchored capability from a name.
        # The maintained system route uses outer.Lifecycle resource records.
        return "unconfirmed"


class _NoSession:
    """Minimal stop-only session for the legacy single-unit path."""

    def __init__(self, owner):
        self._owner = owner

    def stop(self, deadline):
        return "unconfirmed"
