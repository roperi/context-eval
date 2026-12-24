"""Unprivileged service roles; fixed authenticated outer protocol only.

The diagnostic controller is deliberately deterministic and provider-free. It uses
exactly the native route's resource admission, receipt staging and outer completion.
It is never reported as a coding attempt, conversation, or native acceptance.
"""

from __future__ import annotations

import builtins
import json
import os
import re
import socket
import stat
import sys
import time
from pathlib import Path

from context_eval.contained.control import Channel, RemoteQuota, RemoteResources, WireBudget
from context_eval.contained.dispatch import _request_sha
from context_eval.contained.launch import LaunchError, controller_barrier
from context_eval.contained.supervisor import Supervisor
from context_eval.contained.terminal import TerminalReceipt


def _supervisor(request, binding, channel):
    service = {
        **request["limits"]["controller_service"],
        "unit": binding["unit"],
        "invocation_id": binding["invocation_id"],
        "cgroup": binding["cgroup"],
        "aggregate_cgroup": binding["slice_cgroup"],
        "launcher_cgroup": binding["launcher"]["cgroup"],
    }
    limits = dict(
        request["limits"],
        controller_service=service,
        request_sha256=binding["sealed_request_sha256"],
    )
    quota = RemoteQuota(limits, channel)
    manager = RemoteResources(channel, limits)
    controller = Supervisor.from_observers(
        limits, quota=quota, manager=manager, deadline=binding["deadline"] - binding["stop_reserve"]
    )
    controller.await_external_finalization = True
    controller.external_binding = binding
    return controller, quota, manager


def diagnostic_controller(
    request, receipt, binding, controller, output, *, control="normal", foreign_probe=None
):
    """Fixed no-network payload; no task text or executable selection is consumed."""
    controller.require_enforceable()
    controller.admit_destinations(request, receipt)
    # An ordinary private received file and its provisional receipt demonstrate
    # admitted storage. They do not assert task grading or native transcript data.
    message = b"context-eval controller diagnostic v1\n"
    output(message)
    record = {
        "qualified": False,
        "diagnostic": True,
        "workload_result": {"status": "completed", "qualified": True},
        "controller_terminal": {"confirmed": False, "binding": binding},
        "native_result": "unavailable: no-provider diagnostic",
        "diagnostic_sha256": __import__("hashlib").sha256(message).hexdigest(),
    }
    payload = (
        json.dumps(
            {
                "status": "incomplete",
                "operation": "execute",
                "attempt_id": request["attempt_id"],
                "request_sha256": _request_sha(request),
                "record": record,
            }
        )
        + "\n"
    ).encode()
    controller.write_receipt(receipt, payload)
    if foreign_probe:
        try:
            fd = os.open(foreign_probe, os.O_WRONLY | os.O_NOFOLLOW)
        except PermissionError:
            output(b"diagnostic foreign write denied\n")
        except OSError as exc:
            import errno

            if exc.errno != errno.EROFS:
                raise
            output(b"diagnostic foreign write denied (read-only mount)\n")
        else:
            os.close(fd)
            raise ValueError("foreign write surface unexpectedly open")
    if control == "hang":
        import subprocess
        import sys

        child = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "context_eval.contained.service_stage",
                "--diagnostic-hang-child",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        output(("diagnostic hanging child pid=%d\n" % child.pid).encode())
        # Both this wait and the descendant remain in the controller cgroup;
        # outer work_end preserves the existing stop reserve. No fresh timeout.
        child.wait(timeout=max(0.001, binding["deadline"] - time.monotonic()))
        raise ValueError("hanging child unexpectedly returned")
    if control != "normal":
        raise ValueError("unknown diagnostic control")
    return 0


def run_role(role, channel, nonce, *, barrier=controller_barrier):
    released = channel.exchange({"verb": "hello", "nonce": nonce})
    if released.get("verb") != "release":
        raise ValueError("missing release")
    request, binding = released["request"], released["binding"]
    if binding["deadline"] != channel.deadline:
        raise ValueError("deadline changed during release")
    controller, quota, manager = _supervisor(request, binding, channel)
    try:
        if role == "controller":
            reason = barrier(request, binding)
            if reason is not None:
                raise LaunchError("controller-barrier", reason)

            def output(data):
                for start in range(0, len(data), 4096):
                    reply = channel.exchange(
                        {
                            "verb": "output",
                            "stream": "stdout",
                            "hex": data[start : start + 4096].hex(),
                        }
                    )
                    if reply != {"verb": "output"}:
                        raise ValueError("output not acknowledged")

            if released["diagnostic"]:
                rc = diagnostic_controller(
                    request,
                    released["receipt"],
                    binding,
                    controller,
                    output,
                    control=released["diagnostic_control"],
                    foreign_probe=released.get("foreign_probe"),
                )
            else:
                from context_eval.contained.dispatch import execute_request

                # Native execution retains its existing output/receipt semantics;
                # explicit result bytes live in admitted storage, not journald.
                rc = execute_request(request, released["receipt"], controller=controller)
            if channel.exchange({"verb": "result", "rc": rc}) != {"verb": "result"}:
                raise ValueError("result not acknowledged")
            return rc
        if role != "launcher" or released["controller_rc"] != 0:
            raise ValueError("controller did not complete")
        stopped = channel.exchange({"verb": "stop-controller"})
        if (
            stopped.get("verb") != "stop-controller"
            or stopped.get("terminal", {}).get("confirmed") is not True
        ):
            raise ValueError("outer stop not confirmed")
        # Outer copied the fixed provisional leaf after excluding its writer.
        store = TerminalReceipt(
            request, released["receipt"], binding, manager, quota=quota, staged=True
        )
        try:
            stdout, stderr = (
                bytes.fromhex(released["stdout_hex"]),
                bytes.fromhex(released["stderr_hex"]),
            )
            store.save(stopped["terminal"], stdout, stderr, output_complete=True, rc=0)
        finally:
            store.close()
        if channel.exchange({"verb": "staged"}) != {"verb": "staged"}:
            raise ValueError("stage not acknowledged")
        return 3
    finally:
        if controller._quota_root_fd is not None:
            os.close(controller._quota_root_fd)
            controller._quota_root_fd = None


_SAFE_FAILURE_CODE = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")


def _exception_token(exc):
    """Builtin exception class name normalized to the bounded safe-code grammar.

    Non-builtin exceptions and class names outside the grammar collapse to
    ``other``. The exception message/value/args are never part of the token.
    """
    name = type(exc).__name__
    candidate = name.lower()
    if getattr(builtins, name, None) is type(exc) and _SAFE_FAILURE_CODE.fullmatch(candidate):
        return candidate
    return "other"


def failure_payload(role, exc):
    """Fixed failure record; no exception message/value or request data."""
    code = getattr(exc, "code", None)
    if not isinstance(code, str) or not _SAFE_FAILURE_CODE.fullmatch(code):
        code = "service-failure"
    phase = getattr(exc, "phase", None)
    if not isinstance(phase, str) or not _SAFE_FAILURE_CODE.fullmatch(phase):
        phase = "service"
    errno = getattr(exc, "errno", None)
    if type(errno) is not int:
        errno = None
    locations = []
    tb = exc.__traceback__
    while tb is not None and len(locations) < 8:
        frame = tb.tb_frame
        locations.append([
            Path(frame.f_code.co_filename).name[:64],
            int(frame.f_lineno),
            frame.f_code.co_name[:64],
        ])
        tb = tb.tb_next
    return {
        "verb": "failure",
        "schema": "ce29-service-failure/v1",
        "role": role,
        "code": code,
        "phase": phase,
        "exception": _exception_token(exc),
        "errno": errno,
        "locations": locations,
    }


FAILURE_NOTE_NAME = "service-failure.json"
FAILURE_NOTE_MAX_BYTES = 1024


def _failure_note_bytes(payload):
    """Serialized note, at most ``FAILURE_NOTE_MAX_BYTES``; locations shed to fit."""
    note = dict(payload)
    note["locations"] = list(note.get("locations") or [])
    while True:
        data = json.dumps(note, separators=(",", ":"), allow_nan=False).encode()
        if len(data) <= FAILURE_NOTE_MAX_BYTES or not note["locations"]:
            return data if len(data) <= FAILURE_NOTE_MAX_BYTES else None
        note["locations"].pop()


def write_failure_note(role, channel_path, payload):
    """Best-effort one-shot bounded failure note in this role's own write root.

    Used only where the framed failure report cannot be delivered. The role write
    root is the channel's sibling directory named for the role (the unit's only
    ReadWritePaths entry). The leaf is created ``O_CREAT|O_EXCL|O_NOFOLLOW`` mode
    0600 and written once; every failure is swallowed so the exit code never
    changes. Returns whether a note was written.
    """
    directory = leaf = None
    try:
        sock = Path(channel_path)
        if role not in ("controller", "launcher") or sock.name != role + ".sock":
            return False
        data = _failure_note_bytes(payload)
        if data is None:
            return False
        directory = os.open(
            str(sock.parent / role), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        leaf = os.open(
            FAILURE_NOTE_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
        view = memoryview(data)
        while view:
            view = view[os.write(leaf, view):]
        return True
    except Exception:
        return False
    finally:
        for fd in (leaf, directory):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _report_failure(role, channel, exc, channel_path=None):
    """Send one bounded failure frame; else a bounded stderr line and a note."""
    payload = failure_payload(role, exc)
    try:
        channel.send_once(payload)
    except Exception:
        sys.stderr.write(
            "service-stage-failure role=%s code=%s phase=%s exception=%s errno=%s\n"
            % (role, payload["code"], payload["phase"], payload["exception"],
               payload["errno"])
        )
        if channel_path is not None:
            write_failure_note(role, channel_path, payload)
    return 2


def service_entry(role, path, nonce, deadline):
    parent = Path(path).parent.lstat()
    if parent.st_uid != 0 or parent.st_mode & 0o022 or not stat.S_ISDIR(parent.st_mode):
        raise ValueError("outer-owned control directory required")
    if role not in ("controller", "launcher") or Path(path).name != role + ".sock":
        raise ValueError("fixed role channel required")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(max(0.000001, deadline - time.monotonic()))
    sock.connect(path)
    channel = Channel(sock, deadline, WireBudget(8388608))
    try:
        return run_role(role, channel, nonce)
    except Exception as exc:
        # Report every ordinary exception; BaseException-only classes
        # (KeyboardInterrupt/SystemExit) stay uncaught.
        return _report_failure(role, channel, exc, path)
    finally:
        channel.close()


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["--diagnostic-hang-child"]:
        raise SystemExit(2)
    time.sleep(300)  # fixed diagnostic descendant; service watchdog/outer own stop
