"""One attempt, one real operation per call.

The contained workflow (``ExecuteWorkflow``) runs a whole attempt in one method.
It is pinned to the image, so it is not edited here.  Instead the workflow runs
unchanged in a worker thread, and a small subclass stops it *before* each named
operation.  A notebook cell releases exactly one operation and shows the real
call and its result.

Nothing about the safety rules changes when the cells are run one at a time: it
is the same workflow, the same journal (every sandbox is recorded before it is
used), the same admission check before grading, the same grader with its network
blocked, and the same cleanup.  The worker never prints; the notebook thread
drains a queue and prints, because Jupyter routes thread output unpredictably.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.parse
from pathlib import Path

from context_eval.contained import dispatch
from context_eval.contained.errors import IncompleteError
from context_eval.contained.journal import Journal, JournalError
from context_eval.contained.workflow import ExecuteWorkflow

from . import reasons as reasons_module
from .errors import LiveError

# The operations of one attempt, in the workflow's real order.
STEPS = (
    ("create_agent_sandbox", "Create the agent's sandbox"),
    ("put_task_in", "Put the task in the agent's sandbox"),
    ("start_agent", "Start the agent and give it the brief"),
    ("take_change", "Take the agent's change and run the admission check"),
    ("read_agent_record", "Read what the agent did and the tokens it used"),
    ("create_grader_sandbox", "Create the grader's sandbox (no network)"),
    ("put_checks_in", "Put the change and the hidden test in the grader's sandbox"),
    ("run_hidden_test", "Run the hidden test"),
    ("save_evidence", "Save the evidence"),
    ("delete_sandboxes", "Delete both sandboxes and check they are gone"),
)
TITLES = dict(STEPS)
STEP_NAMES = tuple(name for name, _ in STEPS)
GRADER_STEPS = ("create_grader_sandbox", "put_checks_in", "run_hidden_test")

# Names the subclass depends on.  A test pins that each still exists.
WORKFLOW_HOOKS = (
    "_create_attempt", "_allocate", "_upload_task_files", "_provider", "_run_turns",
    "_observe_writer_exclusion", "_retain", "_cleanup", "_sealed_candidate_bytes",
    "_retain_and_cleanup",
)

HEARTBEAT_SECONDS = 15.0
# How long the delete step keeps asking Daytona whether a sandbox is gone. Daytona deletes
# asynchronously (the state reads "destroying" for a few seconds), so one look-up is not
# enough; a sandbox still not "not found" after this long is reported as still being deleted.
DELETE_WAIT_SECONDS = 60.0
_DELETE_FIRST_DELAY = 1.0
_DELETE_MAX_DELAY = 5.0
_ACTIVE_LOCK = threading.Lock()
_ACTIVE: list = []   # at most one open attempt at a time
_SANDBOX_ID = re.compile(r"^[A-Za-z0-9_-]+$")


class AttemptStopped(IncompleteError):  # noqa: N818
    """Raised inside the worker at the next stop point when the attempt is stopped."""

    def __init__(self):
        super().__init__("attempt-stopped", "you stopped this attempt")


# -- describing calls in plain words --------------------------------------------------- #


def _dest(path: str) -> str:
    query = urllib.parse.urlparse(path).query
    found = urllib.parse.parse_qs(query).get("path")
    return found[0] if found else path


def describe_call(method: str, path: str, payload, body) -> str | None:
    """One plain line for a provider call, or ``None`` for a quiet one.

    It names the method, the route and sizes; it never prints a request body, a
    key or a native frame.
    """
    route = path.split("?", 1)[0]
    if method == "POST" and route == "/sandbox":
        spec = payload if isinstance(payload, dict) else {}
        network = ("the provider's 'block all' switch is on (it stops name lookups; the real "
                   "proof comes from inside the test run)" if spec.get("network") == "deny-all"
                   else "open to the internet (this account cannot limit it to the model "
                        "provider)")
        return ("POST /sandbox            ask Daytona for a new %s sandbox (network: %s; "
                "Daytona deletes it by itself after %s minutes)"
                % ("grader" if spec.get("role") == "verifier" else "agent", network,
                   spec.get("ttl_minutes")))
    if method == "GET" and route.startswith("/toolbox/") and route.endswith("/files"):
        return "GET list folder          look at a folder in the agent's sandbox"
    if route.startswith("/sandbox/") and method in ("GET", "DELETE"):
        return "%-6s /sandbox/<id>       %s" % (
            method, "ask Daytona about it" if method == "GET" else "delete it")
    if "/files/upload-v2" in route:
        return "POST upload              %s (%d bytes)" % (
            _dest(path), len(body or b""))
    if route.endswith("/process/execute-session"):
        role = (payload or {}).get("role") if isinstance(payload, dict) else None
        what = {
            "native": "start the agent's harness inside its sandbox",
            "inspection": "check the retained agent record is intact",
            "verifier": "run the hidden test in the grader's sandbox",
        }.get(role, "run a helper")
        return "POST execute-session     %s" % what
    return "%-6s %s" % (method, route)


def describe_reply(method: str, path: str, reply) -> str | None:
    route = path.split("?", 1)[0]
    if not isinstance(reply, dict):
        return None
    if method == "POST" and route == "/sandbox":
        return "  Daytona created sandbox %s" % reply.get("id")
    if method == "GET" and route.startswith("/sandbox/"):
        if reply.get("absent") is True:
            return "  Daytona says it is gone (absent)"
        bits = []
        for key, label in (("state", "state"), ("target", "region"), ("cpu", "CPU"),
                           ("memory", "GiB memory")):
            if reply.get(key) is not None:
                bits.append("%s %s" % (label, reply.get(key)))
        return "  Daytona reports: " + ", ".join(bits) if bits else None
    if method == "DELETE":
        return "  deletion requested"
    return None


# -- the stepped workflow -------------------------------------------------------------- #


def stepped_class(session):
    """A subclass of the real workflow bound to one session."""

    class SteppedWorkflow(ExecuteWorkflow):
        _session = session

        def _create_attempt(self):
            super()._create_attempt()
            self._session._attach(self)

        def _allocate(self, role):
            self._session._gate(
                "create_agent_sandbox" if role == "workload" else "create_grader_sandbox")
            return super()._allocate(role)

        def _upload_task_files(self, resource_id, remote_root):
            self._session._gate("put_task_in")
            return super()._upload_task_files(resource_id, remote_root)

        def _provider(self, method, path, **kwargs):
            payload = kwargs.get("json")
            role = payload.get("role") if isinstance(payload, dict) else None
            if path.endswith("/process/execute-session"):
                if role == "native":
                    self._session._gate("start_agent")
                elif role == "verifier":
                    self._session._gate("run_hidden_test")
            elif (method == "POST" and self.verifier_id
                  and "/toolbox/%s/files/upload-v2" % self.verifier_id in path):
                self._session._gate("put_checks_in")
            self._session._call(method, path, payload, kwargs.get("body"))
            reply = super()._provider(method, path, **kwargs)
            self._session._reply(method, path, reply)
            return reply

        def _run_turns(self):
            outcome = super()._run_turns()
            if outcome is None:
                self._session._gate("take_change")
            return outcome

        def _observe_writer_exclusion(self):
            super()._observe_writer_exclusion()
            self._session._gate("read_agent_record")

        def _retain(self, members):
            self._session._gate("save_evidence")
            return super()._retain(members)

        def _cleanup(self):
            self._session._gate("delete_sandboxes")
            super()._cleanup()
            cleanup = self.record.get("cleanup")
            if (isinstance(cleanup, dict) and not cleanup.get("confirmed")
                    and getattr(self.journal, "_guard", None) is None):
                self._wait_until_gone(cleanup)

        def _wait_until_gone(self, cleanup):
            """Keep asking Daytona about this attempt's own deleted sandboxes until it answers
            "not found", for at most the session's time limit.  Never asks about another id."""
            owned = set(owned_ids_in(self.journal.data))
            observations = cleanup.get("observations") or []
            # Every id of this attempt's own journal that is not yet proven gone, whatever
            # an earlier observation's `error` says; never an id outside it.
            pending = [o for o in observations
                       if o.get("id") in owned and o.get("absent") is not True]
            if not pending:
                if observations and not cleanup.get("confirmed"):
                    cleanup["not_retried"] = (
                        "no sandbox of this attempt's own could be asked about again, "
                        "so deletion is not confirmed")
                    cleanup["confirmed"] = False
                    self.journal.set_cleanup(False, observations)
                return
            session = self._session
            deadline = session._clock() + session._delete_wait
            delay = _DELETE_FIRST_DELAY
            timed_out = False
            while pending:
                remaining = deadline - session._clock()
                if remaining <= 0:
                    timed_out = True
                    break
                session._sleep(min(delay, remaining))
                delay = min(delay * 1.5, _DELETE_MAX_DELAY)
                for item in list(pending):
                    resource = item["id"]
                    try:
                        reply = self._provider("GET", "/sandbox/" + resource)
                    except Exception as exc:  # noqa: BLE001 - still not proven gone
                        item["state"] = "could not ask: %s" % type(exc).__name__
                        continue
                    if reply.get("absent") is True and reply.get("id") == resource:
                        item.update({"state": reply.get("state"), "absent": True,
                                     "source": reply.get("source")})
                        item.pop("error", None)
                        self.journal.release(resource)
                        pending.remove(item)
                    else:
                        item["state"] = reply.get("state")
            confirmed = bool(observations) and all(o.get("absent") for o in observations)
            cleanup["confirmed"] = confirmed
            if not confirmed and any(o.get("absent") is not True and o.get("id") not in owned
                                     for o in observations):
                cleanup["not_retried"] = (
                    "some entries name no sandbox of this attempt's own, so they were "
                    "not asked about again")
            if timed_out:
                cleanup["timed_out"] = True
                cleanup["waited_seconds"] = session._delete_wait
            self.journal.set_cleanup(confirmed, observations)

        def _retain_and_cleanup(self, members, *, rejected=False):
            # Deleting the attempt's own sandboxes never waits on the privacy scan.
            # The workflow defers its identity-scoped cleanup while retention is not
            # acknowledged (a scan that is not clean keeps the evidence private); the
            # sandboxes are the attempt's own cost and risk, so they are deleted here
            # from the attempt's own journal, and the evidence stays unacknowledged.
            try:
                super()._retain_and_cleanup(members, rejected=rejected)
            except BaseException:
                self._delete_owned_regardless_of_scan()
                raise
            if (self.record.get("cleanup") or {}).get("deferred"):
                self._delete_owned_regardless_of_scan()

        def _delete_owned_regardless_of_scan(self):
            ids = owned_ids_in(self.journal.data)
            if not ids or getattr(self.journal, "_guard", None) is not None:
                return
            self._session._gate("delete_sandboxes")
            observations = []
            for resource in ids:
                try:
                    self._provider("DELETE", "/sandbox/" + resource)
                    reply = self._provider("GET", "/sandbox/" + resource)
                except Exception as exc:  # noqa: BLE001 - the safety net is cleanup_proof
                    observations.append({"id": resource, "absent": False,
                                         "error": type(exc).__name__})
                    continue
                absent = reply.get("absent") is True and reply.get("id") == resource
                observations.append({"id": resource, "state": reply.get("state"),
                                     "absent": absent, "source": reply.get("source")})
                if absent:
                    self.journal.release(resource)
            confirmed = bool(observations) and all(o.get("absent") for o in observations)
            self.record["cleanup"] = {"confirmed": confirmed, "observations": observations,
                                      "retention_unacknowledged": True}
            self.journal.set_cleanup(confirmed, observations)
            if not confirmed:
                self._wait_until_gone(self.record["cleanup"])

    return SteppedWorkflow


# -- owned sandboxes and clean-up ------------------------------------------------------ #


def owned_ids_in(data) -> list[str]:
    """The unreleased sandbox ids in one loaded journal."""
    allocated = [item for item in (data.get("allocated_ids") or [])
                 if isinstance(item, str) and _SANDBOX_ID.match(item)]
    released = set(data.get("released_ids") or [])
    return [item for item in allocated if item not in released]


def owned_ids(journal_path) -> list[str]:
    """Sandbox ids this attempt created and has not released, from its own journal."""
    try:
        data = json.loads(Path(journal_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read this attempt's own record of the sandboxes it created.",
            "Open Daytona and delete only the sandboxes you started for this attempt.",
        ) from exc
    allocated = [item for item in (data.get("allocated_ids") or [])
                 if isinstance(item, str) and _SANDBOX_ID.match(item)]
    released = set(data.get("released_ids") or [])
    return [item for item in allocated if item not in released]


def delete_owned(boundary, ids, *, say=print, sleep=time.sleep, polls=20,
                 interval=3.0) -> list[dict]:
    """Delete each id, then ask until Daytona says it is gone.  Returns the proof."""
    proof = []
    for sandbox in ids:
        if not _SANDBOX_ID.match(sandbox):
            proof.append({"id": sandbox, "absent": False, "state": "refused (bad id)"})
            continue
        entry = {"id": sandbox, "absent": False, "state": None}
        try:
            say("  DELETE /sandbox/%s" % sandbox)
            reply = boundary.recovery_request(
                "DELETE", "/sandbox/" + sandbox, timeout=30.0, max_response_bytes=65536)
            entry["delete_status"] = reply.get("status") if isinstance(reply, dict) else None
            for _ in range(polls):
                seen = boundary.recovery_request(
                    "GET", "/sandbox/" + sandbox, timeout=30.0, max_response_bytes=65536)
                status = seen.get("status") if isinstance(seen, dict) else None
                if status == 404:
                    entry["absent"] = True
                    entry["state"] = "gone (Daytona answered not found)"
                    break
                entry["state"] = "still there (HTTP %s)" % status
                sleep(interval)
        except Exception as exc:  # noqa: BLE001 - one plain line, never a secret
            entry["state"] = "could not confirm: %s" % type(exc).__name__
        say("  %s  %s" % (sandbox, entry["state"]))
        proof.append(entry)
    return proof


# -- the attempt run ------------------------------------------------------------------- #


class AttemptRun:
    """One attempt, advanced one operation at a time.  Built by ``Attempt.begin()``."""

    def __init__(self, attempt, request, *, boundary, controller, known_secret,
                 own_controller=True, log=print, clock=time.monotonic, sleep=time.sleep):
        self.attempt = attempt
        self.id = attempt.id
        self.request = request
        self.boundary = boundary
        self.controller = controller
        self.known_secret = known_secret
        self._own_controller = own_controller
        self.log = log
        self._clock = clock
        self._sleep = sleep
        self._delete_wait = DELETE_WAIT_SECONDS
        self.workflow = None
        self._cond = threading.Condition()
        self._parked = None
        self._current = None
        self._passed: list[str] = []
        self._abort = False
        self._finished = False
        self._rc = None
        self._error = None
        self._queue: list[str] = []
        self._uploads_in_step = 0
        self._thread = None
        self._closed = False
        self._last_frame = ""
        self._unshown = None   # a step released but interrupted before its summary was shown
        self.events: list[dict] = []

    # -- worker side ------------------------------------------------------------- #
    def _say(self, text: str) -> None:
        with self._cond:
            self._queue.append(text)

    def _attach(self, workflow) -> None:
        self.workflow = workflow
        transport = workflow.transport
        native_write, native_read = transport.native_write, transport.native_read
        observe = transport.observe

        def write(command_id, data, *, timeout):
            self._event("native", "write", len(data))
            first = not any(e["kind"] == "native" and e["what"] == "write"
                            for e in self.events[:-1])
            if self._current == "start_agent":
                what = "start the harness session" if first else "send the agent its turn"
            else:
                what = "ask the harness to stop and report"
            self._say("   native   %s (%d bytes)" % (what, len(data)))
            return native_write(command_id, data, timeout=timeout)

        def read(command_id, *, max_bytes, timeout):
            self._say("   native   waiting for the harness to answer")
            data = native_read(command_id, max_bytes=max_bytes, timeout=timeout)
            self._event("native", "read", len(data))
            self._say("   native   the harness answered (%d bytes)" % len(data))
            self._last_frame = self._scrub(data.decode("utf-8", "replace"))
            return data

        def watch(kind, context, *args, **kwargs):
            self._event("observe", kind, 0)
            self._say("   observe  %s" % kind)
            return observe(kind, context, *args, **kwargs)

        transport.native_write, transport.native_read, transport.observe = write, read, watch

    def _scrub(self, text: str) -> str:
        if self.known_secret:
            text = text.replace(self.known_secret, "[key]")
        token = (self.request.get("provider_secret") or {}).get("runtime_token")
        if token:
            text = text.replace(token, "[key]")
        return " ".join(text.split())[:600]

    def _event(self, kind, what, size, **extra) -> None:
        with self._cond:
            self.events.append({"step": self._current, "kind": kind, "what": what,
                                "bytes": size, **extra})

    def _call(self, method, path, payload, body) -> None:
        route = path.split("?", 1)[0]
        self._event("provider", method, len(body or b""), route=route,
                    dest=_dest(path) if "/files/upload-v2" in path else None,
                    sandbox=route.split("/")[2] if route.startswith("/toolbox/") else None)
        line = describe_call(method, path, payload, body)
        if line is None:
            return
        if "/files/upload-v2" in path or (method == "GET" and route.endswith("/files")):
            self._uploads_in_step += 1
            if self._uploads_in_step > 3:
                return
        self._say("   " + line)

    def _reply(self, method, path, reply) -> None:
        line = describe_reply(method, path, reply)
        if line:
            self._say("   " + line)

    def _gate(self, name: str) -> None:
        with self._cond:
            if self._abort:
                raise AttemptStopped()
            if name in self._passed:
                return   # a stop point is passed once per attempt
            self._parked = name
            self._current = None
            self._cond.notify_all()
            while self._parked == name and not self._abort:
                self._cond.wait()
            if self._abort:
                raise AttemptStopped()
            self._passed.append(name)
            self._current = name
            self._uploads_in_step = 0

    def _work(self) -> None:
        try:
            self._rc = dispatch.execute_request(
                self.request, str(self.attempt.receipt_path.resolve()),
                dependencies=self.boundary, controller=self.controller,
                workflow_class=stepped_class(self))
        except BaseException as exc:  # noqa: BLE001 - reported on the notebook thread
            self._error = exc
        finally:
            with self._cond:
                self._finished = True
                self._parked = None
                self._current = None
                self._cond.notify_all()

    # -- notebook side ----------------------------------------------------------- #
    def start(self, *, exclusive: bool = True) -> None:
        """Start the worker.

        ``exclusive`` is the hand-stepped step 6 rule: one open attempt at a time.
        The parallel scheduler admits several, so it passes ``exclusive=False``.
        """
        with _ACTIVE_LOCK:
            _ACTIVE[:] = [run for run in _ACTIVE if not run._finished and not run._closed]
            if exclusive and _ACTIVE:
                raise LiveError(
                    "Attempt %s is still open." % _ACTIVE[0].id,
                    "Finish it (the last cell), or run its clean-up cell, before starting "
                    "another attempt.",
                )
            _ACTIVE.append(self)
        experiment = getattr(self.attempt, "experiment", None)
        if experiment is not None:
            experiment._track(self.id, self)
        self._thread = threading.Thread(target=self._work, daemon=True,
                                        name="attempt-" + self.id)
        self._thread.start()
        self._wait(None)
        if self._finished and not self._passed:
            self._close()
            raise LiveError(
                "The attempt was refused before any sandbox was created: %s."
                % self._why_ended(),
                "Nothing was created or spent. Fix that, then run this cell again.",
            )

    def _flush(self) -> None:
        with self._cond:
            lines, self._queue = self._queue, []
        for line in lines:
            self.log(line)

    def _wait(self, name) -> bool:
        """Print live lines until the worker parks again or ends.  False if interrupted."""
        last = time.monotonic()
        started = last
        try:
            while True:
                with self._cond:
                    done = self._finished or self._parked is not None
                    if not done:
                        self._cond.wait(0.3)
                self._flush()
                if done:
                    return True
                now = time.monotonic()
                if now - last >= HEARTBEAT_SECONDS:
                    self.log("   … still working (%d s)" % (now - started))
                    last = now
        except KeyboardInterrupt:
            self.log("")
            self.log(" Interrupted. The attempt is still open and may still be running.")
            self.log(" Run this cell again to keep waiting, or run the clean-up cell to stop "
                     "the attempt and delete its sandboxes.")
            return False

    def next_step(self):
        with self._cond:
            return self._parked

    def _why_ended(self) -> str:
        if self._error is not None:
            text = re.sub(r"\b(?:sk|pk|ghp|gho|dtn)[-_][A-Za-z0-9_-]{8,}", "[key]",
                          self._scrub(str(self._error)))
            name = type(self._error).__name__
            return "%s: %s" % (name, text) if text else name
        try:
            envelope = json.loads(self.attempt.receipt_path.read_text(encoding="utf-8"))
            errors = envelope.get("errors") or []
            if errors:
                return reasons_module.plain_reason(errors)
            return "status %s" % envelope.get("status")
        except (OSError, ValueError):
            return "no receipt was written"

    def plain_why(self) -> str:
        """One plain sentence for why the attempt stopped early; never a protocol frame."""
        reason = self._harness_error()
        if reason:
            return "the harness reports: %s" % reason
        return self._why_ended()

    def step(self, name: str) -> None:
        if name not in TITLES:
            raise LiveError("There is no operation %r." % name,
                            "Use one of: " + ", ".join(STEP_NAMES))
        with self._cond:
            parked, running, finished = self._parked, self._current, self._finished
            if self._unshown == name and (parked is not None or finished):
                # An earlier run of this cell was interrupted; the operation has since
                # finished, so show what it did instead of refusing.
                self._unshown = None
                replay = True
            else:
                replay = False
            if replay or finished:
                pass
            elif running == name and parked is None:
                parked = name   # already released and running: just keep waiting
            elif parked != name:
                if parked is None:
                    raise LiveError(
                        "Operation %s is still running." % (running or "?"),
                        "Wait for its cell to finish, or run the clean-up cell to stop.")
                hint = ""
                if name in GRADER_STEPS and self._rejected():
                    hint = (" This attempt's change was rejected at the admission check, so "
                            "it is not graded.")
                raise LiveError(
                    "The next operation for this attempt is %s, not %s.%s"
                    % (parked, name, hint),
                    "Run the cell for %s." % parked)
            else:
                self._parked = None
                self._cond.notify_all()
        if finished and not replay:
            raise LiveError(
                "This attempt has already ended: %s" % self._why_ended(),
                "Run the clean-up cell if any sandbox is left, then the evidence cell.")
        self.log("")
        self.log(" ▶ %s" % TITLES[name])
        if not replay and not self._wait(name):
            self._unshown = name
            return
        for line in self._summary(name):
            self.log(line)
        self._after(name)

    def _after(self, name: str) -> None:
        with self._cond:
            finished, parked = self._finished, self._parked
        if parked:
            self.log("")
            self.log(" Next: %s" % TITLES.get(parked, parked))
            return
        if finished:
            self.log("")
            if name == "delete_sandboxes" and self._error is None:
                self.log(" The attempt is complete. Next: collect the evidence.")
                return
            self.log(" The attempt ended here: %s." % self._why_ended())
            reason = self._harness_error()
            if reason:
                self.log(" The harness reports: %s" % reason)
            left = self.unreleased()
            if left:
                self.log(" Sandboxes still recorded as yours: %s." % ", ".join(left))
                self.log(" Run the clean-up cell to delete them.")
            else:
                self.log(" No sandbox is left from this attempt.")

    def _harness_error(self) -> str | None:
        """The harness's own error text, read from its session record before the sandbox goes.

        Best effort and read-only.  Today it understands Codex's record; for any other
        harness, or if anything fails, it returns ``None`` and the caller says less.
        """
        wf = self.workflow
        if wf is None or not getattr(wf, "workload_id", None):
            return None
        if self.attempt.setup.harness != "codex":
            return None
        sandbox = wf.workload_id
        try:
            newest = None

            def walk(path, depth=0):
                nonlocal newest
                reply = self.boundary.provider_request(
                    "GET", "/toolbox/%s/files?path=%s" % (sandbox, path), timeout=30)
                for entry in reply.get("entries") or []:
                    child = path.rstrip("/") + "/" + entry["name"]
                    if entry.get("is_dir") and depth < 4 and not entry.get("special"):
                        walk(child, depth + 1)
                    elif child.endswith(".jsonl") and "/sessions/" in child:
                        newest = max(newest or child, child)

            walk("/native/codex/sessions")
            if newest is None:
                return None
            raw = self.boundary.open_raw(
                sandbox, newest, timeout=30, max_header_bytes=65536, max_error_bytes=65536)
            text = b"".join(raw.iter_raw(65536)).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - diagnostics must never break the cleanup path
            return None
        found = re.findall(r'"error":\{"message":"((?:[^"\\]|\\.)*)"', text)
        return self._scrub(found[-1]) if found else None

    def _rejected(self) -> bool:
        wf = self.workflow
        return bool(wf and any(item.get("code") == "patch-inadmissible"
                               for item in getattr(wf, "errors", [])))

    def unreleased(self) -> list[str]:
        return owned_ids(self.attempt.journal_path)

    # -- the plain summaries ----------------------------------------------------- #
    def _record(self) -> dict:
        wf = self.workflow
        return wf.record if wf is not None else {}

    def _step_events(self, name):
        with self._cond:
            return [event for event in self.events if event.get("step") == name]

    def _summary(self, name: str) -> list[str]:
        method = getattr(self, "_sum_" + name, None)
        lines = method() if method else []
        return [""] + lines if lines else []

    def _alloc(self, role: str) -> list[str]:
        item = self._record().get("allocations", {}).get(role) or {}
        if not item:
            return ["   No %s sandbox was recorded." % role]
        lines = [
            "   Sandbox %s in region %s: %s CPU, %s GiB memory (outcome: %s)."
            % (item.get("id"), item.get("target"), item.get("cpu"),
               item.get("memory_gib"), item.get("outcome")),
            "   Recorded in the attempt's journal before anything was put in it.",
        ]
        controls = (item.get("controls") or {}).get("egress")
        if controls:
            lines.append("   What Daytona says about its network: %s"
                         % json.dumps(controls, sort_keys=True))
        return lines

    def _sum_create_agent_sandbox(self):
        lines = self._alloc("workload")
        identity = (self._record().get("provenance") or {}).get("harness_identity") or {}
        observed = identity.get("observed") or {}
        if identity:
            lines.append(
                "   The harness inside it reports version %s; match with the pinned "
                "version: %s." % (observed.get("version"), identity.get("match")))
        return lines

    def _sum_put_task_in(self):
        wf = self.workflow
        mine = wf.workload_id if wf else None
        sent = [e for e in self._step_events("put_task_in")
                if e.get("dest") and e.get("sandbox") == mine]
        total = sum(e["bytes"] for e in sent)
        hidden = [e["dest"] for e in sent if "/checks/" in e["dest"] or "/verifier" in e["dest"]]
        task_files = [e for e in sent if e["dest"].startswith("/task/")]
        lines = ["   %d task files plus %d harness settings file(s): %d bytes sent in all."
                 % (len(task_files), len(sent) - len(task_files), total)]
        lines.append(
            "   The hidden test is not among them." if not hidden
            else "   WARNING: a hidden-test path was uploaded: %s" % hidden[0])
        return lines

    def _sum_start_agent(self):
        rec = self._record()
        lines = []
        profile = getattr(self.workflow, "observed_profile", None)
        if profile:
            lines.append("   The harness confirms its settings: %s."
                         % ", ".join("%s=%s" % item for item in sorted(profile.items())
                                      if item[0] != "endpoint"))
        prepared = {item.get("ordinal"): item.get("text", "")
                    for item in self.request.get("turns") or []}
        for turn in rec.get("turns") or []:
            text = prepared.get(turn.get("ordinal"), "")
            exact = hashlib.sha256(text.encode()).hexdigest() == turn.get("input_sha256")
            lines.append(
                "   Turn %s (%d bytes): %s after %.1f s. Delivered exactly as prepared: %s."
                % (turn.get("ordinal"), len(text.encode()), turn.get("terminal"),
                   turn.get("elapsed_seconds") or 0.0, "yes" if exact else "NO"))
        lines.append("   The agent's tool calls are shown in the next steps: the harness "
                     "returns one answer when it finishes, not a live feed.")
        return lines

    def _patch_text(self) -> str | None:
        wf = self.workflow
        try:
            return wf._sealed_candidate_bytes().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - the patch may not exist (admission refused)
            return None

    def _sum_take_change(self):
        rec = self._record()
        patch = self._patch_text()
        submission = self.request.get("submission") or {}
        lines = []
        if patch is not None:
            files = re.findall(r"^diff --git a/(\S+) b/", patch, re.M) or re.findall(
                r"^\+\+\+ b/(\S+)", patch, re.M)
            lines.append("   The agent's change: %d bytes, touching %s."
                         % (len(patch.encode()), ", ".join(files) or "no file"))
        candidate = rec.get("candidate") or {}
        if candidate.get("sha256"):
            lines.append("   Sealed as sha256 %s…, kept outside the sandbox."
                         % str(candidate["sha256"])[:12])
        lines.append("   Allowed to change: %s. Protected: %s."
                     % (", ".join(submission.get("allowed_paths") or []) or "anything",
                        ", ".join(submission.get("protected_paths") or []) or "nothing"))
        notes = [item for item in getattr(self.workflow, "errors", [])
                 if item.get("code") == "patch-inadmissible"]
        if notes:
            lines.append("   ADMISSION CHECK: rejected - %s. The change will not be graded."
                         % notes[0].get("message"))
        else:
            lines.append("   Admission check: passed (only allowed paths are touched).")
        lines.append("   Scan for key-shaped text: %s."
                     % (rec.get("scan") or {}).get("status", "not run"))
        return lines

    def _sum_read_agent_record(self):
        rec = self._record()
        native = rec.get("native") or {}
        lines = ["   Harness record kept: %d file(s), complete: %s."
                 % (len(native.get("inventory") or []), native.get("complete"))]
        usage = rec.get("usage") or {}
        peeked = None
        try:
            from . import evidence as evidence_module

            peeked = evidence_module.peek_usage(Path(self.workflow.root), self.attempt.setup.harness)
        except Exception:  # noqa: BLE001 - the record may not be readable yet
            peeked = None
        if peeked:
            lines.append("   Tokens (from the harness's own record): %s read, %s written."
                         % (format(peeked["input_total"], ","), format(peeked["output_total"], ",")))
        elif usage.get("status") == "available":
            lines.append("   Tokens (from the harness's own record): %s in, %s out."
                         % (usage.get("input_tokens"), usage.get("output_tokens")))
        else:
            lines.append("   Tokens: the harness's record could not be read yet; the evidence "
                         "step tries again.")
        try:
            lines += self._tool_calls()
        except Exception as exc:  # noqa: BLE001 - the record may be unreadable; say so
            lines.append("   Its tool calls could not be listed yet (%s)." % type(exc).__name__)
        return lines

    def _tool_calls(self) -> list[str]:
        from . import evidence as evidence_module

        attempt_dir = Path(self.workflow.root)
        calls = evidence_module.peek_tool_calls(
            attempt_dir, self.attempt.setup.harness, [self.known_secret])
        if calls is None:
            return ["   The harness's session record is not readable yet."]
        lines = ["   The agent made %d tool call(s):" % len(calls)]
        for index, call in enumerate(calls[:12], 1):
            lines.append("     %2d. %s %s" % (index, call["tool"], call["input"]))
        if len(calls) > 12:
            lines.append("     … %d more (all of them are in the evidence folder)"
                         % (len(calls) - 12))
        return lines

    def _sum_create_grader_sandbox(self):
        lines = self._alloc("verifier")
        lines.append("   Daytona's own switch only stops name lookups, so the notebook does not rely "
                     "on it: step 6.8 tries to reach the internet from inside the test run and "
                     "reports what happened.")
        return lines

    def _sum_put_checks_in(self):
        wf = self.workflow
        mine = wf.verifier_id if wf else None
        sent = [e for e in self._step_events("put_checks_in")
                if e.get("dest") and e.get("sandbox") == mine]
        groups: dict[str, int] = {}
        for event in sent:
            key = "/".join(event["dest"].split("/")[:3]) if event["dest"].startswith(
                "/verifier") else "/".join(event["dest"].split("/")[:2])
            groups[key] = groups.get(key, 0) + 1
        meaning = {
            "/inspection": "the agent's saved harness record (for an integrity check)",
            "/verifier/task": "a clean copy of the task",
            "/verifier/checks": "the hidden test",
            "/verifier/pack": "the grader's helper files",
            "/verifier/candidate.patch": "the agent's change",
        }
        lines = ["   Sent:"] + ["     %2d to %-26s %s" % (n, k, meaning.get(k, ""))
                                 for k, n in sorted(groups.items())]
        lines.append("   The hidden test (checks) and the agent's patch are only ever sent here, "
                     "never to the agent's sandbox.")
        return lines

    def _sum_run_hidden_test(self):
        rec = self._record()
        iso = rec.get("network_isolation") or {}
        timing = rec.get("timing") or {}
        verdict = rec.get("functional_verdict")
        lines = ["   Verdict: %s (the hidden test decides; no model judges)." % verdict,
                 "   Grading took %.1f s." % (timing.get("verification_seconds") or 0.0),
                 "   Network proof from inside the grader: reaching %s was %s."
                 % (iso.get("target"), iso.get("result"))]
        return lines

    def _sum_save_evidence(self):
        retention = self._record().get("retention") or {}
        return ["   Retention acknowledged: %s. Manifest sha256 %s…."
                % (retention.get("acknowledged"),
                   str(retention.get("manifest_sha256"))[:12])]

    def _sum_delete_sandboxes(self):
        cleanup = self._record().get("cleanup") or {}
        lines = []
        for item in cleanup.get("observations") or []:
            lines.append("   %s  absent: %s" % (item.get("id"), item.get("absent")))
        if cleanup.get("timed_out"):
            lines.append("   After %d s Daytona had still not answered \"not found\": the sandbox is "
                         "still being deleted, not gone yet." % cleanup.get("waited_seconds", 0))
            lines.append("   Run the clean-up cell later to ask again; it deletes and checks only "
                         "this attempt's own sandboxes.")
        lines.append("   Deletion confirmed for every sandbox: %s." % cleanup.get("confirmed"))
        return lines

    # -- stop, clean up, finish -------------------------------------------------- #
    def stop(self, wait: float = 15.0) -> None:
        """Stop the worker at its next stop point (or end of its current call)."""
        with self._cond:
            self._abort = True
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join(wait)

    def clean_up_now(self, *, boundary=None) -> list[dict]:
        """Stop this attempt and delete only the sandboxes its own journal lists."""
        self.log("")
        self.log(" Stopping attempt %s and deleting the sandboxes it created." % self.id)
        self.stop()
        if self._thread is not None and self._thread.is_alive():
            self.log(" The attempt is inside a Daytona call. Deleting its sandboxes will end it.")
        ids = self.unreleased()
        proof = cleanup_proof(self.attempt, self.boundary if boundary is None else boundary,
                              ids, log=self.log)
        if self._thread is not None:
            self._thread.join(30.0)
        # The worker may have held the journal's mutation lock while the first release
        # was tried; now that it has stopped, record the confirmed ids as released.
        release_confirmed(self.attempt.journal_path, proof)
        self._close()
        return proof

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._own_controller:
            try:
                self.controller.close()
            except Exception:  # noqa: BLE001 - closing is best effort
                pass
        with _ACTIVE_LOCK:
            _ACTIVE[:] = [run for run in _ACTIVE if run is not self]
        experiment = getattr(self.attempt, "experiment", None)
        if experiment is not None:
            experiment._untrack(self.id)

    def finish(self):
        with self._cond:
            finished = self._finished
            parked = self._parked
        if not finished:
            raise LiveError(
                "This attempt is not finished; its next operation is %s." % (parked or "running"),
                "Run the remaining cells, or run the clean-up cell to stop it.")
        if self._thread is not None:
            self._thread.join(30.0)
        self._close()
        return self.attempt._collect(self)


def release_confirmed(journal_path, proof, *, timeout: float = 1.0) -> list[str]:
    """Mark confirmed-gone ids as released in the attempt's own journal.

    The workflow releases ids itself when its own delete step confirms them.  After an
    interruption that step never runs, so the clean-up path does it here from the same
    proof.  The journal is written only while no worker holds its mutation lock; if a
    worker is still winding down, this returns nothing and the caller retries after the
    worker stops.
    """
    confirmed = list(dict.fromkeys(
        item.get("id") for item in proof
        if isinstance(item, dict) and item.get("absent") is True
        and isinstance(item.get("id"), str) and item.get("id")))
    if not confirmed:
        return []
    try:
        lock_fd = Journal.acquire_mutation_fd(journal_path, timeout=timeout)
    except (JournalError, OSError):
        return []
    try:
        journal = Journal.load(journal_path)
        try:
            allocated = set(journal.data.get("allocated_ids") or [])
            for sandbox in confirmed:
                if sandbox in allocated:
                    journal.release(sandbox)
        finally:
            journal.close()
    except (JournalError, OSError):
        return []
    finally:
        Journal.release_mutation_fd(lock_fd)
    return confirmed


def cleanup_proof(attempt, boundary, ids, *, log=print) -> list[dict]:
    """Delete these owned ids, print and record the proof of absence."""
    if not ids:
        log(" Nothing to delete: this attempt's own record lists no sandbox that is "
            "still there.")
        proof: list[dict] = []
    else:
        log(" This attempt's own record lists: %s." % ", ".join(ids))
        proof = delete_owned(boundary, ids, say=log)
    gone = all(item["absent"] for item in proof)
    target = attempt.cleanup_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"attempt_id": attempt.id, "ids": ids, "proof": proof,
                    "nothing_left": not ids, "confirmed": gone}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    # A confirmed id is released in the attempt's own journal, so a second clean-up
    # finds nothing to delete and a replacement may start.
    released = release_confirmed(attempt.journal_path, proof)
    if proof:
        log(" Confirmed gone: %s." % ("every sandbox" if gone else "NOT every sandbox - "
            "look in Daytona and delete only the ids listed above"))
    if released:
        log(" Marked released in this attempt's own journal: %s." % ", ".join(released))
    return proof


def _make_step(name):
    def method(self):
        return self.step(name)

    method.__name__ = name
    method.__doc__ = TITLES[name]
    return method


def _delete_sandboxes(self, wait: float | None = None):
    """Delete both sandboxes and check they are gone; ask Daytona for up to ``wait`` seconds
    (default ``DELETE_WAIT_SECONDS``) until it answers "not found"."""
    self._delete_wait = DELETE_WAIT_SECONDS if wait is None else float(wait)
    return self.step("delete_sandboxes")


AttemptRun.delete_sandboxes = _delete_sandboxes

for _name in STEP_NAMES:
    if _name == "delete_sandboxes":
        continue
    if hasattr(AttemptRun, _name):
        raise RuntimeError("step name %r would overwrite an AttemptRun method" % _name)
    setattr(AttemptRun, _name, _make_step(_name))
