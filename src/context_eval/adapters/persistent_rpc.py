"""Persistent blocking-RPC adapter: long-lived session control model.

Launches a fixture in a dedicated process group, awaits readiness only to
its monotonic bound, creates/captures native ID, issues blocking turns,
captures RPC request/response/server output/event/workspace/usage
snapshots, and submits captured results to the core.
"""

from __future__ import annotations

import json
import os
import pathlib
import select
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib import request as urllib_request
from urllib.error import URLError

from context_eval.contract import (
    ECONOMICS_UPDATES,
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
    economics_observed,
    economics_pending,
    economics_unavailable,
    transcript_entry,
    validate_transcript_kind,
)
from context_eval.evidence import (
    EconomicsCollector,
    EconomicsUpdatesWriter,
    RawArtifactCapture,
    RunIdentity,
    cleanup_process_group,
)
from context_eval.writer import Writer

DEFAULT_READINESS_TIMEOUT = 5.0
DEFAULT_TURN_TIMEOUT = 30.0
DEFAULT_GRACE_PERIOD = 2.0
DEFAULT_KILL_TIMEOUT = 2.0
DEFAULT_SETTLE_TIME = 1.0


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _generate_run_id() -> str:
    return f"run-{uuid.uuid4().hex[:12]}"


class PersistentRpcAdapter:
    """Adapter for the persistent blocking-RPC control model.

    Launches the fixture as a subprocess, waits for readiness, creates a
    native run, issues blocking turn calls, captures snapshot evidence,
    and writes the four standard normalized outputs.
    """

    def __init__(
        self,
        run_root: pathlib.Path,
        fixture_path: pathlib.Path,
        *,
        python: str = "python3",
        readiness_timeout: float = DEFAULT_READINESS_TIMEOUT,
        turn_timeout: float = DEFAULT_TURN_TIMEOUT,
        run_deadline: Optional[float] = None,
        grace_period: float = DEFAULT_GRACE_PERIOD,
        kill_timeout: float = DEFAULT_KILL_TIMEOUT,
        settle_time: float = DEFAULT_SETTLE_TIME,
    ) -> None:
        self._run_root = run_root.resolve()
        self._fixture_path = fixture_path.resolve()
        self._python = python
        self._readiness_timeout = readiness_timeout
        self._turn_timeout = turn_timeout
        self._grace_period = grace_period
        self._kill_timeout = kill_timeout
        self._settle_time = settle_time
        self._run_deadline = run_deadline if run_deadline is not None else turn_timeout

        # Core components
        self._run_id = _generate_run_id()
        self._identity = RunIdentity(self._run_root, self._run_id)
        self._capture = RawArtifactCapture(self._run_root, self._run_id)
        self._writer = Writer(self._run_root, self._run_id)

        # Economics collection (delayed usage support - T033/T034)
        self._eco_collector = EconomicsCollector(
            self._capture, self._run_id,
            max_attempts=5, deadline_ms=3000, retry_interval_ms=200,
        )
        self._eco_updates = EconomicsUpdatesWriter(self._run_root, self._run_id)

        # Server state
        self._server_proc: Optional[subprocess.Popen] = None
        self._endpoint: Optional[str] = None
        self._native_run_id: Optional[str] = None

        # Collected evidence
        self._transcript_entries: List[Dict[str, Any]] = []
        self._workspace_artifacts: List[Dict[str, Any]] = []
        self._economics_data: Optional[Dict[str, Any]] = None
        self._failures: List[Dict[str, Any]] = []
        self._status: str = "completed"
        self._cleanup_outcomes: List[Dict[str, Any]] = []
        self._economics_updates_written: bool = False

        # Timing tracking (R2d)
        self._monotonic_start: float = time.monotonic()
        self._readiness_elapsed: float = 0.0
        self._last_turn_elapsed: float = 0.0

    @property
    def run_root(self) -> pathlib.Path:
        return self._run_root

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def native_run_id(self) -> Optional[str]:
        return self._native_run_id

    def reserve_identity(
        self,
        adapter_kind: str = "persistent_rpc",
        adapter_version: str = "0.1.0",
        requested_model: str = "test-model",
        request_description: str = "",
        workspace_target: str = "",
    ) -> None:
        """Durably reserve framework run identity."""
        self._identity.reserve(
            adapter_kind=adapter_kind,
            adapter_version=adapter_version,
            requested_model=requested_model,
            request_description=request_description,
            workspace_target=workspace_target or str(self._run_root),
        )

    def start_server(self, mode: str = "success") -> bool:
        """Start the fixture server and wait for readiness.

        Returns True if ready, False on timeout/failure.
        """
        try:
            self._server_proc = subprocess.Popen(
                [self._python, str(self._fixture_path), mode],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd=str(self._run_root),
                env={
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "TMPDIR": str(self._run_root),
                    "LANG": "C.UTF-8",
                },
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            self._status = "transport_error"
            self._failures.append({
                "code": "SERVER_LAUNCH_FAILURE",
                "phase": "launch",
                "field": "server",
                "message": f"Failed to launch fixture server: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })
            return False

        # Wait for the readiness record on stdout using select()-based polling
        readiness_start = time.monotonic()
        deadline = readiness_start + self._readiness_timeout
        readiness_line = None
        buf = b""
        stdout_pipe = self._server_proc.stdout
        while time.monotonic() < deadline and stdout_pipe is not None:
            rlist, _, _ = select.select([stdout_pipe], [], [], 0.05)
            if rlist:
                try:
                    chunk = os.read(stdout_pipe.fileno(), 4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        line_bytes, buf = buf.split(b"\n", 1)
                        readiness_line = line_bytes.decode("utf-8").strip()
                        if readiness_line:
                            break
                except (OSError, ValueError):
                    break

        self._readiness_elapsed = time.monotonic() - readiness_start

        if readiness_line is None:
            self._status = "transport_error"
            self._failures.append({
                "code": "READINESS_TIMEOUT",
                "phase": "launch",
                "field": "readiness",
                "message": f"Server did not emit readiness within {self._readiness_timeout}s",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })
            self._stop_server()
            return False

        try:
            readiness = json.loads(readiness_line)
            self._endpoint = readiness.get("endpoint", "")
            # Capture readiness as raw evidence
            self._capture.capture_string(
                readiness_line,
                filename="readiness.json",
                mime_type="application/json",
            )
            return True
        except json.JSONDecodeError:
            self._status = "transport_error"
            self._failures.append({
                "code": "READINESS_PARSE_ERROR",
                "phase": "launch",
                "field": "readiness",
                "message": "Failed to parse readiness record",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })
            self._stop_server()
            return False

    def create_run(self, mode: str = "success") -> Optional[str]:
        """Create a native run on the fixture server.

        Returns the native run ID or None on failure.
        """
        if not self._endpoint:
            return None

        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs",
                data=json.dumps({"mode": mode}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib_request.urlopen(req, timeout=self._readiness_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self._native_run_id = data.get("run_id")
                # Capture as raw evidence
                self._capture.capture_string(
                    json.dumps(data),
                    filename="create_run_response.json",
                    mime_type="application/json",
                )
                return self._native_run_id
        except (URLError, OSError, json.JSONDecodeError) as exc:
            self._status = "transport_error"
            self._failures.append({
                "code": "CREATE_RUN_FAILURE",
                "phase": "setup",
                "field": "run_creation",
                "message": f"Failed to create run: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })
            return None

    def run_turn(
        self,
        user_text: str = "",
        *,
        mode: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Execute a blocking turn against the persistent fixture.

        Returns a dict with status and output paths.
        """
        timeout = timeout or self._turn_timeout
        # Cap turn timeout to remaining run budget (R2c)
        elapsed_so_far = time.monotonic() - self._monotonic_start
        remaining = self._run_deadline - elapsed_so_far
        if remaining < 0:
            remaining = 0
        if timeout > remaining:
            timeout = remaining
        turn_mode = mode or "success"

        if not self._endpoint or not self._native_run_id:
            return {"status": "transport_error", "error": "Server not ready"}

        # Build and capture the turn request
        turn_request = {
            "user_text": user_text,
            "mode": turn_mode,
        }
        turn_data = json.dumps(turn_request).encode("utf-8")

        self._capture.capture_bytes(
            turn_data,
            filename=f"turn_request_{self._native_run_id}.json",
            mime_type="application/json",
        )

        # Issue the turn with timeout
        start_time = time.monotonic()
        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs/{self._native_run_id}/turn",
                data=turn_data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib_request.urlopen(req, timeout=timeout) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))
                elapsed = time.monotonic() - start_time
                self._last_turn_elapsed = elapsed

                # Capture response
                self._capture.capture_string(
                    json.dumps(response_data),
                    filename=f"turn_response_{self._native_run_id}.json",
                    mime_type="application/json",
                )

                if response_data.get("status") in ("completed",):
                    # Collect snapshots
                    self._collect_snapshots()
                    self._process_turn_response(response_data)
                elif response_data.get("status") == "cancelled":
                    self._status = "timed_out"

        except (URLError, OSError) as exc:
            elapsed = time.monotonic() - start_time
            self._last_turn_elapsed = elapsed
            if isinstance(exc, urllib_request.URLError) and "timed out" in str(exc).lower():
                # Try cancellation (T037)
                self._cancel_turn()
                time.sleep(self._grace_period)
                # Collect whatever snapshots are available
                self._collect_snapshots()
                # Process-group cleanup escalation (T037)
                if self._server_proc and self._server_proc.poll() is None:
                    co = cleanup_process_group(
                        self._server_proc,
                        grace_period=self._grace_period,
                        kill_timeout=self._kill_timeout,
                    )
                    self._cleanup_outcomes.append({
                        "pid": co.pid,
                        "termination_attempted": co.termination_attempted,
                        "terminated": co.terminated,
                        "killed": co.killed,
                        "reaped": co.reaped,
                        "exit_code": co.exit_code,
                    })
                    self._server_proc = None
                self._status = "timed_out"
                self._failures.append({
                    "code": "TURN_TIMEOUT",
                    "phase": "execute",
                    "field": "turn",
                    "message": f"Turn timed out after {elapsed:.1f}s",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })
            else:
                self._status = "transport_error"
                self._failures.append({
                    "code": "TURN_ERROR",
                    "phase": "execute",
                    "field": "turn",
                    "message": f"Turn error: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })

        return self._finalize()

    def _cancel_turn(self) -> None:
        """Send cancellation to the fixture server."""
        if not self._endpoint or not self._native_run_id:
            return
        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs/{self._native_run_id}/cancel",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib_request.urlopen(req, timeout=5) as resp:
                cancel_data = json.loads(resp.read().decode("utf-8"))
                self._capture.capture_string(
                    json.dumps(cancel_data),
                    filename="cancel_response.json",
                    mime_type="application/json",
                )
                self._failures.append({
                    "code": "CANCEL_ATTEMPTED",
                    "phase": "cleanup",
                    "field": "cancel",
                    "message": f"Cancel response: {cancel_data.get('status', 'unknown')}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": True,
                    "cleanup_outcome": cancel_data.get("status", "unknown"),
                })
        except (URLError, OSError) as exc:
            self._failures.append({
                "code": "CANCEL_FAILURE",
                "phase": "cleanup",
                "field": "cancel",
                "message": f"Cancel request failed: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
                "cleanup_outcome": "cancel_failed",
            })

    def _collect_economics(self) -> Optional[Dict[str, Any]]:
        """Bounded economics collection with update tracking.

        Uses the EconomicsCollector for bounded polling. If an update
        occurs (initial pending -> now observed), writes one append-only
        record to economics_updates.jsonl.
        """
        if not self._endpoint or not self._native_run_id:
            return None

        initial_state = self._economics_data

        def _supplier():
            try:
                req = urllib_request.Request(
                    f"{self._endpoint}/runs/{self._native_run_id}/usage",
                    method="GET",
                )
                with urllib_request.urlopen(req, timeout=3) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except (URLError, OSError, json.JSONDecodeError):
                return None

        collected = self._eco_collector.collect(_supplier)

        # Update self._economics_data with collected value
        if collected is not None:
            self._economics_data = collected

        # If we transitioned from pending to observed, write an update
        if collected and collected.get("state") == "observed":
            prior_state = initial_state or {"state": "pending", "reason": "Initial pending"}
            raw_links = []
            # Create raw link for the collected usage
            try:
                link = self._capture.capture_string(
                    json.dumps(collected),
                    filename="collected_usage.json",
                    mime_type="application/json",
                )
                raw_links.append({
                    "raw_id": link.raw_id,
                    "relative_path": link.relative_path,
                    "mime_type": link.mime_type,
                    "content_hash": link.content_hash,
                    "capture_time": link.capture_time,
                })
            except Exception:
                pass

            update = self._eco_updates.write_update(
                prior_state=prior_state,
                observed_value=collected.get("value", {}),
                raw_links=raw_links,
                capture_time=_now_iso(),
            )
            if update is not None:
                # Link the updates file from normalized_run by recording a reference
                self._economics_updates_written = True

        return collected

    def collect_economics(self) -> Optional[Dict[str, Any]]:
        """Public wrapper for bounded economics collection (T034).

        Returns the collected economics dict or None if server not ready.
        """
        return self._collect_economics()

    def _collect_snapshots(self) -> None:
        """Collect events, workspace, and usage snapshots from the server."""
        if not self._endpoint or not self._native_run_id:
            return

        # Collect events
        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs/{self._native_run_id}/events",
                method="GET",
            )
            with urllib_request.urlopen(req, timeout=5) as resp:
                events_data = json.loads(resp.read().decode("utf-8"))
                self._capture.capture_string(
                    json.dumps(events_data),
                    filename="events_snapshot.json",
                    mime_type="application/json",
                )
                # Process events
                for event in events_data.get("events", []):
                    try:
                        entry = self._normalize_event(event)
                        if entry:
                            self._transcript_entries.append(entry)
                    except ValueError as exc:
                        self._failures.append({
                            "code": "EVENT_NORMALIZATION_FAILURE",
                            "phase": "normalize",
                            "field": "transcript",
                            "message": str(exc),
                            "raw_links": [],
                            "capture_time": _now_iso(),
                            "recoverable": False,
                        })
        except (URLError, OSError) as exc:
            self._failures.append({
                "code": "EVENTS_COLLECTION_FAILURE",
                "phase": "collect",
                "field": "events",
                "message": f"Failed to collect events: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })

        # Collect workspace
        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs/{self._native_run_id}/workspace",
                method="GET",
            )
            with urllib_request.urlopen(req, timeout=5) as resp:
                ws_data = json.loads(resp.read().decode("utf-8"))
                self._capture.capture_string(
                    json.dumps(ws_data),
                    filename="workspace_snapshot.json",
                    mime_type="application/json",
                )
                for change in ws_data.get("workspace", []):
                    if change.get("path") is None:
                        self._failures.append({
                            "code": "WORKSPACE_NORMALIZATION_FAILURE",
                            "phase": "normalize",
                            "field": "workspace",
                            "message": "Malformed workspace change: missing path",
                            "raw_links": [],
                            "capture_time": _now_iso(),
                            "recoverable": False,
                        })
                    else:
                        self._workspace_artifacts.append({
                            "path": change["path"],
                            "content": change.get("content", ""),
                        })
        except (URLError, OSError) as exc:
            self._failures.append({
                "code": "WORKSPACE_COLLECTION_FAILURE",
                "phase": "collect",
                "field": "workspace",
                "message": f"Failed to collect workspace: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })

        # Collect usage
        try:
            req = urllib_request.Request(
                f"{self._endpoint}/runs/{self._native_run_id}/usage",
                method="GET",
            )
            with urllib_request.urlopen(req, timeout=5) as resp:
                usage_data = json.loads(resp.read().decode("utf-8"))
                self._capture.capture_string(
                    json.dumps(usage_data),
                    filename="usage_snapshot.json",
                    mime_type="application/json",
                )
                usage_state = usage_data.get("state", "pending")
                if usage_state == "observed":
                    value = usage_data.get("value", {})
                    if isinstance(value, dict):
                        self._economics_data = economics_observed(value=value, capture_time=_now_iso())
                    else:
                        self._economics_data = economics_unavailable(
                            reason=f"Malformed usage value: {type(value).__name__}",
                        )
                elif usage_state == "pending":
                    self._economics_data = economics_pending(
                        reason=usage_data.get("message", "Usage not yet published"),
                    )
                else:
                    self._economics_data = economics_unavailable(
                        reason=usage_data.get("message", "Usage unavailable"),
                    )
        except (URLError, OSError) as exc:
            self._economics_data = economics_unavailable(
                reason=f"Failed to collect usage: {exc}",
            )

    def _normalize_event(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Normalize a native event into a standardized transcript entry."""
        role = event.get("role", "")
        content = event.get("content", "")
        event_id = event.get("id", f"evt-{uuid.uuid4().hex[:8]}")
        timestamp = event.get("timestamp")

        role_map = {
            "user": "user",
            "assistant": "assistant",
            "reasoning": "reasoning",
            "tool_call": "tool_call",
            "tool_result": "tool_result",
        }

        kind = role_map.get(role)
        if kind is None:
            raise ValueError(f"Unknown native role: {role}")

        validate_transcript_kind(kind)

        return transcript_entry(
            event_id=event_id,
            run_id=self._run_id,
            sequence=len(self._transcript_entries) + 1,
            kind=kind,
            observation_kind="native_observed",
            capture_time=_now_iso(),
            content=content,
            native_timestamp=timestamp,
        )

    def _process_turn_response(self, response: Dict[str, Any]) -> None:
        """Process a completed turn response."""
        pass  # Snapshots handle the data

    def _finalize(self) -> Dict[str, Any]:
        """Build and write standard outputs, return result summary."""
        total_elapsed = time.monotonic() - self._monotonic_start
        exec_result = {
            "contract": {"major": 1, "minor": 0},
            "status": self._status,
            "timing": {
                "configured": {
                    "readiness_timeout": self._readiness_timeout,
                    "turn_timeout": self._turn_timeout,
                    "run_deadline": self._run_deadline,
                },
                "measured": {
                    "readiness_elapsed": round(self._readiness_elapsed, 3),
                    "last_turn_elapsed": round(self._last_turn_elapsed, 3),
                    "total_run_elapsed": round(total_elapsed, 3),
                },
            },
            "failures": self._failures + self._cleanup_outcomes,
        }

        # Include economics_updates link if updates were written
        norm_run: Dict[str, Any] = {
            "contract": {"major": 1, "minor": 0},
            "framework_run_id": self._run_id,
            "adapter_kind": "persistent_rpc",
            "adapter_version": "0.1.0",
            "requested_model": "test-model",
            "observed_model": {"state": "observed", "value": "test-model-v1"},
            "economics": self._economics_data or economics_pending(
                reason="Usage not yet collected",
            ),
            "capability_gaps": [],
        }
        if self._economics_updates_written:
            norm_run["economics_updates"] = ECONOMICS_UPDATES

        ws_manifest = {
            "contract": {"major": 1, "minor": 0},
            "artifacts": self._workspace_artifacts,
        }

        try:
            self._writer.write_all(
                normalized_run=norm_run,
                transcript_entries=self._transcript_entries,
                workspace_manifest=ws_manifest,
                execution_result=exec_result,
            )
        except (RuntimeError, ValueError):
            pass

        self._stop_server()

        return {
            "status": self._status,
            "run_id": self._run_id,
            "native_run_id": self._native_run_id,
            "run_dir": str(self._run_root),
            "timing": {
            "configured": {
                "readiness_timeout": self._readiness_timeout,
                "turn_timeout": self._turn_timeout,
                "run_deadline": self._run_deadline,
            },
            "measured": {
                "readiness_elapsed": round(self._readiness_elapsed, 3),
                "last_turn_elapsed": round(self._last_turn_elapsed, 3),
                "total_run_elapsed": round(total_elapsed, 3),
            },
        },
        "outputs": {
                "normalized_run": str(self._run_root / NORMALIZED_RUN),
                "transcript": str(self._run_root / NORMALIZED_TRANSCRIPT),
                "workspace_manifest": str(self._run_root / WORKSPACE_ARTIFACTS_MANIFEST),
                "execution_result": str(self._run_root / EXECUTION_RESULT),
            },
            "failures": len(self._failures),
            "transcript_events": len(self._transcript_entries),
        }

    def _stop_server(self) -> None:
        """Stop the fixture server process group using shared cleanup (T036)."""
        if self._server_proc is None:
            return

        outcome = cleanup_process_group(
            self._server_proc,
            grace_period=self._grace_period,
            kill_timeout=self._kill_timeout,
        )
        self._cleanup_outcomes.append({
            "pid": outcome.pid,
            "termination_attempted": outcome.termination_attempted,
            "terminated": outcome.terminated,
            "killed": outcome.killed,
            "reaped": outcome.reaped,
            "exit_code": outcome.exit_code,
        })
        self._server_proc = None

    # ------------------------------------------------------------------
    # Matrix arm evidence (T022 — US4)
    # ------------------------------------------------------------------

    def to_matrix_arm_inputs(self) -> Dict[str, Any]:
        """Return adapter state in matrix-arm-compatible format."""
        from context_eval.contract import economics_pending

        norm_run = {
            "contract": {"major": 1, "minor": 2},
            "framework_run_id": self._run_id,
            "adapter_kind": "persistent_rpc",
            "adapter_version": "0.1.0",
            "requested_model": "test-model",
            "observed_model": {"state": "observed", "value": "test-model-v1"},
            "economics": self._economics_data or economics_pending(
                reason="Usage not yet collected",
            ),
            "capability_gaps": [],
        }

        exec_result = {
            "contract": {"major": 1, "minor": 2},
            "status": self._status,
            "failures": list(self._failures) + list(self._cleanup_outcomes),
        }

        ws_manifest = {
            "contract": {"major": 1, "minor": 2},
            "artifacts": list(self._workspace_artifacts),
        }

        return {
            "normalized_run": norm_run,
            "transcript_entries": list(self._transcript_entries),
            "workspace_manifest": ws_manifest,
            "execution_result": exec_result,
            "environment": {
                "adapter_kind": "persistent_rpc",
                "adapter_version": "0.1.0",
                "run_id": self._run_id,
            },
            "capability_gaps": [],
        }
