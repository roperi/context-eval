"""Subprocess-per-turn adapter: finite fresh-process control model.

Launches each turn in a dedicated process group with explicit cwd and
minimal environment, persists the native session correlation from the
first response, captures request/stdout/stderr/native evidence, normalizes
immediate post-exit usage, and hands captured results to the core.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional

from context_eval.contract import (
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
from context_eval.evidence import RawArtifactCapture, RunIdentity, cleanup_process_group
from context_eval.writer import Writer

# Default timeouts (seconds)
DEFAULT_TURN_TIMEOUT = 30.0
DEFAULT_GRACE_PERIOD = 2.0
DEFAULT_KILL_TIMEOUT = 2.0


def _now_iso() -> str:
    """Return current UTC time as ISO-8601 string."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _generate_run_id() -> str:
    """Generate a unique framework run ID."""
    return f"run-{uuid.uuid4().hex[:12]}"


class SubprocessAdapter:
    """Adapter that launches each turn as a fresh subprocess.

    Usage:
        adapter = SubprocessAdapter(run_root, fixture_path)
        result = adapter.run_turn(request, mode="success")
        # result contains paths to the four standard outputs
    """

    def __init__(
        self,
        run_root: pathlib.Path,
        fixture_path: pathlib.Path,
        *,
        python: str = "python3",
        turn_timeout: float = DEFAULT_TURN_TIMEOUT,
        run_deadline: Optional[float] = None,
        grace_period: float = DEFAULT_GRACE_PERIOD,
        kill_timeout: float = DEFAULT_KILL_TIMEOUT,
    ) -> None:
        self._run_root = run_root.resolve()
        self._fixture_path = fixture_path.resolve()
        self._python = python
        self._turn_timeout = turn_timeout
        self._grace_period = grace_period
        self._kill_timeout = kill_timeout
        self._run_deadline = run_deadline if run_deadline is not None else turn_timeout

        # Set up core components
        self._run_id = _generate_run_id()
        self._identity = RunIdentity(self._run_root, self._run_id)
        self._capture = RawArtifactCapture(self._run_root, self._run_id)
        self._writer = Writer(self._run_root, self._run_id)

        # Native session tracking
        self._native_session_id: Optional[str] = None

        # Collected evidence
        self._transcript_entries: List[Dict[str, Any]] = []
        self._workspace_artifacts: List[Dict[str, Any]] = []
        self._economics_data: Optional[Dict[str, Any]] = None
        self._failures: List[Dict[str, Any]] = []
        self._status: str = "completed"
        self._raw_evidence_refs: List[Dict[str, Any]] = []

        # Timing tracking (R2d)
        self._monotonic_start: float = time.monotonic()
        self._last_turn_elapsed: float = 0.0

    @property
    def run_root(self) -> pathlib.Path:
        return self._run_root

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def native_session_id(self) -> Optional[str]:
        return self._native_session_id

    @property
    def transcript_entries(self) -> List[Dict[str, Any]]:
        return list(self._transcript_entries)

    @property
    def failures(self) -> List[Dict[str, Any]]:
        return list(self._failures)

    def reserve_identity(
        self,
        adapter_kind: str = "subprocess_per_turn",
        adapter_version: str = "0.1.0",
        requested_model: str = "test-model",
        request_description: str = "",
        workspace_target: str = "",
    ) -> None:
        """Durably reserve a framework run identity before launching."""
        self._identity.reserve(
            adapter_kind=adapter_kind,
            adapter_version=adapter_version,
            requested_model=requested_model,
            request_description=request_description,
            workspace_target=workspace_target or str(self._run_root),
        )

    def run_turn(
        self,
        request: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Run a single turn against the fixtures.

        *request* must include at minimum:
            - turn_id (str)
            - user_text (str)
            - mode (str) — fixture mode

        Returns a dict with keys:
            - status: one of RunStatus values
            - run_dir: Path to the run root
            - outputs: dict of output paths
        """
        timeout = timeout or self._turn_timeout
        # Cap turn timeout to remaining run budget (R2c)
        elapsed_so_far = time.monotonic() - self._monotonic_start
        remaining = self._run_deadline - elapsed_so_far
        if remaining < 0:
            remaining = 0
        if timeout > remaining:
            timeout = remaining
        turn_id = request.get("turn_id", f"turn-{uuid.uuid4().hex[:8]}")
        mode = request.get("mode", "success")
        user_text = request.get("user_text", "")

        # Build stdin for fixture
        stdin_data = {
            "session_id": self._native_session_id or "",
            "turn_id": turn_id,
            "mode": mode,
            "user_text": user_text,
        }
        stdin_bytes = json.dumps(stdin_data).encode("utf-8")

        # Capture the request as raw evidence
        request_link = self._capture.capture_bytes(
            stdin_bytes,
            filename=f"request_{turn_id}.json",
            mime_type="application/json",
        )

        # Start the fixture process
        start_time = time.monotonic()
        try:
            proc = subprocess.Popen(
                [self._python, str(self._fixture_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self._run_root),
                env={
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "TMPDIR": str(self._run_root),
                    "LANG": "C.UTF-8",
                },
                start_new_session=True,  # dedicated process group
            )
        except FileNotFoundError as exc:
            self._status = "transport_error"
            self._failures.append({
                "code": "LAUNCH_FAILURE",
                "phase": "launch",
                "field": "process",
                "message": f"Failed to launch fixture: {exc}",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })
            return self._finalize(turn_id)

        # Send request and capture output with timeout
        cleanup_outcome = None
        try:
            stdout_bytes, stderr_bytes = proc.communicate(
                input=stdin_bytes,
                timeout=timeout,
            )
            elapsed = time.monotonic() - start_time
            self._last_turn_elapsed = elapsed
            cleanup_outcome = "exited"
        except subprocess.TimeoutExpired:
            elapsed = time.monotonic() - start_time
            self._last_turn_elapsed = elapsed
            # Capture partial output before termination using shared cleanup (T036)
            try:
                stdout_bytes, stderr_bytes = proc.communicate(timeout=self._grace_period)
                cleanup_outcome = "terminated_after_timeout"
            except subprocess.TimeoutExpired:
                # Use shared cleanup helper for kill escalation
                co = cleanup_process_group(
                    proc,
                    grace_period=self._grace_period,
                    kill_timeout=self._kill_timeout,
                )
                stdout_bytes, stderr_bytes = proc.communicate(timeout=self._kill_timeout)
                if co.killed:
                    cleanup_outcome = "killed"
                elif co.terminated:
                    cleanup_outcome = "terminated"
                else:
                    cleanup_outcome = "cleanup_attempted"

            self._status = "timed_out"
            self._failures.append({
                "code": "TURN_TIMEOUT",
                "phase": "execute",
                "field": "turn",
                "message": f"Turn {turn_id} timed out after {elapsed:.1f}s",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
                "cleanup_outcome": cleanup_outcome,
            })

        # Capture stdout/stderr as raw evidence
        stdout_link = self._capture.capture_bytes(
            stdout_bytes or b"",
            filename=f"stdout_{turn_id}.txt",
            mime_type="text/plain",
        )
        stderr_link = self._capture.capture_bytes(
            stderr_bytes or b"",
            filename=f"stderr_{turn_id}.txt",
            mime_type="text/plain",
        )

        # Parse the response if we have stdout
        fixture_response = None
        if stdout_bytes and stdout_bytes.strip():
            try:
                fixture_response = json.loads(stdout_bytes.decode("utf-8"))
            except json.JSONDecodeError as exc:
                if self._status == "completed":
                    self._status = "normalization_failure"
                self._failures.append({
                    "code": "RESPONSE_PARSE_ERROR",
                    "phase": "normalize",
                    "field": "response",
                    "message": f"Failed to parse fixture response: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })

        # Process fixture response
        if fixture_response:
            self._process_fixture_response(
                fixture_response, turn_id, request_link, stdout_link, stderr_link
            )

        # Reap the process using shared cleanup (T036)
        retcode = proc.poll()
        if retcode is None:
            cleanup_process_group(
                proc,
                grace_period=self._grace_period,
                kill_timeout=self._kill_timeout,
            )

        return self._finalize(turn_id)

    def _process_fixture_response(
        self,
        response: Dict[str, Any],
        turn_id: str,
        request_link: Any,
        stdout_link: Any,
        stderr_link: Any,
    ) -> None:
        """Process a fixture response and populate normalized data."""
        exit_code = response.get("exit_code", 0)
        native_session = response.get("session_id", "")

        # Track native session continuity
        if native_session:
            if self._native_session_id is None:
                self._native_session_id = native_session
            elif self._native_session_id != native_session:
                self._failures.append({
                    "code": "SESSION_MISMATCH",
                    "phase": "execute",
                    "field": "session_id",
                    "message": f"Native session ID changed from {self._native_session_id} to {native_session}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })

        # Process transcript events
        for event in response.get("transcript_events", []):
            try:
                entry = self._normalize_event(event, turn_id)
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

        # Process workspace changes
        workspace = response.get("workspace_changes", [])
        for change in workspace:
            if change.get("path") is None:
                self._failures.append({
                    "code": "WORKSPACE_NORMALIZATION_FAILURE",
                    "phase": "normalize",
                    "field": "workspace",
                    "message": "Malformed workspace change entry: missing path",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })
            else:
                self._workspace_artifacts.append({
                    "path": change["path"],
                    "content": change.get("content", ""),
                })

        # Process raw artifacts from fixture
        for artifact in response.get("raw_artifacts", []):
            content = artifact.get("content", "")
            path_name = artifact.get("path", f"artifact_{len(self._raw_evidence_refs)}")
            try:
                link = self._capture.capture_string(
                    content,
                    filename=path_name,
                )
                self._raw_evidence_refs.append({
                    "raw_id": link.raw_id,
                    "path": link.relative_path,
                    "content_hash": link.content_hash,
                })
            except Exception:
                self._failures.append({
                    "code": "RAW_CAPTURE_FAILURE",
                    "phase": "capture",
                    "field": "raw_artifact",
                    "message": f"Failed to capture raw artifact: {path_name}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                })

        # Process economics
        usage = response.get("usage")
        if usage is None:
            self._economics_data = economics_unavailable(
                capability_gap="no_economics_endpoint",
            )
        elif isinstance(usage, dict):
            self._economics_data = economics_observed(
                value=usage,
                capture_time=_now_iso(),
            )
        else:
            self._economics_data = economics_unavailable(
                reason=f"Malformed usage data: expected dict, got {type(usage).__name__}",
            )
            self._failures.append({
                "code": "USAGE_NORMALIZATION_FAILURE",
                "phase": "normalize",
                "field": "economics",
                "message": "Usage data is not a valid dict",
                "raw_links": [],
                "capture_time": _now_iso(),
                "recoverable": False,
            })

        # Check for non-zero exit
        if exit_code != 0 and self._status == "completed":
            self._status = "failed_attributable"

    def _normalize_event(
        self,
        event: Dict[str, Any],
        turn_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Normalize a native event into a standardized transcript entry."""
        role = event.get("role", "")
        content = event.get("content", "")
        event_id = event.get("id", f"evt-{turn_id}-{len(self._transcript_entries)}")
        timestamp = event.get("timestamp")

        # Map native roles to EventKind
        role_map = {
            "user": "user",
            "assistant": "assistant",
            "reasoning": "reasoning",
            "tool_call": "tool_call",
            "tool_result": "tool_result",
            "system": "state",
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

    def _finalize(self, turn_id: str) -> Dict[str, Any]:
        """Build and write the standard outputs, return result summary.

        If identity is unattributable, no normalized outputs are written.
        """
        # Build execution result
        total_elapsed = time.monotonic() - self._monotonic_start
        exec_result = {
            "contract": {"major": 1, "minor": 0},
            "status": self._status,
            "timing": {
                "configured": {
                    "turn_timeout": self._turn_timeout,
                    "run_deadline": self._run_deadline,
                },
                "measured": {
                    "last_turn_elapsed": round(self._last_turn_elapsed, 3),
                    "total_run_elapsed": round(total_elapsed, 3),
                },
            },
            "failures": self._failures,
        }

        # Build normalized run
        observed_model = "test-model-v1"
        norm_run = {
            "contract": {"major": 1, "minor": 0},
            "framework_run_id": self._run_id,
            "adapter_kind": "subprocess_per_turn",
            "adapter_version": "0.1.0",
            "requested_model": "test-model",
            "observed_model": {"state": "observed", "value": observed_model},
            "economics": self._economics_data or economics_pending(
                reason="Usage not yet available",
            ),
            "capability_gaps": [],
        }

        # Build workspace manifest
        ws_manifest = {
            "contract": {"major": 1, "minor": 0},
            "artifacts": self._workspace_artifacts,
        }

        # Write outputs
        try:
            self._writer.write_all(
                normalized_run=norm_run,
                transcript_entries=self._transcript_entries,
                workspace_manifest=ws_manifest,
                execution_result=exec_result,
            )
        except (RuntimeError, ValueError):
            # Identity unattributable — no outputs written
            pass

        return {
            "status": self._status,
            "run_id": self._run_id,
            "run_dir": str(self._run_root),
            "timing": {
                "configured": {
                    "turn_timeout": self._turn_timeout,
                    "run_deadline": self._run_deadline,
                },
                "measured": {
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

    # ------------------------------------------------------------------
    # Matrix arm evidence (T022 — US4)
    # ------------------------------------------------------------------

    def to_matrix_arm_inputs(self) -> Dict[str, Any]:
        """Return adapter state in matrix-arm-compatible format."""
        from context_eval.contract import economics_pending

        norm_run = {
            "contract": {"major": 1, "minor": 2},
            "framework_run_id": self._run_id,
            "adapter_kind": "subprocess_per_turn",
            "adapter_version": "0.1.0",
            "requested_model": "test-model",
            "observed_model": {"state": "observed", "value": "test-model-v1"},
            "economics": self._economics_data or economics_pending(
                reason="Usage not yet available",
            ),
            "capability_gaps": [],
        }

        exec_result = {
            "contract": {"major": 1, "minor": 2},
            "status": self._status,
            "failures": list(self._failures),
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
                "adapter_kind": "subprocess_per_turn",
                "adapter_version": "0.1.0",
                "run_id": self._run_id,
            },
            "capability_gaps": list(self._failures),
        }
