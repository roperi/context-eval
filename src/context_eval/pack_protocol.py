"""Bounded single-JSON request/response extension process boundary."""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import signal
import subprocess
import time
import uuid
from typing import Any

from context_eval.evidence import RawArtifactCapture
from context_eval.pack_contract import (
    PACK_PROTOCOL_MAJOR,
    PACK_PROTOCOL_MINOR,
    ExtensionResult,
    PackFailure,
    PackManifest,
)

_REQUIRED_REQUEST_FIELDS = frozenset({
    "run_id", "resolved_pack", "fixture", "task",
    "workspace", "normalized_artifacts", "execution_result", "transcript_links",
})

# Reference-evaluation fields that are verifier-only: they must never appear in
# a request targeting an agent workspace (AC-2.2 isolation boundary).
_VERIFIER_ONLY_REQUEST_FIELDS = frozenset({
    "sealed_selector", "nearby_checks", "verifier_only_assets", "captured_patch",
})

_ALLOWED_RESPONSE_OUTCOMES = frozenset({"success", "failed", "error"})
_MAX_RAW_CAPTURE = 65536


def _validate_workspace_isolation(request: dict[str, Any]) -> PackFailure | None:
    """Reject requests that expose verifier-only assets to an agent workspace.

    A request may declare ``workspace_kind`` as ``agent`` or ``verifier``.
    Verifier-only fields (captured patch, sealed selector, nearby checks,
    verifier assets) are rejected for agent workspaces; a verifier-workspace
    request must carry the captured patch. Requests without a declared
    ``workspace_kind`` remain accepted for backward compatibility.
    """
    workspace_kind = request.get("workspace_kind")
    if workspace_kind is None:
        return None
    if workspace_kind not in ("agent", "verifier"):
        return PackFailure(
            "isolation",
            "workspace_kind",
            f"workspace_kind must be 'agent' or 'verifier', got {workspace_kind!r}",
            _now(),
        )
    exposed = sorted(_VERIFIER_ONLY_REQUEST_FIELDS & set(request))
    if workspace_kind == "agent" and exposed:
        return PackFailure(
            "isolation",
            "workspace_kind",
            (
                "reference-evaluation request would expose verifier-only fields "
                f"to an agent workspace: {exposed}"
            ),
            _now(),
        )
    if workspace_kind == "verifier" and "captured_patch" not in request:
        return PackFailure(
            "isolation",
            "request",
            "verifier-workspace request must include the captured patch",
            _now(),
        )
    return None


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _capture_link(
    capture: RawArtifactCapture | None, text: str, filename: str, maxlen: int = _MAX_RAW_CAPTURE
) -> tuple[dict[str, Any], ...]:
    if capture is None or not text.strip():
        return ()
    link = capture.capture_string(text[:maxlen], filename=filename)
    return (dataclasses.asdict(link),)


def _validate_response_envelope(response: Any, request_id: str, operation: str) -> PackFailure | None:
    if not isinstance(response, dict):
        return PackFailure("operation", "response", "response must be a JSON object", _now())
    proto = response.get("protocol")
    if not isinstance(proto, dict):
        return PackFailure("operation", "protocol", "response missing protocol field", _now())
    if proto.get("major") != PACK_PROTOCOL_MAJOR:
        return PackFailure(
            "operation", "protocol.major", "incompatible response protocol major", _now(),
        )
    resp_minor = proto.get("minor", 0)
    if not isinstance(resp_minor, int) or resp_minor > PACK_PROTOCOL_MINOR:
        return PackFailure(
            "operation", "protocol.minor",
            f"response protocol minor {resp_minor} exceeds supported {PACK_PROTOCOL_MINOR}", _now(),
        )
    if response.get("request_id") != request_id:
        return PackFailure(
            "operation", "request_id",
            "response request_id does not match the request", _now(),
        )
    if "operation" not in response:
        return PackFailure("operation", "operation", "response is missing 'operation' field", _now())
    if response.get("operation") != operation:
        return PackFailure(
            "operation", "operation",
            f"response operation '{response.get('operation')}' != requested '{operation}'", _now(),
        )
    if "outcome" not in response:
        return PackFailure("operation", "outcome", "response is missing 'outcome' field", _now())
    outcome = response.get("outcome")
    if outcome not in _ALLOWED_RESPONSE_OUTCOMES:
        return PackFailure(
            "operation", "outcome",
            f"response outcome must be one of {sorted(_ALLOWED_RESPONSE_OUTCOMES)}", _now(),
        )
    if outcome == "success":
        result = response.get("result")
        if not isinstance(result, dict):
            return PackFailure(
                "operation", "result",
                "success response must include a 'result' mapping", _now(),
            )
        required_result_keys = {"metrics", "verdicts", "classifications", "diagnostics"}
        if not any(k in result for k in required_result_keys):
            return PackFailure(
                "operation", "result",
                f"result must contain at least one of {sorted(required_result_keys)}", _now(),
            )
    return None


def build_request(
    operation: str,
    *,
    run_id: str,
    resolved_pack: dict[str, Any],
    fixture: str,
    task: str,
    workspace: str,
    normalized_artifacts: dict[str, Any],
    execution_result: dict[str, Any],
    transcript_links: list[str],
    workspace_kind: str | None = None,
    captured_patch: str | None = None,
    sealed_selector: str | None = None,
    nearby_checks: list[str] | None = None,
    verifier_only_assets: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    request_id = str(uuid.uuid4())
    payload = {
        "protocol": {"major": PACK_PROTOCOL_MAJOR, "minor": PACK_PROTOCOL_MINOR},
        "request_id": request_id,
        "operation": operation,
        "run_id": run_id,
        "resolved_pack": resolved_pack,
        "fixture": fixture,
        "task": task,
        "workspace": workspace,
        "normalized_artifacts": normalized_artifacts,
        "execution_result": execution_result,
        "transcript_links": transcript_links,
    }
    if workspace_kind is not None:
        payload["workspace_kind"] = workspace_kind
    if captured_patch is not None:
        payload["captured_patch"] = captured_patch
    if sealed_selector is not None:
        payload["sealed_selector"] = sealed_selector
    if nearby_checks is not None:
        payload["nearby_checks"] = nearby_checks
    if verifier_only_assets is not None:
        payload["verifier_only_assets"] = verifier_only_assets
    return request_id, payload


def _terminate_process_group(proc: subprocess.Popen) -> None:
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError, AttributeError):
        try:
            proc.kill()
        except Exception:
            pass


def invoke_extension(
    manifest: PackManifest,
    operation: str,
    request: dict[str, Any],
    *,
    cwd: pathlib.Path,
    capture: RawArtifactCapture | None = None,
) -> ExtensionResult | PackFailure:
    if operation not in manifest.operations:
        return PackFailure(
            "operation", "operation", "operation is not declared by the manifest", _now()
        )

    missing = _REQUIRED_REQUEST_FIELDS - set(request.keys())
    if missing:
        return PackFailure(
            "operation", "request",
            f"request missing required fields: {sorted(missing)}", _now(),
        )

    isolation_failure = _validate_workspace_isolation(request)
    if isolation_failure is not None:
        return isolation_failure

    request_id, payload = build_request(
        operation,
        run_id=request["run_id"],
        resolved_pack=request["resolved_pack"],
        fixture=request["fixture"],
        task=request["task"],
        workspace=request["workspace"],
        normalized_artifacts=request["normalized_artifacts"],
        execution_result=request["execution_result"],
        transcript_links=request["transcript_links"],
        workspace_kind=request.get("workspace_kind"),
        captured_patch=request.get("captured_patch"),
        sealed_selector=request.get("sealed_selector"),
        nearby_checks=request.get("nearby_checks"),
        verifier_only_assets=request.get("verifier_only_assets"),
    )

    proc: subprocess.Popen | None = None
    try:
        proc = subprocess.Popen(
            list(manifest.command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            text=True,
            start_new_session=True,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        try:
            stdout_bytes, stderr_bytes = proc.communicate(
                input=json.dumps(payload),
                timeout=manifest.deadline_seconds or 30,
            )
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            proc.wait(timeout=5)
            raise

    except subprocess.TimeoutExpired as exc:
        stderr_text = (exc.stderr or "")[:4096] if isinstance(exc.stderr, str) else ""
        raw_links = _capture_link(capture, stderr_text, "extension_stderr.txt")
        return PackFailure(
            "operation", "deadline", "extension timed out", _now(),
            raw_links=raw_links or ({"stderr": stderr_text},),
        )

    stdout_text = stdout_bytes if isinstance(stdout_bytes, str) else ""
    stderr_text = stderr_bytes if isinstance(stderr_bytes, str) else ""

    if proc.returncode:
        raw_links = _capture_link(capture, stderr_text, "extension_stderr.txt")
        return PackFailure(
            "operation", "exit_code",
            f"extension exited {proc.returncode}", _now(),
            raw_links=raw_links or ({"stderr": stderr_text[:4096]},),
        )

    lines = [line for line in stdout_text.splitlines() if line.strip()]
    if len(lines) != 1:
        raw_links = _capture_link(capture, stdout_text, "extension_stdout.txt")
        return PackFailure(
            "operation", "stdout",
            "extension must emit exactly one JSON response", _now(),
            raw_links=raw_links or ({"stdout": stdout_text[:4096]},),
        )

    try:
        response = json.loads(lines[0])
    except json.JSONDecodeError:
        raw_links = _capture_link(capture, lines[0], "extension_malformed_response.txt")
        return PackFailure(
            "operation", "stdout", "extension response is malformed JSON", _now(),
            raw_links=raw_links or ({"stdout": lines[0][:4096]},),
        )

    envelope_failure = _validate_response_envelope(response, request_id, operation)
    if envelope_failure is not None:
        raw_links = _capture_link(capture, lines[0], "extension_invalid_response.txt")
        return PackFailure(
            envelope_failure.phase, envelope_failure.field,
            envelope_failure.reason, envelope_failure.capture_time,
            raw_links=raw_links,
        )

    response_raw_links = _capture_link(capture, lines[0], "extension_response.json")
    diag_raw_links = _capture_link(capture, stderr_text, "extension_diagnostics.txt")

    return ExtensionResult(
        operation=operation,
        response=response,
        raw_response=response,
        diagnostics={"stderr": stderr_text[:4096]},
        raw_links=response_raw_links + diag_raw_links,
        request_id=request_id,
    )
