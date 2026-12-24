"""Opt-in local OpenCode real compatibility check.

This module provides a maintainer-only diagnostic command that runs one
minimal provider-backed OpenCode task. It:

- Reads OPENCODE_API_KEY from the environment (already-set or from .env).
- Performs a single bounded turn through the real opencode-ai SDK against
  the local loopback server.
- Writes a local evidence bundle with normal run evidence and limited
  provenance.
- Has distinct success, unavailable, and failure outcomes.
- Never prints, copies, stages, or records the configured API key.
- Includes a deterministic post-run scan for the exact configured key
  in generated output.

This is NOT a CI acceptance gate. It is a local maintainer diagnostic only.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from context_eval.adapters.opencode import (
    ADAPTER_KIND,
    ADAPTER_VERSION,
    OpenCodeAdapter,
)
from context_eval.contract import (
    ECONOMICS_UPDATES,
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
)
from context_eval.orchestrator import analyze_normalized_evidence
from context_eval.writer import write_report_pair

CANARY_KEY = "sk-test-opencode-live-check-canary-0000"

# Standard output filenames that may contain evidence
_STANDARD_OUTPUTS = [
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
    EXECUTION_RESULT,
    ECONOMICS_UPDATES,
]


class LiveCheckResult:
    """Result of a live compatibility check.

    Attributes:
        outcome: One of "success", "unavailable", "failure".
        message: Human-readable description.
        run_dir: Path to the evidence bundle directory (if created).
    """

    def __init__(
        self,
        outcome: str,
        message: str,
        run_dir: Optional[str] = None,
        delivery_evidence: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.outcome = outcome
        self.message = message
        self.run_dir = run_dir
        self.delivery_evidence = delivery_evidence or {}

    @property
    def exit_code(self) -> int:
        return {"success": 0, "unavailable": 2, "failure": 1}.get(self.outcome, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "outcome": self.outcome,
            "message": self.message,
            "run_dir": self.run_dir,
            "delivery_evidence": self.delivery_evidence,
        }


def _has_api_key() -> bool:
    """Check if OPENCODE_API_KEY is set in the environment."""
    key = os.environ.get("OPENCODE_API_KEY", "")
    return bool(key.strip())


def _read_env_key() -> Optional[str]:
    """Read the API key from the environment or .env file.

    Never prints or logs the key value.
    """
    key = os.environ.get("OPENCODE_API_KEY", "")
    if key.strip():
        return key.strip()

    # Try reading from .env in the repo root
    env_path = pathlib.Path(".env")
    if env_path.exists():
        try:
            for line in env_path.read_text().splitlines():
                line = line.strip()
                if line.startswith("OPENCODE_API_KEY="):
                    value = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if value:
                        return value
        except (OSError, IOError):
            pass
    return None


def _exact_key_leak_scan(key: str, run_dir: pathlib.Path) -> List[Dict[str, Any]]:
    """Recursively scan all files under run_dir for the exact configured key.

    Covers normalized outputs, raw/, raw_evidence/, and any metadata or log
    files the command retains. Returns a list of leak detections (empty list
    = no leak). The key value is never printed or exposed in the return value.
    """
    leaks: List[Dict[str, Any]] = []
    if not run_dir.exists():
        return leaks

    key_bytes = key.encode("utf-8")
    import base64

    key_b64 = base64.b64encode(key_bytes)

    for filepath in run_dir.rglob("*"):
        if not filepath.is_file():
            continue
        try:
            content = filepath.read_bytes()
            rel = str(filepath.relative_to(run_dir))
            if key_bytes in content:
                leaks.append(
                    {
                        "file": rel,
                        "detected": True,
                    }
                )
            if key_b64 in content:
                leaks.append(
                    {
                        "file": rel,
                        "detected": True,
                        "encoding": "base64",
                    }
                )
        except (OSError, IOError):
            continue

    return leaks


def _validate_evidence_allowlist(run_dir: pathlib.Path) -> List[str]:
    """Validate that generated output contains only allowed evidence.

    Returns a list of violations (empty list = clean).
    """
    violations: List[str] = []

    for filename in _STANDARD_OUTPUTS:
        filepath = run_dir / filename
        if not filepath.exists():
            continue
        try:
            text = filepath.read_text()
            # Check for common disallowed patterns
            disallowed = [
                "OPENCODE_API_KEY",
                "api_key",
                "api-key",
                "authorization",
                "x-api-key",
            ]
            for pattern in disallowed:
                if pattern.lower() in text.lower():
                    violations.append(
                        f"{filename}: contains potential credential pattern '{pattern}'"
                    )
        except (OSError, IOError):
            continue

    return violations


def run_offline_canary(
    canary_key: str = CANARY_KEY,
) -> Tuple[bool, List[str]]:
    """Run the fixture-canary test without a real provider call.

    Uses the offline fixture to generate evidence, then scans for the
    canary key in all output. Returns (passed, violations).
    """
    from context_eval.fixtures.opencode_fixture import (
        start_server,
        stop_server,
    )

    port, server = start_server(host="127.0.0.1", port=0, mode="success")
    endpoint = f"http://127.0.0.1:{port}"
    run_root = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_canary_"))

    try:
        adapter = OpenCodeAdapter(run_root=run_root, endpoint=endpoint, turn_timeout=10.0)
        adapter.reserve_identity(
            adapter_kind="opencode",
            adapter_version="0.1.0",
            requested_model="test-model",
        )
        adapter.run(
            user_text="Canary test",
            model_id="test-model",
            provider_id="test-provider",
        )

        # Inject the canary key into a retained raw evidence location
        raw_dir = run_root / "raw" / "run-canary"
        raw_dir.mkdir(parents=True, exist_ok=True)
        (raw_dir / "canary_leak.txt").write_text(f"This file contains the canary key: {canary_key}")

        leaks = _exact_key_leak_scan(canary_key, run_root)
        violations = _validate_evidence_allowlist(run_root)

        passed = len(leaks) > 0 and len(violations) == 0
        return passed, [
            f"{len(leaks)} leak(s) detected" if leaks else "No leaks detected",
        ] + violations
    finally:
        stop_server(server)
        import shutil

        shutil.rmtree(run_root, ignore_errors=True)


def run_live_check(
    *,
    user_text: str = "Hello, what is 2+2?",
    model_id: str = "claude-sonnet-4-20250514",
    provider_id: str = "anthropic",
) -> LiveCheckResult:
    """Run the opt-in real provider-backed OpenCode compatibility check.

    This is the maintainer-only live diagnostic. It requires a configured
    OPENCODE_API_KEY and real OpenCode installation.

    Args:
        user_text: The user message to send.
        model_id: Model identifier to request.
        provider_id: Provider identifier.

    Returns:
        A LiveCheckResult with outcome and details.
    """
    # Check prerequisites
    api_key = _read_env_key()
    if api_key is None:
        return LiveCheckResult(
            outcome="unavailable",
            message="OPENCODE_API_KEY not configured. Set it in the "
            "environment or create a .env file with OPENCODE_API_KEY=<key> "
            "at the repository root.",
        )

    if not api_key.strip():
        return LiveCheckResult(
            outcome="unavailable",
            message="OPENCODE_API_KEY is set but empty. Provide a valid API key.",
        )

    # Create isolated evidence and server directories
    evidence_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_live_"))
    server_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_live_server_"))

    adapter = OpenCodeAdapter(
        run_root=evidence_dir,
        turn_timeout=30.0,
    )

    try:
        # Start real opencode serve through the adapter's managed method
        endpoint, error_hint = adapter.start_real_server(workspace_dir=server_dir, api_key=api_key)
        if endpoint is None:
            outcome = "unavailable" if error_hint == "not_found" else "failure"
            return LiveCheckResult(
                outcome=outcome,
                message="opencode is not installed or not available on PATH.",
            )

        adapter.reserve_identity(
            adapter_kind=ADAPTER_KIND,
            adapter_version=ADAPTER_VERSION,
            requested_model=model_id,
        )
        result = adapter.run(
            user_text=user_text,
            model_id=model_id,
            provider_id=provider_id,
        )

        # Post-run exact key leak guard
        leaks = _exact_key_leak_scan(api_key, evidence_dir)
        if leaks:
            return LiveCheckResult(
                outcome="failure",
                message=f"Credential leak detected: {len(leaks)} file(s) "
                f"contain the configured API key. Evidence retained for "
                f"inspection at {evidence_dir}.",
                run_dir=str(evidence_dir),
            )

        status = result.get("status", "unknown")
        if status == "completed":
            try:
                normalized = json.loads((evidence_dir / NORMALIZED_RUN).read_text())
            except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
                return LiveCheckResult(
                    outcome="failure",
                    message=f"Cannot read normalized run evidence: {exc}",
                    run_dir=str(evidence_dir),
                )
            report_output = write_report_pair(
                evidence_dir,
                analyze_normalized_evidence(
                    {**normalized, "status": status, "capture_context": {"live": True}}
                ),
            )
            leaks = _exact_key_leak_scan(api_key, evidence_dir)
            if leaks:
                return LiveCheckResult(
                    outcome="failure",
                    message="Credential scan rejected retained report output.",
                    run_dir=str(evidence_dir),
                    delivery_evidence={"report_complete": False},
                )
            if not report_output["complete"]:
                return LiveCheckResult(
                    outcome="failure",
                    message="Live run completed but report generation failed.",
                    run_dir=str(evidence_dir),
                    delivery_evidence={
                        "report_complete": False,
                        "failures": report_output["failures"],
                    },
                )
            return LiveCheckResult(
                outcome="success",
                message="OpenCode real provider check completed successfully.",
                run_dir=str(evidence_dir),
                delivery_evidence={
                    "report_complete": True,
                    "report_json": report_output["paths"]["json"],
                    "report_markdown": report_output["paths"]["markdown"],
                    "live": True,
                },
            )
        elif status == "failed_attributable":
            return LiveCheckResult(
                outcome="failure",
                message=f"Provider reported an error. See evidence at {evidence_dir}.",
                run_dir=str(evidence_dir),
            )
        else:
            return LiveCheckResult(
                outcome="failure",
                message=f"Check failed with status: {status}. See evidence at {evidence_dir}.",
                run_dir=str(evidence_dir),
            )

    except Exception:
        return LiveCheckResult(
            outcome="failure",
            message="Live check failed unexpectedly. Check server logs.",
            run_dir=str(evidence_dir) if evidence_dir.exists() else None,
        )
    finally:
        if adapter:
            try:
                adapter._stop_server()
            except Exception:
                pass
        import shutil

        shutil.rmtree(server_dir, ignore_errors=True)
