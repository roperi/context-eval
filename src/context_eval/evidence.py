"""Evidence: raw-artifact capture, run-identity reservation, and provenance.

This module handles stable ID allocation, raw evidence storage beneath the
run root's raw/ tree, content hashing, MIME/capture metadata, and structured
missing-provenance failures.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional

from context_eval.contract import (
    ECONOMICS_UPDATES,
    SUPPORTED_MAJOR_VERSION,
    SUPPORTED_MINOR_VERSION,
    ControlledVariable,
    MatrixArm,
    NormalizedEvidence,
    RawLink,
)
from context_eval.pack_contract import ExtensionResult, PackFailure, PackIdentity, PackManifest

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

RAW_DIR = "raw"
DEFAULT_BLOCK_SIZE = 65536
DEFAULT_ECO_MAX_ATTEMPTS = 5
DEFAULT_ECO_DEADLINE_MS = 5000
DEFAULT_ECO_RETRY_INTERVAL_MS = 200


def pack_provenance(identity: PackIdentity, manifest: PackManifest) -> Dict[str, Any]:
    """Build additive provenance; callers retain ownership of standard outputs."""
    return {
        "declared_source": identity.declared_source,
        "requested_revision": identity.requested_revision,
        "resolved_revision": identity.resolved_revision,
        "manifest_identity": manifest.identity,
        "manifest_version": manifest.version,
        "manifest_contract": dict(manifest.contract),
        "fixtures": dict(manifest.fixtures),
        "tasks": dict(manifest.tasks),
        "command": list(manifest.command),
        "operations": sorted(manifest.operations),
        "capabilities": list(manifest.capabilities),
    }


def extension_evidence(result: ExtensionResult | PackFailure) -> Dict[str, Any]:
    """Serialize extension-owned results/failures as an additive evidence value."""
    if isinstance(result, PackFailure):
        return {"extension_results": [], "pack_failures": [result.to_dict()]}
    return {"extension_results": [{
        "operation": result.operation, "response": dict(result.response),
        "raw_response": dict(result.raw_response), "diagnostics": dict(result.diagnostics),
        "raw_links": list(result.raw_links),
        "request_id": result.request_id,
    }], "pack_failures": []}

# ---------------------------------------------------------------------------
# Stable ID allocation
# ---------------------------------------------------------------------------

# Global counter for monotonic raw IDs within a process (used when no
# persistent counter is available). Each run gets its own counter.
_run_counters: Dict[str, int] = {}


def _next_raw_id(run_id: str) -> str:
    """Allocate a stable monotonic raw ID within a run."""
    _run_counters.setdefault(run_id, 0)
    _run_counters[run_id] += 1
    return f"raw-{_run_counters[run_id]:04d}"


def allocate_stable_id(run_id: str) -> str:
    """Allocate a stable raw artifact ID for the given run.

    IDs are monotonic within the run and stable across the process
    lifetime.
    """
    return _next_raw_id(run_id)


def reset_counters(run_id: str) -> None:
    """Reset the counter for a run (used in testing)."""
    _run_counters.pop(run_id, None)


# ---------------------------------------------------------------------------
# Content hashing
# ---------------------------------------------------------------------------

def compute_content_hash(data: bytes, /) -> str:
    """Compute a SHA-256 content hash and return it as 'sha256:<hex>'."""
    digest = hashlib.sha256(data).hexdigest()
    return f"sha256:{digest}"


def compute_file_hash(path: pathlib.Path, /) -> str:
    """Compute the SHA-256 hash of a file's contents."""
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(DEFAULT_BLOCK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return f"sha256:{hasher.hexdigest()}"


# ---------------------------------------------------------------------------
# MIME type helpers
# ---------------------------------------------------------------------------

_MIME_GUESS: Dict[str, str] = {
    ".json": "application/json",
    ".jsonl": "application/jsonl",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".md": "text/markdown",
    ".html": "text/html",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".pdf": "application/pdf",
    ".yaml": "application/x-yaml",
    ".yml": "application/x-yaml",
    ".csv": "text/csv",
    ".ndjson": "application/x-ndjson",
}


def guess_mime(path: pathlib.Path, default: str = "application/octet-stream") -> str:
    """Guess the MIME type from a file extension.

    Uses a built-in extension map. Returns *default* for unknown
    extensions.
    """
    return _MIME_GUESS.get(path.suffix.lower(), default)


# ---------------------------------------------------------------------------
# Path safety checks
# ---------------------------------------------------------------------------

def _check_no_path_traversal(root: pathlib.Path, target: pathlib.Path) -> None:
    """Raise ValueError if *target* resolves outside *root*."""
    resolved = target.resolve()
    root_resolved = root.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        raise ValueError(
            f"Path traversal detected: {target} resolves outside {root}"
        ) from None


def _check_no_symlink_escape(root: pathlib.Path, target: pathlib.Path) -> None:
    """Raise ValueError if any component of *target* is a symlink pointing
    outside *root*."""
    resolved = target.resolve()
    if resolved != target:  # symlink resolved to a different path
        try:
            resolved.relative_to(root.resolve())
        except ValueError:
            raise ValueError(
                f"Symlink escape detected: {target} -> {resolved} is outside {root}"
            ) from None


# ---------------------------------------------------------------------------
# Raw artifact capture
# ---------------------------------------------------------------------------

class RawArtifactCapture:
    """Captures raw evidence under a run root's raw/ tree.

    Allocates stable raw IDs, writes content beneath *run_root*/raw/,
    computes content hashes, and returns RawLink references.
    """

    def __init__(self, run_root: pathlib.Path, run_id: str) -> None:
        self._run_root = run_root.resolve()
        self._run_id = run_id
        self._raw_dir = self._run_root / RAW_DIR
        self._raw_dir.mkdir(parents=True, exist_ok=True)

    @property
    def raw_dir(self) -> pathlib.Path:
        return self._raw_dir

    @property
    def run_id(self) -> str:
        return self._run_id

    def _validate_filename(self, filename: str) -> pathlib.Path:
        """Validate *filename* is safe: not absolute, no traversal, no symlink escape.

        Returns the resolved artifact path. Raises ValueError on any violation.
        """
        if os.path.isabs(filename):
            raise ValueError(
                f"Absolute filename rejected: {filename!r}; "
                f"raw artifacts must be relative paths"
            )
        p = pathlib.PurePosixPath(filename)
        if ".." in p.parts:
            raise ValueError(
                f"Path traversal rejected: {filename!r}; "
                f"raw artifact filenames must not contain '..'"
            )
        artifact_dir = self._raw_dir / self._run_id
        artifact_path = (artifact_dir / filename).resolve()
        _check_no_path_traversal(self._run_root, artifact_path)
        _check_no_symlink_escape(self._run_root, artifact_path)
        return artifact_path

    def capture_bytes(
        self,
        data: bytes,
        *,
        filename: str,
        mime_type: Optional[str] = None,
    ) -> RawLink:
        """Capture a bytes payload as a raw artifact.

        Writes *data* to ``raw/<run_id>/<filename>``, computes the
        content hash, and returns a RawLink referencing it.
        """
        artifact_path = self._validate_filename(filename)
        artifact_path.parent.mkdir(parents=True, exist_ok=True)

        # Write the data
        artifact_path.write_bytes(data)

        # Compute metadata
        content_hash = compute_content_hash(data)
        if mime_type is None:
            mime_type = guess_mime(artifact_path)

        raw_id = allocate_stable_id(self._run_id)
        relative = pathlib.Path(RAW_DIR) / self._run_id / filename
        capture_time = _now_iso()

        return RawLink(
            raw_id=raw_id,
            relative_path=str(relative),
            mime_type=mime_type,
            content_hash=content_hash,
            capture_time=capture_time,
        )

    def capture_file(
        self,
        source_path: pathlib.Path,
        *,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
    ) -> RawLink:
        """Copy an existing file as a raw artifact.

        Copies *source_path* to the raw area, computes its content hash,
        and returns a RawLink. Raises ValueError if the source path
        traverses outside the run root or uses symlink escape.
        """
        safe_path = source_path.resolve()
        _check_no_path_traversal(self._run_root, source_path)
        _check_no_symlink_escape(self._run_root, source_path)

        artifact_dir = self._raw_dir / self._run_id
        artifact_dir.mkdir(parents=True, exist_ok=True)

        dest_filename = filename if filename else safe_path.name
        dest_path = artifact_dir / dest_filename
        shutil.copy2(safe_path, dest_path)

        content_hash = compute_file_hash(dest_path)
        if mime_type is None:
            mime_type = guess_mime(dest_path)

        raw_id = allocate_stable_id(self._run_id)
        relative = pathlib.Path(RAW_DIR) / self._run_id / dest_filename
        capture_time = _now_iso()

        return RawLink(
            raw_id=raw_id,
            relative_path=str(relative),
            mime_type=mime_type,
            content_hash=content_hash,
            capture_time=capture_time,
        )

    def capture_string(
        self,
        text: str,
        *,
        filename: str,
        mime_type: str = "text/plain",
        encoding: str = "utf-8",
    ) -> RawLink:
        """Capture a string as a raw artifact."""
        return self.capture_bytes(
            text.encode(encoding),
            filename=filename,
            mime_type=mime_type,
        )

    def list_raw_artifacts(self) -> List[pathlib.Path]:
        """List all raw artifact files under this run's raw directory."""
        artifact_dir = self._raw_dir / self._run_id
        if not artifact_dir.exists():
            return []
        return sorted(artifact_dir.iterdir())

    def verify_artifact_exists(self, link: RawLink) -> bool:
        """Verify that a raw artifact referenced by *link* still exists."""
        full_path = self._run_root / link.relative_path
        if not full_path.exists():
            return False
        current_hash = compute_file_hash(full_path)
        return current_hash == link.content_hash


# ---------------------------------------------------------------------------
# Run-identity reservation (T012)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class LaunchReceipt:
    """Durable launch receipt written before fixture start.

    Records the framework run ID, adapter kind/version, requested model,
    immutable request description, workspace target, wall-clock start, and
    monotonic start.
    """
    framework_run_id: str
    adapter_kind: str
    adapter_version: str
    requested_model: str
    request_description: str
    workspace_target: str
    wall_clock_start: str  # ISO-8601
    monotonic_start_ns: int


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class RunIdentity:
    """Manages run-identity reservation and receipt persistence.

    The identity receipt is written *before* the fixture is launched and
    is the durable evidence that a framework run identity was established.
    """

    def __init__(self, run_root: pathlib.Path, run_id: str) -> None:
        self._run_root = run_root.resolve()
        self._run_id = run_id
        self._receipt_dir = self._run_root / "raw_evidence"
        self._receipt_path = self._receipt_dir / "launch_receipt.json"
        self._reserved: bool = False

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def receipt_path(self) -> pathlib.Path:
        return self._receipt_path

    @property
    def is_reserved(self) -> bool:
        return self._reserved

    def reserve(
        self,
        adapter_kind: str,
        adapter_version: str,
        requested_model: str,
        request_description: str,
        workspace_target: str,
    ) -> LaunchReceipt:
        """Durably reserve a framework run identity.

        Writes the launch receipt before returning. Raises RuntimeError if
        the identity was already reserved or the receipt path already exists.
        """
        if self._reserved:
            raise RuntimeError(f"Run identity already reserved for {self._run_id}")

        if self._receipt_path.exists():
            raise RuntimeError(
                f"Launch receipt already exists at {self._receipt_path}"
            )

        receipt = LaunchReceipt(
            framework_run_id=self._run_id,
            adapter_kind=adapter_kind,
            adapter_version=adapter_version,
            requested_model=requested_model,
            request_description=request_description,
            workspace_target=workspace_target,
            wall_clock_start=_now_iso(),
            monotonic_start_ns=time.monotonic_ns(),
        )

        # Write durably
        self._receipt_dir.mkdir(parents=True, exist_ok=True)
        self._receipt_path.write_text(
            json.dumps(self._receipt_to_dict(receipt), indent=2) + "\n"
        )

        self._reserved = True
        return receipt

    def load_receipt(self) -> Optional[LaunchReceipt]:
        """Load the launch receipt if it exists."""
        if not self._receipt_path.exists():
            return None
        data = json.loads(self._receipt_path.read_text())
        return self._dict_to_receipt(data)

    def unreserve(self) -> None:
        """Mark the identity as not reserved (used for cleanup)."""
        self._reserved = False

    @staticmethod
    def _receipt_to_dict(receipt: LaunchReceipt) -> Dict[str, Any]:
        return {
            "contract": {
                "major": SUPPORTED_MAJOR_VERSION,
                "minor": SUPPORTED_MINOR_VERSION,
            },
            "framework_run_id": receipt.framework_run_id,
            "adapter_kind": receipt.adapter_kind,
            "adapter_version": receipt.adapter_version,
            "requested_model": receipt.requested_model,
            "request_description": receipt.request_description,
            "workspace_target": receipt.workspace_target,
            "wall_clock_start": receipt.wall_clock_start,
            "monotonic_start_ns": receipt.monotonic_start_ns,
        }

    @staticmethod
    def _dict_to_receipt(data: Dict[str, Any]) -> LaunchReceipt:
        return LaunchReceipt(
            framework_run_id=data["framework_run_id"],
            adapter_kind=data["adapter_kind"],
            adapter_version=data["adapter_version"],
            requested_model=data["requested_model"],
            request_description=data["request_description"],
            workspace_target=data["workspace_target"],
            wall_clock_start=data["wall_clock_start"],
            monotonic_start_ns=data["monotonic_start_ns"],
        )


# ---------------------------------------------------------------------------
# Bounded economics collection (T033)
# ---------------------------------------------------------------------------


class EconomicsCollector:
    """Bounded polling economics collector with fixed attempts/deadline.

    Collects usage data from a supplier function using fixed-attempt and
    fixed-monotonic-deadline bounds. Records collection evidence as raw
    artifacts and returns observed, pending, or unavailable outcomes.
    """

    def __init__(
        self,
        capture: RawArtifactCapture,
        run_id: str,
        *,
        max_attempts: int = DEFAULT_ECO_MAX_ATTEMPTS,
        deadline_ms: int = DEFAULT_ECO_DEADLINE_MS,
        retry_interval_ms: int = DEFAULT_ECO_RETRY_INTERVAL_MS,
    ) -> None:
        self._capture = capture
        self._run_id = run_id
        self._max_attempts = max_attempts
        self._deadline_ns = deadline_ms * 1_000_000
        self._retry_interval_s = retry_interval_ms / 1000.0

    def collect(
        self,
        supplier,
        *,
        observed_callback=None,
    ) -> Dict[str, Any]:
        """Poll *supplier* with bounded attempts and deadline.

        *supplier* is a zero-argument callable that returns either:
          - a dict with ``state: "observed"`` and ``value``,
          - a dict with ``state: "pending"``,
          - any other value (treated as unavailable).

        Returns a normalized economics dict (observed/pending/unavailable).
        """
        start_mono = time.monotonic_ns()
        deadline_mono = start_mono + self._deadline_ns

        attempt = 0
        last_response: Optional[Dict[str, Any]] = None

        while attempt < self._max_attempts and time.monotonic_ns() < deadline_mono:
            attempt += 1
            try:
                response = supplier()
            except Exception:
                continue

            if response is None:
                if attempt < self._max_attempts and time.monotonic_ns() < deadline_mono:
                    time.sleep(self._retry_interval_s)
                continue

            last_response = response
            state = response.get("state", "")

            if state == "observed":
                value = response.get("value")
                if isinstance(value, dict) and observed_callback:
                    observed_callback(value)
                # Wrap in a standard economics-observed shape
                from context_eval.contract import economics_observed
                return economics_observed(
                    value=value or {},
                    capture_time=_now_iso(),
                )

            if state == "pending":
                # Continue polling if we still have attempts and time
                if attempt < self._max_attempts and time.monotonic_ns() < deadline_mono:
                    time.sleep(self._retry_interval_s)
                continue

            # Any other state or value
            break

        # After bounded collection, determine outcome
        if last_response and last_response.get("state") == "pending":
            from context_eval.contract import economics_pending
            return economics_pending(
                reason=last_response.get("message", "Usage not yet published after bounded collection"),
            )

        from context_eval.contract import economics_unavailable
        return economics_unavailable(
            reason=f"Usage unavailable after {attempt} attempt(s) within collection bound",
        )


# ---------------------------------------------------------------------------
# Append-only economics updates (T033)
# ---------------------------------------------------------------------------


class EconomicsUpdatesWriter:
    """Append-only, idempotent writer for ``economics_updates.jsonl``.

    Each update is a single contract-versioned JSON line. Duplicate raw
    usage (same content hash) does not produce a second update.
    """

    def __init__(self, run_root: pathlib.Path, run_id: str) -> None:
        self._run_root = run_root.resolve()
        self._run_id = run_id
        self._updates_path = self._run_root / ECONOMICS_UPDATES
        self._processed_hashes: set[str] = set()
        self._update_count: int = 0

        # Load existing processed hashes if file already exists
        if self._updates_path.exists():
            self._replay_existing()

    @property
    def updates_path(self) -> pathlib.Path:
        return self._updates_path

    @property
    def update_count(self) -> int:
        return self._update_count

    def _replay_existing(self) -> None:
        """Replay existing updates to rebuild processed hash set."""
        for line in self._updates_path.read_text().strip().split("\n"):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                for link in record.get("raw_links", []):
                    h = link.get("content_hash", "")
                    if h:
                        self._processed_hashes.add(h)
                self._update_count += 1
            except (json.JSONDecodeError, KeyError):
                continue

    def _make_update_id(self) -> str:
        """Generate a stable update ID."""
        self._update_count += 1
        return f"eco-update-{self._run_id}-{self._update_count:04d}"

    def write_update(
        self,
        prior_state: Dict[str, Any],
        observed_value: Dict[str, Any],
        raw_links: List[Dict[str, Any]],
        capture_time: str,
    ) -> Optional[Dict[str, Any]]:
        """Write one economics update record.

        Returns the update dict if written, or None if it was a duplicate
        (same raw content hash already processed).
        """
        # Check for duplicate raw hashes
        seen_hashes = {link.get("content_hash", "") for link in raw_links if link.get("content_hash")}
        if seen_hashes and seen_hashes.intersection(self._processed_hashes):
            return None  # duplicate, skip

        # Record new hashes
        for link in raw_links:
            h = link.get("content_hash", "")
            if h:
                self._processed_hashes.add(h)

        update_id = self._make_update_id()
        record: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
            "update_id": update_id,
            "run_id": self._run_id,
            "prior_state": prior_state,
            "observed_value": observed_value,
            "raw_links": raw_links,
            "capture_time": capture_time,
        }

        # Append to the file
        self._updates_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, indent=None, separators=(",", ":")) + "\n"
        with open(self._updates_path, "a") as f:
            f.write(line)

        return record


# ---------------------------------------------------------------------------
# Shared process-group cleanup helpers (T036)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CleanupOutcome:
    """Outcome of a process-group cleanup operation."""
    pid: int
    termination_attempted: bool
    terminated: bool
    killed: bool
    reaped: bool
    grace_period_s: float
    exit_code: Optional[int] = None


def cleanup_process_group(
    proc: subprocess.Popen,
    *,
    grace_period: float = 2.0,
    kill_timeout: float = 2.0,
) -> CleanupOutcome:
    """Terminate, grace, kill escalation, and reap a process group.

    Returns a CleanupOutcome recording each step. This is the shared
    helper for both subprocess and persistent adapters (T036).
    """
    import signal

    pid = proc.pid
    termination_attempted = False
    terminated = False
    killed = False
    reaped = False
    exit_code: Optional[int] = None

    if proc.poll() is not None:
        # Already exited
        reaped = True
        exit_code = proc.returncode
        return CleanupOutcome(
            pid=pid,
            termination_attempted=False,
            terminated=False,
            killed=False,
            reaped=True,
            grace_period_s=grace_period,
            exit_code=exit_code,
        )

    # Terminate the process group
    try:
        pgid = _get_pgid(proc)
        if pgid is not None:
            os.killpg(pgid, signal.SIGTERM)
        else:
            proc.terminate()
        termination_attempted = True
    except (ProcessLookupError, OSError):
        pass

    # Grace period
    try:
        proc.wait(timeout=grace_period)
        terminated = True
        reaped = True
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        terminated = False

    # Kill escalation if still running
    if not reaped:
        try:
            pgid = _get_pgid(proc)
            if pgid is not None:
                os.killpg(pgid, signal.SIGKILL)
            else:
                proc.kill()
            killed = True
        except (ProcessLookupError, OSError):
            pass

        try:
            proc.wait(timeout=kill_timeout)
            reaped = True
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            pass

    return CleanupOutcome(
        pid=pid,
        termination_attempted=termination_attempted,
        terminated=terminated,
        killed=killed,
        reaped=reaped,
        grace_period_s=grace_period,
        exit_code=exit_code,
    )


def _get_pgid(proc: subprocess.Popen) -> Optional[int]:
    """Get the process group ID of a subprocess, if available."""
    import os as _os
    try:
        return _os.getpgid(proc.pid)
    except (ProcessLookupError, OSError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Material-arm evidence assembly (T004 — US1)
# ---------------------------------------------------------------------------


def assemble_normalized_evidence(
    normalized_run: Dict[str, Any],
    transcript_entries: Optional[List[Dict[str, Any]]] = None,
    workspace_manifest: Optional[Dict[str, Any]] = None,
    execution_result: Optional[Dict[str, Any]] = None,
) -> "NormalizedEvidence":
    """Assemble normalized evidence categories from adapter outputs.

    Preserves evidence states exactly as captured. Never synthesizes
    unavailable evidence into available (AC-1.4). Preserves capability
    gaps and structured failures.

    Args:
        normalized_run: The normalized_run.json dict.
        transcript_entries: List of transcript entry dicts (or None).
        workspace_manifest: The workspace_artifacts_manifest.json dict (or None).
        execution_result: The execution_result.json dict (or None).

    Returns:
        A NormalizedEvidence with all five categories populated.
    """
    from context_eval.contract import EvidenceState, EvidenceValue

    ws_available = workspace_manifest is not None and isinstance(workspace_manifest, dict)
    artifacts_list = workspace_manifest.get("artifacts", []) if ws_available else []

    # Workspace evidence
    if ws_available:
        workspace_ev = EvidenceValue(
            state=EvidenceState.OBSERVED,
            value=workspace_manifest,
            raw_links=_extract_raw_links(normalized_run),
        )
    else:
        workspace_ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Workspace manifest not provided",
            capability_gap="workspace_unavailable",
        )

    # File evidence
    if ws_available:
        files_ev = EvidenceValue(
            state=EvidenceState.OBSERVED,
            value=[a for a in artifacts_list if isinstance(a, dict) and "path" in a],
        )
    else:
        files_ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Workspace manifest not available",
            capability_gap="files_unavailable",
        )

    # Artifact evidence
    if ws_available:
        artifacts_ev = EvidenceValue(
            state=EvidenceState.OBSERVED if artifacts_list else EvidenceState.OBSERVED,
            value=artifacts_list,
        )
    else:
        artifacts_ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Workspace artifacts not available",
            capability_gap="artifacts_unavailable",
        )

    # Transcript evidence
    if transcript_entries:
        transcript_ev = EvidenceValue(
            state=EvidenceState.OBSERVED,
            value=transcript_entries,
        )
    else:
        transcript_ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Transcript entries not provided",
            capability_gap="transcript_unavailable",
        )

    # Declared outputs
    declared = []
    if normalized_run:
        eco = normalized_run.get("economics")
        if eco is not None:
            declared.append(("economics", eco))
        observed_model = normalized_run.get("observed_model")
        if observed_model is not None:
            declared.append(("observed_model", observed_model))

    return NormalizedEvidence(
        workspace=workspace_ev,
        files=files_ev,
        artifacts=artifacts_ev,
        transcript=transcript_ev,
        declared_outputs=declared,
    )


def _extract_raw_links(normalized_run: Dict[str, Any]) -> Optional[List["RawLink"]]:
    """Extract RawLink objects from a normalized_run dict."""
    from context_eval.contract import RawLink

    links_data = normalized_run.get("raw_links")
    if not links_data or not isinstance(links_data, list):
        return None
    result = []
    for ld in links_data:
        if isinstance(ld, dict):
            try:
                result.append(RawLink(
                    raw_id=ld.get("raw_id", ""),
                    relative_path=ld.get("relative_path", ""),
                    mime_type=ld.get("mime_type", "application/octet-stream"),
                    content_hash=ld.get("content_hash", ""),
                    capture_time=ld.get("capture_time", ""),
                ))
            except Exception:
                continue
    return result if result else None


def assemble_matrix_arm(
    *,
    arm_identity: str,
    harness: str,
    model: str,
    packet: str,
    fixture: str,
    task_session: str,
    resolved_revision: str,
    normalized_run: Dict[str, Any],
    transcript_entries: Optional[List[Dict[str, Any]]] = None,
    workspace_manifest: Optional[Dict[str, Any]] = None,
    execution_result: Optional[Dict[str, Any]] = None,
    environment: Optional[Dict[str, Any]] = None,
    capability_gaps: Optional[List[Dict[str, Any]]] = None,
    controlled_variables: Optional[List[Dict[str, Any]]] = None,
) -> "MatrixArm":
    """Assemble a fully populated MatrixArm from adapter outputs.

    Builds the normalized evidence from available adapter outputs,
    preserving all evidence states, capability gaps, and structured
    failures without synthesizing unavailable evidence.

    Args:
        arm_identity: "baseline" or "treatment".
        harness: Adapter kind identifier.
        model: The model used.
        packet: The agent packet identity.
        fixture: Workspace fixture identity.
        task_session: Task session identity.
        resolved_revision: Resolved source revision.
        normalized_run: The normalized_run.json dict.
        transcript_entries: List of transcript entry dicts.
        workspace_manifest: The workspace_artifacts_manifest.json dict.
        execution_result: The execution_result.json dict.
        environment: Execution environment attributes.
        capability_gaps: List of capability gap dicts from adapter.
        controlled_variables: List of controlled variable dicts.

    Returns:
        A MatrixArm with normalized evidence populated.
    """
    from context_eval.contract import CapabilityGap, MatrixArm

    ne = assemble_normalized_evidence(
        normalized_run=normalized_run,
        transcript_entries=transcript_entries,
        workspace_manifest=workspace_manifest,
        execution_result=execution_result,
    )

    # Parse capability gaps
    parsed_gaps: List["CapabilityGap"] = []
    if capability_gaps:
        for g in capability_gaps:
            if isinstance(g, dict):
                parsed_gaps.append(CapabilityGap(
                    category=g.get("field", g.get("category", "unknown")),
                    reason=g.get("reason", ""),
                    capability_id=g.get("capability_gap", g.get("capability_id")),
                ))
            elif isinstance(g, CapabilityGap):
                parsed_gaps.append(g)

    # Parse controlled variables
    parsed_cvs: List["ControlledVariable"] = []
    if controlled_variables:
        for cv in controlled_variables:
            if isinstance(cv, dict):
                try:
                    parsed_cvs.append(ControlledVariable(
                        name=cv.get("name", ""),
                        baseline_value=cv.get("baseline_value", ""),
                        treatment_value=cv.get("treatment_value", ""),
                    ))
                except Exception:
                    pass
            elif hasattr(cv, "name"):
                parsed_cvs.append(cv)

    # Extract failure-related evidence gaps from execution_result
    fail_gaps: List["CapabilityGap"] = []
    if execution_result:
        failures = execution_result.get("failures", [])
        for f in failures:
            if isinstance(f, dict) and f.get("code"):
                fail_gaps.append(CapabilityGap(
                    category=f.get("field", "execution"),
                    reason=f.get("message", ""),
                    capability_id=f.get("code", ""),
                ))

    all_gaps = parsed_gaps + fail_gaps

    return MatrixArm(
        arm_identity=arm_identity,
        harness=harness,
        model=model,
        packet=packet,
        fixture=fixture,
        task_session=task_session,
        resolved_revision=resolved_revision,
        environment=environment or {},
        normalized_evidence=ne,
        capability_gaps=all_gaps,
        controlled_variables=parsed_cvs,
    )
