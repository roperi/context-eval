"""OpenCode adapter: public loopback-server/SDK lifecycle and normalized evidence.

Launches an OpenCode-compatible loopback server (real `opencode serve` or
the offline fixture), establishes an `opencode_ai` SDK session, submits one
bounded turn, collects publicly observable messages and usage, and writes
the four standard normalized outputs.

The adapter uses only the public OpenCode loopback server and the public
opencode-ai Python SDK. It does not access private databases, host logs,
provider credentials, or saved-run state.

Public lifecycle:
1. Start server (or attach to existing fixture endpoint for testing)
2. Create SDK client pointing to the server
3. Session create → chat → messages collection
4. Session abort → delete
5. Server stop
6. Write standard normalized outputs
"""

from __future__ import annotations

import json
import logging
import os
import pathlib
import posixpath
import re
import subprocess
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from opencode_ai import Opencode

from context_eval.contract import (
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    SUPPORTED_MAJOR_VERSION,
    SUPPORTED_MINOR_VERSION,
    WORKSPACE_ARTIFACTS_MANIFEST,
    ControlCapability,
    EvidenceGap,
    ProbeFailure,
    ProbeObservation,
    ProbeResult,
    SimulatorOutcome,
    TaskSessionLimits,
    TerminalReason,
    TurnOwner,
    economics_observed,
    economics_pending,
    injected_turn_to_entry,
    transcript_entry,
    validate_transcript_kind,
)
from context_eval.evidence import (
    RawArtifactCapture,
    RawLink,
    RunIdentity,
    cleanup_process_group,
)
from context_eval.orchestrator import Orchestrator
from context_eval.writer import Writer

DEFAULT_READINESS_TIMEOUT = 10.0
DEFAULT_TURN_TIMEOUT = 60.0
DEFAULT_GRACE_PERIOD = 2.0
DEFAULT_KILL_TIMEOUT = 2.0

ADAPTER_KIND = "opencode"
ADAPTER_VERSION = "0.1.0"

logger = logging.getLogger(__name__)

# Path to the offline fixture (used when --fixture-path is given)
_FIXTURE_MODULE = (
    pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "opencode_fixture.py"
)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_opencode_normalized_identity(run_root: pathlib.Path) -> Dict[str, Any]:
    """Read the retained normalized run for observable identity facts.

    The readiness gate attributes identity from the retained
    ``normalized_run.json``: requested model, observed model state/value,
    session id, server version, and capability gaps. Missing or malformed
    evidence yields an empty mapping, which fails closed downstream.
    """
    path = pathlib.Path(run_root) / NORMALIZED_RUN
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    observed = payload.get("observed_model") or {}
    return {
        "requested_model": str(payload.get("requested_model", "")),
        "observed_model": (
            str(observed.get("value", ""))
            if isinstance(observed, dict) and observed.get("state") == "observed"
            else ""
        ),
        "observed_model_state": str(observed.get("state", "unavailable")),
        "session_id": str(payload.get("session_id", "")),
        "server_version": str(payload.get("server_version", "")),
        "capability_gaps": sorted(
            {
                str(g.get("capability_gap", ""))
                for g in payload.get("capability_gaps", [])
                if isinstance(g, dict) and g.get("capability_gap")
            }
        ),
    }


def retain_readiness_wire_evidence(
    run_root: pathlib.Path,
    *,
    request_payload: Dict[str, Any],
    response_payload: Dict[str, Any],
    secret_values: Sequence[str] = (),
) -> None:
    """Retain the redacted readiness request/response wire evidence.

    Writes ``request.json`` and ``response.json`` under *run_root* with any
    configured secret exact-key redacted before retention.
    """
    root = pathlib.Path(run_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    for name, payload in (
        ("request.json", request_payload),
        ("response.json", response_payload),
    ):
        text = json.dumps(payload, sort_keys=True, indent=2)
        for secret in secret_values:
            if secret:
                text = text.replace(secret, "<redacted>")
        (root / name).write_text(text + "\n")


def _generate_run_id() -> str:
    return f"run-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# Issue #37: run file-access aggregation (files_read / files_written /
# opaque_targets)
#
# Pure, deterministic aggregation of the retained messages list (the same
# shape ``get_messages()`` retains as ``raw/run-*/session_messages.json``;
# messages list only — never config, AC-2.7):
# - read-type tool parts (``state.input.filePath``) -> files_read
# - write/apply-type tool parts and patch parts -> files_written
# - each (part, path) pair contributes exactly one occurrence (AC-2.3)
# - the ``fake_home`` subtree always collapses into one annotated
#   ``harness_state`` entry, regardless of its position relative to the
#   workspace root (AC-2.6/AC-2.8)
# - shell-type tool parts become opaque command entries, never parsed paths
#   (US-3)
# - credential-policy suppression with fail-closed semantics (AC-4.3)
# Entries are never fabricated; failures are structured capability gaps.
# ---------------------------------------------------------------------------

GAP_AGGREGATION_FAILED = "aggregation_failed"
GAP_AGGREGATION_PATH_UNAVAILABLE = "aggregation_path_unavailable"
GAP_AGGREGATION_MALFORMED_PATCH = "aggregation_malformed_patch_declaration"

_OPENCODE_READ_TOOLS = frozenset({"read", "grep", "glob"})
_OPENCODE_WRITE_TOOLS = frozenset({"write", "edit"})
_OPENCODE_SHELL_TOOLS = frozenset({"bash"})
_OPENCODE_HARNESS_STATE_PATH = "harness_state"
_OPENCODE_HARNESS_STATE_NOTE = (
    "harness-internal server state (config/log/db/snapshot/cache); "
    "collapsed to keep the record readable"
)
_OPENCODE_FAKE_HOME_SEGMENT = "fake_home"
_DIFF_NEW_FILE_RE = re.compile(r"^\+\+\+\s+(?:b/)?(\S+)$", re.MULTILINE)

# Duplicate-separator collapse used by path normalization (precompiled).
_OPENCODE_DUPLICATE_SEP_RE = re.compile(r"/{2,}")


def _opencode_normalize_path(raw: Any) -> str | None:
    """Normalize a declared path; None when not usable (blank/non-string,
    or collapsing to nothing or the bare root).
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    # Lexical, deterministic canonicalization: posixpath.normpath resolves
    # ``..`` components without touching the filesystem. os.path.realpath is
    # deliberately NOT used — it resolves symlinks via the host filesystem,
    # which would make the aggregation machine-dependent (AC-1.7 determinism)
    # and would fail for declared paths that do not exist on this host.
    normalized = posixpath.normpath(_OPENCODE_DUPLICATE_SEP_RE.sub("/", text))
    if not normalized or normalized == "/":
        return None
    return normalized


def _opencode_entry_key(entry: Mapping[str, Any], kind: str) -> str:
    """Deterministic sort key for one aggregation entry: ``path`` for the
    file lists, ``command`` for opaque targets (mirrors the Copilot
    adapter's ``_entry_key``)."""
    return str(
        entry.get("path" if kind in ("files_read", "files_written") else "command")
    )


def _opencode_is_beneath(path: str, root: str) -> bool:
    if not root:
        return False
    prefix = root.rstrip("/")
    if path == prefix:
        return True
    return path.startswith(prefix + "/")


def _has_fake_home_segment(path: str) -> bool:
    """True when any path segment names the harness's isolated fake HOME.

    Segment-based so the subtree collapses regardless of its position
    relative to the workspace root (AC-2.6 edge).
    """
    return any(segment == _OPENCODE_FAKE_HOME_SEGMENT for segment in path.split("/"))


def _build_default_credential_policy(
    api_key: Optional[str],
) -> Dict[str, "re.Pattern[str]"]:
    """Default in-aggregation credential suppression for the adapter wiring.

    Mirrors the Copilot adapter's default policy — the documented DeepSeek
    BYOK key shape plus the exact configured key when one was forwarded to
    the server — without importing the Copilot module: the aggregation keys
    are adapter-owned vocabulary and neither adapter imports the other's
    aggregation (AC-4.4). Defense-in-depth inside the aggregation; the
    retained-artifact exact-key leak scan remains the authoritative AC-4.3
    gate.
    """
    patterns: Dict[str, "re.Pattern[str]"] = {
        "configured_api_key_shape": re.compile(r"sk-[A-Za-z0-9_\-]{16,}")
    }
    if api_key:
        patterns["configured_api_key_exact"] = re.compile(re.escape(api_key))
    return patterns


def aggregate_opencode_file_access(
    messages: Sequence[Mapping[str, Any]] | None,
    *,
    workspace_root: str | None = None,
    credential_policy: Mapping[str, "re.Pattern[str]"] | None = None,
) -> Dict[str, Any]:
    """Aggregate the retained OpenCode messages list into per-path entries.

    Returns ``{"files_read", "files_written", "opaque_targets",
    "path_unavailable_calls", "capability_gaps"}``. Entry shape:
    ``{"path"|"command", "count", "provenance"}`` with provenance a sorted
    deduped list of part ids; the ``fake_home`` subtree collapses into one
    ``harness_state`` entry inside ``files_written``. Paths beneath
    *workspace_root* are recorded relative to it; others are recorded as
    declared. Entries whose path/command matches *credential_policy* are
    suppressed fail-closed.

    Gap semantics (Phase 7.2, AC-1.4 no overstatement): per-call
    ``aggregation_path_unavailable`` events (missing/blank/unnormalizable
    ``filePath``) become the structured counted record
    ``path_unavailable_calls`` (``count`` + attributable ``provenance`` ids)
    while partial entries are retained — they never surface as capability
    gaps. ``capability_gaps`` carries ``aggregation_path_unavailable`` only
    for whole-attempt failure: an unreadable stream (``messages`` is None) or
    an unexpected exception (``aggregation_failed``) yields empty lists plus
    the gap — entries are never fabricated.
    """
    if messages is None:
        return {
            "files_read": [],
            "files_written": [],
            "opaque_targets": [],
            "path_unavailable_calls": {"count": 0, "provenance": []},
            "capability_gaps": [GAP_AGGREGATION_PATH_UNAVAILABLE],
        }
    try:
        return _aggregate_opencode_file_access_impl(
            messages, workspace_root=workspace_root, credential_policy=credential_policy
        )
    except Exception:
        logger.exception(
            "opencode file-access aggregation failed; returning aggregation_failed"
        )
        return {
            "files_read": [],
            "files_written": [],
            "opaque_targets": [],
            "path_unavailable_calls": {"count": 0, "provenance": []},
            "capability_gaps": [GAP_AGGREGATION_FAILED],
        }


def _aggregate_opencode_file_access_impl(
    messages: Sequence[Mapping[str, Any]],
    *,
    workspace_root: str | None,
    credential_policy: Mapping[str, "re.Pattern[str]"] | None,
) -> Dict[str, Any]:
    reads: Dict[str, List[str]] = {}
    writes: Dict[str, List[str]] = {}
    opaque: Dict[str, List[str]] = {}
    harness_ids: List[str] = []
    gaps: List[str] = []
    # Phase 7.2 (T044): per-call path-unavailability events become a counted
    # record with attributable provenance ids — never a capability gap.
    path_unavailable_ids: List[str] = []

    def _suppressed(value: str) -> bool:
        if not credential_policy:
            return False
        return any(pattern.search(value) for pattern in credential_policy.values())

    def _record(direction: str, path: str, part_id: str) -> None:
        if _has_fake_home_segment(path):
            harness_ids.append(part_id)
            if _suppressed(path):
                gaps.append("credential_detected_quarantined")
            return
        if _suppressed(path):
            gaps.append("credential_detected_quarantined")
            return
        display = path
        if workspace_root and _opencode_is_beneath(path, workspace_root):
            display = os.path.relpath(path, workspace_root)
        bucket = reads if direction == "read" else writes
        bucket.setdefault(display, []).append(part_id)

    def _record_opaque(command: str, part_id: str) -> None:
        if _suppressed(command):
            gaps.append("credential_detected_quarantined")
            return
        opaque.setdefault(command, []).append(part_id)

    def _record_patch_files(files: Any, part_id: str) -> None:
        """Record a patch part's declared file list; a malformed declaration
        fails the whole part closed (no entries, structured gap).

        Each (part, path) pair contributes exactly one occurrence (AC-2.3);
        a path duplicated within one part's list still counts once.
        """
        if not isinstance(files, list):
            gaps.append(GAP_AGGREGATION_MALFORMED_PATCH)
            return
        paths: List[str] = []
        for raw in files:
            path = _opencode_normalize_path(raw)
            if path is None:
                gaps.append(GAP_AGGREGATION_MALFORMED_PATCH)
                return
            paths.append(path)
        for path in sorted(set(paths)):
            _record("write", path, part_id)

    def _record_patch_diff(diff: Any, part_id: str) -> None:
        """Record declared per-file diff paths (``+++ b/...`` headers)."""
        if not isinstance(diff, str) or not diff.strip():
            return
        seen: set[str] = set()
        for path in _DIFF_NEW_FILE_RE.findall(diff):
            normalized = _opencode_normalize_path(path)
            if normalized is None or normalized in seen:
                continue
            seen.add(normalized)
            _record("write", normalized, part_id)

    for message in messages:
        if not isinstance(message, Mapping):
            continue
        parts = message.get("parts")
        if not isinstance(parts, list):
            continue
        for part in parts:
            if not isinstance(part, Mapping):
                continue
            part_id = str(part.get("id") or "").strip()
            if not part_id:
                continue
            part_type = part.get("type")
            if part_type == "tool":
                tool = str(part.get("tool") or "")
                state = part.get("state")
                state_input = state.get("input") if isinstance(state, Mapping) else None
                if not isinstance(state_input, Mapping):
                    state_input = {}
                if tool in _OPENCODE_READ_TOOLS:
                    path = _opencode_normalize_path(state_input.get("filePath"))
                    if path is None:
                        path_unavailable_ids.append(part_id)
                    else:
                        _record("read", path, part_id)
                elif tool in _OPENCODE_WRITE_TOOLS:
                    path = _opencode_normalize_path(state_input.get("filePath"))
                    if path is None:
                        path_unavailable_ids.append(part_id)
                    else:
                        _record("write", path, part_id)
                elif tool in _OPENCODE_SHELL_TOOLS:
                    command = state_input.get("command")
                    if isinstance(command, str) and command.strip():
                        _record_opaque(command.strip(), part_id)
                    # whitespace-only/empty commands emit nothing (US-3 edge)
                # unclassified tools: no file entries, no direction guessed
            elif part_type == "patch":
                if part.get("files") is not None:
                    _record_patch_files(part.get("files"), part_id)
                elif part.get("diff") is not None:
                    _record_patch_diff(part.get("diff"), part_id)

    def _build_entries(bucket: Mapping[str, List[str]]) -> List[Dict[str, Any]]:
        return [
            {
                "path": path,
                "count": len(ids),
                "provenance": sorted(set(ids)),
            }
            for path, ids in sorted(bucket.items())
        ]

    files_written = _build_entries(writes)
    if harness_ids:
        files_written.append(
            {
                "path": _OPENCODE_HARNESS_STATE_PATH,
                "count": len(harness_ids),
                "provenance": sorted(set(harness_ids)),
                "note": _OPENCODE_HARNESS_STATE_NOTE,
            }
        )
        files_written.sort(key=lambda entry: _opencode_entry_key(entry, "files_written"))

    return {
        "files_read": _build_entries(reads),
        "files_written": files_written,
        "opaque_targets": [
            {
                "command": command,
                "count": len(ids),
                "provenance": sorted(set(ids)),
            }
            for command, ids in sorted(opaque.items())
        ],
        "path_unavailable_calls": {
            "count": len(path_unavailable_ids),
            "provenance": sorted(set(path_unavailable_ids)),
        },
        "capability_gaps": sorted(set(gaps)),
    }


class OpenCodeAdapter:
    """Adapter for OpenCode's public loopback-server/SDK session interface.

    The adapter manages the full lifecycle: server start/stop, SDK client
    setup, session creation/initialization, one bounded chat turn, message
    and usage observation, and standard output finalization.

    Args:
        run_root: Root directory for raw evidence and normalized outputs.
        endpoint: Pre-existing loopback endpoint (for testing with the
            offline fixture). If None, a server subprocess is started.
        fixture_path: Path to the offline fixture script to use as server.
        turn_timeout: Maximum time in seconds for a single chat turn.
        grace_period: Grace period in seconds for server shutdown.
        kill_timeout: Kill timeout in seconds for forced shutdown.
    """

    def __init__(
        self,
        run_root: pathlib.Path,
        *,
        endpoint: Optional[str] = None,
        fixture_path: Optional[pathlib.Path] = None,
        turn_timeout: float = DEFAULT_TURN_TIMEOUT,
        grace_period: float = DEFAULT_GRACE_PERIOD,
        kill_timeout: float = DEFAULT_KILL_TIMEOUT,
    ) -> None:
        self._run_root = run_root.resolve()
        self._endpoint = endpoint
        self._fixture_path = fixture_path.resolve() if fixture_path else _FIXTURE_MODULE
        self._turn_timeout = turn_timeout
        self._grace_period = grace_period
        self._kill_timeout = kill_timeout

        # Core components
        self._run_id = _generate_run_id()
        self._identity = RunIdentity(self._run_root, self._run_id)
        self._capture = RawArtifactCapture(self._run_root, self._run_id)
        self._writer = Writer(self._run_root, self._run_id)

        # OpenCode SDK client
        self._client: Optional[Opencode] = None

        # Server process (only when we start one)
        self._server_proc: Optional[subprocess.Popen] = None

        # Server workspace and configured key: set by start_real_server and
        # used by _finalize to pass workspace_root/credential_policy into
        # the file-access aggregation (issue #37).
        self._workspace_dir: Optional[pathlib.Path] = None
        self._api_key: Optional[str] = None

        # Pack evidence (set when pack_source is provided to run_multi_turn)
        self._pack_evidence: Optional[Dict[str, Any]] = None

        # Collected evidence
        self._session_id: Optional[str] = None
        self._requested_model: str = "test-model"
        self._observed_model: Optional[str] = None
        self._observed_model_state: str = "pending"
        self._messages: List[Dict[str, Any]] = []
        self._economics: Optional[Dict[str, Any]] = None
        self._transcript_entries: List[Dict[str, Any]] = []
        self._workspace_artifacts: List[Dict[str, Any]] = []
        self._failures: List[Dict[str, Any]] = []
        self._status: str = "completed"
        self._cleanup_outcomes: List[Dict[str, Any]] = []
        self._server_version: Optional[str] = None
        self._capability_gaps: List[Dict[str, Any]] = []
        self._last_chat_content: Optional[str] = None

        # Raw evidence links
        self._raw_links: Dict[str, RawLink] = {}

        # Timing
        self._monotonic_start: float = time.monotonic()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @staticmethod
    def _link_to_dict(link: Optional[RawLink]) -> Optional[Dict[str, Any]]:
        if link is None:
            return None
        return {
            "raw_id": link.raw_id,
            "relative_path": link.relative_path,
            "mime_type": link.mime_type,
            "content_hash": link.content_hash,
            "capture_time": link.capture_time,
        }

    @property
    def run_root(self) -> pathlib.Path:
        return self._run_root

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def session_id(self) -> Optional[str]:
        return self._session_id

    @property
    def last_chat_content(self) -> Optional[str]:
        """Content of the last assistant chat response, if any.

        Used by needs_follow_up callbacks to derive follow-up need
        from actual fixture/harness responses (AC-5.1).
        """
        return self._last_chat_content

    # ------------------------------------------------------------------
    # Identity reservation
    # ------------------------------------------------------------------

    def reserve_identity(
        self,
        adapter_kind: str = ADAPTER_KIND,
        adapter_version: str = ADAPTER_VERSION,
        requested_model: str = "test-model",
        request_description: str = "",
        workspace_target: str = "",
    ) -> None:
        """Durably reserve framework run identity."""
        self._requested_model = requested_model
        self._identity.reserve(
            adapter_kind=adapter_kind,
            adapter_version=adapter_version,
            requested_model=requested_model,
            request_description=request_description,
            workspace_target=workspace_target or str(self._run_root),
        )

    # ------------------------------------------------------------------
    # Server lifecycle
    # ------------------------------------------------------------------

    def start_server(self, mode: str = "success", port: int = 0) -> Optional[str]:
        """Start the OpenCode loopback server (fixture) and return endpoint.

        If an endpoint was already provided at construction, returns it
        immediately.

        Args:
            mode: Fixture response mode (success, timeout-chat, etc.).
            port: Port to bind (0 = ephemeral).

        Returns:
            The loopback endpoint URL, or None on failure.
        """
        if self._endpoint is not None:
            return self._endpoint

        # Start the fixture as a subprocess
        try:
            self._server_proc = subprocess.Popen(
                [
                    "python3",
                    str(self._fixture_path),
                    "--mode",
                    mode,
                    "--port",
                    str(port),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self._run_root),
                env={
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "TMPDIR": str(self._run_root),
                    "LANG": "C.UTF-8",
                },
                start_new_session=True,
            )
        except FileNotFoundError:
            self._status = "transport_error"
            self._failures.append(
                {
                    "code": "SERVER_LAUNCH_FAILURE",
                    "phase": "launch",
                    "field": "server",
                    "message": "Fixture binary not found on PATH",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return None

        # Read the endpoint from stdout (first line)
        import select

        deadline = time.monotonic() + DEFAULT_READINESS_TIMEOUT
        endpoint_line = None
        buf = b""
        stdout_pipe = self._server_proc.stdout

        while time.monotonic() < deadline and stdout_pipe is not None:
            rlist, _, _ = select.select([stdout_pipe], [], [], 0.1)
            if rlist:
                try:
                    chunk = stdout_pipe.read1(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        line_bytes, buf = buf.split(b"\n", 1)
                        endpoint_line = line_bytes.decode("utf-8").strip()
                        if endpoint_line:
                            break
                except (OSError, ValueError):
                    break

        if endpoint_line is None:
            self._status = "transport_error"
            self._failures.append(
                {
                    "code": "SERVER_READINESS_TIMEOUT",
                    "phase": "launch",
                    "field": "readiness",
                    "message": "Server did not report endpoint within "
                    f"{DEFAULT_READINESS_TIMEOUT}s",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            self._stop_server()
            return None

        self._endpoint = endpoint_line.strip()
        self._raw_links["server_endpoint"] = self._capture.capture_string(
            endpoint_line,
            filename="server_endpoint.txt",
            mime_type="text/plain",
        )
        return self._endpoint

    def start_real_server(
        self,
        workspace_dir: pathlib.Path,
        api_key: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Launch real opencode serve as a managed subprocess.

        Starts ``opencode serve --port 0`` in a fresh temporary workspace
        with a completely isolated fake HOME, waits for the listening URL,
        and stores the process handle for later cleanup via ``_stop_server()``.

        Args:
            workspace_dir: Directory for the server's working state (not removed
                by this method; caller is responsible for cleanup).
            api_key: OPENCODE_API_KEY to pass to the server process.

        Returns:
            A tuple ``(endpoint, error_hint)`` where *endpoint* is the URL or
            None on failure, and *error_hint* is ``"not_found"`` or
            ``"timeout"`` when applicable.
        """
        # Retain the server workspace and configured key for finalize-time
        # aggregation: declared paths beneath the workspace are recorded
        # relative to it, and the key feeds in-aggregation credential
        # suppression (issue #37).
        self._workspace_dir = workspace_dir
        self._api_key = api_key

        # Build a completely isolated fake HOME for the server
        fake_home = workspace_dir / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        (fake_home / ".config").mkdir(parents=True, exist_ok=True)
        (fake_home / ".local" / "state").mkdir(parents=True, exist_ok=True)
        (fake_home / ".cache").mkdir(parents=True, exist_ok=True)

        proc_env: Dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(fake_home),
            "TMPDIR": str(workspace_dir),
            "XDG_CONFIG_HOME": str(fake_home / ".config"),
            "XDG_STATE_HOME": str(fake_home / ".local" / "state"),
            "XDG_CACHE_HOME": str(fake_home / ".cache"),
        }
        if api_key:
            proc_env["OPENCODE_API_KEY"] = api_key

        try:
            self._server_proc = subprocess.Popen(
                ["opencode", "serve", "--port", "0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd=str(workspace_dir),
                env=proc_env,
                start_new_session=True,
            )
        except FileNotFoundError:
            self._status = "failed_attributable"
            self._failures.append(
                {
                    "code": "SERVER_LAUNCH_FAILURE",
                    "phase": "launch",
                    "field": "server",
                    "message": "opencode not found on PATH",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return None, "not_found"

        # Read the endpoint from stdout with a deadline
        import select

        deadline = time.monotonic() + DEFAULT_READINESS_TIMEOUT
        endpoint_line: Optional[str] = None
        buf = b""
        stdout_pipe = self._server_proc.stdout

        while time.monotonic() < deadline and stdout_pipe is not None:
            rlist, _, _ = select.select([stdout_pipe], [], [], 0.1)
            if rlist:
                try:
                    chunk = stdout_pipe.read1(4096)
                    if not chunk:
                        break
                    buf += chunk
                    text = buf.decode("utf-8", errors="replace")
                    if "opencode server listening on" in text:
                        import re

                        m = re.search(r"http://127\.0\.0\.1:\d+", text)
                        if m:
                            endpoint_line = m.group()
                            break
                except (OSError, ValueError):
                    break

        if endpoint_line is None:
            self._status = "transport_error"
            self._failures.append(
                {
                    "code": "SERVER_READINESS_TIMEOUT",
                    "phase": "launch",
                    "field": "readiness",
                    "message": "opencode serve did not report endpoint "
                    f"within {DEFAULT_READINESS_TIMEOUT}s",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            self._stop_server()
            return None, "timeout"

        self._endpoint = endpoint_line.strip()
        self._raw_links["server_endpoint"] = self._capture.capture_string(
            endpoint_line,
            filename="server_endpoint.txt",
            mime_type="text/plain",
        )
        return self._endpoint, None

    def _stop_server(self) -> None:
        """Stop the server process group using shared cleanup."""
        if self._server_proc is None:
            return

        outcome = cleanup_process_group(
            self._server_proc,
            grace_period=self._grace_period,
            kill_timeout=self._kill_timeout,
        )
        self._cleanup_outcomes.append(
            {
                "pid": outcome.pid,
                "termination_attempted": outcome.termination_attempted,
                "terminated": outcome.terminated,
                "killed": outcome.killed,
                "reaped": outcome.reaped,
                "exit_code": outcome.exit_code,
            }
        )
        self._server_proc = None

    # ------------------------------------------------------------------
    # SDK client setup
    # ------------------------------------------------------------------

    def _create_client(self) -> Optional[Opencode]:
        """Create an opencode-ai SDK client pointing to the endpoint."""
        if self._endpoint is None:
            return None
        try:
            client = Opencode(base_url=self._endpoint, max_retries=0)
            self._client = client
            return client
        except Exception as exc:
            self._status = "transport_error"
            self._failures.append(
                {
                    "code": "CLIENT_CREATION_FAILURE",
                    "phase": "setup",
                    "field": "client",
                    "message": f"Failed to create SDK client: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return None

    # ------------------------------------------------------------------
    # OpenCode lifecycle
    # ------------------------------------------------------------------

    def _fetch_config(self) -> Optional[Dict[str, Any]]:
        """Fetch server configuration for version/model info."""
        if self._client is None:
            return None
        try:
            config = self._client.config.get()
            config_dict = json.loads(config.model_dump_json())
            self._raw_links["config"] = self._capture.capture_string(
                json.dumps(config_dict),
                filename="server_config.json",
                mime_type="application/json",
            )
            # Capture observed model if available
            if config_dict.get("model"):
                self._observed_model = config_dict["model"]
                self._observed_model_state = "observed"
            else:
                self._observed_model_state = "unavailable"
                self._capability_gaps.append(
                    {
                        "field": "model",
                        "reason": "OpenCode config did not report a model",
                        "capability_gap": "model_identity",
                    }
                )
            return config_dict
        except Exception as exc:
            self._failures.append(
                {
                    "code": "CONFIG_FETCH_FAILURE",
                    "phase": "setup",
                    "field": "config",
                    "message": f"Failed to fetch config: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return None

    def create_session(self) -> Optional[str]:
        """Create an OpenCode session.

        Returns:
            The session ID, or None on failure.
        """
        if self._client is None:
            return None

        try:
            session = self._client.session.create()
            session_dict = json.loads(session.model_dump_json())
            self._session_id = session_dict.get("id")
            self._raw_links["session"] = self._capture.capture_string(
                json.dumps(session_dict),
                filename="session_created.json",
                mime_type="application/json",
            )
            # Record server version if available
            server_version = session_dict.get("version")
            if server_version:
                self._server_version = str(server_version)
            return self._session_id
        except Exception as exc:
            self._status = "failed_attributable"
            self._failures.append(
                {
                    "code": "SESSION_CREATION_FAILURE",
                    "phase": "setup",
                    "field": "session",
                    "message": f"Failed to create session: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return None

    def init_session(
        self,
        model_id: str = "test-model",
        provider_id: str = "test-provider",
    ) -> bool:
        """Initialize a session with a model and provider.

        Returns True if initialization succeeded.
        """
        if self._client is None or self._session_id is None:
            return False

        try:
            message_id = f"msg-{uuid.uuid4().hex[:8]}"
            result = self._client.session.init(
                id=self._session_id,
                message_id=message_id,
                model_id=model_id,
                provider_id=provider_id,
                extra_body={"model": {"providerID": provider_id, "modelID": model_id}},
            )
            if hasattr(result, "model_dump_json"):
                result_dict = json.loads(result.model_dump_json())
                self._raw_links["init"] = self._capture.capture_string(
                    json.dumps(result_dict),
                    filename="session_init.json",
                    mime_type="application/json",
                )
            return True
        except Exception as exc:
            self._failures.append(
                {
                    "code": "SESSION_INIT_FAILURE",
                    "phase": "setup",
                    "field": "session_init",
                    "message": f"Failed to init session: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return False

    def chat(
        self,
        user_text: str = "Hello",
        model_id: str = "test-model",
        provider_id: str = "test-provider",
    ) -> Optional[Dict[str, Any]]:
        """Send a chat message and return the assistant response.

        Returns:
            The assistant message dict, or None on failure.
        """
        if self._client is None or self._session_id is None:
            return None

        try:
            response = self._client.session.chat(
                id=self._session_id,
                model_id=model_id,
                provider_id=provider_id,
                extra_body={"model": {"providerID": provider_id, "modelID": model_id}},
                parts=[{"type": "text", "text": user_text}],
                timeout=self._turn_timeout,
            )

            response_dict = json.loads(response.model_dump_json())

            # Capture the assistant response as raw evidence
            self._raw_links["chat"] = self._capture.capture_string(
                json.dumps(response_dict),
                filename="chat_response.json",
                mime_type="application/json",
            )

            # Real server nests fields under "info"; fixture puts them top-level.
            # Check both locations, preferring top-level for fixture compat.
            info = response_dict.get("info", {})

            # Check for observed model
            api_model_id = response_dict.get("api_model_id") or info.get("modelID")
            if api_model_id:
                self._observed_model = api_model_id
                self._observed_model_state = "observed"

            # Record economics if available
            cost = response_dict.get("cost") or info.get("cost")
            tokens = response_dict.get("tokens") or info.get("tokens")
            if cost is not None or tokens is not None:
                eco_value = {}
                if cost is not None:
                    eco_value["cost"] = cost
                if tokens:
                    eco_value["tokens"] = tokens
                chat_link = self._link_to_dict(self._raw_links.get("chat"))
                self._economics = economics_observed(
                    value=eco_value,
                    capture_time=_now_iso(),
                    raw_links=[chat_link] if chat_link else None,
                )
            else:
                self._economics = economics_pending(reason="Usage not yet published")

            # Capture the response content for follow-up determination
            parts = response_dict.get("parts", [])
            content_text = ""
            for p in parts:
                if isinstance(p, dict) and p.get("type") == "text":
                    content_text += p.get("text", "")
            self._last_chat_content = content_text or response_dict.get("content", "")

            # Check for provider errors reported in response
            error = response_dict.get("error") or info.get("error")
            if error is not None:
                self._status = "failed_attributable"
                self._failures.append(
                    {
                        "code": "PROVIDER_ERROR",
                        "phase": "execute",
                        "field": "provider",
                        "message": error.get("message", "Provider error"),
                        "raw_links": [],
                        "capture_time": _now_iso(),
                        "recoverable": False,
                    }
                )

            return response_dict

        except Exception as exc:
            exc_str = str(exc).lower()
            if "timeout" in exc_str:
                self._status = "timed_out"
                self._failures.append(
                    {
                        "code": "TURN_TIMEOUT",
                        "phase": "execute",
                        "field": "chat",
                        "message": f"Chat turn timed out: {exc}",
                        "raw_links": [],
                        "capture_time": _now_iso(),
                        "recoverable": False,
                    }
                )
            else:
                self._status = "transport_error"
                self._failures.append(
                    {
                        "code": "CHAT_FAILURE",
                        "phase": "execute",
                        "field": "chat",
                        "message": f"Chat failed: {exc}",
                        "raw_links": [],
                        "capture_time": _now_iso(),
                        "recoverable": False,
                    }
                )
            return None

    def get_messages(self) -> List[Dict[str, Any]]:
        """Retrieve messages from the session.

        Returns:
            List of message dicts (may be empty).
        """
        if self._client is None or self._session_id is None:
            return []

        try:
            messages = self._client.session.messages(id=self._session_id)
            if hasattr(messages, "model_dump_json"):
                messages_list = json.loads(messages.model_dump_json())
            else:
                messages_list = [
                    m.model_dump() if hasattr(m, "model_dump") else m for m in messages
                ]

            self._raw_links["messages"] = self._capture.capture_string(
                json.dumps(messages_list),
                filename="session_messages.json",
                mime_type="application/json",
            )

            self._messages = messages_list

            # Normalize messages into transcript entries
            for msg_item in messages_list:
                info = msg_item.get("info", {})
                role = info.get("role", "")
                msg_id = info.get("id", f"msg-{uuid.uuid4().hex[:8]}")
                parts = msg_item.get("parts", [])

                content = ""
                for part in parts:
                    if isinstance(part, dict) and part.get("type") == "text":
                        text = part.get("text", "")
                        if text:
                            content += text

                # Some OpenCode user-message representations keep the text
                # on ``info`` rather than exposing text parts. Preserve that
                # native evidence without duplicating assistant text that is
                # already represented by a text part.
                if not content:
                    content = info.get("content", "") or ""

                kind_map = {"user": "user", "assistant": "assistant"}
                kind = kind_map.get(role)
                if kind is None:
                    continue

                try:
                    validate_transcript_kind(kind)
                except ValueError:
                    continue

                msg_link = self._link_to_dict(self._raw_links.get("messages"))
                entry = transcript_entry(
                    event_id=msg_id,
                    run_id=self._run_id,
                    sequence=len(self._transcript_entries) + 1,
                    kind=kind,
                    observation_kind="native_observed",
                    capture_time=_now_iso(),
                    content=content or None,
                    native_timestamp=info.get("time"),
                    raw_links=[msg_link] if msg_link else None,
                )
                self._transcript_entries.append(entry)

            return messages_list

        except Exception as exc:
            self._failures.append(
                {
                    "code": "MESSAGES_FETCH_FAILURE",
                    "phase": "collect",
                    "field": "messages",
                    "message": f"Failed to fetch messages: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            return []

    def abort_session(self) -> bool:
        """Abort the current session."""
        if self._client is None or self._session_id is None:
            return False
        try:
            result = self._client.session.abort(id=self._session_id)
            if hasattr(result, "model_dump_json"):
                abort_result = json.loads(result.model_dump_json())
                self._raw_links["abort"] = self._capture.capture_string(
                    json.dumps(abort_result),
                    filename="session_abort.json",
                    mime_type="application/json",
                )
            return True
        except Exception as exc:
            self._failures.append(
                {
                    "code": "ABORT_FAILURE",
                    "phase": "cleanup",
                    "field": "abort",
                    "message": f"Abort failed: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": True,
                    "cleanup_outcome": "abort_failed",
                }
            )
            return False

    def delete_session(self) -> bool:
        """Delete the current session."""
        if self._client is None or self._session_id is None:
            return False
        try:
            result = self._client.session.delete(id=self._session_id)
            if hasattr(result, "model_dump_json"):
                delete_dict = json.loads(result.model_dump_json())
                self._raw_links["delete"] = self._capture.capture_string(
                    json.dumps(delete_dict),
                    filename="session_deleted.json",
                    mime_type="application/json",
                )
            return True
        except Exception as exc:
            self._failures.append(
                {
                    "code": "DELETE_FAILURE",
                    "phase": "cleanup",
                    "field": "delete",
                    "message": f"Delete failed: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": True,
                }
            )
            return False

    # ------------------------------------------------------------------
    # Standard outputs
    # ------------------------------------------------------------------

    def _finalize(self) -> Dict[str, Any]:
        """Build and write standard outputs, return result summary."""
        total_elapsed = time.monotonic() - self._monotonic_start

        # Determine observed model state
        obs_model: Dict[str, Any] = {
            "state": self._observed_model_state,
        }
        if self._observed_model is not None:
            obs_model["value"] = self._observed_model
        if self._observed_model_state in ("pending", "unavailable"):
            obs_model["capability_gap"] = "OpenCode did not publicly report the resolved model"
            obs_model["reason"] = "Not available in public API response"

        # Build raw-evidence links for this run
        run_raw_links: List[Dict[str, Any]] = []
        for key in ("config", "session", "chat", "messages"):
            link = self._raw_links.get(key)
            if link is not None:
                run_raw_links.append(self._link_to_dict(link))

        # Issue #37: aggregate per-run file accesses from the retained
        # messages list only — never config (AC-2.7). The three keys are
        # always present (empty arrays when nothing was observed); any
        # aggregation failure is a structured capability gap and entries
        # are never fabricated. Declared paths beneath the server workspace
        # root are recorded relative to it (spec US-2 edge; the adapter
        # stores the root from start_real_server). Runs before the
        # normalized-run record is built so the record's capability_gaps
        # snapshot (defensive list copy) includes the aggregation gaps.
        aggregation = aggregate_opencode_file_access(
            self._messages,
            workspace_root=(
                str(self._workspace_dir) if self._workspace_dir is not None else None
            ),
            credential_policy=_build_default_credential_policy(self._api_key),
        )
        for gap in aggregation["capability_gaps"]:
            self._capability_gaps.append(
                {
                    "field": "aggregation",
                    "reason": "file-access aggregation could not fully derive entries",
                    "capability_gap": gap,
                }
            )

        # Build normalized run record
        norm_run: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
            "framework_run_id": self._run_id,
            "adapter_kind": ADAPTER_KIND,
            "adapter_version": ADAPTER_VERSION,
            "requested_model": self._requested_model,
            "observed_model": obs_model,
            "session_id": self._session_id,
            "server_version": self._server_version,
            "economics": self._economics or economics_pending(reason="Usage not yet collected"),
            "capability_gaps": list(self._capability_gaps),
            "raw_links": run_raw_links,
        }
        if self._pack_evidence is not None:
            norm_run.update(self._pack_evidence)
        for key in ("files_read", "files_written", "opaque_targets"):
            norm_run[key] = aggregation[key]

        # Build execution result
        exec_result: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
            "status": self._status,
            "timing": {
                "configured": {
                    "turn_timeout": self._turn_timeout,
                },
                "measured": {
                    "total_run_elapsed": round(total_elapsed, 3),
                },
            },
            "failures": self._failures + self._cleanup_outcomes,
        }

        # Attach relevant raw links to failures that have none
        chat_link_dict = self._link_to_dict(self._raw_links.get("chat"))
        session_link_dict = self._link_to_dict(self._raw_links.get("session"))
        for fail in exec_result["failures"]:
            if not fail.get("raw_links"):
                field = fail.get("field", "")
                if field == "chat" and chat_link_dict:
                    fail["raw_links"] = [chat_link_dict]
                elif field == "session" and session_link_dict:
                    fail["raw_links"] = [session_link_dict]

        # Build workspace manifest
        ws_manifest: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
            "artifacts": self._workspace_artifacts,
        }

        # Write all four standard outputs
        try:
            self._writer.write_all(
                normalized_run=norm_run,
                transcript_entries=self._transcript_entries,
                workspace_manifest=ws_manifest,
                execution_result=exec_result,
            )
        except (RuntimeError, ValueError) as exc:
            self._failures.append(
                {
                    "code": "OUTPUT_WRITE_FAILURE",
                    "phase": "finalize",
                    "field": "writer",
                    "message": f"Failed to write outputs: {exc}",
                    "raw_links": [],
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )

        # Reports are derived solely from the attributable normalized record.
        # A report failure is retained as structured execution evidence and a
        # single surviving sibling is explicitly incomplete.
        from context_eval.orchestrator import analyze_normalized_evidence
        from context_eval.writer import write_report_pair

        try:
            report = analyze_normalized_evidence(
                {
                    **norm_run,
                    "status": self._status,
                    "capture_context": {"session_id": self._session_id},
                }
            )
            report_output = write_report_pair(self._run_root, report)
            if not report_output["complete"]:
                self._failures.extend(report_output["failures"])
        except Exception as exc:
            self._failures.append(
                {
                    "code": "REPORT_GENERATION_FAILURE",
                    "phase": "finalize",
                    "field": "report",
                    "message": f"Failed to generate reports: {exc}",
                    "capture_time": _now_iso(),
                    "recoverable": False,
                }
            )
            report_output = {"complete": False, "paths": {}, "failures": []}

        # Clean up
        self._close_client()
        self._stop_server()

        return {
            "status": self._status,
            "run_id": self._run_id,
            "session_id": self._session_id,
            "run_dir": str(self._run_root),
            "timing": {
                "configured": {
                    "turn_timeout": self._turn_timeout,
                },
                "measured": {
                    "total_run_elapsed": round(total_elapsed, 3),
                },
            },
            "outputs": {
                "normalized_run": str(self._run_root / NORMALIZED_RUN),
                "transcript": str(self._run_root / NORMALIZED_TRANSCRIPT),
                "workspace_manifest": str(self._run_root / WORKSPACE_ARTIFACTS_MANIFEST),
                "execution_result": str(self._run_root / EXECUTION_RESULT),
                "report_json": report_output["paths"].get("json"),
                "report_markdown": report_output["paths"].get("markdown"),
            },
            "report_complete": report_output["complete"],
            "failures": len(self._failures),
            "transcript_events": len(self._transcript_entries),
        }

    def _close_client(self) -> None:
        """Close the SDK client if open."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    # ------------------------------------------------------------------
    # Control capability
    # ------------------------------------------------------------------

    @property
    def control_capability(self) -> ControlCapability:
        """Declare the adapter's turn-control shape.

        OpenCode exposes a follow-up-only control boundary: each turn
        must be separately requested and the server sends responses
        asynchronously. There is no blocking RPC that owns the turn
        across multiple exchanges.
        """
        return ControlCapability.FOLLOW_UP_ONLY

    # ------------------------------------------------------------------
    # Public multi-turn run method (US5)
    # ------------------------------------------------------------------

    def run_multi_turn(
        self,
        limits: TaskSessionLimits,
        simulator: Callable[[], SimulatorOutcome],
        needs_follow_up: Callable[[int, str], bool],
        *,
        user_text: str = "Hello",
        mode: str = "success",
        model_id: str = "test-model",
        provider_id: str = "test-provider",
        probes: Optional[List[Callable[[list], ProbeResult]]] = None,
        pack_source: Optional[str] = None,
        pack_revision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a multi-turn OpenCode lifecycle run with orchestration.

        If *pack_source* is provided, the external benchmark-pack lifecycle
        (resolution, manifest validation, extension invocation) is run and
        its evidence is attached to the run output.


        This uses the Orchestrator to coordinate bounded simulated-human
        follow-ups within declared limits. The adapter provides transport
        and declares its control capability; the orchestrator owns policy.

        Args:
            limits: Declared task-session bounds.
            simulator: Callable returning SimulatorOutcome for follow-ups.
            needs_follow_up: Callable(turn_count, signal_id) -> bool.
            user_text: Initial user message text.
            mode: Fixture response mode.
            model_id: Model identifier to request.
            provider_id: Provider identifier.
            probes: Optional list of probe callables that receive
                lifecycle events.

        Returns:
            Result summary dict with status, run_id, and output paths.
        """
        # 1-4: Full lifecycle setup (server, client, config, session)
        if self._endpoint is None and not self.start_server(mode=mode):
            return self._finalize()

        client = self._create_client()
        if client is None:
            return self._finalize()

        self._fetch_config()

        session_id = self.create_session()
        if session_id is None:
            return self._finalize()

        # 5. Send the initial user message
        self.chat(
            user_text=user_text,
            model_id=model_id,
            provider_id=provider_id,
        )

        # 6. Run the orchestrator for any needed follow-ups
        owner = TurnOwner(
            adapter_kind=ADAPTER_KIND,
            control_capability=self.control_capability,
        )

        orchestrator = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=probes,
            supported_control_kinds={ControlCapability.FOLLOW_UP_ONLY},
        )
        orch_result = orchestrator.run()

        # Propagate orchestrator terminal reason to adapter status
        if orch_result.terminal_reason != TerminalReason.COMPLETED:
            self._status = orch_result.terminal_reason.value

        # 7. Apply orchestrator follow-ups through the adapter transport
        for injected_turn in orch_result.transcript:
            self.chat(
                user_text=injected_turn.content,
                model_id=model_id,
                provider_id=provider_id,
            )

        # 8. Get all vendor messages (includes both initial and follow-up turns)
        self.get_messages()

        # 9. Compute vendor stable keys from fetched messages for
        #    deduplication against framework-observed turns (AC-2.2).
        #    Uses a list to preserve duplicate counts for one-for-one dedup.
        vendor_stable_keys: list[str] = []
        for entry in self._transcript_entries:
            content = entry.get("content", "") or ""
            import hashlib

            vendor_stable_keys.append(hashlib.sha256(content.encode()).hexdigest())
        orchestrator.reconcile_vendor_transcript(vendor_stable_keys)

        # 10. Vendor-history evidence gap detection (AC-2.4) — these are
        #     merged into a new TaskSessionResult so the result object
        #     itself reflects the vendor gaps.
        vendor_gaps: list = []
        messages_count = len(self._transcript_entries)
        if messages_count == 0:
            vendor_gaps.append(
                (
                    "vendor_transcript",
                    "Vendor returned no messages (empty or unavailable)",
                    "vendor_messages_empty",
                )
            )
        elif messages_count < (1 + orch_result.follow_ups_applied):
            vendor_gaps.append(
                (
                    "vendor_transcript",
                    f"Vendor returned fewer messages ({messages_count}) "
                    f"than expected ({1 + orch_result.follow_ups_applied})",
                    "vendor_messages_incomplete",
                )
            )

        # Merge vendor gaps into the orchestration result
        extra_gaps = [EvidenceGap(field=f, reason=r, capability_gap=c) for f, r, c in vendor_gaps]
        merged_result = orch_result.with_additional_gaps(extra_gaps)

        # 11. Deduplicate orchestrator transcript against vendor entries
        reconciled = orchestrator.reconcile_transcript(merged_result.transcript)
        orch_entries = [
            injected_turn_to_entry(t, self._run_id, seq + 1) for seq, t in enumerate(reconciled)
        ]
        self._transcript_entries = orch_entries + self._transcript_entries

        # 12. Record ALL merged evidence gaps as capability gaps
        for gap in merged_result.evidence_gaps:
            self._capability_gaps.append(
                {
                    "field": gap.field,
                    "reason": gap.reason,
                    "capability_gap": gap.capability_gap or "",
                }
            )

        # 13. Record probe results in workspace manifest
        for pr in merged_result.probe_results:
            if isinstance(pr, ProbeObservation):
                self._workspace_artifacts.append(
                    {
                        "type": "probe_observation",
                        "probe_id": pr.probe_id,
                        "observations": pr.observations,
                        "capture_time": pr.capture_time,
                    }
                )
            elif isinstance(pr, ProbeFailure):
                self._workspace_artifacts.append(
                    {
                        "type": "probe_failure",
                        "probe_id": pr.probe_id,
                        "code": pr.code,
                        "message": pr.message,
                        "capture_time": pr.capture_time,
                    }
                )

        # 14. Session cleanup
        self.abort_session()
        self.delete_session()

        # 14.5 External benchmark-pack lifecycle (if pack_source provided)
        if pack_source is not None:
            from context_eval.orchestrator import process_pack_for_run

            try:
                pack_result = process_pack_for_run(
                    pack_source,
                    requested_revision=pack_revision,
                    fixture="default",
                    task="default",
                    run_id=self._run_id,
                    workspace=str(self._run_root),
                    normalized_artifacts={"run": "normalized_run.json"},
                    execution_result={"status": self._status},
                    transcript_links=["normalized_transcript.jsonl"],
                    capture=self._capture,
                )
                self._pack_evidence = pack_result
            except Exception:
                self._pack_evidence = {
                    "pack_provenance": None,
                    "extension_results": None,
                    "pack_failures": [{
                        "phase": "pack_lifecycle",
                        "field": "pack_processing",
                        "reason": "Unhandled exception during pack lifecycle",
                        "capture_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }],
                }

        # 15. Finalize with orchestrator metadata
        return self._finalize()

    # ------------------------------------------------------------------
    # Public run method (single turn)
    # ------------------------------------------------------------------

    def run(
        self,
        user_text: str = "Hello",
        *,
        mode: str = "success",
        model_id: str = "test-model",
        provider_id: str = "test-provider",
    ) -> Dict[str, Any]:
        """Execute a complete OpenCode lifecycle run.

        This is the main entry point for running one bounded turn through
        OpenCode. It manages the full server → session → chat → messages
        → cleanup lifecycle.

        Args:
            user_text: The user message text.
            mode: Fixture response mode.
            model_id: Model identifier to request.
            provider_id: Provider identifier.

        Returns:
            Result summary dict with status, run_id, and output paths.
        """
        # 1. Start server
        if self._endpoint is None and not self.start_server(mode=mode):
            return self._finalize()

        # 2. Create SDK client
        client = self._create_client()
        if client is None:
            return self._finalize()

        # 3. Fetch config / version
        self._fetch_config()

        # 4. Create session
        session_id = self.create_session()
        if session_id is None:
            return self._finalize()

        # 5. Chat
        self.chat(
            user_text=user_text,
            model_id=model_id,
            provider_id=provider_id,
        )

        # 6. Get messages
        self.get_messages()

        # 7. Session cleanup
        self.abort_session()
        self.delete_session()

        # 8. Finalize
        return self._finalize()

    # ------------------------------------------------------------------
    # Matrix arm evidence (T022 — US4)
    # ------------------------------------------------------------------

    def to_matrix_arm_inputs(
        self,
    ) -> Dict[str, Any]:
        """Return internal adapter state in matrix-arm-compatible format.

        Returns dict with keys: normalized_run, transcript_entries,
        workspace_manifest, execution_result, environment, capability_gaps.
        """
        # Rebuild normalized_run from internal state
        obs_model: Dict[str, Any] = {
            "state": self._observed_model_state,
        }
        if self._observed_model is not None:
            obs_model["value"] = self._observed_model
        if self._observed_model_state in ("pending", "unavailable"):
            obs_model["capability_gap"] = "OpenCode did not report the resolved model"
            obs_model["reason"] = "Not available in public API response"
        if self._economics is None:
            from context_eval.contract import economics_pending

            eco = economics_pending(reason="Usage not yet collected")
        else:
            eco = self._economics

        run_raw_links: List[Dict[str, Any]] = []
        for key in ("config", "session", "chat", "messages"):
            link = self._raw_links.get(key)
            if link is not None:
                run_raw_links.append(self._link_to_dict(link))

        norm_run = {
            "contract": {"major": 1, "minor": 2},
            "framework_run_id": self._run_id,
            "adapter_kind": "opencode",
            "adapter_version": "0.1.0",
            "requested_model": self._requested_model,
            "observed_model": obs_model,
            "session_id": self._session_id,
            "server_version": self._server_version,
            "economics": eco,
            "capability_gaps": list(self._capability_gaps),
            "raw_links": run_raw_links,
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
                "adapter_kind": ADAPTER_KIND,
                "adapter_version": ADAPTER_VERSION,
                "run_id": self._run_id,
            },
            "capability_gaps": list(self._capability_gaps),
        }
