"""Contract: versioned normalized record definitions and vocabulary.

This module is the single source of truth for the normalized run envelope
contract. It defines version constants, the finite result/status vocabulary,
record validators, and compatibility logic.

The core accepts finite captured adapter results; it does not send turns or
own transport.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Version constants
# ---------------------------------------------------------------------------

SUPPORTED_MAJOR_VERSION: int = 1
SUPPORTED_MINOR_VERSION: int = 2  # bumped for matrix, guard, and advisory vocabulary
REPORT_CONTRACT_MAJOR: int = 1
REPORT_CONTRACT_MINOR: int = 0

# ---------------------------------------------------------------------------
# Finite orchestration vocabulary (T004 — US1/US4)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TaskSessionLimits:
    """Declared bounds for a bounded task session (AC-1.1).

    Attributes:
        max_follow_ups: Maximum number of simulated-human follow-up turns.
        max_total_time_seconds: Maximum total wall-clock time for the session.
    """

    max_follow_ups: int
    max_total_time_seconds: float


class TerminalReason(enum.Enum):
    """Finite set of reasons a task session may terminate (AC-1.2/AC-1.3).

    Each value represents a distinct observable terminal condition. No
    implicit fallback or guessed reason is permitted.
    """

    COMPLETED = "completed"
    FOLLOW_UP_LIMIT = "follow_up_limit"
    TOTAL_TIME_LIMIT = "total_time_limit"
    STALLED = "stalled"
    SIMULATOR_UNAVAILABLE = "simulator_unavailable"
    EMPTY_REPLY = "empty_reply"
    UNSUPPORTED_CONTROL = "unsupported_control"
    AMBIGUOUS_CONTROL = "ambiguous_control"


@dataclasses.dataclass(frozen=True)
class SimulatorOutcome:
    """Result of a single human-simulator invocation (AC-1.3/AC-1.4).

    Attributes:
        success: True if the simulator produced a usable reply.
        content: The reply text, or None if unavailable, or "" if empty.
        failure_reason: Human-readable failure reason when success is False.
    """

    success: bool
    content: Optional[str]
    failure_reason: Optional[str]


class ControlCapability(enum.Enum):
    """The turn-control shape an adapter can provide (AC-4.1/AC-4.4).

    Values represent distinct control mechanisms; they are not equivalent
    to one another.
    """

    FOLLOW_UP_ONLY = "follow_up_only"
    BLOCKING = "blocking"
    NONE = "none"


@dataclasses.dataclass(frozen=True)
class TurnOwner:
    """Identifies which adapter/component owns a given turn boundary (AC-4.1).

    Attributes:
        adapter_kind: The adapter kind identifier (e.g. "opencode").
        control_capability: The control shape this adapter provides.
    """

    adapter_kind: str
    control_capability: ControlCapability


# ---------------------------------------------------------------------------
# Injected-turn and evidence-gap semantics (T005 — US2)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class InjectedTurn:
    """A framework-observed injected user turn (AC-2.1).

    Recorded before vendor reconciliation so the turn is always visible
    in normalized evidence even if vendor history is missing or malformed.

    Attributes:
        turn_id: Stable identifier for this injected turn.
        content: The turn's text content.
        capture_time: ISO-8601 timestamp when the turn was captured.
        source: Source identifier (typically "framework_observed").
    """

    turn_id: str
    content: str
    capture_time: str
    source: str

    def stable_key(self) -> str:
        """Return a deterministic deduplication key for vendor matching.

        The key is based on the content text only, so framework-observed
        and vendor-recorded copies of the same user turn produce the
        same key. This enables cross-origin deduplication (AC-2.2).

        For within-framework identity, use turn_id which is unique per
        injected turn (e.g., inj-0001, inj-0002).
        """
        return hashlib.sha256(self.content.encode()).hexdigest()


@dataclasses.dataclass(frozen=True)
class EvidenceGap:
    """An explicit evidence gap in the normalized record (AC-2.4).

    Recorded when expected evidence (e.g. vendor history, economics data)
    is unavailable, omitted, or malformed.

    Attributes:
        field: The evidence field that is missing or incomplete.
        reason: Human-readable explanation of the gap.
        capability_gap: Optional machine-readable capability identifier.
    """

    field: str
    reason: str
    capability_gap: Optional[str] = None


# ---------------------------------------------------------------------------
# Generic lifecycle and probe vocabulary (T006 — US3)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class LifecycleEvent:
    """A generic lifecycle or progress event emitted during a run (AC-3.1).

    Attributes:
        event_type: Machine-readable event type string.
        payload: Event-specific payload dict.
        capture_time: ISO-8601 timestamp.
    """

    event_type: str
    payload: dict
    capture_time: str


@dataclasses.dataclass(frozen=True)
class ProbeObservation:
    """A scenario-specific probe observation (AC-3.2).

    These are observation-only records. A probe observation cannot own
    transport, decide completion, or mutate normalized outputs.

    Attributes:
        probe_id: Identifier for the probe that produced this observation.
        observations: Dict of key-value observation data.
        capture_time: ISO-8601 timestamp.
    """

    probe_id: str
    observations: dict
    capture_time: str

    # All probe observations are observation-only — no transport,
    # completion, or transcript-mutation authority.
    observation_only: bool = True


@dataclasses.dataclass(frozen=True)
class ProbeFailure:
    """A structured probe failure (AC-3.4).

    Recorded when a probe times out, returns invalid data, or otherwise
    fails. The core run remains available with this explicit failure.

    Attributes:
        probe_id: Identifier for the probe that failed.
        code: Machine-readable failure code.
        message: Human-readable failure description.
        capture_time: ISO-8601 timestamp.
    """

    probe_id: str
    code: str
    message: str
    capture_time: str

    # All probe failures are observation-only — they report failure but
    # cannot control core execution.
    observation_only: bool = True


# Union type for probe results
ProbeResult = ProbeObservation | ProbeFailure


# ---------------------------------------------------------------------------
# Injected-turn to transcript entry conversion (T016)
# ---------------------------------------------------------------------------


def injected_turn_to_entry(
    turn: InjectedTurn,
    run_id: str,
    sequence: int,
) -> dict:
    """Convert an InjectedTurn to a normalized transcript entry dict.

    Framework-observed injected turns are recorded as 'user' kind events
    with 'framework_observed' observation kind, preserving stable identity
    and capture time. This conversion happens before vendor reconciliation
    so the turn is always present in normalized output.
    """
    return {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
        "event_id": turn.turn_id,
        "run_id": run_id,
        "sequence": sequence,
        "kind": "user",
        "content": turn.content,
        "observation_kind": ObservationKind.FRAMEWORK_OBSERVED.value,
        "capture_time": turn.capture_time,
        "raw_links": [],
    }


# ---------------------------------------------------------------------------
# Standard output filenames
# ---------------------------------------------------------------------------

NORMALIZED_RUN = "normalized_run.json"
NORMALIZED_TRANSCRIPT = "normalized_transcript.jsonl"
WORKSPACE_ARTIFACTS_MANIFEST = "workspace_artifacts_manifest.json"
EXECUTION_RESULT = "execution_result.json"
ECONOMICS_UPDATES = "economics_updates.jsonl"

STANDARD_OUTPUTS: tuple[str, ...] = (
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
    EXECUTION_RESULT,
)


# ---------------------------------------------------------------------------
# Compatibility
# ---------------------------------------------------------------------------

class CompatibilityError(ValueError):
    """Raised when a record's contract version is not compatible."""

    def __init__(
        self,
        message: str,
        record_major: int,
        record_minor: int,
        supported_major: int,
        supported_minor: int,
    ) -> None:
        self.record_major = record_major
        self.record_minor = record_minor
        self.supported_major = supported_major
        self.supported_minor = supported_minor
        super().__init__(message)


def check_version(major: int, minor: int, /) -> None:
    """Check whether (major, minor) is compatible with this contract version.

    Raises CompatibilityError if the major version is unsupported.
    Compatible additions within the same major are accepted.
    """
    if major == SUPPORTED_MAJOR_VERSION:
        return  # compatible addition within the same major
    raise CompatibilityError(
        f"Unsupported contract major version {major}.{minor}; "
        f"this consumer supports major version {SUPPORTED_MAJOR_VERSION}",
        record_major=major,
        record_minor=minor,
        supported_major=SUPPORTED_MAJOR_VERSION,
        supported_minor=SUPPORTED_MINOR_VERSION,
    )


# ---------------------------------------------------------------------------
# Finite status vocabulary
# ---------------------------------------------------------------------------

class RunStatus(enum.Enum):
    """Terminal statuses for execution_result.json."""

    COMPLETED = "completed"
    FAILED_ATTRIBUTABLE = "failed_attributable"
    TIMED_OUT = "timed_out"
    STALLED = "stalled"
    TRANSPORT_ERROR = "transport_error"
    NORMALIZATION_FAILURE = "normalization_failure"
    IDENTITY_UNATTRIBUTABLE = "identity_unattributable"


# ---------------------------------------------------------------------------
# Evidence state
# ---------------------------------------------------------------------------

class EvidenceState(enum.Enum):
    """State of an optional evidence field."""

    OBSERVED = "observed"
    PENDING = "pending"
    UNAVAILABLE = "unavailable"


@dataclasses.dataclass(frozen=True)
class RawLink:
    """Reference to a raw evidence artifact."""

    raw_id: str
    relative_path: str
    mime_type: str
    content_hash: str
    capture_time: str  # ISO-8601


@dataclasses.dataclass(frozen=True)
class StructuredFailure:
    """A structured failure entry for execution_result.json."""

    code: str
    phase: str
    field: str
    message: str
    raw_links: List[RawLink]
    capture_time: str
    recoverable: bool
    cleanup_outcome: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class EvidenceValue:
    """Wrapper for an optional evidence field."""

    state: EvidenceState
    value: Any = None
    reason: Optional[str] = None
    capability_gap: Optional[str] = None
    raw_links: Optional[List[RawLink]] = None
    capture_time: Optional[str] = None


# ---------------------------------------------------------------------------
# Event taxonomy
# ---------------------------------------------------------------------------

class EventKind(enum.Enum):
    """Taxonomy for normalized transcript events."""

    USER = "user"
    ASSISTANT = "assistant"
    REASONING = "reasoning"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    STATE = "state"


class ObservationKind(enum.Enum):
    """How a transcript event was observed."""

    NATIVE_OBSERVED = "native_observed"
    FRAMEWORK_OBSERVED = "framework_observed"
    ADAPTER_RECONSTRUCTED = "adapter_reconstructed"


# ---------------------------------------------------------------------------
# Record shape validators
# ---------------------------------------------------------------------------

def record_has_version_declaration(record: Dict[str, Any]) -> bool:
    """Check that a record dict has a valid contract version declaration."""
    contract = record.get("contract", {})
    return (
        isinstance(contract, dict)
        and isinstance(contract.get("major"), int)
        and isinstance(contract.get("minor"), int)
    )


def get_record_version(record: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """Extract the contract version from a record dict."""
    contract = record.get("contract", {})
    if not isinstance(contract, dict):
        return None
    major = contract.get("major")
    minor = contract.get("minor")
    if not isinstance(major, int) or not isinstance(minor, int):
        return None
    return {"major": major, "minor": minor}


# ---------------------------------------------------------------------------
# Transcript normalization (T020)
# ---------------------------------------------------------------------------


def transcript_entry(
    event_id: str,
    run_id: str,
    sequence: int,
    kind: str,
    observation_kind: str,
    capture_time: str,
    content: Optional[str] = None,
    native_timestamp: Optional[str] = None,
    tool_name: Optional[str] = None,
    tool_input: Optional[Dict[str, Any]] = None,
    tool_output: Optional[str] = None,
    raw_links: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Construct a standardized transcript entry dict.

    All entries get the contract version declaration. *kind* must be one
    of the EventKind values. *observation_kind* must be one of the
    ObservationKind values.
    """
    entry: Dict[str, Any] = {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
        "event_id": event_id,
        "run_id": run_id,
        "sequence": sequence,
        "kind": kind,
        "observation_kind": observation_kind,
        "raw_links": raw_links or [],
        "capture_time": capture_time,
    }

    if content is not None:
        entry["content"] = content
    if native_timestamp is not None:
        entry["native_timestamp"] = native_timestamp
    if tool_name is not None:
        entry["tool_name"] = tool_name
    if tool_input is not None:
        entry["tool_input"] = tool_input
    if tool_output is not None:
        entry["tool_output"] = tool_output

    return entry


def validate_transcript_kind(kind: str) -> None:
    """Validate that *kind* is a known EventKind value.

    Raises ValueError for unknown kinds.
    """
    valid = {k.value for k in EventKind}
    if kind not in valid:
        raise ValueError(
            f"Unknown transcript event kind {kind!r}; "
            f"must be one of {sorted(valid)}"
        )


def validate_observation_kind(observation_kind: str) -> None:
    """Validate that *observation_kind* is a known ObservationKind value."""
    valid = {o.value for o in ObservationKind}
    if observation_kind not in valid:
        raise ValueError(
            f"Unknown observation kind {observation_kind!r}; "
            f"must be one of {sorted(valid)}"
        )


def make_reconstructed_entry(
    event_id: str,
    run_id: str,
    sequence: int,
    capture_time: str,
    content: str,
    raw_links: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Build an adapter-reconstructed user transcript entry.

    Only 'user' kind entries may be reconstructed (AC-1.9).
    """
    return transcript_entry(
        event_id=event_id,
        run_id=run_id,
        sequence=sequence,
        kind="user",
        observation_kind="adapter_reconstructed",
        capture_time=capture_time,
        content=content,
        raw_links=raw_links,
    )


# ---------------------------------------------------------------------------
# Economics normalization (T021)
# ---------------------------------------------------------------------------


def economics_observed(
    value: Dict[str, Any],
    raw_links: Optional[List[Dict[str, str]]] = None,
    capture_time: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an observed economics value dict."""
    result: Dict[str, Any] = {
        "state": "observed",
        "value": value,
    }
    if raw_links:
        result["raw_links"] = raw_links
    if capture_time:
        result["capture_time"] = capture_time
    return result


def economics_pending(
    reason: str,
    raw_links: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Build a pending economics value dict."""
    result: Dict[str, Any] = {
        "state": "pending",
        "reason": reason,
    }
    if raw_links:
        result["raw_links"] = raw_links
    return result


def economics_unavailable(
    reason: Optional[str] = None,
    capability_gap: Optional[str] = None,
    raw_links: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Build an unavailable economics value dict."""
    result: Dict[str, Any] = {
        "state": "unavailable",
    }
    if reason:
        result["reason"] = reason
    if capability_gap:
        result["capability_gap"] = capability_gap
    if raw_links:
        result["raw_links"] = raw_links
    return result


def make_economics_update(
    update_id: str,
    run_id: str,
    prior_state: Dict[str, Any],
    observed_value: Dict[str, Any],
    raw_links: List[Dict[str, str]],
    capture_time: str,
) -> Dict[str, Any]:
    """Build a traceable economics update record (AC-2.4a).

    The update is written to economics_updates.jsonl as a single
    contract-versioned JSON line.
    """
    return {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": SUPPORTED_MINOR_VERSION},
        "update_id": update_id,
        "run_id": run_id,
        "prior_state": prior_state,
        "observed_value": observed_value,
        "raw_links": raw_links,
        "capture_time": capture_time,
    }


# ---------------------------------------------------------------------------
# Phase 1: Comparable Matrix — Arm, Evidence, Provenance, Capability Gap
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CapabilityGap:
    """A structured capability gap in an adapter's observable evidence (US1).

    Attributes:
        category: The evidence category that is unavailable (e.g. "economics",
            "transcript", "workspace").
        reason: Human-readable explanation of why the evidence is unavailable.
        capability_id: Optional machine-readable identifier for the gap.
    """

    category: str
    reason: str
    capability_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"category": self.category, "reason": self.reason}
        if self.capability_id is not None:
            d["capability_id"] = self.capability_id
        return d


@dataclasses.dataclass(frozen=True)
class NormalizedEvidence:
    """Normalized observable evidence categories available from an adapter (AC-1.2).

    Attributes:
        workspace: Evidence about the harness workspace state.
        files: Evidence about files observed in the workspace.
        artifacts: Evidence about workspace artifacts produced during the run.
        transcript: Evidence about the conversation transcript.
        declared_outputs: Additional declared-output evidence entries.
    """

    workspace: "EvidenceValue"
    files: "EvidenceValue"
    artifacts: "EvidenceValue"
    transcript: "EvidenceValue"
    declared_outputs: List[Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workspace": _ev_to_dict(self.workspace),
            "files": _ev_to_dict(self.files),
            "artifacts": _ev_to_dict(self.artifacts),
            "transcript": _ev_to_dict(self.transcript),
            "declared_outputs": list(self.declared_outputs),
        }


def _ev_to_dict(ev: "EvidenceValue") -> Dict[str, Any]:
    """Serialize an EvidenceValue to a dict."""
    d: Dict[str, Any] = {"state": ev.state.value}
    if ev.value is not None:
        d["value"] = ev.value
    if ev.reason is not None:
        d["reason"] = ev.reason
    if ev.capability_gap is not None:
        d["capability_gap"] = ev.capability_gap
    if ev.raw_links is not None:
        d["raw_links"] = [rl.to_dict() if hasattr(rl, "to_dict") else _rl_to_dict(rl) for rl in ev.raw_links]
    if ev.capture_time is not None:
        d["capture_time"] = ev.capture_time
    return d


def _rl_to_dict(rl: "RawLink") -> Dict[str, Any]:
    return {
        "raw_id": rl.raw_id,
        "relative_path": rl.relative_path,
        "mime_type": rl.mime_type,
        "content_hash": rl.content_hash,
        "capture_time": rl.capture_time,
    }


@dataclasses.dataclass(frozen=True)
class NonComparableFailure:
    """Named non-comparable or provenance failure (AC-1.2 error).

    Emitted when required identity or normalized evidence is malformed or
    absent. Never convertible to a passing matrix result.

    Attributes:
        code: Machine-readable failure code.
        message: Human-readable description.
        field: The field or evidence category that failed.
    """

    code: str
    message: str
    field: str

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message, "field": self.field}


@dataclasses.dataclass(frozen=True)
class MatrixArm:
    """A single baseline or packet-treatment arm in a comparison matrix (AC-1.1/AC-1.2).

    Attributes:
        arm_identity: "baseline" or "treatment".
        harness: The harness adapter kind.
        model: The model used for this arm.
        packet: The agent packet identity.
        fixture: The workspace fixture identity.
        task_session: The task session identity.
        resolved_revision: The resolved source revision.
        environment: Dict of relevant execution environment attributes.
        normalized_evidence: The normalized evidence observed for this arm.
        capability_gaps: Structured gaps in observable evidence.
        controlled_variables: Declared controlled variables (US2).
    """

    arm_identity: str
    harness: str
    model: str
    packet: str
    fixture: str
    task_session: str
    resolved_revision: str
    environment: Dict[str, Any]
    normalized_evidence: NormalizedEvidence
    capability_gaps: List[CapabilityGap]
    controlled_variables: List["ControlledVariable"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "arm_identity": self.arm_identity,
            "harness": self.harness,
            "model": self.model,
            "packet": self.packet,
            "fixture": self.fixture,
            "task_session": self.task_session,
            "resolved_revision": self.resolved_revision,
            "environment": dict(self.environment),
            "normalized_evidence": self.normalized_evidence.to_dict(),
            "capability_gaps": [g.to_dict() for g in self.capability_gaps],
            "controlled_variables": [cv.to_dict() for cv in self.controlled_variables],
        }


@dataclasses.dataclass(frozen=True)
class MatrixResult:
    """A complete two-arm matrix comparison result (AC-1.1).

    Attributes:
        baseline: The baseline arm.
        treatment: The packet-treatment arm.
        fixture: The shared fixture identity.
        task_family: The shared task family identity.
        eligible: Whether the comparison is eligible (same fixture/task family).
        non_comparable_failure: Structured failure when not comparable.
    """

    baseline: MatrixArm
    treatment: MatrixArm
    fixture: str
    task_family: str
    eligible: bool
    non_comparable_failure: Optional[NonComparableFailure] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "baseline": self.baseline.to_dict(),
            "treatment": self.treatment.to_dict(),
            "fixture": self.fixture,
            "task_family": self.task_family,
            "eligible": self.eligible,
        }
        if self.non_comparable_failure is not None:
            d["non_comparable_failure"] = self.non_comparable_failure.to_dict()
        return d


# ---------------------------------------------------------------------------
# Phase 2: Declared-Variable Integrity — Controlled Variables
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ControlledVariable:
    """A single explicitly declared controlled variable (US2, AC-2.1/AC-2.2).

    Attributes:
        name: The variable name/identity.
        baseline_value: The value in the baseline arm.
        treatment_value: The value in the treatment arm.
    """

    name: str
    baseline_value: str
    treatment_value: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "baseline_value": self.baseline_value,
            "treatment_value": self.treatment_value,
        }


@dataclasses.dataclass(frozen=True)
class InvalidComparisonFailure:
    """Named invalid-comparison failure for US-2 undeclared differences.

    Attributes:
        code: Machine-readable failure code.
        message: Human-readable description.
        baseline_value: The value in the baseline arm for the differing field.
        treatment_value: The value in the treatment arm.
        field: The field or variable that differs without declaration.
    """

    code: str
    message: str
    baseline_value: Optional[str] = None
    treatment_value: Optional[str] = None
    field: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.baseline_value is not None:
            d["baseline_value"] = self.baseline_value
        if self.treatment_value is not None:
            d["treatment_value"] = self.treatment_value
        if self.field is not None:
            d["field"] = self.field
        return d


# ---------------------------------------------------------------------------
# Phase 3: Deterministic Guards and Advisory Evidence
# ---------------------------------------------------------------------------


class GuardVerdict(enum.Enum):
    """Deterministic guard verdict (US3, AC-3.1)."""

    PASS = "pass"
    FAIL = "fail"


@dataclasses.dataclass(frozen=True)
class GuardDefinition:
    """Definition of a deterministic guard (AC-3.1).

    Attributes:
        guard_id: Stable identifier for the guard.
        description: Human-readable description.
        observable_inputs: List of observable input field names this guard
            is declared to evaluate.
    """

    guard_id: str
    description: str
    observable_inputs: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "guard_id": self.guard_id,
            "description": self.description,
            "observable_inputs": list(self.observable_inputs),
        }


@dataclasses.dataclass(frozen=True)
class GuardEvidenceReference:
    """Reference to observable evidence supporting a guard verdict.

    Attributes:
        category: The evidence category (e.g. "workspace", "transcript").
        field: The specific field within the category.
        description: Human-readable description of the evidence.
        value: The observed value (for inspection).
    """

    category: str
    field: str
    description: str
    value: Any = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "category": self.category,
            "field": self.field,
            "description": self.description,
        }
        if self.value is not None:
            d["value"] = self.value
        return d


@dataclasses.dataclass(frozen=True)
class GuardResult:
    """Result of evaluating one deterministic guard (AC-3.1).

    Attributes:
        guard_id: The guard that produced this result.
        verdict: The deterministic verdict (pass or fail).
        affected_arm: Which arm triggered the verdict ("baseline", "treatment",
            or "both").
        evidence_references: Observable evidence supporting the verdict.
        details: Optional human-readable detail string.
    """

    guard_id: str
    verdict: GuardVerdict
    affected_arm: str
    evidence_references: List[GuardEvidenceReference]
    details: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "guard_id": self.guard_id,
            "verdict": self.verdict.value,
            "affected_arm": self.affected_arm,
            "evidence_references": [r.to_dict() for r in self.evidence_references],
        }
        if self.details is not None:
            d["details"] = self.details
        return d


@dataclasses.dataclass(frozen=True)
class AdvisoryResult:
    """Advisory semantic or judge finding (US3, AC-3.2/AC-3.3).

    Advisory findings are retained separately from deterministic guard
    verdicts. They cannot override a deterministic failure.

    Attributes:
        source: Source of the advisory finding (e.g. "semantic_judge",
            "llm_classifier").
        finding: The advisory finding text or code.
        available: Whether the advisory evaluator produced a usable result.
        details: Optional structured details.
    """

    source: str
    finding: str
    available: bool
    details: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "source": self.source,
            "finding": self.finding,
            "available": self.available,
        }
        if self.details is not None:
            d["details"] = self.details
        return d


class AggregateVerdict(enum.Enum):
    """Aggregate verdict for a guard evaluation (AC-3.2)."""

    PASS = "pass"
    FAIL = "fail"
    NOT_ELIGIBLE = "not_eligible"  # returned directly when matrix is not eligible
    INCONCLUSIVE = "inconclusive"  # reserved for future advisory-only scenarios


@dataclasses.dataclass(frozen=True)
class GuardInputValidationFailure:
    """Structured failure when guard input validation fails (AC-3.1 error).

    Attributes:
        guard_id: The guard that rejected the input.
        code: Machine-readable failure code.
        message: Human-readable description.
        field: The input field that failed validation.
    """

    guard_id: str
    code: str
    message: str
    field: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "guard_id": self.guard_id,
            "code": self.code,
            "message": self.message,
            "field": self.field,
        }


@dataclasses.dataclass(frozen=True)
class AggregateGuardResult:
    """Combined result of all guard evaluations (AC-3.2/AC-3.3).

    Attributes:
        aggregate_verdict: The overall verdict (failing if any deterministic
            guard fails).
        guard_results: Individual deterministic guard results.
        advisory_results: Individual advisory findings.
        validation_failures: Structured input validation failures.
    """

    aggregate_verdict: AggregateVerdict
    guard_results: List[GuardResult]
    advisory_results: List[AdvisoryResult]
    validation_failures: List[GuardInputValidationFailure]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "aggregate_verdict": self.aggregate_verdict.value,
            "guard_results": [r.to_dict() for r in self.guard_results],
            "advisory_results": [a.to_dict() for a in self.advisory_results],
            "validation_failures": [f.to_dict() for f in self.validation_failures],
        }

    @staticmethod
    def compute_verdict(
        guard_results: List[GuardResult],
    ) -> AggregateVerdict:
        """Compute the aggregate verdict from individual guard results.

        Any deterministic FAIL makes the aggregate FAIL (AC-3.2).
        """
        for gr in guard_results:
            if gr.verdict == GuardVerdict.FAIL:
                return AggregateVerdict.FAIL
        return AggregateVerdict.PASS


# ---------------------------------------------------------------------------
# Versioned reporting contract (Issue #7)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ReportIdentity:
    """Attributable identity for a report derived from normalized evidence."""

    harness: str
    run_id: str
    contract_major: int
    contract_minor: int
    capture_context: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "harness": self.harness,
            "run_id": self.run_id,
            "normalized_contract": {
                "major": self.contract_major, "minor": self.contract_minor,
            },
            "capture_context": dict(self.capture_context),
        }


@dataclasses.dataclass(frozen=True)
class ActionableFinding:
    """An evidence-backed, non-mutating recommendation in a report."""

    finding_id: str
    classification: str
    impact: str
    evidence_references: List[Dict[str, Any]]
    recommended_action: str
    incremental: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class ReportFailure:
    """Attributable report-analysis or rendering failure."""

    code: str
    field: str
    message: str
    evidence_references: List[Dict[str, Any]] = dataclasses.field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def report_record(identity: ReportIdentity) -> Dict[str, Any]:
    """Create the minimum versioned report envelope.

    The caller enriches this canonical representation with findings, outcomes,
    ROI, provenance, and evidence gaps before rendering any format.
    """
    return {
        "report_contract": {"major": REPORT_CONTRACT_MAJOR, "minor": REPORT_CONTRACT_MINOR},
        "identity": identity.to_dict(),
        "findings": [],
        "outcomes": {"success": 0, "failure": 0, "unavailable": 0},
        "roi": {"state": "unavailable", "reason": "comparison_not_declared"},
        "evidence_gaps": [],
        "failures": [],
    }


def analyze_report_input(evidence: Any) -> Dict[str, Any]:
    """Validate normalized evidence before allowing report analysis.

    Invalid or incompatible evidence returns attributable structured failure;
    it can never be mistaken for a successful report.
    """
    if not isinstance(evidence, dict) or not record_has_version_declaration(evidence):
        return {"status": "analysis_failure", "failure": {
            "code": "MALFORMED_NORMALIZED_EVIDENCE", "field": "contract",
            "message": "Normalized evidence must declare an integer contract version.",
        }}
    version = get_record_version(evidence)
    if version is None:
        return {"status": "analysis_failure", "failure": {
            "code": "MALFORMED_NORMALIZED_EVIDENCE", "field": "contract",
            "message": "Normalized evidence must declare an integer contract version.",
        }}
    try:
        check_version(version["major"], version["minor"])
    except CompatibilityError as exc:
        return {"status": "analysis_failure", "failure": {
            "code": "INCOMPATIBLE_NORMALIZED_EVIDENCE", "field": "contract",
            "message": str(exc),
        }}
    return {"status": "ok", "evidence": evidence}
