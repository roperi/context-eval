"""context_eval — portable versioned normalized run envelope."""

from __future__ import annotations

from context_eval.contract import (
    ECONOMICS_UPDATES,
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    STANDARD_OUTPUTS,
    SUPPORTED_MAJOR_VERSION,
    SUPPORTED_MINOR_VERSION,
    WORKSPACE_ARTIFACTS_MANIFEST,
    AdvisoryResult,
    AggregateGuardResult,
    AggregateVerdict,
    CapabilityGap,
    CompatibilityError,
    ControlCapability,
    ControlledVariable,
    EventKind,
    EvidenceGap,
    EvidenceState,
    EvidenceValue,
    GuardDefinition,
    GuardEvidenceReference,
    GuardInputValidationFailure,
    GuardResult,
    GuardVerdict,
    InjectedTurn,
    InvalidComparisonFailure,
    LifecycleEvent,
    MatrixArm,
    MatrixResult,
    NonComparableFailure,
    NormalizedEvidence,
    ObservationKind,
    ProbeFailure,
    ProbeObservation,
    ProbeResult,
    RawLink,
    RunStatus,
    SimulatorOutcome,
    StructuredFailure,
    TaskSessionLimits,
    TerminalReason,
    TurnOwner,
    check_version,
    economics_observed,
    economics_pending,
    economics_unavailable,
    get_record_version,
    make_economics_update,
    make_reconstructed_entry,
    record_has_version_declaration,
    transcript_entry,
    validate_observation_kind,
    validate_transcript_kind,
)
from context_eval.orchestrator import Orchestrator, TaskSessionResult, process_pack_for_run
from context_eval.pack_contract import (
    ExtensionResult,
    PackFailure,
    PackIdentity,
    PackManifest,
    ProtocolEnvelope,
)
from context_eval.pack_manifest import validate_manifest
from context_eval.pack_protocol import invoke_extension
from context_eval.pack_resolution import resolve_and_validate, resolve_pack
from context_eval.reference_evaluation import (
    ATTEMPTS_PER_TASK,
    PLANNED_ATTEMPT_BUDGET,
    QUALIFICATION_MIN_PER_TASK,
    QUALIFICATION_MIN_VERIFIED_SUCCESSES,
    RELIABILITY_DIFFERENCE_THRESHOLD,
    SELECTED_TASK_IDS,
    SELECTED_TASK_PR_NUMBERS,
    AttemptLedgerEntry,
    AttemptOutcomeKind,
    AttemptSchedule,
    CommonOuterBoundary,
    ComparabilityDeclaration,
    ComparisonClass,
    CostDetail,
    CostState,
    DecisionBrief,
    DecisionRecord,
    ModelProviderConfig,
    PolicyVerdict,
    PreflightBlocker,
    ProfileAggregate,
    ProfilePreflight,
    RateBasis,
    RawAttemptResult,
    ReferenceEvaluationResult,
    ReferencePack,
    ReferenceTask,
    SandboxRecord,
    ScheduleEntry,
    SetupProfile,
    UsageObservation,
    VerifierInvocationResult,
    VerifierOutcome,
    aggregate_by_profile,
    build_blocked_result,
    build_schedule,
    classify_cost_pair,
    evaluate_reference_policy,
    pack_boundary_verifier_invoker,
    preflight_profile,
    render_brief_markdown,
    run_reference_evaluation,
    validate_native_restrictions,
    validate_reference_pack,
)

# ``context_eval.reference_runner`` (and its adapter/opencode_live_check
# dependencies) eagerly import the optional ``opencode_ai`` harness client. The
# package must stay importable on a host that only needs the neutral contract
# and the contained workflow, so those harness-dependent public names are
# resolved lazily on first attribute access instead of at package import. The
# real implementations are used on access; no stub module is substituted and a
# genuine missing dependency still raises its own error at that point.
_LAZY_HARNESS_EXPORTS: frozenset[str] = frozenset({
    "EXIT_BLOCKED", "EXIT_COMPLETED", "EXIT_ERROR",
    "LIVE_PREREQUISITE_UNAVAILABLE", "LIVE_PROBE_FAILURE",
    "LIVE_PROBE_TIMEOUT", "PACK_RESOLUTION_FAILED",
    "UNSUPPORTED_HARNESS",
    "ReferenceRunConfig", "RunnerSeams", "SubprocessObservation",
    "load_reference_run_config", "run_reference_evaluation_cli",
    "run_reference_check", "default_probe_builder", "default_executor_builder",
    "default_verifier_builder", "main",
})


def __getattr__(name: str):
    if name in _LAZY_HARNESS_EXPORTS:
        from context_eval import reference_runner

        return getattr(reference_runner, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__: list[str] = [
    # Orchestration
    "Orchestrator",
    "TaskSessionResult",
    # Contract vocabulary
    "TaskSessionLimits",
    "TerminalReason",
    "SimulatorOutcome",
    "ControlCapability",
    "TurnOwner",
    "InjectedTurn",
    "EvidenceGap",
    "LifecycleEvent",
    "ProbeObservation",
    "ProbeFailure",
    "ProbeResult",
    # Core types
    "RunStatus",
    "EvidenceState",
    "EventKind",
    "ObservationKind",
    "RawLink",
    "StructuredFailure",
    "EvidenceValue",
    # Phase 1: Matrix vocabulary
    "CapabilityGap",
    "NormalizedEvidence",
    "NonComparableFailure",
    "MatrixArm",
    "MatrixResult",
    # Phase 2: Controlled variable vocabulary
    "ControlledVariable",
    "InvalidComparisonFailure",
    # Phase 3: Guard and advisory vocabulary
    "GuardDefinition",
    "GuardVerdict",
    "GuardEvidenceReference",
    "GuardResult",
    "AdvisoryResult",
    "GuardInputValidationFailure",
    "AggregateGuardResult",
    "AggregateVerdict",
    # Core functions
    "check_version",
    "CompatibilityError",
    "transcript_entry",
    "make_reconstructed_entry",
    "validate_transcript_kind",
    "validate_observation_kind",
    "economics_observed",
    "economics_pending",
    "economics_unavailable",
    "make_economics_update",
    "record_has_version_declaration",
    "get_record_version",
    # Standard output constants
    "NORMALIZED_RUN",
    "NORMALIZED_TRANSCRIPT",
    "WORKSPACE_ARTIFACTS_MANIFEST",
    "EXECUTION_RESULT",
    "ECONOMICS_UPDATES",
    "STANDARD_OUTPUTS",
    "SUPPORTED_MAJOR_VERSION",
    "SUPPORTED_MINOR_VERSION",
    "PackFailure", "PackIdentity", "PackManifest", "ProtocolEnvelope", "ExtensionResult",
    "resolve_pack", "resolve_and_validate", "validate_manifest", "invoke_extension",
    "process_pack_for_run",
    # Reference evaluation (Issue #23)
    "SELECTED_TASK_IDS", "SELECTED_TASK_PR_NUMBERS",
    "ATTEMPTS_PER_TASK", "PLANNED_ATTEMPT_BUDGET",
    "QUALIFICATION_MIN_VERIFIED_SUCCESSES", "QUALIFICATION_MIN_PER_TASK",
    "RELIABILITY_DIFFERENCE_THRESHOLD",
    "ReferenceTask", "ReferencePack", "ModelProviderConfig", "SetupProfile",
    "ComparabilityDeclaration", "ComparisonClass", "CommonOuterBoundary",
    "SandboxRecord", "PreflightBlocker", "ProfilePreflight", "ScheduleEntry",
    "AttemptSchedule", "AttemptOutcomeKind", "RawAttemptResult",
    "VerifierInvocationResult", "VerifierOutcome", "UsageObservation", "RateBasis",
    "AttemptLedgerEntry", "CostState", "CostDetail", "ProfileAggregate",
    "PolicyVerdict", "DecisionRecord", "DecisionBrief", "ReferenceEvaluationResult",
    "validate_reference_pack", "build_schedule", "preflight_profile",
    "validate_native_restrictions", "aggregate_by_profile", "classify_cost_pair",
    "evaluate_reference_policy", "pack_boundary_verifier_invoker",
    "run_reference_evaluation", "build_blocked_result",
    "render_brief_markdown",
    # Reference runner (Issue #23 audit repair)
    "EXIT_BLOCKED", "EXIT_COMPLETED", "EXIT_ERROR",
    "LIVE_PREREQUISITE_UNAVAILABLE", "LIVE_PROBE_FAILURE",
    "LIVE_PROBE_TIMEOUT", "PACK_RESOLUTION_FAILED",
    "UNSUPPORTED_HARNESS",
    "ReferenceRunConfig", "RunnerSeams", "SubprocessObservation",
    "load_reference_run_config", "run_reference_evaluation_cli",
    "run_reference_check", "default_probe_builder", "default_executor_builder",
    "default_verifier_builder", "main",
]

# Note: Orchestrator is a bounded task-session runtime for coordinating
# simulated-human follow-up turns. It evaluates declared limits, invokes
# the simulation boundary only when authorized, and finalizes normalized
# evidence. It does NOT implement a universal multi-turn control loop.
# Different harnesses expose different turn-control shapes (follow-up-only,
# blocking, none) which are declared explicitly and are never treated as
# equivalent by the core.
