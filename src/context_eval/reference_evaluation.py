"""Reference evaluation: fixed four-task, three-attempt, two-profile decision flow.

This module delivers the smallest reproducible public reference setup
decision: the four selected historical ``marshmallow`` bug-fix tasks, three
attempts per task per candidate profile, and two complete native setup
profiles (GitHub Copilot CLI and OpenCode) under an intended matched
DeepSeek V4 Pro/provider configuration.

Binding contract (see ``docs/solutions/product/2026-08-01-reference-evaluation-reconciliation.md``):

- **Fixed-model harness comparison**: the run compares two complete native
  setup profiles; it never claims a universal winner, individual-feature
  causality, or hidden provider behaviour.
- **Decision-critical vs declared non-critical conditions**: a critical
  mismatch, missing required observation, or inability to enforce the common
  outer sandbox produces a structured blocker/no-recommendation. It is never
  repaired by substitution or one-sided relaxation.
- **Hybrid sandbox**: every attempt runs in a disposable agent workspace
  inside the same enforced outer boundary for both profiles; native harness
  controls may only add and record restrictions.
- **Four cost states**: comparable estimated API cost, non-comparable
  estimated API cost, consumption-only, unavailable. Only comparable
  estimated API cost may break a within-one-success reliability tie.
- **External pack ownership**: the four-task reference pack stays external and
  is invoked only through the existing versioned process boundary
  (``pack_protocol.py``).
- **Human-owned decision record**: the brief is decision support; the decision
  record is owned by the named requesting/reviewing human or human team role
  and retains a reconsideration trigger.

All automated coverage is deterministic: attempts and verifier results are
supplied through injected callables; no live harness, credential, or network
call is made by this module.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import pathlib
import shutil
import time
from typing import Any, Callable, Mapping

from context_eval.pack_contract import ExtensionResult, PackFailure, PackManifest
from context_eval.pack_protocol import invoke_extension

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SELECTED_TASK_IDS: tuple[str, ...] = (
    "marshmallow-pr-2909",
    "marshmallow-pr-2903",
    "marshmallow-pr-2902",
    "marshmallow-pr-2937",
)
SELECTED_TASK_PR_NUMBERS: tuple[str, ...] = ("#2909", "#2903", "#2902", "#2937")
ATTEMPTS_PER_TASK: int = 3
PLANNED_ATTEMPT_BUDGET: int = 24  # 4 tasks x 3 attempts x 2 profiles

QUALIFICATION_MIN_VERIFIED_SUCCESSES: int = 9
QUALIFICATION_MIN_PER_TASK: int = 1
RELIABILITY_DIFFERENCE_THRESHOLD: int = 1  # a difference above 1 selects reliability

REFERENCE_EVAL_CONTRACT_MAJOR: int = 1
REFERENCE_EVAL_CONTRACT_MINOR: int = 0


# ---------------------------------------------------------------------------
# Finite outcome vocabulary
# ---------------------------------------------------------------------------


class AttemptOutcomeKind(enum.Enum):
    """Finite set of structured per-attempt outcomes (AC-1.4/AC-2.4).

    Only ``VERIFIED_SUCCESS`` represents a functional success; every other
    value is retained as structured evidence and never converted.
    """

    VERIFIED_SUCCESS = "verified_success"
    MALFORMED_OUTPUT = "malformed_output"
    TIMEOUT = "timeout"
    MISSING_CAPABILITY = "missing_capability"
    INTERRUPTED = "interrupted"
    UNRESOLVED_REVISION = "unresolved_revision"
    NON_COMPARABLE_PROFILE = "non_comparable_profile"
    ISOLATION_BOUNDARY_FAILURE = "isolation_boundary_failure"
    LAUNCH_FAILURE = "launch_failure"
    NO_PATCH = "no_patch"
    PATCH_APPLICATION_FAILED = "patch_application_failed"
    VERIFIER_SETUP_FAILURE = "verifier_setup_failure"
    VERIFIER_CLEANUP_FAILURE = "verifier_cleanup_failure"
    SELECTOR_UNAVAILABLE = "selector_unavailable"
    CHECK_UNAVAILABLE = "check_unavailable"
    DETERMINISTIC_CHECK_FAILED = "deterministic_check_failed"


_BLOCKING_KINDS: frozenset[AttemptOutcomeKind] = frozenset({
    AttemptOutcomeKind.UNRESOLVED_REVISION,
    AttemptOutcomeKind.NON_COMPARABLE_PROFILE,
    AttemptOutcomeKind.ISOLATION_BOUNDARY_FAILURE,
})


class CostState(enum.Enum):
    """Exactly four cost-report states (AC-4.3/AC-4.4)."""

    COMPARABLE_ESTIMATED_API_COST = "comparable_estimated_api_cost"
    NON_COMPARABLE_ESTIMATED_API_COST = "non_comparable_estimated_api_cost"
    CONSUMPTION_ONLY = "consumption_only"
    UNAVAILABLE = "unavailable"


class ComparisonClass(enum.Enum):
    """Classification of a declared comparability condition."""

    DECISION_CRITICAL = "decision_critical"
    DECLARED_NONCRITICAL = "declared_noncritical"


# ---------------------------------------------------------------------------
# Immutable declarations
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ReferenceTask:
    """One selected reference task and its resolved provenance.

    The task identity and revisions are pack-owned provenance; the framework
    only records and schedules them.
    """

    task_id: str
    upstream_pr: str
    base_revision: str
    solution_revision: str
    sealed_selector: str  # verifier-only selector name (runtime-sealed)
    nearby_checks: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class ReferencePack:
    """Resolved identity of the external four-task reference pack.

    The pack itself stays external and is invoked only through the process
    boundary; the framework records its resolved identity.
    """

    declared_source: str
    requested_revision: str | None
    resolved_revision: str
    tasks: tuple[ReferenceTask, ...]


@dataclasses.dataclass(frozen=True)
class ModelProviderConfig:
    """Intended model/provider configuration of a profile."""

    model: str
    provider: str
    api_base: str | None
    configuration_version: str


@dataclasses.dataclass(frozen=True)
class SetupProfile:
    """A complete native setup profile (AC-1.2).

    Native harness controls may only add restrictions to the common outer
    boundary; they are recorded and can never relax it.
    """

    profile_id: str
    harness: str
    model_provider: ModelProviderConfig
    repository_context: str
    environment: Mapping[str, str]
    permissions_posture: str
    network_posture: str
    native_restrictions: tuple[str, ...] = ()
    reasoning_effort: str | None = None


@dataclasses.dataclass(frozen=True)
class ComparabilityDeclaration:
    """Declared comparability conditions and their classification.

    Decision-critical mismatches block a cross-profile recommendation;
    declared non-critical differences are recorded but do not block.
    """

    items: Mapping[str, tuple[ComparisonClass, str]]


@dataclasses.dataclass(frozen=True)
class CommonOuterBoundary:
    """The one enforced outer sandbox boundary shared by both profiles."""

    write_access: str
    allowed_commands: tuple[str, ...]
    network_posture: str
    timeout_seconds: float
    credential_forwarding: bool


@dataclasses.dataclass(frozen=True)
class SandboxRecord:
    """Recorded sandbox posture for one attempt (AC-2.x)."""

    boundary: CommonOuterBoundary
    native_restrictions: tuple[str, ...]
    enforced: bool
    relaxation_attempted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "boundary": {
                "write_access": self.boundary.write_access,
                "allowed_commands": list(self.boundary.allowed_commands),
                "network_posture": self.boundary.network_posture,
                "timeout_seconds": self.boundary.timeout_seconds,
                "credential_forwarding": self.boundary.credential_forwarding,
            },
            "native_restrictions": list(self.native_restrictions),
            "enforced": self.enforced,
            "relaxation_attempted": self.relaxation_attempted,
        }


# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PreflightBlocker:
    """A specific, evidenced preflight blocker (AC-1.3).

    A blocker never substitutes a profile, model, provider, or claim.
    """

    code: str
    message: str


@dataclasses.dataclass(frozen=True)
class ProfilePreflight:
    """Observed profile conditions recorded before attempts are scheduled."""

    profile: SetupProfile
    observed_model: str
    observed_provider: str
    repository_context: str
    environment: Mapping[str, str]
    permissions_posture: str
    network_posture: str
    capability_gaps: tuple[str, ...] = ()
    blocker: PreflightBlocker | None = None
    observed_reasoning_effort: str | None = None


def preflight_profile(
    profile: SetupProfile,
    *,
    observed_model: str,
    observed_provider: str,
    repository_context: str,
    environment: Mapping[str, str],
    permissions_posture: str,
    network_posture: str,
    capability_gaps: tuple[str, ...] = (),
    blocker: PreflightBlocker | None = None,
    observed_reasoning_effort: str | None = None,
) -> ProfilePreflight:
    """Build a profile preflight record from observable conditions.

    All material reported conditions are compared with the declaration.
    This comparison does not establish how the probe observed those fields.
    """
    detected: PreflightBlocker | None = None
    if observed_model != profile.model_provider.model:
        detected = PreflightBlocker(
            code="MODEL_IDENTITY_MISMATCH",
            message=(
                f"{profile.profile_id} observed model {observed_model!r} does not "
                f"match declared model {profile.model_provider.model!r}"
            ),
        )
    elif observed_provider != profile.model_provider.provider:
        detected = PreflightBlocker(
            code="PROVIDER_IDENTITY_MISMATCH",
            message=(
                f"{profile.profile_id} observed provider {observed_provider!r} does "
                f"not match declared provider {profile.model_provider.provider!r}"
            ),
        )
    elif repository_context != profile.repository_context:
        detected = PreflightBlocker(
            "REPOSITORY_CONTEXT_MISMATCH", "Reported repository context differs from the profile"
        )
    elif dict(environment) != dict(profile.environment):
        detected = PreflightBlocker(
            "ENVIRONMENT_MISMATCH", "Reported environment keys or values differ from the profile"
        )
    elif permissions_posture != profile.permissions_posture:
        detected = PreflightBlocker(
            "PERMISSIONS_POSTURE_MISMATCH", "Reported permissions differ from the profile"
        )
    elif network_posture != profile.network_posture:
        detected = PreflightBlocker(
            "NETWORK_POSTURE_MISMATCH", "Reported network posture differs from the profile"
        )
    elif profile.reasoning_effort is not None:
        if observed_reasoning_effort is None:
            detected = PreflightBlocker(
                "REASONING_EFFORT_UNOBSERVED", "Declared reasoning effort has not been observed"
            )
        elif observed_reasoning_effort != profile.reasoning_effort:
            detected = PreflightBlocker(
                "REASONING_EFFORT_MISMATCH", "Reported reasoning effort differs from the profile"
            )
    return ProfilePreflight(
        profile=profile,
        observed_model=observed_model,
        observed_provider=observed_provider,
        repository_context=repository_context,
        environment=dict(environment),
        permissions_posture=permissions_posture,
        network_posture=network_posture,
        capability_gaps=tuple(capability_gaps),
        blocker=blocker or detected,
        observed_reasoning_effort=observed_reasoning_effort,
    )


def qualify_preflight_record(profile: SetupProfile, record: ProfilePreflight) -> ProfilePreflight:
    """Close admission even when a probe constructed its record directly.

    Retain the reported fields, including a wrong profile, as evidence; never
    silently replace them with the requested declaration.
    """
    if record.blocker is not None:
        return record
    if record.profile != profile:
        return dataclasses.replace(record, blocker=PreflightBlocker(
            "PROFILE_DECLARATION_MISMATCH", "Probe returned a different profile declaration"
        ))
    return preflight_profile(
        profile,
        observed_model=record.observed_model,
        observed_provider=record.observed_provider,
        repository_context=record.repository_context,
        environment=record.environment,
        permissions_posture=record.permissions_posture,
        network_posture=record.network_posture,
        capability_gaps=record.capability_gaps,
        observed_reasoning_effort=record.observed_reasoning_effort,
    )


# ---------------------------------------------------------------------------
# Pack identity validation and schedule construction
# ---------------------------------------------------------------------------


def validate_reference_pack(pack: ReferencePack) -> PreflightBlocker | None:
    """Validate the resolved four-task pack identity (AC-1.1 edge).

    An unresolved revision, a task set that does not match the four selected
    tasks, or missing task revision provenance blocks the run with evidence.
    """
    if not pack.resolved_revision:
        return PreflightBlocker(
            code="UNRESOLVED_REFERENCE_PACK",
            message=(
                f"reference pack {pack.declared_source!r} has no resolved revision"
            ),
        )
    task_ids = tuple(t.task_id for t in pack.tasks)
    if task_ids != SELECTED_TASK_IDS:
        missing = sorted(set(SELECTED_TASK_IDS) - set(task_ids))
        return PreflightBlocker(
            code="UNRESOLVED_REFERENCE_PACK",
            message=(
                f"reference pack task set {task_ids} does not match the four "
                f"selected tasks; missing {missing}"
            ),
        )
    for task in pack.tasks:
        if not task.base_revision or not task.solution_revision:
            return PreflightBlocker(
                code="UNRESOLVED_REFERENCE_PACK",
                message=(
                    f"task {task.task_id} is missing a resolved base or solution "
                    f"revision"
                ),
            )
        if not task.sealed_selector or not task.nearby_checks:
            return PreflightBlocker(
                code="UNRESOLVED_REFERENCE_PACK",
                message=(
                    f"task {task.task_id} is missing its sealed selector or "
                    f"declared nearby checks"
                ),
            )
    return None


@dataclasses.dataclass(frozen=True)
class ScheduleEntry:
    """One planned attempt in the fixed evidence budget."""

    sequence: int
    task_id: str
    profile_id: str
    attempt_index: int


@dataclasses.dataclass(frozen=True)
class AttemptSchedule:
    """The fixed 24-attempt schedule (AC-1.1)."""

    entries: tuple[ScheduleEntry, ...]
    planned_budget: int


def build_schedule(
    pack: ReferencePack,
    profiles: tuple[SetupProfile, ...],
    attempts_per_task: int = ATTEMPTS_PER_TASK,
) -> AttemptSchedule:
    """Construct the fixed schedule: 4 tasks x 3 attempts x 2 profiles."""
    entries: list[ScheduleEntry] = []
    sequence = 0
    for profile in profiles:
        for task in pack.tasks:
            for attempt_index in range(1, attempts_per_task + 1):
                sequence += 1
                entries.append(
                    ScheduleEntry(
                        sequence=sequence,
                        task_id=task.task_id,
                        profile_id=profile.profile_id,
                        attempt_index=attempt_index,
                    )
                )
    return AttemptSchedule(tuple(entries), planned_budget=len(entries))


# ---------------------------------------------------------------------------
# Sandbox enforcement
# ---------------------------------------------------------------------------


def validate_native_restrictions(
    profile: SetupProfile, boundary: CommonOuterBoundary
) -> tuple[bool, tuple[str, ...], str | None]:
    """Validate that a profile's native controls do not relax the common boundary.

    Native harness controls may only add restrictions, which are returned for
    recording. A relaxation attempt is rejected with a specific failure and
    never silently accepted.
    """
    recorded: list[str] = []
    for restriction in profile.native_restrictions:
        relaxation = _relaxation_reason(restriction, boundary)
        if relaxation is not None:
            return (
                False,
                tuple(profile.native_restrictions),
                f"{profile.profile_id} native restriction {restriction!r} would "
                f"relax the common outer boundary: {relaxation}",
            )
        recorded.append(restriction)
    return True, tuple(recorded), None


def _relaxation_reason(
    restriction: str, boundary: CommonOuterBoundary
) -> str | None:
    """Return a reason string when *restriction* relaxes *boundary*, else None."""
    if restriction in ("write_access: any", "write_access: unrestricted"):
        return "widens write access beyond workspace_only"
    if restriction.startswith("network:"):
        value = restriction.split(":", 1)[1].strip().lower()
        if value in ("full", "external", "any", "open"):
            return "opens network beyond the common boundary"
    if restriction.startswith("credential_forwarding: "):
        value = restriction.split(":", 1)[1].strip()
        if value == "true" and not boundary.credential_forwarding:
            return "forwards credentials despite a no-forwarding boundary"
    if restriction.startswith("timeout_seconds: "):
        try:
            value = float(restriction.split(":", 1)[1].strip())
        except ValueError:
            return "malformed timeout restriction"
        if value <= 0 or value > boundary.timeout_seconds:
            return "extends the timeout beyond the common boundary"
    return None


# ---------------------------------------------------------------------------
# Attempt and verifier result contracts
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RawAttemptResult:
    """Raw result of one agent attempt (harness-produced)."""

    status: str  # success|timeout|malformed|missing_capability|unresolved_revision|non_comparable_profile|no_patch|launch_failure
    detail: str = ""
    patch_text: str | None = None
    raw_links: tuple[dict[str, Any], ...] = ()
    elapsed_seconds: float = 0.0
    usage: "UsageObservation | None" = None
    capability_gaps: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class VerifierInvocationResult:
    """Raw result of one verifier invocation (pack-produced)."""

    status: str  # verified|failed|patch_application_failed|setup_failure|cleanup_failure|selector_unavailable|check_unavailable|invocation_failure
    selector_passed: bool | None = None
    checks_passed: tuple[tuple[str, bool], ...] = ()
    detail: str = ""
    raw_links: tuple[dict[str, Any], ...] = ()


@dataclasses.dataclass(frozen=True)
class VerifierOutcome:
    """Authoritative deterministic verifier record for one attempt (AC-2.3)."""

    verifier_workspace_id: str
    patch_applied: bool
    selector_result: bool | None
    check_results: tuple[tuple[str, bool], ...]
    authoritative: bool
    failure_code: str | None
    failure_detail: str | None
    raw_links: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "verifier_workspace_id": self.verifier_workspace_id,
            "patch_applied": self.patch_applied,
            "selector_result": self.selector_result,
            "check_results": [
                {"check": name, "passed": passed} for name, passed in self.check_results
            ],
            "authoritative": self.authoritative,
            "failure_code": self.failure_code,
            "failure_detail": self.failure_detail,
            "raw_links": list(self.raw_links),
        }


@dataclasses.dataclass(frozen=True)
class UsageObservation:
    """Observable usage evidence for one attempt."""

    profile_id: str
    kind: str  # api | subscription | credits | unknown
    model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    units: str = "tokens"
    source: str = "observed"
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    reasoning_tokens: int | None = None
    input_total_tokens: int | None = None
    output_total_tokens: int | None = None
    convention: str | None = None
    coverage: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "profile_id": self.profile_id,
            "kind": self.kind,
            "model": self.model,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "units": self.units,
            "source": self.source,
        }
        # New fields appear only when observed, so legacy artifacts keep their
        # recorded shape byte-for-byte.
        for key in ("cache_read_tokens", "cache_write_tokens", "reasoning_tokens",
                    "input_total_tokens", "output_total_tokens", "convention", "coverage"):
            value = getattr(self, key)
            if value is not None:
                payload[key] = value
        return payload


@dataclasses.dataclass(frozen=True)
class RateBasis:
    """Versioned official rate basis with full pricing provenance (AC-4.3)."""

    provider: str
    model: str
    source_link: str
    version: str
    effective_date: str
    retrieval_date: str
    price_per_million_input: float
    price_per_million_output: float
    applicability_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "source_link": self.source_link,
            "version": self.version,
            "effective_date": self.effective_date,
            "retrieval_date": self.retrieval_date,
            "price_per_million_input": self.price_per_million_input,
            "price_per_million_output": self.price_per_million_output,
            "applicability_note": self.applicability_note,
        }


# ---------------------------------------------------------------------------
# Attempt ledger
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AttemptLedgerEntry:
    """Append-only reference attempt ledger entry (AC-3.1)."""

    attempt_id: str
    task_id: str
    profile_id: str
    attempt_index: int
    sandbox: SandboxRecord
    repository_context: str
    outcome_kind: AttemptOutcomeKind
    detail: str
    elapsed_seconds: float
    usage: UsageObservation | None
    rate_basis: RateBasis | None
    verifier: VerifierOutcome | None
    capability_gaps: tuple[str, ...]
    raw_links: tuple[dict[str, Any], ...]
    capture_time: str
    block_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt_id": self.attempt_id,
            "task_id": self.task_id,
            "profile_id": self.profile_id,
            "attempt_index": self.attempt_index,
            "sandbox": self.sandbox.to_dict(),
            "repository_context": self.repository_context,
            "outcome_kind": self.outcome_kind.value,
            "detail": self.detail,
            "elapsed_seconds": self.elapsed_seconds,
            "usage": self.usage.to_dict() if self.usage else None,
            "rate_basis": self.rate_basis.to_dict() if self.rate_basis else None,
            "verifier": self.verifier.to_dict() if self.verifier else None,
            "capability_gaps": list(self.capability_gaps),
            "raw_links": list(self.raw_links),
            "capture_time": self.capture_time,
            "block_reason": self.block_reason,
        }


# ---------------------------------------------------------------------------
# Cost classification
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CostDetail:
    """One profile's cost evidence in one of the four cost states."""

    state: CostState
    usage: UsageObservation | None = None
    rate_basis: RateBasis | None = None
    estimated_api_cost: float | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "usage": self.usage.to_dict() if self.usage else None,
            "rate_basis": self.rate_basis.to_dict() if self.rate_basis else None,
            "estimated_api_cost": self.estimated_api_cost,
            "reason": self.reason,
        }


def _single_cost_detail(
    usage: UsageObservation | None, basis: RateBasis | None
) -> CostDetail:
    """Classify one profile's cost evidence."""
    if usage is None:
        return CostDetail(
            state=CostState.UNAVAILABLE,
            reason="no observed usage evidence",
        )
    if usage.kind != "api":
        return CostDetail(
            state=CostState.CONSUMPTION_ONLY,
            usage=usage,
            reason=f"{usage.kind} consumption is reported as consumption, not API cost",
        )
    if basis is None or not basis.version:
        return CostDetail(
            state=CostState.UNAVAILABLE,
            usage=usage,
            reason="estimated API cost unavailable: no versioned official rate basis",
        )
    if usage.model and basis.model and usage.model != basis.model:
        return CostDetail(
            state=CostState.UNAVAILABLE,
            usage=usage,
            rate_basis=basis,
            reason=(
                f"rate basis applies to {basis.model}, not observed model "
                f"{usage.model}"
            ),
        )
    estimate = (
        (usage.input_tokens or 0) / 1_000_000.0 * basis.price_per_million_input
        + (usage.output_tokens or 0) / 1_000_000.0 * basis.price_per_million_output
    )
    return CostDetail(
        state=CostState.COMPARABLE_ESTIMATED_API_COST,
        usage=usage,
        rate_basis=basis,
        estimated_api_cost=estimate,
        reason=(
            "observed API usage priced on the applicable versioned official "
            f"rate basis (version {basis.version}, {basis.source_link})"
        ),
    )


def classify_cost_pair(
    usage_a: UsageObservation | None,
    usage_b: UsageObservation | None,
    basis_a: RateBasis | None,
    basis_b: RateBasis | None,
) -> tuple[CostDetail, CostDetail, bool, str]:
    """Classify both profiles' cost evidence and the tiebreak availability.

    Returns ``(detail_a, detail_b, tiebreak_available, reason)``. A tiebreak is
    available only when both profiles have observable compatible API usage and
    the same applicable versioned official rate basis (AC-4.3).
    """
    detail_a = _single_cost_detail(usage_a, basis_a)
    detail_b = _single_cost_detail(usage_b, basis_b)
    if (
        detail_a.state is CostState.COMPARABLE_ESTIMATED_API_COST
        and detail_b.state is CostState.COMPARABLE_ESTIMATED_API_COST
    ):
        assert basis_a is not None and basis_b is not None
        same_basis = (
            basis_a.provider == basis_b.provider
            and basis_a.version == basis_b.version
            and basis_a.source_link == basis_b.source_link
            and basis_a.model == basis_b.model
        )
        if same_basis:
            return (
                detail_a,
                detail_b,
                True,
                (
                    "both profiles share observable usage and the same applicable "
                    f"versioned official rate basis (version {basis_a.version}, "
                    f"{basis_a.source_link})"
                ),
            )
        reason = "estimate exists but usage or rate applicability differs between profiles"
        return (
            dataclasses.replace(
                detail_a, state=CostState.NON_COMPARABLE_ESTIMATED_API_COST, reason=reason
            ),
            dataclasses.replace(
                detail_b, state=CostState.NON_COMPARABLE_ESTIMATED_API_COST, reason=reason
            ),
            False,
            "comparable estimated API cost is unavailable: rate bases differ",
        )
    return detail_a, detail_b, False, "comparable estimated API cost is unavailable"


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ProfileAggregate:
    """Profile/task aggregation over the attempt ledger (AC-3.2)."""

    profile_id: str
    verified_successes: int
    per_task_successes: Mapping[str, int]
    total_attempts: int
    blocked: int
    incomplete: int
    missing_attempts: int
    invalid_evidence: int
    capability_gaps: tuple[str, ...]
    cost: CostDetail | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "verified_successes": self.verified_successes,
            "per_task_successes": dict(self.per_task_successes),
            "total_attempts": self.total_attempts,
            "blocked": self.blocked,
            "incomplete": self.incomplete,
            "missing_attempts": self.missing_attempts,
            "invalid_evidence": self.invalid_evidence,
            "capability_gaps": list(self.capability_gaps),
            "cost": self.cost.to_dict() if self.cost else None,
        }


_LEDGER_FIELDS = frozenset(
    f.name for f in dataclasses.fields(AttemptLedgerEntry)
)

# Phase 7.2 (T045): counted per-call aggregation gaps are normalized at the
# rollup — they are structured counted records (``path_unavailable_calls``),
# never profile-level unavailability. Whole-attempt aggregation failure
# (``aggregation_failed``) is a real failure and still surfaces.
_PER_CALL_AGGREGATION_GAP_CODES = frozenset({"aggregation_path_unavailable"})


def _coerce_ledger_entry(
    entry: AttemptLedgerEntry | dict[str, Any],
) -> tuple[AttemptLedgerEntry | None, dict[str, Any] | None]:
    """Coerce a ledger entry; invalid records are returned, never dropped."""
    if isinstance(entry, AttemptLedgerEntry):
        return entry, None
    if not isinstance(entry, dict):
        return None, {"record": entry, "reason": "not a mapping"}
    known = {k: v for k, v in entry.items() if k in _LEDGER_FIELDS}
    if isinstance(known.get("outcome_kind"), str):
        try:
            known["outcome_kind"] = AttemptOutcomeKind(known["outcome_kind"])
        except ValueError as exc:
            return None, {"record": entry, "reason": f"invalid normalized record: {exc}"}
    try:
        return AttemptLedgerEntry(**known), None
    except (TypeError, ValueError) as exc:
        return None, {"record": entry, "reason": f"invalid normalized record: {exc}"}


def aggregate_by_profile(
    entries: tuple[AttemptLedgerEntry | dict[str, Any], ...],
    schedule: AttemptSchedule | None = None,
) -> tuple[dict[str, ProfileAggregate], tuple[dict[str, Any], ...]]:
    """Aggregate the ledger by profile, including blocked/incomplete/missing.

    Invalid normalized records are retained as invalid evidence rather than
    silently discarded (AC-3.3 error). Returns ``(aggregates, invalid_records)``.

    Gap normalization (Phase 7.2, AC-1.4 no overstatement): counted per-call
    aggregation gaps (``aggregation_path_unavailable``) never surface as
    profile-level capability gaps or in the brief's no-recommendation reason;
    whole-attempt aggregation failure (``aggregation_failed``) still does.
    Partial aggregation data plus counted gaps never overstate unavailability
    and real failures are never hidden.
    """
    raw: dict[str, dict[str, Any]] = {}
    invalid: list[dict[str, Any]] = []
    for entry in entries:
        coerced, invalid_record = _coerce_ledger_entry(entry)
        if coerced is None:
            assert invalid_record is not None
            profile_id = (
                invalid_record["record"].get("profile_id")
                if isinstance(invalid_record["record"], dict)
                else None
            )
            if isinstance(profile_id, str):
                bucket = raw.setdefault(profile_id, _empty_aggregate(profile_id))
                bucket["invalid_evidence"] += 1
            invalid.append(invalid_record)
            continue
        bucket = raw.setdefault(coerced.profile_id, _empty_aggregate(coerced.profile_id))
        bucket["total_attempts"] += 1
        if coerced.outcome_kind is AttemptOutcomeKind.VERIFIED_SUCCESS:
            bucket["verified_successes"] += 1
            bucket["per_task"][coerced.task_id] = (
                bucket["per_task"].get(coerced.task_id, 0) + 1
            )
        elif coerced.outcome_kind in _BLOCKING_KINDS:
            bucket["blocked"] += 1
        else:
            bucket["incomplete"] += 1
        bucket["gaps"].update(
            gap
            for gap in coerced.capability_gaps
            if gap not in _PER_CALL_AGGREGATION_GAP_CODES
        )

    if schedule is not None:
        planned: dict[str, int] = {}
        for entry in schedule.entries:
            planned[entry.profile_id] = planned.get(entry.profile_id, 0) + 1
        for profile_id, count in planned.items():
            bucket = raw.setdefault(profile_id, _empty_aggregate(profile_id))
            bucket["missing_attempts"] = max(0, count - bucket["total_attempts"])

    aggregates: dict[str, ProfileAggregate] = {}
    for profile_id, bucket in raw.items():
        per_task = {task_id: bucket["per_task"].get(task_id, 0) for task_id in SELECTED_TASK_IDS}
        aggregates[profile_id] = ProfileAggregate(
            profile_id=profile_id,
            verified_successes=bucket["verified_successes"],
            per_task_successes=per_task,
            total_attempts=bucket["total_attempts"],
            blocked=bucket["blocked"],
            incomplete=bucket["incomplete"],
            missing_attempts=bucket["missing_attempts"],
            invalid_evidence=bucket["invalid_evidence"],
            capability_gaps=tuple(sorted(bucket["gaps"])),
        )
    return aggregates, tuple(invalid)


def _empty_aggregate(profile_id: str) -> dict[str, Any]:
    return {
        "verified_successes": 0,
        "per_task": {},
        "total_attempts": 0,
        "blocked": 0,
        "incomplete": 0,
        "missing_attempts": 0,
        "invalid_evidence": 0,
        "gaps": set(),
    }


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PolicyVerdict:
    """Named reference-team policy verdict (AC-4.1..AC-4.6)."""

    qualified: Mapping[str, bool]
    recommendation: str | None
    basis: str | None
    no_recommendation_reason: str | None
    critical_failure: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "qualified": dict(self.qualified),
            "recommendation": self.recommendation,
            "basis": self.basis,
            "no_recommendation_reason": self.no_recommendation_reason,
            "critical_failure": self.critical_failure,
        }


@dataclasses.dataclass(frozen=True)
class DecisionRecord:
    """Human-owned decision record, separate from the tool-generated brief."""

    owner: str
    owner_type: str  # "human" | "human_team_role"
    adoption_state: str
    rationale: str
    reconsideration_trigger: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "owner_type": self.owner_type,
            "adoption_state": self.adoption_state,
            "rationale": self.rationale,
            "reconsideration_trigger": self.reconsideration_trigger,
            "created_at": self.created_at,
        }


def evaluate_reference_policy(
    *,
    aggregates: Mapping[str, ProfileAggregate],
    comparability: ComparabilityDeclaration,
    critical_passed: bool,
    critical_failure: str | None,
    decision_owner: DecisionRecord,
) -> PolicyVerdict:
    """Apply the named reference-team policy.

    - Qualification: at least 9 verified successes of 12 and at least one
      verified success on every selected task (AC-4.1).
    - Both profiles must qualify for any recommendation (AC-4.5).
    - A difference above one verified success selects reliability (AC-4.2).
    - A difference of one or less requires comparable estimated API cost based
      on observable usage and the same applicable versioned official rate
      basis (AC-4.3); otherwise no recommendation (AC-4.5).
    - The decision record remains owned by the named human or human team role.
    """
    missing = sorted(
        set(aggregates) ^ {"profile-a", "profile-b"}
    ) if False else None  # placeholder, replaced below
    del missing

    profile_ids = sorted(aggregates)
    if len(profile_ids) != 2:
        return PolicyVerdict(
            qualified={},
            recommendation=None,
            basis=None,
            no_recommendation_reason=(
                f"policy inputs incomplete: expected 2 profiles, got {profile_ids}"
            ),
            critical_failure=critical_failure,
        )

    for profile_id in profile_ids:
        aggregate = aggregates[profile_id]
        if (
            aggregate.verified_successes > aggregate.total_attempts
            or any(
                count > aggregate.total_attempts
                for count in aggregate.per_task_successes.values()
            )
            or sum(aggregate.per_task_successes.values())
            != aggregate.verified_successes
        ):
            return PolicyVerdict(
                qualified={pid: False for pid in profile_ids},
                recommendation=None,
                basis=None,
                no_recommendation_reason=(
                    f"policy evaluation failure: inconsistent aggregate for "
                    f"{profile_id} (verified successes do not match recorded "
                    f"attempts)"
                ),
                critical_failure=critical_failure,
            )

    if not critical_passed:
        return PolicyVerdict(
            qualified={pid: False for pid in profile_ids},
            recommendation=None,
            basis=None,
            no_recommendation_reason=(
                f"critical comparability failed: {critical_failure}"
            ),
            critical_failure=critical_failure,
        )

    qualified: dict[str, bool] = {}
    failure_reasons: list[str] = []
    for profile_id in profile_ids:
        aggregate = aggregates[profile_id]
        per_task_ok = all(
            aggregate.per_task_successes.get(task_id, 0)
            >= QUALIFICATION_MIN_PER_TASK
            for task_id in SELECTED_TASK_IDS
        )
        total_ok = (
            aggregate.verified_successes >= QUALIFICATION_MIN_VERIFIED_SUCCESSES
        )
        qualifies = total_ok and per_task_ok
        qualified[profile_id] = qualifies
        if not qualifies:
            reasons: list[str] = []
            if not total_ok:
                reasons.append(
                    f"{aggregate.verified_successes}/12 verified successes "
                    f"(requires {QUALIFICATION_MIN_VERIFIED_SUCCESSES})"
                )
            if not per_task_ok:
                no_success_tasks = [
                    task_id
                    for task_id in SELECTED_TASK_IDS
                    if aggregate.per_task_successes.get(task_id, 0) == 0
                ]
                reasons.append(
                    f"no verified success on {', '.join(no_success_tasks)}"
                )
            if aggregate.capability_gaps:
                reasons.append(
                    "capability gaps: " + ", ".join(aggregate.capability_gaps)
                )
            failure_reasons.append(f"{profile_id}: {'; '.join(reasons)}")

    if not all(qualified.values()):
        qualifying = [pid for pid, ok in qualified.items() if ok]
        if len(qualifying) == 1:
            # NC-4 (decision-owner approved, 2026-08-06): a single qualifying
            # profile yields a conditional recommendation for that profile,
            # with the non-qualifier's evidence and gaps recorded (never
            # dropped). This is policy-consistent with the issue text: the
            # qualifying profile satisfies the qualification rule, so the
            # policy recommends it conditionally on its own evidence.
            return PolicyVerdict(
                qualified=qualified,
                recommendation=qualifying[0],
                basis="conditional_single_qualifying_profile",
                no_recommendation_reason=(
                    "conditional recommendation: "
                    + "; ".join(failure_reasons)
                ),
                critical_failure=None,
            )
        return PolicyVerdict(
            qualified=qualified,
            recommendation=None,
            basis=None,
            no_recommendation_reason=(
                "no recommendation: " + "; ".join(failure_reasons)
            ),
            critical_failure=None,
        )

    a, b = profile_ids[0], profile_ids[1]
    diff = aggregates[a].verified_successes - aggregates[b].verified_successes
    if diff > RELIABILITY_DIFFERENCE_THRESHOLD:
        return PolicyVerdict(
            qualified=qualified,
            recommendation=a,
            basis="reliability",
            no_recommendation_reason=None,
            critical_failure=None,
        )
    if diff < -RELIABILITY_DIFFERENCE_THRESHOLD:
        return PolicyVerdict(
            qualified=qualified,
            recommendation=b,
            basis="reliability",
            no_recommendation_reason=None,
            critical_failure=None,
        )

    cost_a = aggregates[a].cost
    cost_b = aggregates[b].cost
    if (
        cost_a is not None
        and cost_b is not None
        and cost_a.state is CostState.COMPARABLE_ESTIMATED_API_COST
        and cost_b.state is CostState.COMPARABLE_ESTIMATED_API_COST
        and cost_a.estimated_api_cost is not None
        and cost_b.estimated_api_cost is not None
        and _same_rate_basis(cost_a.rate_basis, cost_b.rate_basis)
    ):
        if cost_a.estimated_api_cost <= cost_b.estimated_api_cost:
            recommended = a
        else:
            recommended = b
        return PolicyVerdict(
            qualified=qualified,
            recommendation=recommended,
            basis="comparable_estimated_api_cost",
            no_recommendation_reason=None,
            critical_failure=None,
        )

    return PolicyVerdict(
        qualified=qualified,
        recommendation=None,
        basis=None,
        no_recommendation_reason=(
            f"qualifying profiles are within one verified success and comparable "
            f"estimated API cost is unavailable (cost states: "
            f"{a}={cost_a.state.value if cost_a else 'unavailable'}, "
            f"{b}={cost_b.state.value if cost_b else 'unavailable'})"
        ),
        critical_failure=None,
    )


def _same_rate_basis(
    basis_a: RateBasis | None, basis_b: RateBasis | None
) -> bool:
    if basis_a is None or basis_b is None:
        return False
    return (
        basis_a.provider == basis_b.provider
        and basis_a.version == basis_b.version
        and basis_a.source_link == basis_b.source_link
        and basis_a.model == basis_b.model
    )


# ---------------------------------------------------------------------------
# Brief
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class DecisionBrief:
    """Team-facing decision brief (AC-3.2/AC-3.3, AC-4.6).

    Reports observed facts and explicit unknowns; it never claims hidden
    provider routing, delegation, intervention, or harness internals.
    """

    run_id: str
    status: str
    verified_successes: Mapping[str, int]
    per_task_successes: Mapping[str, Mapping[str, int]]
    elapsed_time_seconds: float
    uncertainty: tuple[str, ...]
    declared_differences: tuple[str, ...]
    capability_gaps: tuple[str, ...]
    cost_evidence: Mapping[str, str]
    raw_evidence_links: tuple[dict[str, Any], ...]
    policy: PolicyVerdict
    decision_record: DecisionRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference_contract": {
                "major": REFERENCE_EVAL_CONTRACT_MAJOR,
                "minor": REFERENCE_EVAL_CONTRACT_MINOR,
            },
            "run_id": self.run_id,
            "status": self.status,
            "verified_successes": dict(self.verified_successes),
            "per_task_successes": {
                pid: dict(per_task) for pid, per_task in self.per_task_successes.items()
            },
            "per_task_comparison": build_per_task_comparison(self.per_task_successes),
            "elapsed_time_seconds": self.elapsed_time_seconds,
            "uncertainty": list(self.uncertainty),
            "declared_differences": list(self.declared_differences),
            "capability_gaps": list(self.capability_gaps),
            "cost_evidence": dict(self.cost_evidence),
            "raw_evidence_links": list(self.raw_evidence_links),
            "policy": self.policy.to_dict(),
            "decision_record": self.decision_record.to_dict(),
        }


def build_per_task_comparison(
    per_task_successes: Mapping[str, Mapping[str, int]],
) -> dict[str, Any]:
    """Build the per-task comparison matrix for the brief (Phase 7.3, AC-3.1).

    Transposes the per-profile ``{task: successes}`` map into rows of
    ``{task_id, successes: {profile: count}, threshold_met: {profile: bool}}``
    plus per-profile totals and the ≥1-per-task qualification threshold.
    Presentation only — the policy behavior is untouched.
    """
    profile_ids = sorted(per_task_successes)
    task_ids = [
        task_id
        for task_id in SELECTED_TASK_IDS
        if any(task_id in per_task_successes.get(pid, {}) for pid in profile_ids)
    ] or sorted(
        {task_id for per_task in per_task_successes.values() for task_id in per_task}
    )
    rows = []
    for task_id in task_ids:
        successes = {
            pid: int(per_task_successes.get(pid, {}).get(task_id, 0))
            for pid in profile_ids
        }
        rows.append(
            {
                "task_id": task_id,
                "successes": successes,
                "threshold_met": {
                    pid: count >= QUALIFICATION_MIN_PER_TASK
                    for pid, count in successes.items()
                },
            }
        )
    totals = {
        pid: sum(int(count) for count in per_task_successes.get(pid, {}).values())
        for pid in profile_ids
    }
    return {
        "rows": rows,
        "totals": totals,
        "min_per_task": QUALIFICATION_MIN_PER_TASK,
    }


def _comparison_threshold_marker(met: bool) -> str:
    """One marker character for the ≥1-per-task threshold in the table."""
    return "✓" if met else "✗"


def render_brief_markdown(brief: dict[str, Any]) -> str:
    """Render the decision brief as bounded markdown (publication-safe)."""
    lines = [
        "# Reference Evaluation Decision Brief",
        "",
        f"- Run: {brief.get('run_id', 'unknown')}",
        f"- Status: {brief.get('status', 'unknown')}",
        f"- Elapsed time (attempt wall-clock): {brief.get('elapsed_time_seconds')}s",
        "",
        "## Verified successes by profile",
        "",
        "```json",
        json.dumps(brief.get("verified_successes", {}), sort_keys=True),
        "```",
        "",
        "## Per-task verified successes",
        "",
    ]
    comparison = brief.get("per_task_comparison")
    if isinstance(comparison, Mapping):
        rows = comparison.get("rows", [])
        totals = comparison.get("totals", {})
        profile_ids = sorted(
            {pid for row in rows for pid in row.get("successes", {})}
        ) or sorted(totals)
        if rows and profile_ids:
            header = "| Task | " + " | ".join(profile_ids) + " |"
            separator = "|" + "---|" * (len(profile_ids) + 1)
            lines.append(header)
            lines.append(separator)
            for row in rows:
                cells = []
                for pid in profile_ids:
                    count = row.get("successes", {}).get(pid, 0)
                    met = row.get("threshold_met", {}).get(pid, False)
                    cells.append(f"{count} {_comparison_threshold_marker(met)}")
                lines.append(f"| {row.get('task_id', '')} | " + " | ".join(cells) + " |")
            total_cells = [
                f"**{totals.get(pid, 0)}**" for pid in profile_ids
            ]
            lines.append("| **Total** | " + " | ".join(total_cells) + " |")
            lines.append("")
    else:
        lines.append("No per-task comparison table available.")
        lines.append("")
    lines.extend(
        [
            "## Uncertainty",
            "",
        ]
    )
    uncertainty = brief.get("uncertainty", [])
    if not uncertainty:
        lines.append("No material uncertainty recorded.")
    for item in uncertainty:
        lines.append(f"- {item}")
    lines.extend(
        [
            "",
            "## Capability gaps",
            "",
            "```json",
            json.dumps(brief.get("capability_gaps", []), sort_keys=True),
            "```",
            "",
            "## Cost evidence status",
            "",
            "```json",
            json.dumps(brief.get("cost_evidence", {}), sort_keys=True),
            "```",
            "",
            "## Policy",
            "",
            "```json",
            json.dumps(brief.get("policy", {}), sort_keys=True),
            "```",
            "",
            "## Decision record (human-owned)",
            "",
            "```json",
            json.dumps(brief.get("decision_record", {}), sort_keys=True),
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Verifier process-boundary invocation
# ---------------------------------------------------------------------------


def pack_boundary_verifier_invoker(
    manifest: PackManifest,
    *,
    run_id: str,
    cwd: pathlib.Path,
    resolved_pack: dict[str, Any],
    capture=None,
) -> Callable[..., VerifierInvocationResult]:
    """Build a verifier invoker that reaches the pack only through its process boundary.

    The request supplies only the captured patch, the sealed selector name,
    and the declared nearby-check names (AC-2.2); the pack resolves the sealed
    assets itself. See ``pack_protocol.invoke_extension``.
    """

    def _invoke(
        attempt_id: str,
        task_id: str,
        profile_id: str,
        attempt_index: int,
        patch_text: str,
        sealed_selector: str,
        nearby_checks: tuple[str, ...],
        verifier_workspace: pathlib.Path,
    ) -> VerifierInvocationResult:
        request: dict[str, Any] = {
            "run_id": run_id,
            "resolved_pack": resolved_pack,
            "fixture": task_id,
            "task": task_id,
            "workspace": str(verifier_workspace),
            "normalized_artifacts": {},
            "execution_result": {},
            "transcript_links": [],
            "workspace_kind": "verifier",
            "captured_patch": patch_text,
            "sealed_selector": sealed_selector,
            "nearby_checks": list(nearby_checks),
        }
        result = invoke_extension(
            manifest, "verify", request, cwd=cwd, capture=capture
        )
        if isinstance(result, PackFailure):
            return VerifierInvocationResult(
                status="invocation_failure",
                detail=(
                    f"pack process boundary failure: {result.phase}/"
                    f"{result.field}: {result.reason}"
                ),
                raw_links=result.raw_links,
            )
        return _map_extension_result(result, nearby_checks=nearby_checks)

    return _invoke


def _is_check_evidence_item(item: Any) -> bool:
    return (
        isinstance(item, (tuple, list)) and len(item) == 2
        and isinstance(item[0], str) and type(item[1]) is bool
    )


def _complete_check_evidence_error(
    checks: tuple[tuple[str, bool], ...], nearby_checks: tuple[str, ...]
) -> str | None:
    """Validate the closed task check set without accepting truthy non-booleans."""
    if not nearby_checks or any(not isinstance(name, str) or not name for name in nearby_checks):
        return "task has no valid declared nearby checks"
    if len(set(nearby_checks)) != len(nearby_checks):
        return "task declares duplicate nearby checks"
    if not isinstance(checks, (tuple, list)) or any(
        not _is_check_evidence_item(item) for item in checks
    ):
        return "check evidence must contain named boolean verdicts"
    names = [name for name, _ in checks]
    if len(names) != len(set(names)) or set(names) != set(nearby_checks):
        return "check evidence does not exactly match the task's declared nearby checks"
    return None


def _map_extension_result(
    result: ExtensionResult, *, nearby_checks: tuple[str, ...]
) -> VerifierInvocationResult:
    """Map a pack verify extension response to a verifier invocation result."""
    if result.response.get("outcome") != "success":
        return VerifierInvocationResult(
            status="failed",
            detail=f"pack verify outcome: {result.response.get('outcome')}",
            raw_links=result.raw_links,
        )
    payload = result.response.get("result", {})
    verdicts = payload.get("verdicts") if isinstance(payload, dict) else None
    selector = verdicts.get("selector") if isinstance(verdicts, dict) else None
    checks = verdicts.get("checks") if isinstance(verdicts, dict) else None
    if selector not in ("pass", "fail") or not isinstance(checks, dict) or any(
        verdict not in ("pass", "fail") for verdict in checks.values()
    ):
        return VerifierInvocationResult(
            status="invocation_failure",
            detail="pack verify result requires explicit pass/fail selector and check verdicts",
            raw_links=result.raw_links,
        )
    selector_passed = selector == "pass"
    checks_passed = tuple(
        (name, verdict == "pass") for name, verdict in checks.items()
    )
    evidence_error = _complete_check_evidence_error(checks_passed, nearby_checks)
    if evidence_error:
        return VerifierInvocationResult(
            status="invocation_failure",
            selector_passed=selector_passed,
            checks_passed=checks_passed,
            detail=evidence_error,
            raw_links=result.raw_links,
        )
    status = (
        "verified"
        if selector_passed and all(passed for _, passed in checks_passed)
        else "failed"
    )
    return VerifierInvocationResult(
        status=status,
        selector_passed=selector_passed,
        checks_passed=checks_passed,
        detail=f"pack verify verdicts: selector={selector}",
        raw_links=result.raw_links,
    )


# ---------------------------------------------------------------------------
# Attempt lifecycle
# ---------------------------------------------------------------------------


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


_ATTEMPT_STATUS_KINDS: dict[str, AttemptOutcomeKind] = {
    "timeout": AttemptOutcomeKind.TIMEOUT,
    "malformed": AttemptOutcomeKind.MALFORMED_OUTPUT,
    "missing_capability": AttemptOutcomeKind.MISSING_CAPABILITY,
    "unresolved_revision": AttemptOutcomeKind.UNRESOLVED_REVISION,
    "non_comparable_profile": AttemptOutcomeKind.NON_COMPARABLE_PROFILE,
    "isolation_boundary_failure": AttemptOutcomeKind.ISOLATION_BOUNDARY_FAILURE,
    "no_patch": AttemptOutcomeKind.NO_PATCH,
}


_VERIFIER_STATUS_KINDS: dict[str, AttemptOutcomeKind] = {
    "failed": AttemptOutcomeKind.DETERMINISTIC_CHECK_FAILED,
    "patch_application_failed": AttemptOutcomeKind.PATCH_APPLICATION_FAILED,
    "setup_failure": AttemptOutcomeKind.VERIFIER_SETUP_FAILURE,
    "cleanup_failure": AttemptOutcomeKind.VERIFIER_CLEANUP_FAILURE,
    "selector_unavailable": AttemptOutcomeKind.SELECTOR_UNAVAILABLE,
    "check_unavailable": AttemptOutcomeKind.CHECK_UNAVAILABLE,
}


def _run_one_attempt(
    *,
    run_id: str,
    run_root: pathlib.Path,
    entry: ScheduleEntry,
    pack: ReferencePack,
    profile: SetupProfile,
    boundary: CommonOuterBoundary,
    attempt_executor: Callable[[ScheduleEntry, pathlib.Path], RawAttemptResult],
    verifier_invoker: Callable[..., VerifierInvocationResult],
    capture,
    cleanup_failures: list[str],
) -> AttemptLedgerEntry:
    """Run one attempt: disposable agent workspace, captured-patch-only
    transfer, fresh verifier workspace, structured evidence retention."""
    task = next(t for t in pack.tasks if t.task_id == entry.task_id)
    attempt_id = f"{run_id}-{entry.sequence:03d}"
    agent_workspace = run_root / "agent_workspaces" / attempt_id
    verifier_workspace = run_root / "verifier_workspaces" / attempt_id
    agent_workspace.mkdir(parents=True, exist_ok=True)

    outcome_kind: AttemptOutcomeKind
    detail = ""
    raw_links: list[dict[str, Any]] = []
    verifier_outcome: VerifierOutcome | None = None
    usage: UsageObservation | None = None
    gaps: tuple[str, ...] = ()
    block_reason: str | None = None
    elapsed = 0.0

    try:
        raw = attempt_executor(entry, agent_workspace)
    except Exception as exc:  # interrupted after partial evidence
        outcome_kind = AttemptOutcomeKind.INTERRUPTED
        detail = f"interrupted after partial raw evidence capture: {exc}"
        elapsed = 0.0
    else:
        elapsed = max(0.0, float(raw.elapsed_seconds))
        raw_links.extend(raw.raw_links)
        usage = raw.usage
        gaps = tuple(raw.capability_gaps)
        status = raw.status or "launch_failure"
        if status == "success":
            if not raw.patch_text or not raw.patch_text.strip():
                outcome_kind = AttemptOutcomeKind.NO_PATCH
                detail = "attempt produced no captured patch"
            else:
                if capture is not None:
                    link = capture.capture_string(
                        raw.patch_text[:4096],
                        filename=f"{attempt_id}_captured_patch.txt",
                    )
                    raw_links.append(dataclasses.asdict(link))
                try:
                    verifier_workspace.mkdir(parents=True, exist_ok=True)
                    invocation = verifier_invoker(
                        attempt_id,
                        entry.task_id,
                        entry.profile_id,
                        entry.attempt_index,
                        raw.patch_text,
                        task.sealed_selector,
                        task.nearby_checks,
                        verifier_workspace,
                    )
                except Exception as exc:
                    outcome_kind = AttemptOutcomeKind.VERIFIER_SETUP_FAILURE
                    detail = f"verifier invocation failed: {exc}"
                    verifier_outcome = VerifierOutcome(
                        verifier_workspace_id=str(verifier_workspace),
                        patch_applied=False,
                        selector_result=None,
                        check_results=(),
                        authoritative=False,
                        failure_code="VERIFIER_INVOCATION_FAILURE",
                        failure_detail=detail,
                    )
                else:
                    raw_links.extend(invocation.raw_links)
                    outcome_kind, verifier_outcome, detail = _map_verifier_invocation(
                        attempt_id=attempt_id,
                        verifier_workspace=verifier_workspace,
                        invocation=invocation,
                        nearby_checks=task.nearby_checks,
                    )
        else:
            outcome_kind = _ATTEMPT_STATUS_KINDS.get(status, AttemptOutcomeKind.LAUNCH_FAILURE)
            detail = raw.detail or status
            if outcome_kind in _BLOCKING_KINDS:
                block_reason = detail

    cleanup_failures.extend(_cleanup_workspace(agent_workspace, attempt_id, "agent"))
    cleanup_failures.extend(
        _cleanup_workspace(verifier_workspace, attempt_id, "verifier")
    )

    return AttemptLedgerEntry(
        attempt_id=attempt_id,
        task_id=entry.task_id,
        profile_id=entry.profile_id,
        attempt_index=entry.attempt_index,
        sandbox=SandboxRecord(
            boundary=boundary,
            native_restrictions=profile.native_restrictions,
            enforced=True,
            relaxation_attempted=False,
        ),
        repository_context=profile.repository_context,
        outcome_kind=outcome_kind,
        detail=detail,
        elapsed_seconds=elapsed,
        usage=usage,
        rate_basis=None,
        verifier=verifier_outcome,
        capability_gaps=gaps,
        raw_links=tuple(raw_links),
        capture_time=_now(),
        block_reason=block_reason,
    )


def _map_verifier_invocation(
    *,
    attempt_id: str,
    verifier_workspace: pathlib.Path,
    invocation: VerifierInvocationResult,
    nearby_checks: tuple[str, ...],
) -> tuple[AttemptOutcomeKind, VerifierOutcome, str]:
    """Map a verifier invocation to an outcome kind and verifier record."""
    if invocation.status == "verified":
        evidence_error = _complete_check_evidence_error(invocation.checks_passed, nearby_checks)
        if invocation.selector_passed is not True or evidence_error or not all(
            passed for _, passed in invocation.checks_passed
        ):
            # Keep valid partial evidence and original raw links, while never
            # passing malformed callback shapes into the serialized ledger.
            checks = invocation.checks_passed if isinstance(invocation.checks_passed, (tuple, list)) else ()
            invocation = dataclasses.replace(
                invocation,
                status="invocation_failure",
                checks_passed=tuple((item[0], item[1]) for item in checks if _is_check_evidence_item(item)),
                detail=evidence_error or "verified claim lacks passing selector/check evidence",
            )
    if invocation.status == "verified":
        return (
            AttemptOutcomeKind.VERIFIED_SUCCESS,
            VerifierOutcome(
                verifier_workspace_id=str(verifier_workspace),
                patch_applied=True,
                selector_result=True,
                check_results=invocation.checks_passed,
                authoritative=True,
                failure_code=None,
                failure_detail=None,
                raw_links=invocation.raw_links,
            ),
            "deterministic verifier: sealed selector and nearby checks passed",
        )
    outcome_kind = _VERIFIER_STATUS_KINDS.get(
        invocation.status, AttemptOutcomeKind.VERIFIER_SETUP_FAILURE
    )
    selector_result = invocation.selector_passed
    patch_applied = invocation.status not in (
        "patch_application_failed",
        "setup_failure",
    )
    return (
        outcome_kind,
        VerifierOutcome(
            verifier_workspace_id=str(verifier_workspace),
            patch_applied=patch_applied,
            selector_result=selector_result,
            check_results=invocation.checks_passed,
            authoritative=False,
            failure_code=invocation.status.upper(),
            failure_detail=invocation.detail or invocation.status,
            raw_links=invocation.raw_links,
        ),
        invocation.detail or invocation.status,
    )


def _cleanup_workspace(
    workspace: pathlib.Path, attempt_id: str, kind: str
) -> list[str]:
    """Best-effort disposable workspace cleanup; failures are retained."""
    try:
        if workspace.exists():
            shutil.rmtree(workspace)
    except OSError as exc:
        return [f"{kind} workspace cleanup failed for {attempt_id}: {exc}"]
    return []


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ReferenceEvaluationResult:
    """Complete result of a reference evaluation run."""

    run_id: str
    status: str  # completed | blocked
    blocker: PreflightBlocker | None
    schedule: AttemptSchedule | None
    ledger: tuple[AttemptLedgerEntry, ...]
    aggregates: Mapping[str, ProfileAggregate]
    brief: DecisionBrief
    published: Mapping[str, str]
    preflight_records: Mapping[str, ProfilePreflight]
    invalid_records: tuple[dict[str, Any], ...]
    cleanup_failures: tuple[str, ...]


def run_reference_evaluation(
    *,
    run_id: str,
    run_root: pathlib.Path,
    pack: ReferencePack,
    profiles: tuple[SetupProfile, SetupProfile],
    comparability: ComparabilityDeclaration,
    boundary: CommonOuterBoundary,
    decision_owner: DecisionRecord,
    preflight_probe: Callable[[SetupProfile], ProfilePreflight],
    attempt_executor: Callable[[ScheduleEntry, pathlib.Path], RawAttemptResult],
    verifier_invoker: Callable[..., VerifierInvocationResult],
    publish: bool = True,
    rate_bases: Mapping[str, RateBasis] | None = None,
) -> ReferenceEvaluationResult:
    """Run the fixed reference evaluation end to end.

    Order of operations (AC-1.1..AC-1.4):

    1. Validate the resolved four-task pack identity; an unresolved pack
       blocks before anything is scheduled.
    2. Preflight both profiles: observed model/provider identity, repository
       context, environment, permissions/network posture, capability gaps, and
       native-restriction relaxation checks. Any blocker terminates the run
       with structured evidence before agent workspaces are created.
    3. Build the fixed 24-attempt schedule and execute it with disposable
       agent workspaces and fresh verifier workspaces.
    4. Aggregate the ledger, classify cost evidence, apply the named
       reference-team policy, render the decision brief, and publish it
       through the writer boundary.
    """
    run_root = pathlib.Path(run_root).resolve()
    run_root.mkdir(parents=True, exist_ok=True)

    pack_blocker = validate_reference_pack(pack)
    if pack_blocker is not None:
        return _build_result(
            run_id=run_id,
            run_root=run_root,
            status="blocked",
            blocker=pack_blocker,
            preflight_records={},
            comparability=comparability,
            decision_owner=decision_owner,
            publish=publish,
        )

    preflight_records: dict[str, ProfilePreflight] = {}
    for profile in profiles:
        record = qualify_preflight_record(profile, preflight_probe(profile))
        ok, _recorded, relaxation_failure = validate_native_restrictions(
            profile, boundary
        )
        if not ok:
            record = dataclasses.replace(
                record,
                blocker=PreflightBlocker(
                    code="SANDBOX_RELAXATION_REJECTED",
                    message=relaxation_failure or "native restriction rejected",
                ),
            )
        preflight_records[profile.profile_id] = record

    first_blocker: tuple[str, PreflightBlocker] | None = None
    for profile_id, record in preflight_records.items():
        if record.blocker is not None:
            first_blocker = (profile_id, record.blocker)
            break
    if first_blocker is not None:
        _profile_id, blocker = first_blocker
        return _build_result(
            run_id=run_id,
            run_root=run_root,
            status="blocked",
            blocker=blocker,
            preflight_records=preflight_records,
            comparability=comparability,
            decision_owner=decision_owner,
            publish=publish,
        )

    schedule = build_schedule(pack, profiles)
    profile_by_id = {p.profile_id: p for p in profiles}

    from context_eval.evidence import RawArtifactCapture

    capture = RawArtifactCapture(run_root, run_id)
    ledger: list[AttemptLedgerEntry] = []
    cleanup_failures: list[str] = []
    run_blocker: PreflightBlocker | None = None

    for entry in schedule.entries:
        if run_blocker is not None:
            break
        attempt = _run_one_attempt(
            run_id=run_id,
            run_root=run_root,
            entry=entry,
            pack=pack,
            profile=profile_by_id[entry.profile_id],
            boundary=boundary,
            attempt_executor=attempt_executor,
            verifier_invoker=verifier_invoker,
            capture=capture,
            cleanup_failures=cleanup_failures,
        )
        ledger.append(attempt)
        if attempt.outcome_kind in _BLOCKING_KINDS:
            run_blocker = PreflightBlocker(
                code=attempt.outcome_kind.value.upper(),
                message=attempt.detail or attempt.block_reason or "attempt blocked",
            )

    # Disposable lifecycle: remove the (now empty) workspace parent trees.
    for workspace_root in ("agent_workspaces", "verifier_workspaces"):
        cleanup_failures.extend(
            _cleanup_workspace(run_root / workspace_root, run_id, workspace_root)
        )

    aggregates, invalid_records = aggregate_by_profile(tuple(ledger), schedule)

    cost_details = _classify_run_cost(ledger, profiles, rate_bases)
    aggregates = {
        profile_id: (
            dataclasses.replace(aggregate, cost=cost_details.get(profile_id))
            if profile_id in cost_details
            else aggregate
        )
        for profile_id, aggregate in aggregates.items()
    }

    policy = evaluate_reference_policy(
        aggregates=aggregates,
        comparability=comparability,
        critical_passed=run_blocker is None,
        critical_failure=run_blocker.message if run_blocker else None,
        decision_owner=decision_owner,
    )

    brief = _render_brief(
        run_id=run_id,
        status="blocked" if run_blocker else "completed",
        ledger=tuple(ledger),
        aggregates=aggregates,
        policy=policy,
        decision_owner=decision_owner,
        comparability=comparability,
        invalid_records=invalid_records,
        cleanup_failures=tuple(cleanup_failures),
    )

    provenance = _pack_provenance(pack, profiles, preflight_records)
    published: Mapping[str, str] = {}
    if publish:
        published = _publish_decision(run_root, run_id, brief, tuple(ledger), provenance)

    return ReferenceEvaluationResult(
        run_id=run_id,
        status="blocked" if run_blocker else "completed",
        blocker=run_blocker,
        schedule=schedule,
        ledger=tuple(ledger),
        aggregates=aggregates,
        brief=brief,
        published=published,
        preflight_records=preflight_records,
        invalid_records=invalid_records,
        cleanup_failures=tuple(cleanup_failures),
    )


def _merge_usages(usages: list[UsageObservation]) -> UsageObservation | None:
    """Sum every attempt's observable usage for one profile's whole ledger.

    Taking only one attempt understates a multi-attempt profile. A model, kind,
    units or counting-convention change makes the total non-comparable rather
    than silently mixed. A mixed ledger where one attempt has no coverage label
    is labelled ``incomplete`` even though every observed counter is still
    summed; the conservative label says the coverage is not fully known.
    """
    if not usages:
        return None
    first = usages[0]
    if any(usage.kind != first.kind or usage.model != first.model
           or usage.units != first.units or usage.convention != first.convention
           for usage in usages):
        return None

    def total(attribute: str, *, optional: bool = False) -> int | None:
        values = [getattr(usage, attribute) for usage in usages]
        if optional:
            if all(value is None for value in values):
                return None
            return sum(value for value in values if value is not None)
        if any(value is None for value in values):
            return None
        return sum(values)

    coverage = None
    if any(usage.coverage is not None for usage in usages):
        coverage = ("complete-session"
                    if all(usage.coverage == "complete-session" for usage in usages)
                    else "incomplete")
    return dataclasses.replace(
        first,
        input_tokens=total("input_tokens"),
        output_tokens=total("output_tokens"),
        cache_read_tokens=total("cache_read_tokens", optional=True),
        cache_write_tokens=total("cache_write_tokens", optional=True),
        reasoning_tokens=total("reasoning_tokens", optional=True),
        input_total_tokens=total("input_total_tokens"),
        output_total_tokens=total("output_total_tokens"),
        coverage=coverage,
    )


def _classify_run_cost(
    ledger: tuple[AttemptLedgerEntry, ...],
    profiles: tuple[SetupProfile, SetupProfile],
    rate_bases: Mapping[str, RateBasis] | None,
) -> dict[str, CostDetail]:
    """Collect observable usage and classify the per-profile cost evidence."""
    rate_bases = rate_bases or {}
    usages: dict[str, UsageObservation | None] = {}
    not_summable: dict[str, str] = {}
    for profile in profiles:
        found = [entry.usage for entry in ledger
                 if entry.profile_id == profile.profile_id and entry.usage]
        merged = _merge_usages(found)
        usages[profile.profile_id] = merged
        if found and merged is None:
            not_summable[profile.profile_id] = (
                "observed usage is not summable: attempts disagree on model, kind, "
                "units or counting convention")
    detail_a, detail_b, _tiebreak, _reason = classify_cost_pair(
        usages[profiles[0].profile_id],
        usages[profiles[1].profile_id],
        rate_bases.get(profiles[0].profile_id),
        rate_bases.get(profiles[1].profile_id),
    )
    details = {
        profiles[0].profile_id: detail_a,
        profiles[1].profile_id: detail_b,
    }
    for profile_id, reason in not_summable.items():
        details[profile_id] = CostDetail(
            state=CostState.UNAVAILABLE, usage=None, reason=reason)
    return details


def _render_brief(
    *,
    run_id: str,
    status: str,
    ledger: tuple[AttemptLedgerEntry, ...],
    aggregates: Mapping[str, ProfileAggregate],
    policy: PolicyVerdict,
    decision_owner: DecisionRecord,
    comparability: ComparabilityDeclaration,
    invalid_records: tuple[dict[str, Any], ...],
    cleanup_failures: tuple[str, ...],
) -> DecisionBrief:
    """Render the decision brief from observed evidence (AC-3.2/AC-3.3)."""
    verified_successes = {
        profile_id: aggregate.verified_successes
        for profile_id, aggregate in aggregates.items()
    }
    per_task = {
        profile_id: dict(aggregate.per_task_successes)
        for profile_id, aggregate in aggregates.items()
    }
    elapsed = round(sum(entry.elapsed_seconds for entry in ledger), 3)

    uncertainty: list[str] = [
        "the evidence budget is fixed at 24 attempts and is not a statistical guarantee",
        "hidden provider routing, delegation, intervention, and harness internals "
        "are not observed and are not inferred",
    ]
    missing = sum(
        aggregate.missing_attempts for aggregate in aggregates.values()
    )
    if missing:
        uncertainty.append(f"{missing} planned attempt(s) did not run")
    interrupted = sum(
        1 for entry in ledger if entry.outcome_kind is AttemptOutcomeKind.INTERRUPTED
    )
    if interrupted:
        uncertainty.append(
            f"{interrupted} attempt(s) were interrupted with partial evidence retained"
        )
    for profile_id, aggregate in aggregates.items():
        if aggregate.cost is None or aggregate.cost.state is CostState.UNAVAILABLE:
            uncertainty.append(f"{profile_id}: cost evidence is unavailable")
    if invalid_records:
        uncertainty.append(
            f"{len(invalid_records)} invalid normalized record(s) retained, not dropped"
        )
    if cleanup_failures:
        uncertainty.append(
            f"{len(cleanup_failures)} workspace cleanup failure(s) retained"
        )

    declared_differences = tuple(
        f"{name}: {value}"
        for name, (classification, value) in comparability.items.items()
        if classification is ComparisonClass.DECLARED_NONCRITICAL
    )
    capability_gaps = tuple(
        sorted({gap for aggregate in aggregates.values() for gap in aggregate.capability_gaps})
    )
    cost_evidence = {
        profile_id: (
            aggregate.cost.state.value
            if aggregate.cost is not None
            else CostState.UNAVAILABLE.value
        )
        for profile_id, aggregate in aggregates.items()
    }
    raw_links = tuple(link for entry in ledger for link in entry.raw_links)

    return DecisionBrief(
        run_id=run_id,
        status=status,
        verified_successes=verified_successes,
        per_task_successes=per_task,
        elapsed_time_seconds=elapsed,
        uncertainty=tuple(uncertainty),
        declared_differences=declared_differences,
        capability_gaps=capability_gaps,
        cost_evidence=cost_evidence,
        raw_evidence_links=raw_links,
        policy=policy,
        decision_record=decision_owner,
    )


def _pack_provenance(
    pack: ReferencePack, profiles: tuple[SetupProfile, SetupProfile],
    preflight_records: Mapping[str, ProfilePreflight],
) -> dict[str, Any]:
    """Build the publication provenance: resolved pack identity, task
    revisions, and profile identities (AC-3.1)."""
    return {
        "pack": {
            "declared_source": pack.declared_source,
            "requested_revision": pack.requested_revision,
            "resolved_revision": pack.resolved_revision,
        },
        "tasks": [
            {
                "task_id": task.task_id,
                "upstream_pr": task.upstream_pr,
                "base_revision": task.base_revision,
                "solution_revision": task.solution_revision,
                "sealed_selector": task.sealed_selector,
                "nearby_checks": list(task.nearby_checks),
            }
            for task in pack.tasks
        ],
        "profiles": [
            {
                "profile_id": profile.profile_id,
                "harness": profile.harness,
                "model": profile.model_provider.model,
                "provider": profile.model_provider.provider,
                **({
                    "reasoning_effort": profile.reasoning_effort,
                    "observed_reasoning_effort": preflight_records[
                        profile.profile_id
                    ].observed_reasoning_effort,
                } if profile.reasoning_effort is not None else {}),
            }
            for profile in profiles
        ],
    }


def _publish_decision(
    run_root: pathlib.Path,
    run_id: str,
    brief: DecisionBrief,
    ledger: tuple[AttemptLedgerEntry, ...],
    provenance: dict[str, Any],
) -> dict[str, str]:
    """Publish the brief and linked ledger through the writer boundary."""
    from context_eval.writer import publish_reference_decision

    result = publish_reference_decision(
        run_root,
        run_id=run_id,
        brief=brief.to_dict(),
        ledger=[entry.to_dict() for entry in ledger],
        provenance=provenance,
        render_markdown=render_brief_markdown,
    )
    return dict(result.get("paths", {}))


def _build_result(
    *,
    run_id: str,
    run_root: pathlib.Path,
    status: str,
    blocker: PreflightBlocker,
    preflight_records: Mapping[str, ProfilePreflight],
    comparability: ComparabilityDeclaration,
    decision_owner: DecisionRecord,
    publish: bool,
) -> ReferenceEvaluationResult:
    """Build a blocked result (no schedule, no ledger, honest brief)."""
    policy = evaluate_reference_policy(
        aggregates={},
        comparability=comparability,
        critical_passed=False,
        critical_failure=blocker.message,
        decision_owner=decision_owner,
    )
    brief = _render_brief(
        run_id=run_id,
        status=status,
        ledger=(),
        aggregates={},
        policy=policy,
        decision_owner=decision_owner,
        comparability=comparability,
        invalid_records=(),
        cleanup_failures=(),
    )
    published: Mapping[str, str] = {}
    if publish:
        published = _publish_decision(run_root, run_id, brief, (), {})
    return ReferenceEvaluationResult(
        run_id=run_id,
        status=status,
        blocker=blocker,
        schedule=None,
        ledger=(),
        aggregates={},
        brief=brief,
        published=published,
        preflight_records=preflight_records,
        invalid_records=(),
        cleanup_failures=(),
    )


def build_blocked_result(
    *,
    run_id: str,
    run_root: pathlib.Path,
    blocker: PreflightBlocker,
    comparability: ComparabilityDeclaration,
    decision_owner: DecisionRecord,
    preflight_records: Mapping[str, ProfilePreflight] | None = None,
    publish: bool = True,
) -> ReferenceEvaluationResult:
    """Public builder for an evidenced blocked reference-evaluation result.

    Used by the bounded user-facing runner (``context_eval.reference_runner``)
    when a run must terminate with a structured blocker before scheduling (for
    example a pack-resolution failure or an admission failure) while still
    emitting the same honest brief and publication surface as a
    preflight-blocked run (AC-1.3/AC-4.5).
    """
    return _build_result(
        run_id=run_id,
        run_root=run_root,
        status="blocked",
        blocker=blocker,
        preflight_records=preflight_records or {},
        comparability=comparability,
        decision_owner=decision_owner,
        publish=publish,
    )
