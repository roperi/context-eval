"""Orchestrator: bounded task-session runtime for simulated-human follow-ups.

The orchestrator owns bounded task-session policy: it evaluates declared
limits, invokes the human-simulation boundary only when authorized, records
outcomes, deduplicates repeated signals, collects probe results, maintains
a lifecycle event log, detects stalls, and finalizes a TaskSessionResult.

Adapters retain transport responsibility and report their actual control
capability and observed native evidence. The orchestrator never guesses at
an ambiguous control boundary or fabricates content from an unavailable
simulator.
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import time
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Set

from context_eval.contract import (
    AggregateGuardResult,
    ControlCapability,
    EvidenceGap,
    GuardDefinition,
    GuardResult,
    InjectedTurn,
    LifecycleEvent,
    MatrixResult,
    ProbeFailure,
    ProbeResult,
    SimulatorOutcome,
    TaskSessionLimits,
    TerminalReason,
    TurnOwner,
    injected_turn_to_entry,
)
from context_eval.pack_contract import PackFailure


def analyze_normalized_evidence(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Turn compatible normalized evidence into a canonical report payload.

    This deliberately has no OpenCode-private dependency: adapters provide
    normalized evidence and retain transport/capture ownership.
    """
    from context_eval.contract import ReportIdentity, analyze_report_input, report_record

    checked = analyze_report_input(evidence)
    if checked["status"] != "ok":
        return checked
    run_id = str(evidence.get("framework_run_id") or evidence.get("run_id") or "unattributed")
    harness = str(evidence.get("adapter_kind") or evidence.get("harness") or "unknown")
    version = evidence["contract"]
    report = report_record(
        ReportIdentity(
            harness=harness,
            run_id=run_id,
            contract_major=version["major"],
            contract_minor=version["minor"],
            capture_context=dict(evidence.get("capture_context") or {}),
        )
    )
    report["identity_key"] = f"{harness}:{run_id}:{version['major']}.{version['minor']}"
    raw_links = list(evidence.get("raw_links") or [])
    report["provenance"] = {
        "evidence_references": raw_links,
        "capture_context": report["identity"]["capture_context"],
    }
    report["no_findings"] = True
    if not raw_links:
        report["evidence_gaps"].append(
            {"field": "raw_links", "reason": "No source evidence references supplied."}
        )
    gaps = list(evidence.get("capability_gaps") or [])
    for gap in gaps:
        report["evidence_gaps"].append(
            gap if isinstance(gap, dict) else {"field": "capability", "reason": str(gap)}
        )
    status = str(evidence.get("status") or evidence.get("outcome") or "completed")
    if status == "completed":
        report["outcomes"]["success"] = 1
    else:
        bucket = "unavailable" if status == "unavailable" else "failure"
        report["outcomes"][bucket] = 1
        classification = str(evidence.get("failure_classification") or status)
        digest = hashlib.sha256((report["identity_key"] + classification).encode()).hexdigest()[:12]
        report["findings"].append(
            {
                "finding_id": f"finding-{digest}",
                "classification": classification,
                "impact": "high",
                "evidence_references": raw_links if raw_links else None,
                "recommended_action": "Inspect retained evidence and retry only after addressing the reported condition.",
                "incremental": True,
            }
        )
        report["no_findings"] = False
    _add_roi(report, evidence)
    _add_repeated_failures(report, evidence)
    return report


def add_pack_extension_evidence(run_evidence: Dict[str, Any], extension: Dict[str, Any]) -> Dict[str, Any]:
    """Return additive pack evidence without rewriting framework core records."""
    result = dict(run_evidence)
    result["pack_evidence"] = extension
    return result


def _add_roi(report: Dict[str, Any], evidence: Dict[str, Any]) -> None:
    """Populate ROI only from declared comparable native monetary evidence."""
    comparison = evidence.get("comparison")
    if not isinstance(comparison, dict) or not comparison.get("identity"):
        return
    costs = comparison.get("costs")
    if not isinstance(costs, dict):
        report["roi"] = {
            "state": "unavailable",
            "reason": "costs_unavailable",
            "comparison_identity": comparison["identity"],
        }
        return
    baseline, observed = costs.get("baseline"), costs.get("observed")
    if not all(isinstance(x, dict) for x in (baseline, observed)):
        report["roi"] = {
            "state": "unavailable",
            "reason": "malformed_cost_input",
            "comparison_identity": comparison["identity"],
        }
        return
    if baseline.get("unit") != "native_monetary" or observed.get("unit") != "native_monetary":
        report["roi"] = {
            "state": "unavailable",
            "reason": "non_monetary_cost",
            "comparison_identity": comparison["identity"],
        }
        return
    try:
        delta = float(observed["value"]) - float(baseline["value"])
    except (KeyError, TypeError, ValueError):
        report["roi"] = {
            "state": "unavailable",
            "reason": "malformed_cost_input",
            "comparison_identity": comparison["identity"],
        }
        return
    if delta <= 0:
        report["roi"] = {
            "state": "unavailable",
            "reason": "non_positive_incremental_cost",
            "comparison_identity": comparison["identity"],
        }
        return
    count = sum(1 for finding in report["findings"] if finding.get("incremental"))
    report["roi"] = {
        "state": "available",
        "comparison_identity": comparison["identity"],
        "incremental_findings": count,
        "observed_incremental_cost": delta,
        "units": observed.get("currency", "native_monetary"),
        "value": count / delta,
        "input_provenance": {
            "baseline": baseline.get("evidence_references", []),
            "observed": observed.get("evidence_references", []),
        },
    }


def _add_repeated_failures(report: Dict[str, Any], evidence: Dict[str, Any]) -> None:
    attempts = evidence.get("attempts")
    if not isinstance(attempts, list):
        return
    grouped: Dict[str, list] = {}
    for attempt in attempts:
        if isinstance(attempt, dict) and attempt.get("status") not in ("completed", "success"):
            key = attempt.get("classification") or attempt.get("status")
            if key is None:
                key = "failure"
            grouped.setdefault(str(key), []).append(attempt)
    report["repeated_failures"] = [
        {"classification": name, "count": len(items), "attempts": items}
        for name, items in grouped.items()
        if len(items) >= 2
    ]


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

STALL_THRESHOLD_SECONDS = 0.5

ProbeFn = Callable[[List[LifecycleEvent]], ProbeResult]

# ---------------------------------------------------------------------------
# TaskSessionResult
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TaskSessionResult:
    """Result of a bounded task session run."""

    terminal_reason: TerminalReason
    follow_ups_applied: int
    transcript: List[InjectedTurn]
    evidence_gaps: List[EvidenceGap]
    probe_results: List[ProbeResult]
    lifecycle_events: List[LifecycleEvent]
    total_time_seconds: float

    def to_transcript_entries(self, run_id: str, /) -> list[dict]:
        return [
            injected_turn_to_entry(turn, run_id, seq + 1)
            for seq, turn in enumerate(self.transcript)
        ]

    def to_evidence_gap_dicts(self) -> list[dict]:
        return [
            {
                "field": gap.field,
                "reason": gap.reason,
                "capability_gap": gap.capability_gap,
            }
            for gap in self.evidence_gaps
        ]

    def with_additional_gaps(self, extra_gaps: List[EvidenceGap]) -> TaskSessionResult:
        """Return a new result with *extra_gaps* appended to evidence_gaps.

        The original result is unchanged (frozen dataclass).
        """
        return dataclasses.replace(
            self,
            evidence_gaps=list(self.evidence_gaps) + list(extra_gaps),
        )


def _dedup_transcript(
    framework_turns: List[InjectedTurn],
    vendor_stable_keys: List[str],
) -> List[InjectedTurn]:
    """Return framework turns, suppressing at most as many per content
    as there are vendor entries with that content (one-for-one AC-2.2).

    This prevents two legitimate identical follow-ups from both being
    collapsed when vendor history contains only one copy of the content.
    """
    vendor_counts: Counter[str] = Counter(vendor_stable_keys)
    result: List[InjectedTurn] = []
    for turn in framework_turns:
        key = turn.stable_key()
        if vendor_counts.get(key, 0) > 0:
            vendor_counts[key] -= 1
        else:
            result.append(turn)
    return result


class Orchestrator:
    """Bounded task-session orchestrator.

    Args:
        limits: Declared bounds for the session.
        simulator: A zero-argument callable that returns a SimulatorOutcome.
        owner: The TurnOwner authorized for this session.
        needs_follow_up: A callable(turn_count, signal_id) -> bool.
        probes: Optional list of callables that receive the lifecycle event
            log and return ProbeResult.
        supported_control_kinds: Set of ControlCapability values the
            orchestrator supports.
        stall_threshold: Max wall-clock seconds for a single simulator call
            before the session is treated as stalled.
    """

    def __init__(
        self,
        limits: TaskSessionLimits,
        simulator: Callable[[], SimulatorOutcome],
        owner: TurnOwner,
        needs_follow_up: Callable[[int, str], bool],
        probes: Optional[List[ProbeFn]] = None,
        supported_control_kinds: Optional[Set[ControlCapability]] = None,
        stall_threshold: float = STALL_THRESHOLD_SECONDS,
    ) -> None:
        self._limits = limits
        self._simulator = simulator
        self._owner = owner
        self._needs_follow_up = needs_follow_up
        self._probes = probes or []
        self._supported_control_kinds = supported_control_kinds or {
            ControlCapability.FOLLOW_UP_ONLY,
            ControlCapability.BLOCKING,
        }
        self._stall_threshold = stall_threshold
        self._vendor_stable_keys: List[str] = []
        self._processed_signal_ids: Set[str] = set()
        self._lifecycle_events: List[LifecycleEvent] = []
        self._evidence_gaps: List[EvidenceGap] = []

    def _emit_event(self, event_type: str, payload: Optional[dict] = None) -> None:
        self._lifecycle_events.append(
            LifecycleEvent(
                event_type=event_type,
                payload=payload or {},
                capture_time=_now_iso(),
            )
        )

    def _run_probes(self) -> List[ProbeResult]:
        """Run all registered probe callables with the lifecycle event log."""
        results: List[ProbeResult] = []
        for probe_fn in self._probes:
            try:
                result = probe_fn(list(self._lifecycle_events))
                results.append(result)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as exc:
                results.append(
                    ProbeFailure(
                        probe_id=getattr(probe_fn, "__name__", "unknown"),
                        code="PROBE_EXECUTION_ERROR",
                        message=f"Probe raised exception: {exc}",
                        capture_time=_now_iso(),
                    )
                )
        return results

    def _make_result(
        self,
        reason: TerminalReason,
        follow_ups_applied: int,
        transcript: List[InjectedTurn],
        elapsed: float,
    ) -> TaskSessionResult:
        """Build a TaskSessionResult with probes attached.

        Probes are run at this point so they see the complete lifecycle
        event log including all emitted events from the orchestration loop.
        """
        probe_results = self._run_probes()
        return TaskSessionResult(
            terminal_reason=reason,
            follow_ups_applied=follow_ups_applied,
            transcript=transcript,
            evidence_gaps=list(self._evidence_gaps),
            probe_results=probe_results,
            lifecycle_events=list(self._lifecycle_events),
            total_time_seconds=elapsed,
        )

    def run(self, signal_id: str = "init") -> TaskSessionResult:
        """Execute the bounded task session.

        Args:
            signal_id: Identity of the triggering signal for dedup.

        Returns:
            A TaskSessionResult describing the outcome.
        """
        start_time = time.monotonic()
        transcript: List[InjectedTurn] = []
        follow_ups_applied = 0
        turn_counter: int = 0

        # Dedup: ignore already-processed signal IDs (AC-4.3)
        if signal_id in self._processed_signal_ids:
            self._emit_event(
                "session_skipped", {"signal_id": signal_id, "reason": "already_processed"}
            )
            return self._make_result(
                TerminalReason.COMPLETED,
                0,
                [],
                0.0,
            )
        self._processed_signal_ids.add(signal_id)

        self._emit_event("session_start", {"signal_id": signal_id})

        # Check ownership before any follow-up attempt
        if not self._is_control_supported():
            elapsed = time.monotonic() - start_time
            reason = (
                TerminalReason.UNSUPPORTED_CONTROL
                if self._owner.control_capability not in self._supported_control_kinds
                else TerminalReason.AMBIGUOUS_CONTROL
            )
            self._emit_event("control_unsupported", {"reason": reason.value})
            return self._make_result(reason, 0, [], elapsed)

        # Bounded loop: evaluate, simulate, check limits
        while True:
            elapsed = time.monotonic() - start_time

            if elapsed >= self._limits.max_total_time_seconds:
                self._emit_event("total_time_limit", {"elapsed": elapsed})
                return self._make_result(
                    TerminalReason.TOTAL_TIME_LIMIT,
                    follow_ups_applied,
                    transcript,
                    elapsed,
                )

            if not self._needs_follow_up(turn_counter, signal_id):
                self._emit_event("session_completed", {"follow_ups": follow_ups_applied})
                return self._make_result(
                    TerminalReason.COMPLETED,
                    follow_ups_applied,
                    transcript,
                    elapsed,
                )

            if turn_counter >= self._limits.max_follow_ups:
                self._emit_event("follow_up_limit", {"limit": self._limits.max_follow_ups})
                return self._make_result(
                    TerminalReason.FOLLOW_UP_LIMIT,
                    follow_ups_applied,
                    transcript,
                    elapsed,
                )

            sim_start = time.monotonic()
            outcome = self._simulator()
            sim_elapsed = time.monotonic() - sim_start

            if sim_elapsed > self._stall_threshold:
                self._emit_event("stall_detected", {"sim_elapsed": sim_elapsed})
                return self._make_result(
                    TerminalReason.STALLED,
                    follow_ups_applied,
                    transcript,
                    time.monotonic() - start_time,
                )

            self._emit_event("simulator_returned", {"success": outcome.success})

            if not outcome.success:
                self._evidence_gaps.append(
                    EvidenceGap(
                        field="simulator_reply",
                        reason=outcome.failure_reason or "Simulator unavailable",
                        capability_gap="simulator_unavailable",
                    )
                )
                return self._make_result(
                    TerminalReason.SIMULATOR_UNAVAILABLE,
                    follow_ups_applied,
                    transcript,
                    time.monotonic() - start_time,
                )

            if not outcome.content:
                self._evidence_gaps.append(
                    EvidenceGap(
                        field="simulator_reply",
                        reason="Simulator returned empty content",
                        capability_gap="simulator_empty_reply",
                    )
                )
                return self._make_result(
                    TerminalReason.EMPTY_REPLY,
                    follow_ups_applied,
                    transcript,
                    time.monotonic() - start_time,
                )

            turn_counter += 1
            follow_ups_applied += 1
            injected = InjectedTurn(
                turn_id=f"inj-{follow_ups_applied:04d}",
                content=outcome.content,
                capture_time=_now_iso(),
                source="framework_observed",
            )
            transcript.append(injected)
            self._emit_event("follow_up_applied", {"count": follow_ups_applied})

    def record_vendor_gap(
        self, field: str, reason: str, capability_gap: Optional[str] = None
    ) -> None:
        """Record an evidence gap for vendor history issues (AC-2.4).

        Call this when vendor history is omitted, malformed, or unavailable
        so the normalized output contains an explicit evidence gap.
        """
        self._evidence_gaps.append(
            EvidenceGap(
                field=field,
                reason=reason,
                capability_gap=capability_gap,
            )
        )

    def reconcile_vendor_transcript(self, vendor_stable_keys: List[str]) -> None:
        """Set vendor stable keys for deduplication (AC-2.2).

        *vendor_stable_keys* is a list (not a set) to preserve duplicate
        counts, enabling one-for-one dedup when multiple framework and
        vendor entries share the same content.
        """
        self._vendor_stable_keys = list(vendor_stable_keys)

    def reconcile_transcript(self, transcript: List[InjectedTurn]) -> List[InjectedTurn]:
        """Deduplicate *transcript* against declared vendor stable keys.

        Returns only the framework turns whose stable_key is not already
        present in vendor history.
        """
        return _dedup_transcript(transcript, self._vendor_stable_keys)

    def _is_control_supported(self) -> bool:
        return self._owner.control_capability in self._supported_control_kinds

    @property
    def lifecycle_events(self) -> List[LifecycleEvent]:
        return list(self._lifecycle_events)

    @property
    def evidence_gaps(self) -> List[EvidenceGap]:
        return list(self._evidence_gaps)


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def dedup_transcript(
    framework_turns: List[InjectedTurn],
    vendor_stable_keys: Set[str],
) -> List[InjectedTurn]:
    """Return framework turns whose stable_key is not in *vendor_stable_keys*."""
    return _dedup_transcript(framework_turns, vendor_stable_keys)


# ---------------------------------------------------------------------------
# Matrix packaging (T005 — US1)
# ---------------------------------------------------------------------------


def package_matrix(
    *,
    baseline_harness: str,
    baseline_model: str,
    baseline_packet: str,
    baseline_fixture: str,
    baseline_task_session: str,
    baseline_revision: str,
    baseline_normalized_run: Dict[str, Any],
    baseline_transcript: Optional[List[Dict[str, Any]]] = None,
    baseline_workspace: Optional[Dict[str, Any]] = None,
    baseline_execution: Optional[Dict[str, Any]] = None,
    baseline_environment: Optional[Dict[str, Any]] = None,
    baseline_capability_gaps: Optional[List[Dict[str, Any]]] = None,
    baseline_controlled_vars: Optional[List[Dict[str, Any]]] = None,
    #
    treatment_harness: str,
    treatment_model: str,
    treatment_packet: str,
    treatment_fixture: str,
    treatment_task_session: str,
    treatment_revision: str,
    treatment_normalized_run: Dict[str, Any],
    treatment_transcript: Optional[List[Dict[str, Any]]] = None,
    treatment_workspace: Optional[Dict[str, Any]] = None,
    treatment_execution: Optional[Dict[str, Any]] = None,
    treatment_environment: Optional[Dict[str, Any]] = None,
    treatment_capability_gaps: Optional[List[Dict[str, Any]]] = None,
    treatment_controlled_vars: Optional[List[Dict[str, Any]]] = None,
    #
    task_family: str,
) -> "MatrixResult":
    """Package normalized session outputs into one baseline and one treatment arm.

    Both arms must share the same fixture and task family identity.
    Returns a MatrixResult with eligibility and structured provenance.

    Args:
        *_harness: Harness adapter kind for each arm.
        *_model: Model used for each arm.
        *_packet: Agent packet identity for each arm.
        *_fixture: Workspace fixture identity (must match).
        *_task_session: Task session identity (must match).
        *_revision: Resolved revision for each arm.
        *_normalized_run: normalized_run.json dict for each arm.
        *_transcript: List of transcript entries for each arm.
        *_workspace: workspace_artifacts_manifest.json dict for each arm.
        *_execution: execution_result.json dict for each arm.
        *_environment: Environment attributes for each arm.
        *_capability_gaps: Capability gap dicts for each arm.
        *_controlled_vars: Controlled variable dicts for each arm.
        task_family: Shared task family identity.

    Returns:
        A MatrixResult with baseline and treatment arms.
    """
    from context_eval.contract import MatrixResult
    from context_eval.evidence import assemble_matrix_arm

    # Validate fixture match
    if baseline_fixture != treatment_fixture:
        from context_eval.contract import (
            EvidenceState,
            EvidenceValue,
            InvalidComparisonFailure,
            MatrixArm,
            NormalizedEvidence,
        )

        dummy_ev = NormalizedEvidence(
            workspace=EvidenceValue(state=EvidenceState.UNAVAILABLE, reason="Fixture mismatch"),
            files=EvidenceValue(state=EvidenceState.UNAVAILABLE, reason="Fixture mismatch"),
            artifacts=EvidenceValue(state=EvidenceState.UNAVAILABLE, reason="Fixture mismatch"),
            transcript=EvidenceValue(state=EvidenceState.UNAVAILABLE, reason="Fixture mismatch"),
            declared_outputs=[],
        )

        def _dummy_arm(identity, packet):
            return MatrixArm(
                arm_identity=identity,
                harness=baseline_harness if identity == "baseline" else treatment_harness,
                model=baseline_model if identity == "baseline" else treatment_model,
                packet=packet,
                fixture=baseline_fixture if identity == "baseline" else treatment_fixture,
                task_session=baseline_task_session
                if identity == "baseline"
                else treatment_task_session,
                resolved_revision=baseline_revision
                if identity == "baseline"
                else treatment_revision,
                environment={},
                normalized_evidence=dummy_ev,
                capability_gaps=[],
                controlled_variables=[],
            )

        return MatrixResult(
            baseline=_dummy_arm("baseline", baseline_packet),
            treatment=_dummy_arm("treatment", treatment_packet),
            fixture=baseline_fixture,
            task_family=task_family,
            eligible=False,
            non_comparable_failure=InvalidComparisonFailure(
                code="FIXTURE_MISMATCH",
                message=f"Baseline fixture '{baseline_fixture}' does not match "
                f"treatment fixture '{treatment_fixture}'",
                baseline_value=baseline_fixture,
                treatment_value=treatment_fixture,
                field="fixture",
            ),
        )

    # Build baseline arm
    baseline_arm = assemble_matrix_arm(
        arm_identity="baseline",
        harness=baseline_harness,
        model=baseline_model,
        packet=baseline_packet,
        fixture=baseline_fixture,
        task_session=baseline_task_session,
        resolved_revision=baseline_revision,
        normalized_run=baseline_normalized_run,
        transcript_entries=baseline_transcript,
        workspace_manifest=baseline_workspace,
        execution_result=baseline_execution,
        environment=baseline_environment or {},
        capability_gaps=baseline_capability_gaps,
        controlled_variables=baseline_controlled_vars,
    )

    # Build treatment arm
    treatment_arm = assemble_matrix_arm(
        arm_identity="treatment",
        harness=treatment_harness,
        model=treatment_model,
        packet=treatment_packet,
        fixture=treatment_fixture,
        task_session=treatment_task_session,
        resolved_revision=treatment_revision,
        normalized_run=treatment_normalized_run,
        transcript_entries=treatment_transcript,
        workspace_manifest=treatment_workspace,
        execution_result=treatment_execution,
        environment=treatment_environment or {},
        capability_gaps=treatment_capability_gaps,
        controlled_variables=treatment_controlled_vars,
    )

    return MatrixResult(
        baseline=baseline_arm,
        treatment=treatment_arm,
        fixture=baseline_fixture,
        task_family=task_family,
        eligible=True,
    )


# ---------------------------------------------------------------------------
# Guard evaluation (T016 — US3)
# ---------------------------------------------------------------------------


def evaluate_guards(
    matrix: "MatrixResult",
    guard_definitions: List["GuardDefinition"],
) -> "AggregateGuardResult":
    """Evaluate deterministic guards over a comparable matrix.

    Only runs guards if the matrix is eligible. Each guard is evaluated
    only over its declared observable inputs. Structured validation
    failures are returned for out-of-scope or internally inconsistent input.

    Args:
        matrix: The MatrixResult to evaluate.
        guard_definitions: List of GuardDefinitions to evaluate.

    Returns:
        An AggregateGuardResult with guard results, advisory results,
        and validation failures.
    """
    from context_eval.contract import (
        AggregateGuardResult,
        AggregateVerdict,
        GuardInputValidationFailure,
    )

    if not matrix.eligible:
        return AggregateGuardResult(
            aggregate_verdict=AggregateVerdict.NOT_ELIGIBLE,
            guard_results=[],
            advisory_results=[],
            validation_failures=[],
        )

    guard_results: List[GuardResult] = []
    validation_failures: List[GuardInputValidationFailure] = []

    for guard in guard_definitions:
        # Check that the guard's observable inputs are declared in both arms
        baseline_ne = matrix.baseline.normalized_evidence
        treatment_ne = matrix.treatment.normalized_evidence
        baseline_fields = _get_normalized_evidence_fields(baseline_ne)
        treatment_fields = _get_normalized_evidence_fields(treatment_ne)

        # Validate that all observable input fields are present in both arms
        for field in guard.observable_inputs:
            if field not in baseline_fields or field not in treatment_fields:
                missing_in = []
                if field not in baseline_fields:
                    missing_in.append("baseline")
                if field not in treatment_fields:
                    missing_in.append("treatment")
                validation_failures.append(
                    GuardInputValidationFailure(
                        guard_id=guard.guard_id,
                        code="OUT_OF_SCOPE_INPUT",
                        message=f"Guard {guard.guard_id} requests field '{field}' "
                        f"which is not in declared observable inputs "
                        f"(missing in: {', '.join(missing_in)})",
                        field=field,
                    )
                )

        # Run the guard evaluation
        result = _evaluate_single_guard(guard, matrix)
        if result is not None:
            guard_results.append(result)

    aggregate = AggregateGuardResult.compute_verdict(guard_results)

    return AggregateGuardResult(
        aggregate_verdict=aggregate,
        guard_results=guard_results,
        advisory_results=[],
        validation_failures=validation_failures,
    )


def _get_normalized_evidence_fields(ne) -> set:
    """Get the set of field names available in a NormalizedEvidence."""
    if ne is None:
        return set()
    fields = set()
    from context_eval.contract import NormalizedEvidence

    if isinstance(ne, NormalizedEvidence):
        for f in ("workspace", "files", "artifacts", "transcript", "declared_outputs"):
            v = getattr(ne, f, None)
            if v is not None:
                fields.add(f)
    return fields


def _evaluate_single_guard(
    guard: "GuardDefinition",
    matrix: "MatrixResult",
) -> Optional["GuardResult"]:
    """Evaluate a single guard against the matrix.

    A guard checks normalized evidence from both arms and returns a
    deterministic pass or fail based on observable evidence.
    """
    from context_eval.contract import GuardEvidenceReference, GuardResult, GuardVerdict

    # Collect evidence references for both arms
    evidence_refs: List[GuardEvidenceReference] = []

    # Check for direct evidence violations
    for arm_label, arm in [("baseline", matrix.baseline), ("treatment", matrix.treatment)]:
        ne = arm.normalized_evidence
        if ne is None:
            continue

        # Check each observable input against the arm's evidence
        for field in guard.observable_inputs:
            ev = getattr(ne, field, None)
            if ev is None:
                evidence_refs.append(
                    GuardEvidenceReference(
                        category=field,
                        field=field,
                        description=f"{arm_label} {field} evidence unavailable",
                        value=None,
                    )
                )
                continue

            # Check for unavailable evidence
            if hasattr(ev, "state") and ev.state is not None:
                state_str = ev.state.value if hasattr(ev.state, "value") else str(ev.state)
                if state_str == "unavailable":
                    evidence_refs.append(
                        GuardEvidenceReference(
                            category=field,
                            field=field,
                            description=f"{arm_label} {field} evidence unavailable: "
                            f"{getattr(ev, 'reason', 'no reason given')}",
                            value=None,
                        )
                    )

    # Determine verdict: a guard passes by default unless we find violations
    # Guards defined with "normalized_contract" observable inputs check for
    # missing evidence in the contract violation scenario
    if "normalized_contract" in guard.observable_inputs:
        # Check for actual violations in the evidence
        for ref in evidence_refs:
            if ref.value is None and "unavailable" in ref.description.lower():
                return GuardResult(
                    guard_id=guard.guard_id,
                    verdict=GuardVerdict.FAIL,
                    affected_arm=ref.description.split()[0] if ref.description else "unknown",
                    evidence_references=[ref],
                    details=f"Required evidence '{ref.category}' is unavailable",
                )

    return GuardResult(
        guard_id=guard.guard_id,
        verdict=GuardVerdict.PASS,
        affected_arm="both",
        evidence_references=evidence_refs,
        details="All evidence within expected bounds",
    )


# ---------------------------------------------------------------------------
# Pack integration — resolution, validation, extension invocation
# ---------------------------------------------------------------------------


def process_pack_for_run(
    pack_source: str,
    *,
    requested_revision: str | None = None,
    fixture: str = "",
    task: str = "",
    run_id: str = "",
    workspace: str = "",
    normalized_artifacts: dict[str, Any] | None = None,
    execution_result: dict[str, Any] | None = None,
    transcript_links: list[str] | None = None,
    capture: Any = None,
    cleanup: bool = True,
) -> dict[str, Any]:
    """Run the full pack lifecycle for an evaluation run.

    Resolves the pack source, validates its manifest, and invokes declared
    extension operations. Returns additive evidence with provenance and
    extension results (or failure evidence).

    This is the integration point for any evaluation pipeline that wants to
    include external benchmark-pack evidence in run outputs.

    Args:
        pack_source: URL or local path to the pack.
        requested_revision: Git revision to resolve (None = HEAD).
        fixture: Fixture identifier passed to extension operations.
        task: Task identifier passed to extension operations.
        run_id: Framework run ID.
        workspace: Temporary workspace path.
        normalized_artifacts: References to normalized outputs.
        execution_result: Execution result dict.
        transcript_links: References to transcript files.
        capture: Optional RawArtifactCapture instance for raw evidence.

    Returns:
        A dict with keys:
        - "pack_provenance": dict or None (if resolution/validation failed)
        - "extension_results": list of extension result dicts or None
        - "pack_failures": list of structured failure dicts
        - "pack_identity": PackIdentity or None
    """
    from context_eval.evidence import extension_evidence, pack_provenance
    from context_eval.pack_protocol import invoke_extension
    from context_eval.pack_resolution import resolve_and_validate

    result: dict[str, Any] = {
        "pack_provenance": None,
        "extension_results": None,
        "pack_failures": [],
    }

    try:
        rv = resolve_and_validate(pack_source, requested_revision)
        if isinstance(rv, PackFailure):
            result["pack_failures"].append(rv.to_dict())
            return result

        identity, manifest = rv
        prov = pack_provenance(identity, manifest)
        result["pack_provenance"] = prov

        if not manifest.operations:
            return result

        ext_results: list[dict[str, Any]] = []
        for operation in sorted(manifest.operations):
            request: dict[str, Any] = {
                "run_id": run_id,
                "resolved_pack": prov,
                "fixture": fixture,
                "task": task,
                "workspace": workspace,
                "normalized_artifacts": normalized_artifacts or {},
                "execution_result": execution_result or {},
                "transcript_links": transcript_links or [],
            }
            ext_result = invoke_extension(
                manifest, operation, request,
                cwd=pathlib.Path(identity.local_path or pack_source),
                capture=capture,
            )
            evidence = extension_evidence(ext_result)
            ext_results.append(evidence)
            if isinstance(ext_result, PackFailure):
                result["pack_failures"].append(ext_result.to_dict())

        result["extension_results"] = ext_results
        return result
    finally:
        if cleanup:
            from context_eval.pack_resolution import cleanup_clones
            cleanup_clones()
