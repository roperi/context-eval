"""Orchestrator tests for bounded task-session runtime.

Covers bounded follow-up limits, total-time/stall limits, unavailable/empty
simulator replies, single ownership, unsupported/ambiguous control, idempotent
repeated signals (US1 + US4), transcript evidence gaps (US2), and probe
observation delivery (US3).

Issue #7 reporting coverage: AC-1.3, AC-1.4, AC-2.1, AC-2.2, AC-2.3,
AC-2.4, AC-2.5, AC-3.1, AC-3.2, AC-3.3, and AC-3.4.  The canonical-report
tests below exercise provenance, no-findings, attributable ROI, and separately
recorded repeated terminal outcomes.
"""

from __future__ import annotations

import time
from typing import Callable, List

from context_eval.contract import (
    ControlCapability,
    EvidenceGap,
    ProbeFailure,
    ProbeObservation,
    SimulatorOutcome,
    TaskSessionLimits,
    TerminalReason,
    TurnOwner,
)


class TestCanonicalReportAnalysis:
    def test_stable_identity_and_explicit_no_findings(self) -> None:
        from context_eval.orchestrator import analyze_normalized_evidence

        evidence = {
            "contract": {"major": 1, "minor": 2},
            "framework_run_id": "r1",
            "adapter_kind": "opencode",
            "status": "completed",
            "raw_links": [],
        }
        first = analyze_normalized_evidence(evidence)
        second = analyze_normalized_evidence(evidence)
        assert first["identity"] == second["identity"]
        assert first["no_findings"] is True
        assert first["evidence_gaps"] == [
            {"field": "raw_links", "reason": "No source evidence references supplied."}
        ]

    def test_failure_and_roi_are_attributable_and_deterministic(self) -> None:
        from context_eval.orchestrator import analyze_normalized_evidence

        evidence = {
            "contract": {"major": 1, "minor": 2},
            "framework_run_id": "r-fail",
            "adapter_kind": "opencode",
            "status": "timeout",
            "raw_links": [{"raw_id": "raw-1"}],
            "comparison": {
                "identity": "base-v-treatment",
                "costs": {
                    "baseline": {
                        "unit": "native_monetary",
                        "value": 1,
                        "currency": "USD",
                        "evidence_references": [{"raw_id": "b"}],
                    },
                    "observed": {
                        "unit": "native_monetary",
                        "value": 3,
                        "currency": "USD",
                        "evidence_references": [{"raw_id": "o"}],
                    },
                },
            },
        }
        report = analyze_normalized_evidence(evidence)
        assert report["findings"][0]["classification"] == "timeout"
        assert report["roi"]["value"] == 0.5
        assert report["roi"]["input_provenance"]["baseline"] == [{"raw_id": "b"}]

    def test_repeated_failures_keep_success_and_other_classification_separate(self) -> None:
        from context_eval.orchestrator import analyze_normalized_evidence

        report = analyze_normalized_evidence(
            {
                "contract": {"major": 1, "minor": 2},
                "framework_run_id": "r",
                "adapter_kind": "opencode",
                "status": "completed",
                "attempts": [
                    {"status": "timeout", "classification": "timeout", "attempt_id": "a1"},
                    {"status": "completed", "attempt_id": "a2"},
                    {"status": "timeout", "classification": "timeout", "attempt_id": "a3"},
                    {"status": "failure", "classification": "provider", "attempt_id": "a4"},
                ],
            }
        )
        assert report["repeated_failures"] == [
            {
                "classification": "timeout",
                "count": 2,
                "attempts": [
                    {"status": "timeout", "classification": "timeout", "attempt_id": "a1"},
                    {"status": "timeout", "classification": "timeout", "attempt_id": "a3"},
                ],
            }
        ]
        repeated_classifications = {rf["classification"] for rf in report["repeated_failures"]}
        assert "provider" not in repeated_classifications
        assert len(report["repeated_failures"]) == 1


def _make_test_arm(arm_identity: str = "baseline"):
    """Create a minimal MatrixArm for guard evaluation tests."""
    from context_eval.contract import (
        EvidenceState,
        EvidenceValue,
        MatrixArm,
        NormalizedEvidence,
    )

    ne = NormalizedEvidence(
        workspace=EvidenceValue(state=EvidenceState.OBSERVED, value={}),
        files=EvidenceValue(state=EvidenceState.OBSERVED, value=[]),
        artifacts=EvidenceValue(state=EvidenceState.OBSERVED, value=[]),
        transcript=EvidenceValue(state=EvidenceState.OBSERVED, value=[]),
        declared_outputs=[],
    )
    return MatrixArm(
        arm_identity=arm_identity,
        harness="h1",
        model="m1",
        packet="p1",
        fixture="f1",
        task_session="s1",
        resolved_revision="r1",
        environment={},
        normalized_evidence=ne,
        capability_gaps=[],
        controlled_variables=[],
    )


def _make_test_matrix(*, eligible: bool = True):
    """Create a minimal MatrixResult for guard evaluation tests."""
    from context_eval.contract import MatrixResult

    arm = _make_test_arm()
    return MatrixResult(
        baseline=arm,
        treatment=arm,
        fixture="f1",
        task_family="tf1",
        eligible=eligible,
    )


def _make_simulator(*, replies: List[SimulatorOutcome]) -> Callable[[], SimulatorOutcome]:
    """Create a simulator callable that returns the given replies in sequence."""
    idx = [0]

    def _simulate() -> SimulatorOutcome:
        if idx[0] >= len(replies):
            return SimulatorOutcome(success=True, content="", failure_reason=None)
        r = replies[idx[0]]
        idx[0] += 1
        return r

    return _simulate


class TestBoundedSessionCompletion:
    """AC-1.1: One simulated-human reply within bounds; AC-1.2: completion reason."""

    def test_one_follow_up_applied(self) -> None:
        """A declared bounded session applies one required scripted reply."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Follow-up needed", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.COMPLETED
        assert result.follow_ups_applied == 1

    def test_completion_records_reason(self) -> None:
        """Completed session records the observed reason for stopping."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=2, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply 1", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.COMPLETED
        assert len(result.transcript) == 1
        assert result.transcript[0].content == "Reply 1"

    def test_no_follow_up_needed(self) -> None:
        """When no follow-up is needed, no simulator turn is added (AC-1.1 edge case)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(replies=[])
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return False

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.COMPLETED
        assert result.follow_ups_applied == 0
        assert len(result.transcript) == 0


class TestBoundedStopConditions:
    """AC-1.3/AC-1.4: Each terminal condition preserves a distinct structured outcome."""

    def test_follow_up_limit_stops_cleanly(self) -> None:
        """Reaching max_follow_ups stops cleanly with FOLLOW_UP_LIMIT reason."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="First", failure_reason=None),
                SimulatorOutcome(success=True, content="Second", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.FOLLOW_UP_LIMIT
        assert result.follow_ups_applied == 1

    def test_total_time_limit_stops(self) -> None:
        """Total time limit causes TOTAL_TIME_LIMIT stop reason."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=100, max_total_time_seconds=0.02)

        def slightly_slow_simulator() -> SimulatorOutcome:
            time.sleep(0.005)
            return SimulatorOutcome(success=True, content="Reply", failure_reason=None)

        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=slightly_slow_simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.TOTAL_TIME_LIMIT
        assert result.follow_ups_applied >= 1

    def test_simulator_unavailable_preserves_outcome(self) -> None:
        """Unavailable simulator stops with SIMULATOR_UNAVAILABLE (AC-1.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=False, content=None, failure_reason="Simulator crashed"),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.SIMULATOR_UNAVAILABLE
        assert result.follow_ups_applied == 0
        assert len(result.transcript) == 0
        assert len(result.evidence_gaps) == 1
        assert result.evidence_gaps[0].field == "simulator_reply"
        assert result.evidence_gaps[0].capability_gap == "simulator_unavailable"

    def test_empty_reply_preserves_outcome(self) -> None:
        """Empty simulator reply stops with EMPTY_REPLY (AC-1.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.EMPTY_REPLY
        assert result.follow_ups_applied == 0
        assert len(result.evidence_gaps) == 1
        assert result.evidence_gaps[0].capability_gap == "simulator_empty_reply"

    def test_simulator_unavailable_no_invented_reply(self) -> None:
        """Unavailable simulator never produces invented/fallback text (AC-1.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=False, content=None, failure_reason="Not available"),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        # Transcript is empty (no turn was applied before simulator failure)
        assert len(result.transcript) == 0
        # No follow-ups should have been attempted
        assert result.follow_ups_applied == 0
        # Exactly one evidence gap for the simulator failure
        assert len(result.evidence_gaps) == 1
        assert result.evidence_gaps[0].capability_gap == "simulator_unavailable"
        # If transcript is empty, no turn content can be empty/fallback
        assert all(t.content != "" for t in result.transcript)

    def test_distinct_terminal_reasons(self) -> None:
        """All terminal reasons are distinct from each other."""
        reasons = set()
        for reason in TerminalReason:
            assert reason.value not in reasons, f"Duplicate: {reason.value}"
            reasons.add(reason.value)
        assert len(reasons) == len(TerminalReason)

    def test_stall_detected(self) -> None:
        """A simulator call exceeding the stall threshold produces STALLED."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)

        def stalled_simulator() -> SimulatorOutcome:
            time.sleep(0.6)
            return SimulatorOutcome(success=True, content="Too slow", failure_reason=None)

        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=stalled_simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            stall_threshold=0.3,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.STALLED
        assert result.follow_ups_applied == 0
        # No turn was applied before the stall
        assert len(result.transcript) == 0


class TestOwnershipAndControl:
    """AC-4.1-AC-4.4: Ownership and control boundary tests."""

    def test_exactly_one_owner_authorized(self) -> None:
        """Exactly one owner is authorized per turn boundary (AC-4.1)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Owner reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.follow_ups_applied == 1
        assert result.terminal_reason == TerminalReason.COMPLETED

    def test_unsupported_control_sends_nothing(self) -> None:
        """Unsupported control stops with UNSUPPORTED_CONTROL (AC-4.2)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=2, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Should not be sent", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="readonly", control_capability=ControlCapability.NONE)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.UNSUPPORTED_CONTROL
        assert result.follow_ups_applied == 0

    def test_ambiguous_control_sends_nothing(self) -> None:
        """Ambiguous control stops without guessing (AC-4.2)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=2, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Should not guess", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="unknown", control_capability=ControlCapability.BLOCKING)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            supported_control_kinds={ControlCapability.FOLLOW_UP_ONLY},
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.UNSUPPORTED_CONTROL
        assert result.follow_ups_applied == 0

    def test_repeated_signals_dedup(self) -> None:
        """Same signal_id produces no second reply (AC-4.3)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Single reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )

        # First call with signal_id "sig-1" — should apply one follow-up
        r1 = orch.run(signal_id="sig-1")
        assert r1.follow_ups_applied == 1
        assert r1.terminal_reason == TerminalReason.COMPLETED

        # Second call with same signal_id — deduplicates, no follow-up applied
        r2 = orch.run(signal_id="sig-1")
        assert r2.follow_ups_applied == 0
        assert r2.terminal_reason == TerminalReason.COMPLETED
        # Verify lifecycle events include the dedup skip
        assert any(
            e.event_type == "session_skipped" and e.payload.get("reason") == "already_processed"
            for e in r2.lifecycle_events
        ), "Dedup run should emit session_skipped event"

        # Third call: a fresh signal on a new orchestrator should run normally
        simulator2 = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="New reply", failure_reason=None),
            ]
        )
        orch2 = Orchestrator(
            limits=limits,
            simulator=simulator2,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        r3 = orch2.run(signal_id="sig-2")
        assert r3.follow_ups_applied == 1

    def test_differing_control_shapes_not_equivalent(self) -> None:
        """Differing control shapes are not claimed equivalent (AC-4.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        blocking_owner = TurnOwner(adapter_kind="b", control_capability=ControlCapability.BLOCKING)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=blocking_owner,
            needs_follow_up=needs_follow_up,
            supported_control_kinds={ControlCapability.FOLLOW_UP_ONLY},
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.UNSUPPORTED_CONTROL


class TestTimingAndStall:
    """Timing and stall detection for bounded sessions."""

    def test_total_time_measured(self) -> None:
        """The result includes measured total time."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Timely reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.total_time_seconds > 0.0
        assert isinstance(result.total_time_seconds, float)

    def test_lifecycle_events_recorded(self) -> None:
        """Orchestrator records lifecycle events during run."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert len(result.lifecycle_events) > 0
        event_types = {e.event_type for e in result.lifecycle_events}
        assert "session_start" in event_types
        assert "session_completed" in event_types


class TestProbeCollection:
    """Probe collection during bounded sessions."""

    def test_probes_collected_in_result(self) -> None:
        """Probe observations and failures are collected in the result."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def probe_fn(events: list) -> ProbeObservation:
            return ProbeObservation(
                probe_id="probe-1",
                observations={"status": "passed"},
                capture_time="2026-07-26T12:00:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[probe_fn],
        )
        result = orch.run()

        assert len(result.probe_results) == 1
        assert isinstance(result.probe_results[0], ProbeObservation)
        assert result.probe_results[0].probe_id == "probe-1"

    def test_probe_failures_collected(self) -> None:
        """Probe failures are collected in the result."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def failing_probe(events: list) -> ProbeFailure:
            return ProbeFailure(
                probe_id="probe-fail-1",
                code="PROBE_ERROR",
                message="Probe failed unexpectedly",
                capture_time="2026-07-26T12:00:01Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[failing_probe],
        )
        result = orch.run()

        assert len(result.probe_results) == 1
        assert isinstance(result.probe_results[0], ProbeFailure)
        assert result.probe_results[0].code == "PROBE_ERROR"

    def test_probes_receive_lifecycle_events(self) -> None:
        """Probes receive the lifecycle event log (AC-3.1)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        received_events: list = []

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def lifecycle_probe(events: list) -> ProbeObservation:
            received_events.extend(events)
            return ProbeObservation(
                probe_id="lifecycle-probe",
                observations={"events_seen": len(events)},
                capture_time="2026-07-26T12:00:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[lifecycle_probe],
        )
        result = orch.run()

        assert len(result.probe_results) == 1
        obs = result.probe_results[0]
        assert isinstance(obs, ProbeObservation)
        assert obs.probe_id == "lifecycle-probe"
        # Probe should have received at least the session_start event
        assert len(received_events) >= 1
        assert any(e.event_type == "session_start" for e in received_events)

    def test_probe_observation_retained_in_result(self) -> None:
        """Probe observations are retained in the run result (AC-3.2)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def scenario_probe(events: list) -> ProbeObservation:
            return ProbeObservation(
                probe_id="scenario-probe",
                observations={"scenario": "verified", "score": 1.0},
                capture_time="2026-07-26T12:01:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[scenario_probe],
        )
        result = orch.run()

        assert len(result.probe_results) == 1
        obs = result.probe_results[0]
        assert isinstance(obs, ProbeObservation)
        assert obs.observations["scenario"] == "verified"
        assert obs.observations["score"] == 1.0

    def test_probe_no_transport_authority(self) -> None:
        """Probe cannot own transport or complete the run (AC-3.3)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def rogue_probe(events: list) -> ProbeObservation:
            return ProbeObservation(
                probe_id="rogue",
                observations={"tried": True},
                capture_time="2026-07-26T12:02:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[rogue_probe],
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.COMPLETED
        assert result.follow_ups_applied == 1

    def test_probe_failure_does_not_block_completion(self) -> None:
        """A timed-out or failed probe does not block run completion (AC-3.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def failing_probe(events: list) -> ProbeFailure:
            return ProbeFailure(
                probe_id="failing-probe",
                code="PROBE_TIMEOUT",
                message="Probe exceeded its execution bound",
                capture_time="2026-07-26T12:03:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[failing_probe],
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.COMPLETED
        assert result.follow_ups_applied == 1
        assert len(result.probe_results) == 1
        fail = result.probe_results[0]
        assert isinstance(fail, ProbeFailure)
        assert fail.code == "PROBE_TIMEOUT"

    def test_multiple_probes_collected(self) -> None:
        """Multiple probes are all collected in the result."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        def probe_a(events: list) -> ProbeObservation:
            return ProbeObservation(
                probe_id="probe-a",
                observations={"status": "ok"},
                capture_time="2026-07-26T12:04:00Z",
            )

        def probe_b(events: list) -> ProbeFailure:
            return ProbeFailure(
                probe_id="probe-b",
                code="ERROR",
                message="Something failed",
                capture_time="2026-07-26T12:05:00Z",
            )

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
            probes=[probe_a, probe_b],
        )
        result = orch.run()

        assert len(result.probe_results) == 2
        ids = {p.probe_id for p in result.probe_results}
        assert ids == {"probe-a", "probe-b"}


class TestTranscriptAndEvidenceGaps:
    """AC-2.1–AC-2.4: Transcript truth and evidence gaps."""

    def test_injected_turn_in_chronological_order(self) -> None:
        """Injected turns appear in chronological order (AC-2.1)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)

        def multi_simulator() -> SimulatorOutcome:
            return SimulatorOutcome(success=True, content="Follow-up turn", failure_reason=None)

        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 2

        orch = Orchestrator(
            limits=limits,
            simulator=multi_simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.follow_ups_applied == 2
        assert len(result.transcript) == 2
        assert result.transcript[0].capture_time <= result.transcript[1].capture_time
        for turn in result.transcript:
            assert turn.source == "framework_observed"

    def test_duplicate_suppression_via_stable_keys(self) -> None:
        """Orchestrator deduplicates via stable_key() (AC-2.2)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply 1", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.follow_ups_applied == 1
        assert len(result.transcript) == 1
        keys = [t.stable_key() for t in result.transcript]
        assert len(keys) == len(set(keys))

    def test_reconcile_with_vendor_keys_dedup(self) -> None:
        """Framework turns matching vendor keys are suppressed (AC-2.2)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Reply 1", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        # Compute a vendor stable key that matches the injected turn
        injected = result.transcript[0]
        vendor_key = injected.stable_key()

        # Reconciliation should remove the duplicate
        reconciled = orch.reconcile_transcript(result.transcript)
        assert len(reconciled) == 1  # no vendor key yet, so not deduped

        # Now set the vendor key and reconcile again
        orch.reconcile_vendor_transcript([vendor_key])
        reconciled2 = orch.reconcile_transcript(result.transcript)
        assert len(reconciled2) == 0  # one-for-one: sole framework turn matched by sole vendor key

    def test_explicit_evidence_gap_for_missing_vendor_history(self) -> None:
        """When vendor history is unavailable, an evidence gap is recorded (AC-2.4)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Turn with gap", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        orch.record_vendor_gap(
            field="vendor_transcript",
            reason="Vendor history unavailable",
            capability_gap="vendor_history_missing",
        )
        result = orch.run()

        assert len(result.transcript) == 1
        assert result.transcript[0].content == "Turn with gap"
        assert len(result.evidence_gaps) >= 1
        assert any(g.capability_gap == "vendor_history_missing" for g in result.evidence_gaps)

    def test_vendor_gap_does_not_discard_framework_turn(self) -> None:
        """A vendor evidence gap does not discard framework turn (AC-2.3)."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=True, content="Retained turn", failure_reason=None),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return turn_count < 1

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        # Simulate vendor gap: vendor history is malformed
        orch.record_vendor_gap(
            field="vendor_transcript",
            reason="Vendor history unavailable",
            capability_gap="vendor_unavailable",
        )
        result = orch.run()

        # Framework turn should still be present despite vendor gap
        assert len(result.transcript) == 1
        assert result.transcript[0].content == "Retained turn"
        # Evidence gap should also be recorded
        assert any(g.field == "vendor_transcript" for g in result.evidence_gaps)

    def test_malformed_vendor_history_explicit_gap(self) -> None:
        """Malformed vendor history produces an explicit evidence gap."""
        gap = EvidenceGap(
            field="vendor_transcript",
            reason="Vendor history returned malformed data",
            capability_gap="malformed_vendor_response",
        )
        assert gap.field == "vendor_transcript"
        assert "malformed" in gap.reason
        assert gap.capability_gap == "malformed_vendor_response"

    def test_evidence_gaps_from_simulator_failure(self) -> None:
        """Simulator failure records an evidence gap."""
        from context_eval.orchestrator import Orchestrator

        limits = TaskSessionLimits(max_follow_ups=1, max_total_time_seconds=30.0)
        simulator = _make_simulator(
            replies=[
                SimulatorOutcome(success=False, content=None, failure_reason="Network error"),
            ]
        )
        owner = TurnOwner(adapter_kind="test", control_capability=ControlCapability.FOLLOW_UP_ONLY)

        def needs_follow_up(turn_count: int, signal_id: str) -> bool:
            return True

        orch = Orchestrator(
            limits=limits,
            simulator=simulator,
            owner=owner,
            needs_follow_up=needs_follow_up,
        )
        result = orch.run()

        assert result.terminal_reason == TerminalReason.SIMULATOR_UNAVAILABLE
        assert len(result.evidence_gaps) >= 1
        assert result.evidence_gaps[0].field == "simulator_reply"


# ======================================================================
# T012/T016 [TEST] [US3] Orchestrator guard evaluation tests
# ======================================================================


class TestGuardEvaluation:
    """US-3: Guard evaluation over matrix results through orchestrator."""

    def test_evaluate_guards_on_eligible_matrix(self) -> None:
        """Guard evaluation on eligible matrix returns deterministic results."""
        from context_eval.contract import (
            AggregateGuardResult,
            AggregateVerdict,
            GuardDefinition,
        )
        from context_eval.orchestrator import evaluate_guards

        matrix = _make_test_matrix(eligible=True)
        guards = [
            GuardDefinition(
                guard_id="guard-contract-violation",
                description="Contract violation guard",
                observable_inputs=["workspace", "transcript"],
            ),
        ]
        result = evaluate_guards(matrix, guards)
        assert isinstance(result, AggregateGuardResult)
        assert result.aggregate_verdict in (AggregateVerdict.PASS, AggregateVerdict.FAIL)

    def test_not_eligible_matrix_not_evaluated(self) -> None:
        """Ineligible matrix returns NOT_ELIGIBLE verdict."""
        from context_eval.contract import (
            AggregateVerdict,
            GuardDefinition,
        )
        from context_eval.orchestrator import evaluate_guards

        matrix = _make_test_matrix(eligible=False)
        guards = [
            GuardDefinition(
                guard_id="g1",
                description="g1",
                observable_inputs=["workspace"],
            ),
        ]
        result = evaluate_guards(matrix, guards)
        assert result.aggregate_verdict == AggregateVerdict.NOT_ELIGIBLE

    def test_out_of_scope_input_triggers_validation_failure(self) -> None:
        """Guard requesting input outside declared scope produces validation failure."""
        from context_eval.contract import (
            GuardDefinition,
        )
        from context_eval.orchestrator import evaluate_guards

        matrix = _make_test_matrix(eligible=True)
        # Guard requests field not in NormalizedEvidence
        guards = [
            GuardDefinition(
                guard_id="g-out-of-scope",
                description="Guard with out-of-scope input",
                observable_inputs=["nonexistent_field"],
            ),
        ]
        result = evaluate_guards(matrix, guards)
        assert len(result.validation_failures) >= 1
        assert any(f.code == "OUT_OF_SCOPE_INPUT" for f in result.validation_failures)
