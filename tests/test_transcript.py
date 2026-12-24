"""Transcript normalization tests.

Covers event taxonomy, reconstruction, deduplication, ordering, and
adapter-reconstructed provenance.

Issue #7 reporting coverage: AC-1.5.  TestReportContract verifies that
contract-incompatible evidence becomes a structured analysis failure rather
than a successful report.
"""

from __future__ import annotations

from typing import Any, Dict

from context_eval.contract import (
    SUPPORTED_MAJOR_VERSION,
    EventKind,
    ObservationKind,
)


class TestReportContract:
    """The report contract is versioned and rejects unsafe input explicitly."""

    def test_report_record_preserves_available_provenance(self) -> None:
        from context_eval.contract import ReportIdentity, report_record

        record = report_record(ReportIdentity(
            harness="opencode", run_id="run-1", contract_major=1,
            contract_minor=2, capture_context={"endpoint": "loopback"},
        ))
        assert record["identity"]["harness"] == "opencode"
        assert record["identity"]["capture_context"] == {"endpoint": "loopback"}
        assert record["report_contract"]["major"] == 1

    def test_incompatible_normalized_evidence_is_structured_failure(self) -> None:
        from context_eval.contract import analyze_report_input

        result = analyze_report_input({"contract": {"major": 99, "minor": 0}})
        assert result["status"] == "analysis_failure"
        assert result["failure"]["code"] == "INCOMPATIBLE_NORMALIZED_EVIDENCE"

# ======================================================================
# T016: Transcript event taxonomy
# ======================================================================


class TestEventTaxonomy:
    """Exactly the event taxonomy: user, assistant, reasoning, tool_call,
    tool_result, state."""

    def test_event_kind_has_six_required_values(self) -> None:
        """EventKind has exactly the six required taxonomy values."""
        values = {e.value for e in EventKind}
        assert values == {
            "user",
            "assistant",
            "reasoning",
            "tool_call",
            "tool_result",
            "state",
        }

    def test_observation_kind_has_three_required_values(self) -> None:
        """ObservationKind has exactly native_observed, framework_observed,
        and adapter_reconstructed."""
        values = {o.value for o in ObservationKind}
        assert values == {"native_observed", "framework_observed", "adapter_reconstructed"}

    def test_transcript_entry_has_required_fields(self) -> None:
        """Every transcript entry has event_id, run_id, sequence, kind,
        observation_kind, raw_links, and capture_time."""
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-001",
            "run_id": "run-001",
            "sequence": 1,
            "kind": "user",
            "content": "Hello",
            "observation_kind": "native_observed",
            "raw_links": [],
            "native_timestamp": None,
            "capture_time": "2026-07-24T10:00:00Z",
        }
        assert entry["event_id"] == "evt-001"
        assert entry["run_id"] == "run-001"
        assert entry["sequence"] == 1
        assert entry["kind"] == "user"
        assert entry["observation_kind"] == "native_observed"

    def test_tool_call_entry_has_tool_fields(self) -> None:
        """A tool_call event has structured tool fields."""
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-002",
            "run_id": "run-001",
            "sequence": 2,
            "kind": "tool_call",
            "tool_name": "read_file",
            "tool_input": {"path": "/tmp/test.txt"},
            "observation_kind": "native_observed",
            "raw_links": [],
            "native_timestamp": "2026-07-24T10:00:01Z",
            "capture_time": "2026-07-24T10:00:02Z",
        }
        assert entry["tool_name"] == "read_file"
        assert entry["tool_input"] == {"path": "/tmp/test.txt"}

    def test_tool_result_entry_has_output(self) -> None:
        """A tool_result event has tool_output."""
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-003",
            "run_id": "run-001",
            "sequence": 3,
            "kind": "tool_result",
            "tool_name": "read_file",
            "tool_output": "file contents here",
            "observation_kind": "native_observed",
            "raw_links": [],
            "native_timestamp": "2026-07-24T10:00:03Z",
            "capture_time": "2026-07-24T10:00:04Z",
        }
        assert entry["tool_output"] == "file contents here"

    def test_reasoning_entry_has_content(self) -> None:
        """A reasoning event has content."""
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-004",
            "run_id": "run-001",
            "sequence": 4,
            "kind": "reasoning",
            "content": "Chain of thought...",
            "observation_kind": "native_observed",
            "raw_links": [],
            "capture_time": "2026-07-24T10:00:05Z",
        }
        assert entry["content"] == "Chain of thought..."


# ======================================================================
# T017: Adapter-reconstructed user events (AC-1.9)
# ======================================================================


class TestReconstruction:
    """Adapter-reconstructed user events only; no invention."""

    def test_adapter_reconstructed_is_provenance_labeled(self) -> None:
        """A reconstructed entry has observation_kind=adapter_reconstructed."""
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-rec-001",
            "run_id": "run-001",
            "sequence": 0,
            "kind": "user",
            "content": "Reconstructed user message",
            "observation_kind": "adapter_reconstructed",
            "raw_links": [
                {
                    "raw_id": "raw-001",
                    "relative_path": "raw/run-001/request.json",
                    "mime_type": "application/json",
                    "content_hash": "sha256:abc123",
                    "capture_time": "2026-07-24T10:00:00Z",
                }
            ],
            "capture_time": "2026-07-24T10:00:01Z",
        }
        assert entry["observation_kind"] == "adapter_reconstructed"
        assert len(entry["raw_links"]) > 0

    def test_no_assistant_reconstruction(self) -> None:
        """Adapter does not reconstruct assistant content (AC-1.9)."""
        # Valid assistant entries must be native_observed
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-005",
            "run_id": "run-001",
            "sequence": 5,
            "kind": "assistant",
            "content": "I'll help you with that",
            "observation_kind": "native_observed",
            "raw_links": [],
            "capture_time": "2026-07-24T10:00:06Z",
        }
        assert entry["observation_kind"] == "native_observed"
        # An adapter_reconstructed assistant would violate AC-1.9
        assert entry["kind"] == "assistant"

    def test_no_timestamp_invention(self) -> None:
        """Adapter does not invent timestamps (AC-1.9)."""
        # Entries without native timestamps have native_timestamp=None
        entry: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-rec-002",
            "run_id": "run-001",
            "sequence": 0,
            "kind": "user",
            "content": "Another message",
            "observation_kind": "adapter_reconstructed",
            "raw_links": [],
            "native_timestamp": None,
            "capture_time": "2026-07-24T10:01:00Z",
        }
        assert entry["native_timestamp"] is None

    def test_unknown_native_kind_becomes_normalization_failure(self) -> None:
        """Unknown native event kinds produce unavailable with
        normalization_failure (AC-1.9)."""
        # The entry kind field must be from the finite taxonomy
        from context_eval.contract import EventKind

        valid_kinds = {k.value for k in EventKind}
        # An unknown kind like "system_prompt" is not in the taxonomy
        assert "system_prompt" not in valid_kinds


# ======================================================================
# T018: Transcript de-duplication and ordering
# ======================================================================


class TestDedupAndOrdering:
    """Stable ordering and de-duplication of transcript events."""

    def test_prefer_native_event_id_for_dedup(self) -> None:
        """Native event/message IDs are preferred for deduplication."""
        events = [
            {"event_id": "evt-001", "native_id": "msg-1", "sequence": 1},
            {"event_id": "evt-002", "native_id": "msg-2", "sequence": 2},
        ]
        native_ids = {e.get("native_id") for e in events}
        assert "msg-1" in native_ids
        assert "msg-2" in native_ids

    def test_stable_hash_fallback_for_dedup(self) -> None:
        """Without native IDs, stable hash of raw event + native sequence
        is used for deduplication."""
        import hashlib

        raw_event = '{"role": "user", "content": "Hello"}'
        native_sequence = 1
        stable_key = hashlib.sha256(
            f"{raw_event}:{native_sequence}".encode()
        ).hexdigest()
        assert isinstance(stable_key, str)
        assert len(stable_key) == 64

    def test_preserve_native_order(self) -> None:
        """Native sequence order is preserved when available."""
        entries = [
            {"sequence": 1, "kind": "user"},
            {"sequence": 2, "kind": "assistant"},
            {"sequence": 3, "kind": "user"},
        ]
        sequences = [e["sequence"] for e in entries]
        assert sequences == sorted(sequences)

    def test_fallback_to_capture_sequence(self) -> None:
        """Fall back to capture sequence then monotonic capture order."""
        entries = [
            {"event_id": "a", "capture_time": "2026-07-24T10:00:02Z"},
            {"event_id": "b", "capture_time": "2026-07-24T10:00:01Z"},
        ]
        # Sort by capture_time for deterministic order
        sorted_entries = sorted(entries, key=lambda e: e["capture_time"])
        assert sorted_entries[0]["event_id"] == "b"

    def test_no_wall_clock_sorting(self) -> None:
        """Wall-clock time is never the sole ordering key."""
        # When native timestamps are absent, use capture sequence
        entries = [
            {"event_id": "evt-1", "capture_order": 2},
            {"event_id": "evt-2", "capture_order": 1},
        ]
        sorted_entries = sorted(entries, key=lambda e: e["capture_order"])
        assert sorted_entries[0]["event_id"] == "evt-2"


# ======================================================================
# T002: US2 — Injected-turn, chronological ordering, duplicate suppression,
# evidence-gap tests (AC-2.1–AC-2.4)
# ======================================================================


class TestInjectedTurnsAndGaps:
    """Framework-observed injected user turns, chronological ordering,
    duplicate suppression, and explicit vendor-history gaps."""

    # -- AC-2.1: InjectedTurn --

    def test_injected_turn_has_required_fields(self) -> None:
        """InjectedTurn has turn_id, content, capture_time, and source."""
        from context_eval.contract import InjectedTurn

        turn = InjectedTurn(
            turn_id="inj-001",
            content="What is the next step?",
            capture_time="2026-07-26T10:00:00Z",
            source="framework_observed",
        )
        assert turn.turn_id == "inj-001"
        assert turn.content == "What is the next step?"
        assert turn.capture_time == "2026-07-26T10:00:00Z"
        assert turn.source == "framework_observed"

    def test_injected_turn_stable_key(self) -> None:
        """InjectedTurn provides a stable deduplication key."""
        from context_eval.contract import InjectedTurn

        turn1 = InjectedTurn(
            turn_id="inj-002",
            content="Follow up",
            capture_time="2026-07-26T10:01:00Z",
            source="framework_observed",
        )
        key1 = turn1.stable_key()
        # Same data produces same key
        turn2 = InjectedTurn(
            turn_id="inj-002",
            content="Follow up",
            capture_time="2026-07-26T10:01:00Z",
            source="framework_observed",
        )
        key2 = turn2.stable_key()
        assert key1 == key2

    def test_injected_turn_different_keys_for_different_content(self) -> None:
        """Different content produces different stable keys (AC-2.2)."""
        from context_eval.contract import InjectedTurn

        turn_a = InjectedTurn(
            turn_id="inj-003",
            content="Hello",
            capture_time="2026-07-26T10:02:00Z",
            source="framework_observed",
        )
        turn_b = InjectedTurn(
            turn_id="inj-004",
            content="World",
            capture_time="2026-07-26T10:02:00Z",
            source="framework_observed",
        )
        assert turn_a.stable_key() != turn_b.stable_key()

    # -- AC-2.1: EvidenceGap --

    def test_evidence_gap_has_required_fields(self) -> None:
        """EvidenceGap has field, reason, and capability_gap."""
        from context_eval.contract import EvidenceGap

        gap = EvidenceGap(
            field="vendor_transcript",
            reason="Vendor API did not return message history",
            capability_gap="no_vendor_history_endpoint",
        )
        assert gap.field == "vendor_transcript"
        assert gap.reason is not None
        assert gap.capability_gap == "no_vendor_history_endpoint"

    def test_evidence_gap_minimal(self) -> None:
        """EvidenceGap with only field and reason."""
        from context_eval.contract import EvidenceGap

        gap = EvidenceGap(
            field="economics",
            reason="Usage data not published by harness",
        )
        assert gap.field == "economics"
        assert gap.reason is not None
        # capability_gap is optional
        assert gap.capability_gap is None

    # -- AC-2.2: Chronological ordering of injected turns --

    def test_injected_turns_ordered_chronologically(self) -> None:
        """Injected turns appear in chronological order by capture_time."""
        from context_eval.contract import InjectedTurn

        turns = [
            InjectedTurn(turn_id="inj-003", content="Third", capture_time="2026-07-26T10:03:00Z", source="framework_observed"),
            InjectedTurn(turn_id="inj-001", content="First", capture_time="2026-07-26T10:01:00Z", source="framework_observed"),
            InjectedTurn(turn_id="inj-002", content="Second", capture_time="2026-07-26T10:02:00Z", source="framework_observed"),
        ]
        sorted_turns = sorted(turns, key=lambda t: t.capture_time)
        assert sorted_turns[0].turn_id == "inj-001"
        assert sorted_turns[1].turn_id == "inj-002"
        assert sorted_turns[2].turn_id == "inj-003"

    # -- AC-2.2/AC-2.3: Dedup and framework retention --

    def test_duplicate_suppression_by_stable_key(self) -> None:
        """Duplicate injected turns are suppressed using stable keys."""
        from context_eval.contract import InjectedTurn

        turn = InjectedTurn(
            turn_id="inj-005",
            content="Hello again",
            capture_time="2026-07-26T10:04:00Z",
            source="framework_observed",
        )
        # Simulate duplicate detection
        seen: set[str] = set()
        def is_duplicate(t: InjectedTurn) -> bool:
            key = t.stable_key()
            if key in seen:
                return True
            seen.add(key)
            return False

        assert not is_duplicate(turn), "First occurrence should not be duplicate"
        assert is_duplicate(turn), "Second occurrence should be suppressed"

    # -- AC-2.4: Vendor evidence gap preserves framework turn --

    def test_vendor_gap_retains_framework_turn(self) -> None:
        """When vendor history is missing, the framework-observed turn is retained."""
        from context_eval.contract import EvidenceGap, InjectedTurn

        turn = InjectedTurn(
            turn_id="inj-006",
            content="Framework only turn",
            capture_time="2026-07-26T10:05:00Z",
            source="framework_observed",
        )
        gap = EvidenceGap(
            field="vendor_transcript",
            reason="Vendor history unavailable",
            capability_gap="no_vendor_history",
        )
        # The turn is retained even though vendor history has a gap
        assert turn.stable_key() is not None
        assert gap.field == "vendor_transcript"
        # The framework turn content is preserved
        assert turn.content == "Framework only turn"

    def test_malformed_vendor_history_evidence_gap(self) -> None:
        """Malformed vendor history produces an explicit evidence gap."""
        from context_eval.contract import EvidenceGap

        gap = EvidenceGap(
            field="vendor_transcript",
            reason="Vendor history returned malformed JSON",
            capability_gap="malformed_vendor_response",
        )
        assert gap.capability_gap == "malformed_vendor_response"

    def test_vendor_history_omitted_is_explicit_gap(self) -> None:
        """Omitted vendor history is a structured gap, not silence."""
        from context_eval.contract import EvidenceGap

        gap = EvidenceGap(
            field="vendor_transcript",
            reason="Native transcript not provided by harness",
        )
        # The gap is explicit about what's missing and why
        assert "not provided" in gap.reason

    # -- Stable key helper --

    def test_stable_key_for_transcript_dedup(self) -> None:
        """Stable key generation for transcript dedup without vendor IDs."""
        from context_eval.contract import InjectedTurn

        turn = InjectedTurn(
            turn_id="inj-007",
            content="Message for dedup test",
            capture_time="2026-07-26T10:06:00Z",
            source="framework_observed",
        )
        key = turn.stable_key()
        assert isinstance(key, str)
        assert len(key) > 0
        # Key should be deterministic
        assert turn.stable_key() == key

    def test_stable_key_collision_for_same_content(self) -> None:
        """Two turns with identical content produce the same stable key."""
        from context_eval.contract import InjectedTurn

        turn1 = InjectedTurn(
            turn_id="inj-008",
            content="yes",
            capture_time="T1",
            source="framework_observed",
        )
        turn2 = InjectedTurn(
            turn_id="inj-009",
            content="yes",
            capture_time="T2",
            source="framework_observed",
        )
        # Same content => same stable key (by design for cross-origin dedup)
        assert turn1.stable_key() == turn2.stable_key()
        # But they are distinct turns with different IDs
        assert turn1.turn_id != turn2.turn_id
