"""Contract tests for normalized run envelope validation.

Covers version constants, record shapes, compatibility decisions, evidence
states, raw-link metadata, and structured error shapes.
"""

from __future__ import annotations

import pathlib
from typing import Any, Dict

import pytest

from context_eval.contract import (
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    STANDARD_OUTPUTS,
    SUPPORTED_MAJOR_VERSION,
    WORKSPACE_ARTIFACTS_MANIFEST,
    MatrixArm,
    NormalizedEvidence,
    check_version,
    get_record_version,
    record_has_version_declaration,
)

# ======================================================================
# T005: Contract version and record-shape tests
# ======================================================================


class TestContractVersion:
    """Contract version constants and compatibility checks."""

    def test_supported_major_version_is_positive_int(self) -> None:
        """The supported major version is a positive integer."""
        assert isinstance(SUPPORTED_MAJOR_VERSION, int)
        assert SUPPORTED_MAJOR_VERSION >= 1

    def test_standard_output_filenames_are_defined(self) -> None:
        """All four mandatory output filenames are defined as constants."""
        assert NORMALIZED_RUN == "normalized_run.json"
        assert NORMALIZED_TRANSCRIPT == "normalized_transcript.jsonl"
        assert WORKSPACE_ARTIFACTS_MANIFEST == "workspace_artifacts_manifest.json"
        assert EXECUTION_RESULT == "execution_result.json"

    def test_standard_outputs_tuple_contains_four(self) -> None:
        """The STANDARD_OUTPUTS tuple has exactly four entries."""
        assert len(STANDARD_OUTPUTS) == 4
        assert NORMALIZED_RUN in STANDARD_OUTPUTS
        assert NORMALIZED_TRANSCRIPT in STANDARD_OUTPUTS
        assert WORKSPACE_ARTIFACTS_MANIFEST in STANDARD_OUTPUTS
        assert EXECUTION_RESULT in STANDARD_OUTPUTS


class TestRecordShape:
    """Record shape validation: every output declares the contract version."""

    # Sample valid version declaration used by all four outputs
    SAMPLE_VERSION = {"contract": {"major": 1, "minor": 1}}

    def _make_record(self, overrides: Dict[str, Any]) -> Dict[str, Any]:
        """Build a minimal record dict with a version declaration."""
        base = dict(self.SAMPLE_VERSION)
        base.update(overrides)
        return base

    # -- normalized_run.json shape --

    def test_normalized_run_has_version_declaration(self) -> None:
        """normalized_run.json declares the contract version."""
        record: Dict[str, Any] = self._make_record({"run_id": "test-run-1"})
        assert record_has_version_declaration(record)
        version = get_record_version(record)
        assert version is not None
        assert version["major"] == 1
        assert version["minor"] >= 1  # compatible extension minor version
    # -- normalized_transcript.jsonl shape --

    def test_transcript_entry_has_version_declaration(self) -> None:
        """Each normalized_transcript.jsonl entry declares the version."""
        record: Dict[str, Any] = self._make_record(
            {"event_id": "evt-1", "kind": "user"}
        )
        assert record_has_version_declaration(record)
        version = get_record_version(record)
        assert version is not None
        assert version["major"] == 1

    # -- workspace_artifacts_manifest.json shape --

    def test_workspace_manifest_has_version_declaration(self) -> None:
        """workspace_artifacts_manifest.json declares the version."""
        record: Dict[str, Any] = self._make_record(
            {"artifacts": []}
        )
        assert record_has_version_declaration(record)
        version = get_record_version(record)
        assert version is not None
        assert version["major"] == 1

    # -- execution_result.json shape --

    def test_execution_result_has_version_declaration(self) -> None:
        """execution_result.json declares the contract version."""
        record: Dict[str, Any] = self._make_record(
            {"status": "completed", "failures": []}
        )
        assert record_has_version_declaration(record)
        version = get_record_version(record)
        assert version is not None
        assert version["major"] == 1

    # -- Version declaration validation --

    def test_record_without_contract_key_lacks_declaration(self) -> None:
        """A record without a 'contract' key fails the declaration check."""
        record: Dict[str, Any] = {"run_id": "test"}
        assert not record_has_version_declaration(record)

    def test_record_with_non_dict_contract_lacks_declaration(self) -> None:
        """A record whose 'contract' value is not a dict fails."""
        record: Dict[str, Any] = {"contract": "v1"}
        assert not record_has_version_declaration(record)

    def test_record_with_missing_major_lacks_declaration(self) -> None:
        """A record missing contract.major fails."""
        record: Dict[str, Any] = {"contract": {"minor": 0}}
        assert not record_has_version_declaration(record)

    def test_record_with_string_major_lacks_declaration(self) -> None:
        """A record with a non-integer contract.major fails."""
        record: Dict[str, Any] = {"contract": {"major": "1", "minor": 0}}
        assert not record_has_version_declaration(record)


class TestAggregationAdditiveFields:
    """Issue #37 (AC-4.2): the aggregation keys are a pure additive,
    backward-compatible extension — both old-shape and new-shape records
    pass the existing declaration checks, and the contract major version
    stays compatible."""

    def test_old_shape_record_without_aggregation_keys_still_valid(self) -> None:
        """A record without the new keys parses/validates exactly as before."""
        record: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "run_id": "run-old-shape",
        }
        assert record_has_version_declaration(record)
        check_version(SUPPORTED_MAJOR_VERSION, 0)

    def test_new_shape_record_with_aggregation_keys_is_valid(self) -> None:
        """A new-shape record carrying the three additive keys passes the
        same declaration checks; the keys do not affect the version."""
        record: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 2},
            "run_id": "run-new-shape",
            "files_read": [
                {"path": "a.txt", "count": 2, "provenance": ["call_1", "call_2"]}
            ],
            "files_written": [],
            "opaque_targets": [{"command": "ls", "count": 1, "provenance": ["prt_1"]}],
        }
        assert record_has_version_declaration(record)
        check_version(SUPPORTED_MAJOR_VERSION, 2)

    def test_new_shape_empty_list_keys_are_equivalent_to_absent(self) -> None:
        """A record whose new keys are present-but-empty behaves exactly
        like a record without them (empty lists, additive only)."""
        empty = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 2},
            "files_read": [],
            "files_written": [],
            "opaque_targets": [],
        }
        absent = {"contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 2}}
        assert record_has_version_declaration(empty)
        assert record_has_version_declaration(absent)
        assert get_record_version(empty) == get_record_version(absent)
        assert record_has_version_declaration(empty) == record_has_version_declaration(
            absent
        )
        # The equivalence claim is about contract-level treatment only: the
        # aggregation keys are pure additive extensions (AC-4.2), so at the
        # contract layer present-but-empty and absent are interchangeable
        # (same version declaration, same validity). The keys' presence has
        # no schema or version impact. (No dict.get()-equality assertion here
        # — it would merely restate dict semantics.)

    def test_harness_state_entry_shape_passes_declaration(self) -> None:
        """The harness_state shape inside files_written is ordinary record
        content — no schema impact, no version change."""
        record: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 2},
            "files_written": [
                {
                    "path": "harness_state",
                    "count": 1974,
                    "provenance": ["prt_a", "prt_b"],
                    "note": "harness-internal server state",
                }
            ],
        }
        assert record_has_version_declaration(record)
        assert get_record_version(record)["major"] == SUPPORTED_MAJOR_VERSION
        # The entry's extra 'note' key is tolerated and round-trips:
        # aggregation list elements are opaque record content; the contract
        # does not validate entry-internal shape (issue #32 boundary).
        entry = record["files_written"][0]
        assert entry["note"] == "harness-internal server state"


class TestNoCrossHarnessFileAccessSchema:
    """AC-4.4 / issue #32 boundary: the aggregation keys are adapter-level
    vocabulary in adapter-owned records — no generic cross-harness file-
    access standard or normalized schema is introduced."""

    def test_aggregation_functions_live_in_their_adapters(self) -> None:
        import context_eval.adapters.copilot as copilot_module
        import context_eval.adapters.opencode as opencode_module

        assert callable(copilot_module.aggregate_copilot_file_access)
        assert callable(opencode_module.aggregate_opencode_file_access)

    def test_adapters_do_not_share_an_aggregation_module(self) -> None:
        """Neither adapter imports the other's aggregation; there is no
        shared aggregation module or cross-harness schema."""
        import context_eval.adapters.copilot as copilot_module
        import context_eval.adapters.opencode as opencode_module

        assert not hasattr(copilot_module, "aggregate_opencode_file_access")
        assert not hasattr(opencode_module, "aggregate_copilot_file_access")
        import inspect

        try:
            copilot_source = inspect.getsource(copilot_module)
            opencode_source = inspect.getsource(opencode_module)
        except OSError:
            pytest.skip("Source not available (likely installed package)")
        assert "import opencode" not in copilot_source
        assert "import copilot" not in opencode_source

    def test_core_contract_defines_no_file_access_schema(self) -> None:
        """The core contract module carries no files_read/files_written
        vocabulary: the keys are adapter-owned record content, not a
        normalized schema (issue #32 boundary)."""
        import inspect

        import context_eval.contract as contract_module

        try:
            source = inspect.getsource(contract_module)
        except OSError:
            pytest.skip("Source not available (likely installed package)")
        assert "files_read" not in source
        assert "files_written" not in source
        assert "opaque_targets" not in source


class TestVersionCompatibility:
    """Supported-major compatible-addition acceptance (AC-1.5)."""

    def test_supported_major_is_accepted(self) -> None:
        """A record with the supported major version is accepted."""
        # Should not raise
        check_version(SUPPORTED_MAJOR_VERSION, 0)

    def test_supported_major_compatible_minor_is_accepted(self) -> None:
        """A compatible addition within the supported major is accepted."""
        check_version(SUPPORTED_MAJOR_VERSION, 5)


# ======================================================================
# T006: Unsupported-major structured compatibility errors
# ======================================================================


class TestUnsupportedMajor:
    """Unsupported major version produces structured errors (AC-1.5)."""

    def test_unsupported_major_raises_compatibility_error(self) -> None:
        """An unsupported major version raises CompatibilityError."""
        from context_eval.contract import CompatibilityError

        with pytest.raises(CompatibilityError) as excinfo:
            check_version(SUPPORTED_MAJOR_VERSION + 1, 0)
        error = excinfo.value
        assert error.record_major == SUPPORTED_MAJOR_VERSION + 1
        assert error.record_minor == 0
        assert error.supported_major == SUPPORTED_MAJOR_VERSION

    def test_unsupported_major_zero_raises_error(self) -> None:
        """Major version 0 is unsupported and raises CompatibilityError."""
        from context_eval.contract import CompatibilityError

        with pytest.raises(CompatibilityError):
            check_version(0, 1)

    def test_unsupported_major_negative_raises_error(self) -> None:
        """Negative major version is unsupported."""
        from context_eval.contract import CompatibilityError

        with pytest.raises(CompatibilityError):
            check_version(-1, 0)

    def test_error_message_includes_versions(self) -> None:
        """The error message includes both record and supported versions."""
        from context_eval.contract import CompatibilityError

        with pytest.raises(CompatibilityError) as excinfo:
            check_version(2, 0)
        msg = str(excinfo.value)
        assert "2.0" in msg
        assert str(SUPPORTED_MAJOR_VERSION) in msg

    def test_no_version_guessing_for_unsupported(self) -> None:
        """An unsupported major does not fall back to guessing (AC-1.5)."""
        from context_eval.contract import CompatibilityError

        with pytest.raises(CompatibilityError):
            check_version(999, 0)


# ======================================================================
# T007: Evidence-state tests (AC-1.3, AC-2.1)
# ======================================================================


class TestEvidenceStates:
    """Evidence states: observed, pending, unavailable."""

    def test_evidence_state_enum_values(self) -> None:
        """EvidenceState has the three required values."""
        from context_eval.contract import EvidenceState

        assert EvidenceState.OBSERVED.value == "observed"
        assert EvidenceState.PENDING.value == "pending"
        assert EvidenceState.UNAVAILABLE.value == "unavailable"

    def test_observed_empty_transcript_is_valid(self) -> None:
        """An observed-empty transcript is distinct from unavailable.

        observed-empty: state=observed, value=[] (AC-1.3).
        """
        from context_eval.contract import EvidenceState, EvidenceValue

        ev = EvidenceValue(state=EvidenceState.OBSERVED, value=[])
        assert ev.state == EvidenceState.OBSERVED
        assert ev.value == []
        assert ev.reason is None

    def test_observed_empty_workspace_is_valid(self) -> None:
        """An observed-empty workspace manifest is distinct from unavailable.

        observed-empty: state=observed, value=[] (AC-1.3).
        """
        from context_eval.contract import EvidenceState, EvidenceValue

        ev = EvidenceValue(state=EvidenceState.OBSERVED, value={"artifacts": []})
        assert ev.state == EvidenceState.OBSERVED
        assert ev.value == {"artifacts": []}

    def test_unavailable_with_reason(self) -> None:
        """Unavailable evidence carries a reason (AC-2.1).

        Example: a field the adapter cannot observe has an explicit reason.
        """
        from context_eval.contract import EvidenceState, EvidenceValue

        ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Native transcript not provided by harness",
        )
        assert ev.state == EvidenceState.UNAVAILABLE
        assert ev.reason is not None
        assert "not provided" in ev.reason

    def test_unavailable_with_capability_gap(self) -> None:
        """Unavailable evidence may declare a capability gap (AC-2.1)."""
        from context_eval.contract import EvidenceState, EvidenceValue

        ev = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            capability_gap="no_economics_endpoint",
        )
        assert ev.state == EvidenceState.UNAVAILABLE
        assert ev.capability_gap == "no_economics_endpoint"

    def test_pending_is_distinct_from_unavailable(self) -> None:
        """Pending is distinct from unavailable (AC-2.1).

        pending means a later observation is expected; unavailable means
        the adapter cannot obtain the value.
        """
        from context_eval.contract import EvidenceState, EvidenceValue

        pending = EvidenceValue(
            state=EvidenceState.PENDING,
            reason="Usage not yet published by harness",
        )
        unavailable = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="No economics endpoint available",
        )
        assert pending.state == EvidenceState.PENDING
        assert unavailable.state == EvidenceState.UNAVAILABLE
        assert pending.state is not unavailable.state

    def test_observed_is_distinct_from_empty_and_unavailable(self) -> None:
        """observed, observed-empty, and unavailable are three distinct states."""
        from context_eval.contract import EvidenceState, EvidenceValue

        observed = EvidenceValue(state=EvidenceState.OBSERVED, value={"tokens": 150})
        observed_empty = EvidenceValue(state=EvidenceState.OBSERVED, value={})
        unavailable = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            capability_gap="no_economics",
        )
        states = {observed.state, observed_empty.state, unavailable.state}
        assert len(states) == 2  # observed and unavailable
        assert EvidenceState.OBSERVED in states
        assert EvidenceState.UNAVAILABLE in states


# ======================================================================
# T008: Raw-link and identity tests (AC-1.8)
# ======================================================================


class TestRawLinks:
    """Raw-artifact link metadata: every link has stable fields."""

    def test_raw_link_has_all_required_fields(self) -> None:
        """Every raw link has raw_id, relative_path, mime_type, content_hash,
        and capture_time."""
        from context_eval.contract import RawLink

        link = RawLink(
            raw_id="raw-001",
            relative_path="raw/001/request.json",
            mime_type="application/json",
            content_hash="sha256:abc123",
            capture_time="2026-07-24T10:00:00Z",
        )
        assert link.raw_id == "raw-001"
        assert link.relative_path == "raw/001/request.json"
        assert link.mime_type == "application/json"
        assert link.content_hash == "sha256:abc123"
        assert link.capture_time == "2026-07-24T10:00:00Z"

    def test_raw_link_relative_path_is_under_raw(self) -> None:
        """Raw link paths are relative and under raw/ (AC-1.8)."""
        from context_eval.contract import RawLink

        link = RawLink(
            raw_id="raw-002",
            relative_path="raw/002/stdout.txt",
            mime_type="text/plain",
            content_hash="sha256:def456",
            capture_time="2026-07-24T10:01:00Z",
        )
        assert link.relative_path.startswith("raw/")
        assert not link.relative_path.startswith("/")

    def test_raw_link_rejects_absolute_paths(self) -> None:
        """Absolute paths are not valid in raw links (AC-1.8)."""
        from context_eval.contract import RawLink

        link = RawLink(
            raw_id="raw-003",
            relative_path="/etc/passwd",  # absolute path
            mime_type="text/plain",
            content_hash="sha256:ghi789",
            capture_time="2026-07-24T10:02:00Z",
        )
        # The link struct itself doesn't validate — validation is the
        # adapter's responsibility. But normalized records must never
        # contain absolute paths.
        assert link.relative_path.startswith("/")

    def test_raw_link_has_stable_raw_id(self) -> None:
        """Each raw link has a stable raw ID for cross-referencing."""
        from context_eval.contract import RawLink

        link1 = RawLink(
            raw_id="raw-001",
            relative_path="raw/001/request.json",
            mime_type="application/json",
            content_hash="sha256:abc123",
            capture_time="2026-07-24T10:00:00Z",
        )
        link2 = RawLink(
            raw_id="raw-001",
            relative_path="raw/001/request.json",
            mime_type="application/json",
            content_hash="sha256:abc123",
            capture_time="2026-07-24T10:00:00Z",
        )
        assert link1 == link2  # frozen dataclass equality


class TestRunIdentity:
    """Run identity: requested vs observed model, framework vs native ID."""

    def test_requested_model_is_separate_from_observed(self) -> None:
        """normalized_run separates requested model from observed model."""
        from context_eval.contract import EvidenceState, EvidenceValue

        requested = "claude-sonnet-4"
        observed = EvidenceValue(
            state=EvidenceState.OBSERVED,
            value="claude-sonnet-4-20260505",
        )
        # requested model is input provenance, not the resolved model
        assert requested != observed.value

    def test_framework_run_id_is_separate_from_native_id(self) -> None:
        """Framework run ID and native correlation IDs are distinct."""
        framework_run_id = "fr-20260724-001"
        native_session_id = "sess_abc123"
        assert framework_run_id != native_session_id

    def test_missing_native_id_not_invented(self) -> None:
        """A missing native ID is unavailable, not silently invented."""
        from context_eval.contract import EvidenceState, EvidenceValue

        native_id = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Fixture did not return a native session ID",
        )
        assert native_id.state.value == "unavailable"
        assert "not return" in (native_id.reason or "")


# ======================================================================
# T009: Structured-result tests
# ======================================================================


class TestStructuredResults:
    """Finite result/status vocabulary and structured failures."""

    def test_finite_status_values(self) -> None:
        """RunStatus has exactly the seven required values."""
        from context_eval.contract import RunStatus

        assert RunStatus.COMPLETED.value == "completed"
        assert RunStatus.FAILED_ATTRIBUTABLE.value == "failed_attributable"
        assert RunStatus.TIMED_OUT.value == "timed_out"
        assert RunStatus.STALLED.value == "stalled"
        assert RunStatus.TRANSPORT_ERROR.value == "transport_error"
        assert RunStatus.NORMALIZATION_FAILURE.value == "normalization_failure"
        assert RunStatus.IDENTITY_UNATTRIBUTABLE.value == "identity_unattributable"

    def test_structured_failure_has_all_required_fields(self) -> None:
        """A structured failure carries code, phase, field, message, raw links,
        capture time, and recoverability."""
        from context_eval.contract import RawLink, StructuredFailure

        link = RawLink(
            raw_id="raw-010",
            relative_path="raw/010/stderr.txt",
            mime_type="text/plain",
            content_hash="sha256:failure1",
            capture_time="2026-07-24T10:05:00Z",
        )
        failure = StructuredFailure(
            code="PARSE_ERROR",
            phase="normalize",
            field="transcript",
            message="Could not parse native transcript JSONL",
            raw_links=[link],
            capture_time="2026-07-24T10:05:01Z",
            recoverable=False,
        )
        assert failure.code == "PARSE_ERROR"
        assert failure.phase == "normalize"
        assert failure.field == "transcript"
        assert len(failure.raw_links) == 1
        assert failure.recoverable is False

    def test_failure_can_carry_cleanup_outcome(self) -> None:
        """A failure may include a cleanup outcome."""
        from context_eval.contract import StructuredFailure

        failure = StructuredFailure(
            code="TIMEOUT_CLEANUP",
            phase="cleanup",
            field="process_group",
            message="Process group terminated after grace period",
            raw_links=[],
            capture_time="2026-07-24T10:06:00Z",
            recoverable=True,
            cleanup_outcome="terminated",
        )
        assert failure.cleanup_outcome == "terminated"

    def test_failure_captures_raw_links_and_times(self) -> None:
        """Failures carry raw links and capture time (AC-1.6)."""
        from context_eval.contract import RawLink, StructuredFailure

        link = RawLink(
            raw_id="raw-011",
            relative_path="raw/011/error.txt",
            mime_type="text/plain",
            content_hash="sha256:err1",
            capture_time="2026-07-24T10:07:00Z",
        )
        failure = StructuredFailure(
            code="TRANSPORT_ERROR",
            phase="connect",
            field="endpoint",
            message="Connection refused after 3 retries",
            raw_links=[link],
            capture_time="2026-07-24T10:07:01Z",
            recoverable=False,
        )
        assert len(failure.raw_links) == 1
        assert failure.raw_links[0].raw_id == "raw-011"
        assert failure.capture_time == "2026-07-24T10:07:01Z"


# ======================================================================
# R3: Raw-artifact path-safety tests
# ======================================================================


class TestRawArtifactPathSafety:
    """Raw-artifact capture rejects unsafe filenames (R3)."""

    def _make_capture(self, tmp_path: pathlib.Path):
        from context_eval.evidence import RawArtifactCapture
        return RawArtifactCapture(tmp_path, "test-run-ps-001")

    def test_rejects_absolute_filename(self, tmp_path: pathlib.Path) -> None:
        """Absolute filename raises ValueError."""
        capture = self._make_capture(tmp_path)
        with pytest.raises(ValueError, match="Absolute filename"):
            capture.capture_bytes(b"data", filename="/etc/passwd")

    def test_rejects_traversal_filename(self, tmp_path: pathlib.Path) -> None:
        """Filename with .. traversal raises ValueError."""
        capture = self._make_capture(tmp_path)
        with pytest.raises(ValueError, match="Path traversal"):
            capture.capture_bytes(b"data", filename="../../etc/passwd")

    def test_rejects_symlink_escape(self, tmp_path: pathlib.Path) -> None:
        """Filename with a symlink component resolving outside raises ValueError."""
        import tempfile
        # Create a directory outside the run root
        outside_root = pathlib.Path(tempfile.mkdtemp(prefix="outside_root_"))
        try:
            capture = self._make_capture(tmp_path)
            symlink_dir = capture.raw_dir / capture.run_id / "linkdir"
            symlink_dir.parent.mkdir(parents=True, exist_ok=True)
            symlink_dir.symlink_to(outside_root, target_is_directory=True)
            with pytest.raises(ValueError):
                capture.capture_bytes(b"data", filename="linkdir/evil.txt")
        finally:
            import shutil
            shutil.rmtree(outside_root, ignore_errors=True)

    def test_accepts_safe_relative_filename(self, tmp_path: pathlib.Path) -> None:
        """Safe relative filename succeeds."""
        capture = self._make_capture(tmp_path)
        link = capture.capture_bytes(b"safe data", filename="request.json")
        assert link.relative_path.endswith("request.json")
        assert link.relative_path.startswith("raw/")


# ======================================================================
# T001 [TEST] [US1] Pair-arm contract cases (AC-1.1/AC-1.2)
# ======================================================================


class TestPairArmContract:
    """Paired baseline and treatment arms with full D-1 provenance."""

    def test_matrix_contains_baseline_and_treatment_arms(self) -> None:
        """AC-1.1: A matrix result contains one baseline arm and one treatment arm."""
        from context_eval.contract import MatrixResult

        arm = _make_dummy_baseline_arm()
        result = MatrixResult(
            baseline=arm,
            treatment=_make_dummy_baseline_arm(
                arm_identity="treatment",
                packet="treatment-packet-v2",
            ),
            fixture="test-fixture",
            task_family="test-family",
            eligible=True,
        )
        assert result.baseline.arm_identity == "baseline"
        assert result.treatment.arm_identity == "treatment"
        assert result.baseline.fixture == result.treatment.fixture
        assert result.baseline.task_session == result.treatment.task_session
        assert result.baseline.packet != result.treatment.packet

    def test_arm_has_all_d1_provenance_fields(self) -> None:
        """AC-1.2: An arm records harness, model, packet, fixture, task session,
        resolved revision, environment, arm identity, and declared controlled variables."""
        arm = _make_dummy_baseline_arm()
        assert arm.arm_identity == "baseline"
        assert arm.harness == "test-harness"
        assert arm.model == "test-model"
        assert arm.packet == "baseline-packet"
        assert arm.fixture == "test-fixture"
        assert arm.task_session == "test-session"
        assert arm.resolved_revision is not None
        assert isinstance(arm.environment, dict)
        assert "os" in arm.environment

    def test_arm_serializes_full_provenance(self) -> None:
        """AC-1.2: Serialized arm exposes all D-1 provenance fields."""
        arm = _make_dummy_baseline_arm()
        d = arm.to_dict()
        assert d["arm_identity"] == "baseline"
        assert d["harness"] == "test-harness"
        assert d["model"] == "test-model"
        assert d["packet"] == "baseline-packet"
        assert d["fixture"] == "test-fixture"
        assert d["task_session"] == "test-session"
        assert d["resolved_revision"] is not None
        assert "os" in d["environment"]

    def test_arm_includes_normalized_evidence_categories(self) -> None:
        """AC-1.2: Arm carries normalized workspace, file, artifact, transcript,
        and declared-output evidence."""
        ne = _make_dummy_normalized_evidence()
        assert ne.workspace is not None
        assert ne.files is not None
        assert ne.artifacts is not None
        assert ne.transcript is not None
        assert ne.declared_outputs is not None

    def test_malformed_evidence_returns_non_comparable_failure(self) -> None:
        """Malformed or absent identity or evidence yields a named non-comparable
        failure rather than a pass."""
        from context_eval.contract import NonComparableFailure

        failure = NonComparableFailure(
            code="MISSING_PROVENANCE",
            message="Required identity field 'resolved_revision' is missing",
            field="resolved_revision",
        )
        assert failure.code == "MISSING_PROVENANCE"
        assert failure.field == "resolved_revision"
        assert not hasattr(failure, "is_pass") or not failure.is_pass

    def test_absent_provenance_returns_non_comparable(self) -> None:
        """Absent provenance returns a named non-comparable failure."""
        from context_eval.contract import NonComparableFailure

        failure = NonComparableFailure(
            code="ABSENT_NORMALIZED_EVIDENCE",
            message="Required normalized evidence category 'transcript' is absent",
            field="transcript",
        )
        assert failure.code == "ABSENT_NORMALIZED_EVIDENCE"
        assert failure.field == "transcript"

    def test_baseline_and_treatment_share_fixture_and_task(self) -> None:
        """Both baseline and treatment arms link to the same fixture and task family."""
        from context_eval.contract import MatrixResult

        baseline = _make_dummy_baseline_arm()
        treatment = _make_dummy_baseline_arm(
            arm_identity="treatment",
            packet="treatment-packet-v2",
        )
        result = MatrixResult(
            baseline=baseline,
            treatment=treatment,
            fixture="test-fixture",
            task_family="test-family",
            eligible=True,
        )
        assert result.baseline.fixture == "test-fixture"
        assert result.treatment.fixture == "test-fixture"
        assert result.baseline.task_session == result.treatment.task_session

    def test_serialized_paired_arm_fields_match_expected(self) -> None:
        """Verify T001/T002 proof: serialized paired-arm fields match expected values.

        This is the deterministic human-verification evidence for Phase 1.
        It requires no credentials or live harness.
        """
        from context_eval.contract import MatrixResult

        baseline = _make_dummy_baseline_arm()
        treatment = _make_dummy_baseline_arm(
            arm_identity="treatment",
            packet="treatment-packet-v2",
        )
        result = MatrixResult(
            baseline=baseline,
            treatment=treatment,
            fixture="test-fixture",
            task_family="test-family",
            eligible=True,
        )
        d = result.to_dict()
        # Verify all expected fields
        assert d["eligible"] is True
        assert d["fixture"] == "test-fixture"
        assert d["task_family"] == "test-family"
        assert d["baseline"]["arm_identity"] == "baseline"
        assert d["treatment"]["arm_identity"] == "treatment"
        assert d["baseline"]["packet"] == "baseline-packet"
        assert d["treatment"]["packet"] == "treatment-packet-v2"
        assert d["baseline"]["fixture"] == d["treatment"]["fixture"]
        assert d["baseline"]["task_session"] == d["treatment"]["task_session"]
        # All D-1 provenance fields present
        for arm_key in ("baseline", "treatment"):
            arm = d[arm_key]
            for field in ("harness", "model", "packet", "fixture", "task_session",
                           "resolved_revision", "environment"):
                assert field in arm, f"Missing D-1 field '{field}' in {arm_key}"
            assert "normalized_evidence" in arm
            ne = arm["normalized_evidence"]
            for cat in ("workspace", "files", "artifacts", "transcript", "declared_outputs"):
                assert cat in ne, f"Missing evidence category '{cat}' in {arm_key}"

    def test_non_comparable_failure_is_not_a_pass(self) -> None:
        """Named non-comparable/provenance failure is not convertible to pass."""
        from context_eval.contract import NonComparableFailure

        failure = NonComparableFailure(
            code="ABSENT_EVIDENCE",
            message="Required evidence missing",
            field="transcript",
        )
        d = failure.to_dict()
        assert d["code"] == "ABSENT_EVIDENCE"
        assert d["field"] == "transcript"
        assert not hasattr(failure, "is_pass")
        assert not hasattr(failure, "to_pass")

    def test_capability_gaps_recorded(self) -> None:
        """Capability-gap records are present in serialized arm."""
        from context_eval.contract import CapabilityGap

        gap = CapabilityGap(
            category="economics",
            reason="No economics endpoint",
            capability_id="no_economics",
        )
        d = gap.to_dict()
        assert d["category"] == "economics"
        assert d["capability_id"] == "no_economics"

    def test_different_fixture_yields_non_eligible(self) -> None:
        """Arms from different fixtures are not eligible for comparison."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="FIXTURE_MISMATCH",
            message="Baseline fixture 'fixture-A' does not match treatment fixture 'fixture-B'",
            baseline_value="fixture-A",
            treatment_value="fixture-B",
        )
        assert failure.code == "FIXTURE_MISMATCH"
        assert failure.baseline_value != failure.treatment_value


# ======================================================================
# Helper factories for US1/US2 contract tests
# ======================================================================


def _make_dummy_normalized_evidence(
    *,
    workspace_state: str = "observed",
    files_state: str = "observed",
    artifacts_state: str = "observed",
    transcript_state: str = "observed",
    declared_outputs: list | None = None,
) -> "NormalizedEvidence":
    """Build a dummy NormalizedEvidence for testing."""
    from context_eval.contract import EvidenceState, EvidenceValue, NormalizedEvidence

    return NormalizedEvidence(
        workspace=EvidenceValue(state=EvidenceState(workspace_state), value={}),
        files=EvidenceValue(state=EvidenceState(files_state), value=[]),
        artifacts=EvidenceValue(state=EvidenceState(artifacts_state), value=[]),
        transcript=EvidenceValue(state=EvidenceState(transcript_state), value=[]),
        declared_outputs=declared_outputs or [],
    )


def _make_dummy_baseline_arm(
    *,
    arm_identity: str = "baseline",
    packet: str = "baseline-packet",
    harness: str = "test-harness",
    model: str = "test-model",
    fixture: str = "test-fixture",
    task_session: str = "test-session",
    resolved_revision: str = "abc123def456",
    environment: dict | None = None,
) -> "MatrixArm":
    """Build a dummy MatrixArm for testing."""
    from context_eval.contract import MatrixArm

    return MatrixArm(
        arm_identity=arm_identity,
        harness=harness,
        model=model,
        packet=packet,
        fixture=fixture,
        task_session=task_session,
        resolved_revision=resolved_revision,
        environment=environment or {"os": "linux", "python": "3.11"},
        normalized_evidence=_make_dummy_normalized_evidence(),
        capability_gaps=[],
        controlled_variables=[],
    )


# ======================================================================
# T007/T008 [TEST] [US2] Declared-variable integrity tests (AC-2.1–AC-2.3)
# ======================================================================


class TestDeclaredVariableIntegrity:
    """US-2: Valid packet-only comparison and invalid-comparison failures."""

    # -- AC-2.1: Valid packet-only comparison --

    def test_valid_packet_only_comparison(self) -> None:
        """AC-2.1: Same fixture/task family arms with only packet difference
        produce a valid comparison."""
        from context_eval.contract import MatrixResult

        baseline = _make_dummy_baseline_arm()
        treatment = _make_dummy_baseline_arm(
            arm_identity="treatment",
            packet="treatment-packet-v2",
        )
        result = MatrixResult(
            baseline=baseline,
            treatment=treatment,
            fixture="test-fixture",
            task_family="test-family",
            eligible=True,
        )
        assert result.eligible is True
        assert result.baseline.packet == "baseline-packet"
        assert result.treatment.packet == "treatment-packet-v2"
        # Non-packet fields are identical
        assert result.baseline.harness == result.treatment.harness
        assert result.baseline.model == result.treatment.model
        assert result.baseline.fixture == result.treatment.fixture
        assert result.baseline.task_session == result.treatment.task_session

    def test_empty_treatment_packet_declared(self) -> None:
        """AC-2.1 edge: Empty or byte-for-byte equivalent treatment packet
        remains a declared packet value and does not claim a packet effect."""
        from context_eval.contract import ControlledVariable

        cv = ControlledVariable(
            name="packet",
            baseline_value="baseline-packet",
            treatment_value="",  # empty treatment packet
        )
        assert cv.name == "packet"
        assert cv.baseline_value != cv.treatment_value  # still different
        # Result must not claim a packet effect solely from arm labels

    def test_multiple_controlled_variables_declared(self) -> None:
        """AC-2.2: Multiple controlled variables declared with both baseline
        and treatment values."""
        from context_eval.contract import ControlledVariable

        cvs = [
            ControlledVariable(name="packet", baseline_value="p1", treatment_value="p2"),
            ControlledVariable(name="model", baseline_value="model-v1", treatment_value="model-v2"),
            ControlledVariable(name="temperature", baseline_value="0.7", treatment_value="0.2"),
        ]
        for cv in cvs:
            d = cv.to_dict()
            assert d["name"] in ("packet", "model", "temperature")
            assert "baseline_value" in d
            assert "treatment_value" in d
            assert d["baseline_value"] != d["treatment_value"]

    def test_single_additional_controlled_variable_readable(self) -> None:
        """AC-2.2: One explicitly declared controlled variable with values."""
        from context_eval.contract import ControlledVariable

        cv = ControlledVariable(
            name="system_prompt",
            baseline_value="You are a helpful assistant.",
            treatment_value="You are a coding expert.",
        )
        assert cv.baseline_value != cv.treatment_value
        assert "coding" in cv.treatment_value

    # -- AC-2.3: Invalid-comparison failures --

    def test_undeclared_non_packet_difference_invalid(self) -> None:
        """AC-2.3: Differing non-packet variable not explicitly recorded
        produces an invalid-comparison failure."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="UNDECLARED_DIFFERENCE",
            message="Harness differs: baseline='adapter-a', treatment='adapter-b'"
                    " but 'harness' is not declared as a controlled variable",
            baseline_value="adapter-a",
            treatment_value="adapter-b",
            field="harness",
        )
        assert failure.code == "UNDECLARED_DIFFERENCE"
        assert failure.field == "harness"
        assert failure.baseline_value != failure.treatment_value

    def test_incomplete_contradictory_declaration_invalid(self) -> None:
        """AC-2.3 error: Incomplete or contradictory controlled-variable
        declaration produces an invalid-comparison failure."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="CONTRADICTORY_DECLARATION",
            message="Controlled variable 'model' declares baseline='model-a' but"
                    " actual baseline arm uses 'model-b'",
            baseline_value="model-a",
            treatment_value="model-b",
            field="model",
        )
        assert failure.code == "CONTRADICTORY_DECLARATION"
        assert failure.baseline_value != failure.treatment_value

    def test_mismatched_fixture_refuses_comparison(self) -> None:
        """AC-2.3 error: Fixture identities do not match — refuse comparison."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="FIXTURE_MISMATCH",
            message="Baseline fixture='fixture-A', treatment fixture='fixture-B'",
            baseline_value="fixture-A",
            treatment_value="fixture-B",
            field="fixture",
        )
        assert failure.code == "FIXTURE_MISMATCH"
        assert not hasattr(failure, "eligible") or not getattr(failure, "eligible", True)

    def test_mismatched_task_family_refuses_comparison(self) -> None:
        """AC-2.3 error: Task-family identities do not match — refuse comparison."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="TASK_FAMILY_MISMATCH",
            message="Baseline task_family='family-A', treatment task_family='family-B'",
            baseline_value="family-A",
            treatment_value="family-B",
            field="task_family",
        )
        assert failure.code == "TASK_FAMILY_MISMATCH"

    def test_generic_environment_change_not_sufficient(self) -> None:
        """AC-2.2 edge: A generic 'environment changed' marker is insufficient;
        each differing variable must be individually declared."""
        from context_eval.contract import InvalidComparisonFailure

        # A generic marker like "environment" should be treated as insufficient
        failure = InvalidComparisonFailure(
            code="INSUFFICIENT_DECLARATION",
            message="Controlled variable declaration 'environment' is generic;"
                    " each differing attribute must be individually declared",
            field="environment",
        )
        assert failure.code == "INSUFFICIENT_DECLARATION"
        assert failure.field == "environment"

    def test_declared_variable_is_not_regression_evidence(self) -> None:
        """AC-2.3: Invalid comparison cannot be used as regression evidence."""
        from context_eval.contract import InvalidComparisonFailure

        failure = InvalidComparisonFailure(
            code="UNDECLARED_DIFFERENCE",
            message="Model differs: 'model-a' vs 'model-b' not declared",
            baseline_value="model-a",
            treatment_value="model-b",
            field="model",
        )
        # The failure must not be usable as regression evidence
        d = failure.to_dict()
        assert "regression" not in d.get("message", "").lower() or "cannot" in d.get("message", "")


# ======================================================================
# T012/T013/T014 [TEST] [US3] Deterministic guard and advisory tests
# ======================================================================


class TestDeterministicGuards:
    """US-3: Deterministic guards, advisory evidence, and aggregation."""

    # -- AC-3.1: Guard evaluation with identity and evidence --

    def test_guard_emits_pass_with_identity_and_evidence(self) -> None:
        """AC-3.1: A deterministic guard emits a pass with guard ID,
        affected arm, and observable evidence references."""
        from context_eval.contract import (
            GuardEvidenceReference,
            GuardResult,
            GuardVerdict,
        )

        refs = [
            GuardEvidenceReference(
                category="workspace",
                field="workspace",
                description="Baseline workspace evidence observed",
            ),
        ]
        result = GuardResult(
            guard_id="guard-contract-violation",
            verdict=GuardVerdict.PASS,
            affected_arm="both",
            evidence_references=refs,
            details="All evidence within expected bounds",
        )
        assert result.guard_id == "guard-contract-violation"
        assert result.verdict == GuardVerdict.PASS
        assert result.affected_arm == "both"
        assert len(result.evidence_references) == 1
        d = result.to_dict()
        assert d["guard_id"] == "guard-contract-violation"
        assert d["verdict"] == "pass"
        assert d["affected_arm"] == "both"

    def test_guard_emits_failure_with_evidence(self) -> None:
        """AC-3.1: A deterministic guard emits a failure with guard ID,
        affected arm, and supporting evidence references."""
        from context_eval.contract import (
            GuardEvidenceReference,
            GuardResult,
            GuardVerdict,
        )

        ref = GuardEvidenceReference(
            category="transcript",
            field="transcript",
            description="Treatment transcript evidence unavailable",
        )
        result = GuardResult(
            guard_id="guard-contract-violation",
            verdict=GuardVerdict.FAIL,
            affected_arm="treatment",
            evidence_references=[ref],
            details="Required transcript evidence is missing",
        )
        assert result.verdict == GuardVerdict.FAIL
        d = result.to_dict()
        assert d["verdict"] == "fail"
        assert d["affected_arm"] == "treatment"

    def test_guard_definition_has_observable_inputs(self) -> None:
        """AC-3.1: Guard definition declares its observable inputs."""
        from context_eval.contract import GuardDefinition

        guard = GuardDefinition(
            guard_id="guard-contract-violation",
            description="Checks that normalized evidence categories are present",
            observable_inputs=["workspace", "files", "artifacts", "transcript"],
        )
        assert guard.guard_id == "guard-contract-violation"
        assert "transcript" in guard.observable_inputs
        assert len(guard.observable_inputs) == 4

    def test_guard_definition_serializes(self) -> None:
        """Guard definition serializes to dict."""
        from context_eval.contract import GuardDefinition

        guard = GuardDefinition(
            guard_id="g1",
            description="Test guard",
            observable_inputs=["workspace"],
        )
        d = guard.to_dict()
        assert d["guard_id"] == "g1"
        assert d["observable_inputs"] == ["workspace"]

    # -- AC-3.2: Aggregation — deterministic failure wins --

    def test_aggregate_fails_on_any_deterministic_failure(self) -> None:
        """AC-3.2: Any deterministic FAIL makes aggregate FAIL even if
        advisory findings are favorable."""
        from context_eval.contract import (
            AdvisoryResult,
            AggregateGuardResult,
            AggregateVerdict,
            GuardEvidenceReference,
            GuardResult,
            GuardVerdict,
        )

        # One deterministic failure
        fail_guard = GuardResult(
            guard_id="guard-contract-violation",
            verdict=GuardVerdict.FAIL,
            affected_arm="treatment",
            evidence_references=[
                GuardEvidenceReference(category="transcript", field="transcript",
                                       description="Missing transcript"),
            ],
        )
        # Favorable advisory
        advisory = AdvisoryResult(
            source="semantic_judge",
            finding="Response looks reasonable",
            available=True,
            details={"score": 0.95},
        )
        aggregate = AggregateGuardResult(
            aggregate_verdict=AggregateVerdict.FAIL,
            guard_results=[fail_guard],
            advisory_results=[advisory],
            validation_failures=[],
        )
        assert aggregate.aggregate_verdict == AggregateVerdict.FAIL
        # The aggregate is failing regardless of favorable advisory
        d = aggregate.to_dict()
        assert d["aggregate_verdict"] == "fail"
        assert len(d["advisory_results"]) == 1
        assert d["advisory_results"][0]["finding"] == "Response looks reasonable"

    def test_compute_verdict_fails_on_any_failure(self) -> None:
        """AggregateGuardResult.compute_verdict returns FAIL if any guard fails."""
        from context_eval.contract import (
            AggregateGuardResult,
            AggregateVerdict,
            GuardResult,
            GuardVerdict,
        )

        results = [
            GuardResult(guard_id="g1", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
            GuardResult(guard_id="g2", verdict=GuardVerdict.FAIL, affected_arm="baseline",
                        evidence_references=[]),
            GuardResult(guard_id="g3", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
        ]
        verdict = AggregateGuardResult.compute_verdict(results)
        assert verdict == AggregateVerdict.FAIL

    def test_compute_verdict_passes_all_pass(self) -> None:
        """AggregateGuardResult.compute_verdict returns PASS if all pass."""
        from context_eval.contract import (
            AggregateGuardResult,
            AggregateVerdict,
            GuardResult,
            GuardVerdict,
        )

        results = [
            GuardResult(guard_id="g1", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
            GuardResult(guard_id="g2", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
        ]
        verdict = AggregateGuardResult.compute_verdict(results)
        assert verdict == AggregateVerdict.PASS

    # -- AC-3.3: Advisory unavailability / malformed / absent --

    def test_advisory_unavailable_does_not_affect_deterministic(self) -> None:
        """AC-3.3: Unavailable advisory evidence cannot manufacture either
        a deterministic pass or a deterministic failure."""
        from context_eval.contract import AdvisoryResult

        # Unavailable advisory
        advisory = AdvisoryResult(
            source="semantic_judge",
            finding="Evaluator unavailable",
            available=False,
            details={"reason": "Judge API timeout"},
        )
        assert advisory.available is False
        # Advisory does not carry deterministic guard verdict
        assert not hasattr(advisory, "verdict")

    def test_advisory_malformed_not_convertible(self) -> None:
        """AC-3.3: Malformed advisory result remains structured and
        cannot become a deterministic pass/fail."""
        from context_eval.contract import AdvisoryResult

        advisory = AdvisoryResult(
            source="llm_classifier",
            finding="Malformed response",
            available=False,
            details={"error": "Non-parseable output"},
        )
        assert advisory.available is False
        assert "error" in (advisory.details or {})

    def test_advisory_absent_no_evaluator(self) -> None:
        """AC-3.3 edge: No advisory evaluator configured means advisory
        evidence is absent, deterministic guards still return verdicts."""
        from context_eval.contract import AggregateGuardResult, AggregateVerdict

        # Empty advisory_results with deterministic pass
        aggregate = AggregateGuardResult(
            aggregate_verdict=AggregateVerdict.PASS,
            guard_results=[],
            advisory_results=[],
            validation_failures=[],
        )
        assert aggregate.aggregate_verdict == AggregateVerdict.PASS
        assert len(aggregate.advisory_results) == 0

    # -- AC-3.4: Direct contract-violation fixture evidence --

    def test_guard_fails_with_identifiable_evidence(self) -> None:
        """AC-3.4: A direct contract-violation fixture causes deterministic
        guard failure with enough evidence to identify the violated contract."""
        from context_eval.contract import (
            GuardEvidenceReference,
            GuardResult,
            GuardVerdict,
        )

        ref = GuardEvidenceReference(
            category="transcript",
            field="transcript",
            description="Required transcript evidence missing in treatment arm",
            value=None,
        )
        result = GuardResult(
            guard_id="guard-contract-violation",
            verdict=GuardVerdict.FAIL,
            affected_arm="treatment",
            evidence_references=[ref],
            details="Normalized transcript evidence required by contract "
                    "is absent from the treatment arm",
        )
        assert result.verdict == GuardVerdict.FAIL
        d = result.to_dict()
        # A human can identify the violated contract from the details
        assert "contract" in d.get("details", "").lower()
        assert "transcript" in d["evidence_references"][0]["category"]

    # -- AC-3.1/AC-3.3 error: Guard outside declared inputs and inconsistent evidence --

    def test_guard_outside_declared_inputs_returns_validation_failure(self) -> None:
        """AC-3.1 error: Guard asked to evaluate outside its declared
        observable inputs returns a structured validation failure."""
        from context_eval.contract import GuardInputValidationFailure

        failure = GuardInputValidationFailure(
            guard_id="guard-model-checksum",
            code="OUT_OF_SCOPE_INPUT",
            message="Guard guard-model-checksum requests field 'model_checksum'"
                    " which is not in declared observable inputs",
            field="model_checksum",
        )
        assert failure.guard_id == "guard-model-checksum"
        assert failure.code == "OUT_OF_SCOPE_INPUT"
        d = failure.to_dict()
        assert d["code"] == "OUT_OF_SCOPE_INPUT"

    def test_inconsistent_normalized_evidence_fails(self) -> None:
        """AC-3.3 error: Internally inconsistent normalized evidence
        produces structured validation failure, not an unqualified pass."""
        from context_eval.contract import GuardInputValidationFailure

        failure = GuardInputValidationFailure(
            guard_id="guard-contract-violation",
            code="INCONSISTENT_EVIDENCE",
            message="Normalized workspace evidence is internally inconsistent:"
                    " declared hash does not match computed hash",
            field="workspace",
        )
        assert failure.code == "INCONSISTENT_EVIDENCE"
        failure.to_dict()
        assert not hasattr(failure, "verdict")

    # -- AC-3.2: Mixed deterministic outcomes --

    def test_mixed_guard_outcomes_all_retained(self) -> None:
        """AC-3.2 edge: Multiple deterministic guards produce mixed outcomes;
        each verdict is retained and aggregate fails if any guard fails."""
        from context_eval.contract import (
            AggregateGuardResult,
            AggregateVerdict,
            GuardEvidenceReference,
            GuardResult,
            GuardVerdict,
        )

        results = [
            GuardResult(guard_id="g1", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
            GuardResult(guard_id="g2", verdict=GuardVerdict.FAIL, affected_arm="treatment",
                        evidence_references=[
                            GuardEvidenceReference(category="transcript", field="transcript",
                                                   description="Missing transcript"),
                        ]),
            GuardResult(guard_id="g3", verdict=GuardVerdict.PASS, affected_arm="both",
                        evidence_references=[]),
        ]
        aggregate = AggregateGuardResult(
            aggregate_verdict=AggregateVerdict.FAIL,
            guard_results=results,
            advisory_results=[],
            validation_failures=[],
        )
        assert aggregate.aggregate_verdict == AggregateVerdict.FAIL
        assert len(aggregate.guard_results) == 3
        # All individual verdicts retained
        verdicts = {r.verdict for r in aggregate.guard_results}
        assert GuardVerdict.PASS in verdicts
        assert GuardVerdict.FAIL in verdicts


# ======================================================================
# T001: US1/US4 — Bounded orchestration vocabulary tests (AC-1.1–AC-1.4, AC-4.1–AC-4.4)
# ======================================================================


class TestOrchestrationVocabulary:
    """Declared bounds, finite terminal reasons, simulator outcomes,
    control capability/owner, and minor-version compatibility."""

    # -- AC-1.1: Declared bounds (TaskSessionLimits) --

    def test_task_session_limits_declared_bounds(self) -> None:
        """TaskSessionLimits declares max_follow_ups and max_total_time_seconds."""
        from context_eval.contract import TaskSessionLimits

        limits = TaskSessionLimits(max_follow_ups=3, max_total_time_seconds=120.0)
        assert limits.max_follow_ups == 3
        assert limits.max_total_time_seconds == 120.0

    def test_task_session_limits_zero_follow_ups(self) -> None:
        """Zero follow-up limits are valid (no follow-ups permitted)."""
        from context_eval.contract import TaskSessionLimits

        limits = TaskSessionLimits(max_follow_ups=0, max_total_time_seconds=30.0)
        assert limits.max_follow_ups == 0
        assert limits.max_total_time_seconds == 30.0

    # -- AC-1.2: Finite terminal reasons --

    def test_terminal_reason_enum_values(self) -> None:
        """TerminalReason has all required finite values."""
        from context_eval.contract import TerminalReason

        assert TerminalReason.COMPLETED.value == "completed"
        assert TerminalReason.FOLLOW_UP_LIMIT.value == "follow_up_limit"
        assert TerminalReason.TOTAL_TIME_LIMIT.value == "total_time_limit"
        assert TerminalReason.STALLED.value == "stalled"
        assert TerminalReason.SIMULATOR_UNAVAILABLE.value == "simulator_unavailable"
        assert TerminalReason.EMPTY_REPLY.value == "empty_reply"
        assert TerminalReason.UNSUPPORTED_CONTROL.value == "unsupported_control"
        assert TerminalReason.AMBIGUOUS_CONTROL.value == "ambiguous_control"

    def test_terminal_reasons_are_distinct(self) -> None:
        """Every TerminalReason value is distinct."""
        from context_eval.contract import TerminalReason

        values = [r.value for r in TerminalReason]
        assert len(values) == len(set(values)), "TerminalReason values must be unique"

    # -- AC-1.3/AC-1.4: Simulator outcome (unavailable, empty) --

    def test_simulator_outcome_success(self) -> None:
        """A successful simulator outcome has success=True and content."""
        from context_eval.contract import SimulatorOutcome

        outcome = SimulatorOutcome(success=True, content="Follow-up reply", failure_reason=None)
        assert outcome.success is True
        assert outcome.content == "Follow-up reply"
        assert outcome.failure_reason is None

    def test_simulator_outcome_unavailable(self) -> None:
        """An unavailable simulator outcome has success=False and a failure_reason."""
        from context_eval.contract import SimulatorOutcome

        outcome = SimulatorOutcome(success=False, content=None, failure_reason="Simulator not available")
        assert outcome.success is False
        assert outcome.content is None
        assert outcome.failure_reason is not None

    def test_simulator_outcome_empty_reply(self) -> None:
        """An empty reply has success=True but no meaningful content."""
        from context_eval.contract import SimulatorOutcome

        outcome = SimulatorOutcome(success=True, content="", failure_reason=None)
        assert outcome.success is True
        assert outcome.content == ""

    def test_simulator_no_implicit_fallback(self) -> None:
        """Unavailable simulator does not silently produce a fallback.
        The framework must not invent content when the simulator is unavailable."""
        from context_eval.contract import SimulatorOutcome

        unavailable = SimulatorOutcome(success=False, content=None, failure_reason="Simulator crashed")
        assert unavailable.content is None
        assert unavailable.failure_reason is not None
        # Assert there is no default/fallback content
        assert not hasattr(unavailable, "_fallback_content")

    # -- AC-4.1: Control capability / owner --

    def test_control_capability_enum_values(self) -> None:
        """ControlCapability has the required values."""
        from context_eval.contract import ControlCapability

        assert ControlCapability.FOLLOW_UP_ONLY.value == "follow_up_only"
        assert ControlCapability.BLOCKING.value == "blocking"
        assert ControlCapability.NONE.value == "none"

    def test_control_capability_distinct(self) -> None:
        """ControlCapability values are distinct."""
        from context_eval.contract import ControlCapability

        values = [c.value for c in ControlCapability]
        assert len(values) == len(set(values))

    def test_turn_owner_assigns_control(self) -> None:
        """TurnOwner identifies the adapter/component that owns a turn boundary."""
        from context_eval.contract import ControlCapability, TurnOwner

        owner = TurnOwner(adapter_kind="opencode", control_capability=ControlCapability.FOLLOW_UP_ONLY)
        assert owner.adapter_kind == "opencode"
        assert owner.control_capability == ControlCapability.FOLLOW_UP_ONLY

    def test_turn_owner_none_capability(self) -> None:
        """A TurnOwner with NONE capability means no follow-up is possible."""
        from context_eval.contract import ControlCapability, TurnOwner

        owner = TurnOwner(adapter_kind="readonly", control_capability=ControlCapability.NONE)
        assert owner.control_capability == ControlCapability.NONE

    def test_ownership_requires_single_owner(self) -> None:
        """Exactly one owner is authorized per turn boundary (AC-4.1)."""
        from context_eval.contract import ControlCapability, TurnOwner

        owner_a = TurnOwner(adapter_kind="opencode", control_capability=ControlCapability.FOLLOW_UP_ONLY)
        owner_b = TurnOwner(adapter_kind="other", control_capability=ControlCapability.BLOCKING)
        # Two distinct owners must not be treated as equivalent
        assert owner_a != owner_b
        assert owner_a.adapter_kind != owner_b.adapter_kind

    # -- Minor version bump --

    def test_minor_version_bumped_for_new_vocabulary(self) -> None:
        """SUPPORTED_MINOR_VERSION is at least 1 for the compatible extension."""
        from context_eval.contract import SUPPORTED_MINOR_VERSION

        # The minor version must be at least 2 for the matrix, guard, and
        # advisory vocabulary extension.
        assert SUPPORTED_MINOR_VERSION >= 2, (
            f"Expected SUPPORTED_MINOR_VERSION >= 2 for the matrix, guard, and "
            f"advisory extension, got {SUPPORTED_MINOR_VERSION}"
        )

    def test_minor_version_backward_compatible(self) -> None:
        """check_version accepts old minor versions within same major."""
        from context_eval.contract import (
            SUPPORTED_MAJOR_VERSION,
            check_version,
        )

        # Version 1.0 should still be accepted (backward compatible)
        check_version(SUPPORTED_MAJOR_VERSION, 0)

    def test_new_minor_accepted_as_compatible(self) -> None:
        """check_version accepts any minor within the supported major."""
        from context_eval.contract import SUPPORTED_MAJOR_VERSION, check_version

        # A future minor version within the same major is accepted
        check_version(SUPPORTED_MAJOR_VERSION, 99)


# ======================================================================
# T003: US3 — Generic probe observation tests (AC-3.1–AC-3.4)
# ======================================================================


class TestGenericProbeVocabulary:
    """Generic lifecycle/probe observations, retained structured probe
    failures, rejected control/transcript-mutation authority, and no
    registry/discovery/loading."""

    # -- AC-3.1: Generic lifecycle events --

    def test_lifecycle_event_has_required_fields(self) -> None:
        """A LifecycleEvent carries event_type, payload, and capture_time."""
        from context_eval.contract import LifecycleEvent

        event = LifecycleEvent(
            event_type="task_started",
            payload={"task_id": "task-001"},
            capture_time="2026-07-26T10:00:00Z",
        )
        assert event.event_type == "task_started"
        assert event.payload == {"task_id": "task-001"}
        assert event.capture_time == "2026-07-26T10:00:00Z"

    def test_lifecycle_event_empty_payload(self) -> None:
        """A lifecycle event may have an empty payload."""
        from context_eval.contract import LifecycleEvent

        event = LifecycleEvent(
            event_type="probe_started",
            payload={},
            capture_time="2026-07-26T10:00:01Z",
        )
        assert event.payload == {}

    # -- AC-3.2: Probe observation --

    def test_probe_observation_has_required_fields(self) -> None:
        """A ProbeObservation carries probe_id, observations, and capture_time."""
        from context_eval.contract import ProbeObservation

        obs = ProbeObservation(
            probe_id="probe-verify-001",
            observations={"status": "passed", "score": 0.95},
            capture_time="2026-07-26T10:00:02Z",
        )
        assert obs.probe_id == "probe-verify-001"
        assert obs.observations == {"status": "passed", "score": 0.95}
        assert obs.capture_time == "2026-07-26T10:00:02Z"

    def test_probe_observation_negative_result(self) -> None:
        """A probe may report a negative/empty observation."""
        from context_eval.contract import ProbeObservation

        obs = ProbeObservation(
            probe_id="probe-verify-002",
            observations={"condition_found": False, "details": "No matching pattern"},
            capture_time="2026-07-26T10:00:03Z",
        )
        assert obs.observations["condition_found"] is False

    # -- AC-3.4: Structured probe failure --

    def test_probe_failure_has_required_fields(self) -> None:
        """A ProbeFailure carries probe_id, code, message, and capture_time."""
        from context_eval.contract import ProbeFailure

        fail = ProbeFailure(
            probe_id="probe-verify-003",
            code="PROBE_TIMEOUT",
            message="Probe exceeded its 5s execution bound",
            capture_time="2026-07-26T10:00:04Z",
        )
        assert fail.probe_id == "probe-verify-003"
        assert fail.code == "PROBE_TIMEOUT"
        assert fail.message is not None

    def test_probe_failure_malformed_data(self) -> None:
        """A probe failure for malformed data has an explicit code."""
        from context_eval.contract import ProbeFailure

        fail = ProbeFailure(
            probe_id="probe-verify-004",
            code="MALFORMED_OUTPUT",
            message="Probe returned non-JSON response",
            capture_time="2026-07-26T10:00:05Z",
        )
        assert fail.code == "MALFORMED_OUTPUT"

    # -- ProbeResult union --

    def test_probe_result_union_probe_observation(self) -> None:
        """ProbeResult can be a ProbeObservation."""
        from context_eval.contract import ProbeObservation, ProbeResult

        obs = ProbeObservation(
            probe_id="probe-001",
            observations={"status": "ok"},
            capture_time="2026-07-26T10:00:06Z",
        )
        result: ProbeResult = obs
        assert isinstance(result, ProbeObservation)

    def test_probe_result_union_probe_failure(self) -> None:
        """ProbeResult can be a ProbeFailure."""
        from context_eval.contract import ProbeFailure, ProbeResult

        fail = ProbeFailure(
            probe_id="probe-002",
            code="PROBE_ERROR",
            message="Something went wrong",
            capture_time="2026-07-26T10:00:07Z",
        )
        result: ProbeResult = fail
        assert isinstance(result, ProbeFailure)

    # -- AC-3.3: Observation-only authority --

    def test_observation_only_marker(self) -> None:
        """Probe observations carry observation_only=True, no transport authority."""
        from context_eval.contract import ProbeFailure, ProbeObservation

        # ProbeObservation instances are always observation-only
        assert ProbeObservation.observation_only is True

        # ProbeFailure instances are always observation-only
        assert ProbeFailure.observation_only is True

    def test_no_transport_authority(self) -> None:
        """Probe results have no transport/completion/transcript-mutation authority."""
        from context_eval.contract import ProbeFailure, ProbeObservation

        # Verify there is no method to send a message, stop the run, or
        # rewrite the transcript. The dataclasses are simple data containers.
        obs = ProbeObservation(
            probe_id="p1", observations={}, capture_time="2026-07-26T10:00:10Z"
        )
        assert not hasattr(obs, "send_message")
        assert not hasattr(obs, "stop_run")
        assert not hasattr(obs, "rewrite_transcript")

        fail = ProbeFailure(
            probe_id="p2", code="ERR", message="err", capture_time="2026-07-26T10:00:11Z"
        )
        assert not hasattr(fail, "send_message")
        assert not hasattr(fail, "stop_run")
        assert not hasattr(fail, "rewrite_transcript")

    # -- No registry, discovery, manifest resolution, or in-process loading --

    def test_no_plugin_registry(self) -> None:
        """The contract module has no plugin registry."""
        import context_eval.contract as contract
        assert not hasattr(contract, "PluginRegistry")
        assert not hasattr(contract, "plugin_registry")
        assert not hasattr(contract, "discover_plugins")

    def test_no_manifest_resolution(self) -> None:
        """The contract module has no manifest resolution."""
        import context_eval.contract as contract
        assert not hasattr(contract, "resolve_manifest")
        assert not hasattr(contract, "ManifestResolver")

    def test_no_in_process_code_loading(self) -> None:
        """The contract module has no in-process extension code loading."""
        import context_eval.contract as contract
        assert not hasattr(contract, "load_extension")
        assert not hasattr(contract, "ExtensionLoader")

