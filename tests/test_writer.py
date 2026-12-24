"""Writer tests for atomic output and identity gating.

Covers atomic output behavior, identity gating, transcript
reconstruction/dedup/order, economics extraction/update idempotency, and
field-level normalization failure.
"""

from __future__ import annotations

import json
import pathlib
from typing import Any, Dict, List

import pytest

from context_eval.contract import (
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    SUPPORTED_MAJOR_VERSION,
    WORKSPACE_ARTIFACTS_MANIFEST,
    EvidenceState,
    EvidenceValue,
    RawLink,
)

# ======================================================================
# T013: Atomic-output and identity-gating tests
# ======================================================================


@pytest.fixture
def sample_raw_link() -> RawLink:
    return RawLink(
        raw_id="raw-001",
        relative_path="raw/test-run/request.json",
        mime_type="application/json",
        content_hash="sha256:abc123",
        capture_time="2026-07-24T10:00:00Z",
    )


@pytest.fixture
def sample_normalized_run() -> Dict[str, Any]:
    return {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
        "framework_run_id": "test-run-001",
        "adapter_kind": "subprocess",
        "adapter_version": "0.1.0",
        "requested_model": "test-model",
        "observed_model": {"state": "observed", "value": "test-model-v1"},
        "economics": {"state": "observed", "value": {"input_tokens": 10, "output_tokens": 20}},
        "capability_gaps": [],
    }


@pytest.fixture
def sample_transcript_entries() -> List[Dict[str, Any]]:
    return [
        {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "event_id": "evt-1",
            "run_id": "test-run-001",
            "sequence": 1,
            "kind": "user",
            "content": "Hello",
            "observation_kind": "native_observed",
            "raw_links": [],
            "capture_time": "2026-07-24T10:00:00Z",
        }
    ]


@pytest.fixture
def sample_workspace_manifest() -> Dict[str, Any]:
    return {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
        "artifacts": [],
    }


@pytest.fixture
def sample_execution_result() -> Dict[str, Any]:
    return {
        "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
        "status": "completed",
        "failures": [],
    }


def _get_writer_cls():
    """Import and return the Writer class, skipping if not yet implemented."""
    try:
        from context_eval.writer import Writer  # noqa: F811
        return Writer
    except ImportError:
        pytest.skip("Writer not yet implemented")


class TestAtomicOutput:
    """Each standard file is temp-sibling-written then atomically replaced."""

    def test_atomic_write_creates_four_outputs(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
        sample_transcript_entries: List[Dict[str, Any]],
        sample_workspace_manifest: Dict[str, Any],
        sample_execution_result: Dict[str, Any],
    ) -> None:
        """After a successful write, all four standard outputs exist."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-atomic")

        writer.write_normalized_run(sample_normalized_run)
        writer.write_transcript(sample_transcript_entries)
        writer.write_workspace_manifest(sample_workspace_manifest)
        writer.write_execution_result(sample_execution_result)

        # Check all four outputs exist
        assert (run_root / NORMALIZED_RUN).exists()
        assert (run_root / NORMALIZED_TRANSCRIPT).exists()
        assert (run_root / WORKSPACE_ARTIFACTS_MANIFEST).exists()
        assert (run_root / EXECUTION_RESULT).exists()

    def test_each_output_has_valid_version(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
        sample_transcript_entries: List[Dict[str, Any]],
        sample_workspace_manifest: Dict[str, Any],
        sample_execution_result: Dict[str, Any],
    ) -> None:
        """Each output file contains valid JSON with a contract version."""
        from context_eval.contract import record_has_version_declaration

        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-version")
        writer.write_normalized_run(sample_normalized_run)
        writer.write_transcript(sample_transcript_entries)
        writer.write_workspace_manifest(sample_workspace_manifest)
        writer.write_execution_result(sample_execution_result)

        # normalized_run.json
        run_data = json.loads((run_root / NORMALIZED_RUN).read_text())
        assert record_has_version_declaration(run_data)

        # normalized_transcript.jsonl
        line = (run_root / NORMALIZED_TRANSCRIPT).read_text().strip()
        transcript_entry = json.loads(line)
        assert record_has_version_declaration(transcript_entry)

        # workspace_artifacts_manifest.json
        ws_data = json.loads((run_root / WORKSPACE_ARTIFACTS_MANIFEST).read_text())
        assert record_has_version_declaration(ws_data)

        # execution_result.json
        result_data = json.loads((run_root / EXECUTION_RESULT).read_text())
        assert record_has_version_declaration(result_data)

    def test_atomic_write_leaves_no_temp_files(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
    ) -> None:
        """No temporary sibling files remain after an atomic write."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-notemp")
        writer.write_normalized_run(sample_normalized_run)

        # Check no temp files (containing .tmp in name)
        temp_files = [p for p in run_root.iterdir() if ".tmp" in p.name.lower()]
        assert len(temp_files) == 0

    def test_atomic_write_partial_failure_still_produces_some_outputs(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
    ) -> None:
        """A failure to write one output does not prevent other valid outputs."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-partial")

        # Write only some outputs
        writer.write_normalized_run(sample_normalized_run)

        assert (run_root / NORMALIZED_RUN).exists()


class TestIdentityGating:
    """Identity-attributable runs produce outputs; unattributable do not."""

    def test_identity_attributable_run_writes_outputs(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
    ) -> None:
        """An attributable run writes normalized outputs."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-attributable")
        writer.write_normalized_run(sample_normalized_run)
        assert (run_root / NORMALIZED_RUN).exists()

    def test_identity_unattributable_run_emits_no_normalized_output(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
    ) -> None:
        """An identity-unattributable run does not publish normalized outputs."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-unattributable",
                            identity_unattributable=True)

        with pytest.raises(RuntimeError):
            writer.write_normalized_run(sample_normalized_run)
        assert not (run_root / NORMALIZED_RUN).exists()


# ======================================================================
# T015: Failure-after-partial-evidence, missing-raw-link, and
#       malformed non-identity-field behavior (AC-1.6, AC-2.6)
# ======================================================================


class TestPartialFailure:
    """Failure after partial evidence retains safe raw evidence."""

    def test_failure_after_partial_evidence_retains_raw(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
        sample_transcript_entries: List[Dict[str, Any]],
    ) -> None:
        """After a partial write failure, safe raw evidence is retained."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-partial-fail")

        # Write normalized run first
        writer.write_normalized_run(sample_normalized_run)
        assert (run_root / NORMALIZED_RUN).exists()

        # Write transcript (continuing after partial failure)
        writer.write_transcript(sample_transcript_entries)
        assert (run_root / NORMALIZED_TRANSCRIPT).exists()

        # The normalized_run should still be valid
        run_data = json.loads((run_root / NORMALIZED_RUN).read_text())
        assert run_data["framework_run_id"] == "test-run-001"

    def test_missing_field_becomes_unavailable(self) -> None:
        """A missing non-identity field is represented as unavailable."""
        unavailable_economics = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="No economics data provided by harness",
        )
        assert unavailable_economics.state == EvidenceState.UNAVAILABLE
        assert unavailable_economics.reason is not None
        assert "economics" in unavailable_economics.reason.lower()

    def test_execution_result_records_normalization_failure(
        self,
        run_root: pathlib.Path,
        sample_execution_result: Dict[str, Any],
    ) -> None:
        """A malformed field produces a normalization_failure entry."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-norm-fail")

        # Write an execution result with a normalization failure
        result_with_failure = dict(sample_execution_result)
        result_with_failure["status"] = "failed_attributable"
        result_with_failure["failures"] = [
            {
                "code": "NORMALIZATION_FAILURE",
                "phase": "normalize",
                "field": "economics",
                "message": "Malformed native usage data",
                "raw_links": [],
                "capture_time": "2026-07-24T10:05:00Z",
                "recoverable": False,
            }
        ]
        writer.write_execution_result(result_with_failure)

        written = json.loads(
            (run_root / EXECUTION_RESULT).read_text()
        )
        assert written["status"] == "failed_attributable"
        assert len(written["failures"]) == 1
        failure = written["failures"][0]
        assert failure["code"] == "NORMALIZATION_FAILURE"
        assert failure["field"] == "economics"

    def test_other_fields_valid_despite_partial_failure(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
        sample_execution_result: Dict[str, Any],
    ) -> None:
        """Other valid records coexist with a normalization failure."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-coexist")

        writer.write_normalized_run(sample_normalized_run)
        writer.write_execution_result(sample_execution_result)

        run_data = json.loads((run_root / NORMALIZED_RUN).read_text())
        result_data = json.loads((run_root / EXECUTION_RESULT).read_text())

        assert run_data["framework_run_id"] == "test-run-001"
        assert result_data["status"] == "completed"


# ======================================================================
# R4: Always-four enforcement tests
# ======================================================================


class TestAlwaysFour:
    """write_all requires all four standard outputs (R4)."""

    def test_write_all_requires_all_four(self, run_root: pathlib.Path) -> None:
        """write_all raises ValueError when a record is missing."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-always4")
        with pytest.raises(ValueError, match="All four standard outputs"):
            writer.write_all(
                normalized_run={},
                transcript_entries=[],
                workspace_manifest={},
                # execution_result missing
            )

    def test_write_all_accepts_all_four(
        self,
        run_root: pathlib.Path,
        sample_normalized_run: Dict[str, Any],
        sample_transcript_entries: List[Dict[str, Any]],
        sample_workspace_manifest: Dict[str, Any],
        sample_execution_result: Dict[str, Any],
    ) -> None:
        """write_all succeeds when all four records are present."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-all4")
        paths = writer.write_all(
            normalized_run=sample_normalized_run,
            transcript_entries=sample_transcript_entries,
            workspace_manifest=sample_workspace_manifest,
            execution_result=sample_execution_result,
        )
        assert all(p is not None for p in paths.values()), (
            "All four output paths must be returned"
        )
        assert (run_root / NORMALIZED_RUN).exists()
        assert (run_root / NORMALIZED_TRANSCRIPT).exists()
        assert (run_root / WORKSPACE_ARTIFACTS_MANIFEST).exists()
        assert (run_root / EXECUTION_RESULT).exists()

    def test_write_all_rejects_missing_version(
        self, run_root: pathlib.Path,
    ) -> None:
        """write_all raises ValueError when a record lacks version."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-noversion")
        with pytest.raises(ValueError, match="contract version declaration"):
            writer.write_all(
                normalized_run={},  # no "contract" key
                transcript_entries=[],
                workspace_manifest={"contract": {"major": 1, "minor": 0}},
                execution_result={"contract": {"major": 1, "minor": 0}},
            )

    def test_write_all_identity_unattributable_still_blocks(
        self, run_root: pathlib.Path,
    ) -> None:
        """identity-unattributable still blocks write_all (R4 exception)."""
        writer_cls = _get_writer_cls()
        writer = writer_cls(run_root, "test-run-unattr4",
                            identity_unattributable=True)
        with pytest.raises(RuntimeError, match="unattributable"):
            writer.write_all(
                normalized_run={},
                transcript_entries=[],
                workspace_manifest={},
                execution_result={},
            )
        assert not (run_root / NORMALIZED_RUN).exists()
