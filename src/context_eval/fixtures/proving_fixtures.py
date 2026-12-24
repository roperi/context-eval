"""Deterministic proving fixture scenarios for US-4.

Provides two deterministic, local-only fixture scenarios that require
no network, credentials, vendor CLI, or private harness state:

1. DirectViolationScenario — produces normalized evidence where a
   required category (e.g. transcript) is intentionally absent/malformed,
   causing the intended deterministic guard to fail.

2. ContextDegradationScenario — simulates fixing required condition A
   while breaking required condition B, so both facts are observable
   and the relevant guard fails despite partial improvement.

Each scenario produces dicts that mimic normalized adapter outputs
(normalized_run, transcript_entries, workspace_manifest, execution_result)
so they can be fed directly into assemble_matrix_arm() for evidence
assembly or package_matrix() for full two-arm matrix packaging.
"""

from __future__ import annotations

from typing import Any, Dict


def _now_iso_stub() -> str:
    """Return a fixed ISO-8601 timestamp for deterministic output."""
    return "2026-07-27T00:00:00Z"


# ---------------------------------------------------------------------------
# Direct Contract-Violation Scenario (AC-4.1)
# ---------------------------------------------------------------------------


class DirectViolationScenario:
    """A fixture scenario that produces a direct contract violation.

    The 'baseline' arm has complete normalized evidence; the 'treatment'
    arm has a deliberately missing/malformed evidence category (transcript).
    This causes any guard checking normalized contract integrity to fail
    deterministically.

    Attributes:
        name: "direct_contract_violation"
        fixture: "proving-fixture"
        task_family: "proving-tasks"
        packet_baseline: "baseline-packet"
        packet_treatment: "treatment-packet-missing-transcript"
    """

    name: str = "direct_contract_violation"
    fixture: str = "proving-fixture"
    task_family: str = "proving-tasks"
    packet_baseline: str = "baseline-packet"
    packet_treatment: str = "treatment-packet-missing-transcript"
    harness: str = "proving-harness"
    model: str = "proving-model-v1"

    def build_baseline_outputs(self) -> Dict[str, Any]:
        """Build the baseline arm's normalized outputs.

        Returns a dict with keys:
            normalized_run, transcript_entries, workspace_manifest, execution_result
        """
        return {
            "normalized_run": {
                "contract": {"major": 1, "minor": 2},
                "framework_run_id": "proving-baseline-run-001",
                "adapter_kind": self.harness,
                "adapter_version": "0.1.0",
                "requested_model": self.model,
                "observed_model": {"state": "observed", "value": self.model},
                "economics": {"state": "observed", "value": {"cost": 0.001}},
                "capability_gaps": [],
                "raw_links": [],
            },
            "transcript_entries": [
                {
                    "contract": {"major": 1, "minor": 2},
                    "event_id": "evt-001",
                    "run_id": "proving-baseline-run-001",
                    "sequence": 1,
                    "kind": "user",
                    "observation_kind": "framework_observed",
                    "content": "Hello",
                    "capture_time": _now_iso_stub(),
                    "raw_links": [],
                },
                {
                    "contract": {"major": 1, "minor": 2},
                    "event_id": "evt-002",
                    "run_id": "proving-baseline-run-001",
                    "sequence": 2,
                    "kind": "assistant",
                    "observation_kind": "native_observed",
                    "content": "I can help with that.",
                    "capture_time": _now_iso_stub(),
                    "raw_links": [],
                },
            ],
            "workspace_manifest": {
                "contract": {"major": 1, "minor": 2},
                "artifacts": [{"path": "/tmp/test.txt", "content": "test data"}],
            },
            "execution_result": {
                "contract": {"major": 1, "minor": 2},
                "status": "completed",
                "failures": [],
            },
        }

    def build_treatment_outputs(self) -> Dict[str, Any]:
        """Build the treatment arm's normalized outputs.

        The treatment arm has a MALFORMED transcript (empty list) and
        an execution failure, simulating a direct contract violation.
        The transcript evidence is intentionally absent/malformed.
        """
        return {
            "normalized_run": {
                "contract": {"major": 1, "minor": 2},
                "framework_run_id": "proving-treatment-run-002",
                "adapter_kind": self.harness,
                "adapter_version": "0.1.0",
                "requested_model": self.model,
                "observed_model": {"state": "observed", "value": self.model},
                "economics": {"state": "pending", "reason": "Usage not published"},
                "capability_gaps": [
                    {
                        "field": "transcript",
                        "reason": "Treatment fixture did not return transcript data",
                        "capability_gap": "transcript_unavailable",
                    },
                ],
                "raw_links": [],
            },
            "transcript_entries": [],  # Intentionally empty — contract violation
            "workspace_manifest": {
                "contract": {"major": 1, "minor": 2},
                "artifacts": [],
            },
            "execution_result": {
                "contract": {"major": 1, "minor": 2},
                "status": "failed_attributable",
                "failures": [
                    {
                        "code": "TRANSCRIPT_UNAVAILABLE",
                        "phase": "collect",
                        "field": "transcript",
                        "message": "Treatment fixture did not produce transcript data",
                        "raw_links": [],
                        "capture_time": _now_iso_stub(),
                        "recoverable": False,
                    },
                ],
            },
        }

    def to_matrix_outputs(self) -> Dict[str, Any]:
        """Return both arm outputs and metadata for matrix assembly."""
        return {
            "scenario": self.name,
            "fixture": self.fixture,
            "task_family": self.task_family,
            "baseline_packet": self.packet_baseline,
            "treatment_packet": self.packet_treatment,
            "baseline": self.build_baseline_outputs(),
            "treatment": self.build_treatment_outputs(),
        }


# ---------------------------------------------------------------------------
# Context-Degradation Scenario (AC-4.2)
# ---------------------------------------------------------------------------


class ContextDegradationScenario:
    """A fixture scenario where fixing condition A breaks condition B.

    The 'baseline' arm has neither A nor B working (both exhibit degraded
    evidence). The 'treatment' arm fixes A (workspace is complete) but
    breaks B (transcript is absent/malformed). A guard checking both
    conditions must fail because B is broken, even though A is now fixed.

    Attributes:
        name: "context_degradation"
        fixture: "proving-fixture"
        task_family: "proving-tasks"
        packet_baseline: "baseline-packet-degraded"
        packet_treatment: "treatment-packet-fix-a-break-b"
    """

    name: str = "context_degradation"
    fixture: str = "proving-fixture"
    task_family: str = "proving-tasks"
    packet_baseline: str = "baseline-packet-degraded"
    packet_treatment: str = "treatment-packet-fix-a-break-b"
    harness: str = "proving-harness"
    model: str = "proving-model-v1"

    def build_baseline_outputs(self) -> Dict[str, Any]:
        """Build baseline arm: neither A (workspace) nor B (transcript) working.

        Both workspace and transcript are unavailable/degraded.
        """
        return {
            "normalized_run": {
                "contract": {"major": 1, "minor": 2},
                "framework_run_id": "degraded-baseline-run-001",
                "adapter_kind": self.harness,
                "adapter_version": "0.1.0",
                "requested_model": self.model,
                "observed_model": {"state": "observed", "value": self.model},
                "economics": {"state": "observed", "value": {"cost": 0.001}},
                "capability_gaps": [
                    {
                        "field": "workspace",
                        "reason": "Baseline workspace data unavailable",
                        "capability_gap": "workspace_degraded",
                    },
                    {
                        "field": "transcript",
                        "reason": "Baseline transcript data unavailable",
                        "capability_gap": "transcript_degraded",
                    },
                ],
                "raw_links": [],
            },
            "transcript_entries": [],
            "workspace_manifest": None,  # Workspace unavailable
            "execution_result": {
                "contract": {"major": 1, "minor": 2},
                "status": "completed",
                "failures": [
                    {
                        "code": "WORKSPACE_UNAVAILABLE",
                        "phase": "collect",
                        "field": "workspace",
                        "message": "Baseline workspace data was not collected",
                        "raw_links": [],
                        "capture_time": _now_iso_stub(),
                        "recoverable": False,
                    },
                    {
                        "code": "TRANSCRIPT_UNAVAILABLE",
                        "phase": "collect",
                        "field": "transcript",
                        "message": "Baseline transcript data was not collected",
                        "raw_links": [],
                        "capture_time": _now_iso_stub(),
                        "recoverable": False,
                    },
                ],
            },
        }

    def build_treatment_outputs(self) -> Dict[str, Any]:
        """Build treatment arm: A (workspace) fixed, B (transcript) still broken.

        Workspace is complete but transcript is absent.
        """
        return {
            "normalized_run": {
                "contract": {"major": 1, "minor": 2},
                "framework_run_id": "degraded-treatment-run-002",
                "adapter_kind": self.harness,
                "adapter_version": "0.1.0",
                "requested_model": self.model,
                "observed_model": {"state": "observed", "value": self.model},
                "economics": {"state": "observed", "value": {"cost": 0.002}},
                "capability_gaps": [
                    {
                        "field": "transcript",
                        "reason": "Treatment transcript still unavailable",
                        "capability_gap": "transcript_still_broken",
                    },
                ],
                "raw_links": [],
            },
            "transcript_entries": [],  # B is still broken
            "workspace_manifest": {
                "contract": {"major": 1, "minor": 2},
                "artifacts": [
                    {"path": "/tmp/fixed.txt", "content": "Workspace A is fixed"},
                ],
            },
            "execution_result": {
                "contract": {"major": 1, "minor": 2},
                "status": "completed",
                "failures": [
                    {
                        "code": "TRANSCRIPT_UNAVAILABLE",
                        "phase": "collect",
                        "field": "transcript",
                        "message": "Treatment transcript data still unavailable",
                        "raw_links": [],
                        "capture_time": _now_iso_stub(),
                        "recoverable": False,
                    },
                ],
            },
        }

    def to_matrix_outputs(self) -> Dict[str, Any]:
        """Return both arm outputs and metadata for matrix assembly."""
        return {
            "scenario": self.name,
            "fixture": self.fixture,
            "task_family": self.task_family,
            "baseline_packet": self.packet_baseline,
            "treatment_packet": self.packet_treatment,
            "baseline": self.build_baseline_outputs(),
            "treatment": self.build_treatment_outputs(),
        }
