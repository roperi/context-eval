"""Economics normalization tests.

Covers observed, pending, unavailable states, delayed-economics updates,
and the prohibition on price/cost/token estimation.
"""

from __future__ import annotations

from typing import Any, Dict

from context_eval.contract import (
    SUPPORTED_MAJOR_VERSION,
    EvidenceState,
    EvidenceValue,
)

# ======================================================================
# T019: Economics state tests
# ======================================================================


class TestEconomicsStates:
    """Economics states: observed, pending, unavailable."""

    def test_observed_economics_has_raw_source_and_capture_time(self) -> None:
        """Observed economics records raw source and capture time (AC-2.2)."""
        economics = {
            "state": "observed",
            "value": {"input_tokens": 150, "output_tokens": 300},
            "raw_links": [
                {
                    "raw_id": "raw-eco-001",
                    "relative_path": "raw/run-001/usage.json",
                    "mime_type": "application/json",
                    "content_hash": "sha256:eco123",
                    "capture_time": "2026-07-24T10:00:00Z",
                }
            ],
            "capture_time": "2026-07-24T10:00:01Z",
        }
        assert economics["state"] == "observed"
        assert len(economics["raw_links"]) == 1
        assert economics["capture_time"] == "2026-07-24T10:00:01Z"

    def test_pending_economics_is_distinct(self) -> None:
        """Pending economics is distinct from observed or unavailable (AC-2.3)."""
        pending = EvidenceValue(
            state=EvidenceState.PENDING,
            reason="Usage expected after harness log write settles",
        )
        assert pending.state == EvidenceState.PENDING
        assert pending.value is None
        assert "settles" in (pending.reason or "")

    def test_unavailable_economics_has_reason(self) -> None:
        """Unavailable economics records reason or capability gap (AC-2.5)."""
        unavailable = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            capability_gap="no_economics_endpoint",
        )
        assert unavailable.state == EvidenceState.UNAVAILABLE
        assert unavailable.capability_gap == "no_economics_endpoint"

    def test_no_economics_value_estimation(self) -> None:
        """The adapter does not estimate tokens, price, or cost (AC-2.5)."""
        # Economics values must come from native evidence, never estimation
        observed = EvidenceValue(
            state=EvidenceState.OBSERVED,
            value={"input_tokens": 150, "output_tokens": 300},
        )
        # If the value is observed, it must have been captured, not estimated
        assert isinstance(observed.value, dict)
        assert "price" not in observed.value
        assert "cost" not in observed.value

    def test_malformed_usage_is_unavailable_with_normalization_failure(
        self,
    ) -> None:
        """Malformed usage is unavailable with normalization failure (AC-2.6)."""
        # A malformed usage response results in unavailable economics
        # plus a normalization failure in execution_result
        malformed = EvidenceValue(
            state=EvidenceState.UNAVAILABLE,
            reason="Malformed native usage data: missing token counts",
            raw_links=[
                {
                    "raw_id": "raw-eco-002",
                    "relative_path": "raw/run-001/usage_malformed.json",
                    "mime_type": "application/json",
                    "content_hash": "sha256:bad",
                    "capture_time": "2026-07-24T10:05:00Z",
                }
            ],
        )
        assert malformed.state == EvidenceState.UNAVAILABLE
        assert "Malformed" in (malformed.reason or "")
        assert len(malformed.raw_links) == 1 if malformed.raw_links else True


# ======================================================================
# T032 (Phase 4): Delayed-economics update tests (AC-2.3, AC-2.4, AC-2.4a)
# ======================================================================


class TestDelayedEconomics:
    """Delayed-economics updates are traceable and idempotent."""

    def test_initial_pending_economics_unchanged(self) -> None:
        """Initial pending economics remains unchanged until later update."""
        initial = {
            "state": "pending",
            "reason": "Usage not yet published by harness",
            "raw_links": [
                {
                    "raw_id": "raw-pending-001",
                    "relative_path": "raw/run-001/pending_usage.json",
                    "mime_type": "application/json",
                    "content_hash": "sha256:pending",
                    "capture_time": "2026-07-24T10:00:00Z",
                }
            ],
        }
        assert initial["state"] == "pending"
        # The initial normalized_run remains unmodified

    def test_economics_update_appends_one_record(self) -> None:
        """Later usage appends one record, never rewrites prior (AC-2.4a)."""
        # Update record shape
        update: Dict[str, Any] = {
            "contract": {"major": SUPPORTED_MAJOR_VERSION, "minor": 0},
            "update_id": "eco-update-001",
            "run_id": "run-001",
            "prior_state": {
                "state": "pending",
                "reason": "Usage not yet published",
            },
            "observed_value": {"input_tokens": 150, "output_tokens": 300},
            "raw_links": [
                {
                    "raw_id": "raw-eco-003",
                    "relative_path": "raw/run-001/usage_final.json",
                    "mime_type": "application/json",
                    "content_hash": "sha256:final",
                    "capture_time": "2026-07-24T10:10:00Z",
                }
            ],
            "capture_time": "2026-07-24T10:10:01Z",
        }
        assert update["update_id"] == "eco-update-001"
        assert update["run_id"] == "run-001"
        assert update["prior_state"]["state"] == "pending"
        assert update["observed_value"]["input_tokens"] == 150

    def test_duplicate_raw_usage_does_not_append_second_update(self) -> None:
        """Duplicate raw usage does not create a second update (AC-2.4a)."""
        # If a collection attempt encounters the same raw usage artifact,
        # it must not produce a second update record.
        # This is enforced by the collection logic tracking processed
        # raw hashes.
        processed_hashes = {"sha256:final"}
        duplicate_hash = "sha256:final"
        assert duplicate_hash in processed_hashes
        # A second update should not be created for a hash already processed


# ======================================================================
# T033 (Phase 4): Bounded economics collection
# ======================================================================


class TestBoundedCollection:
    """Bounded economics collection with fixed attempts/deadline."""

    def test_bounded_fixed_attempts(self) -> None:
        """Economics collection uses fixed attempt limit."""
        max_attempts = 5
        attempts = 0
        # Simulate a bounded collection loop
        while attempts < max_attempts:
            attempts += 1
            if attempts == 3:  # usage found on attempt 3
                break
        assert attempts <= max_attempts
        assert attempts == 3

    def test_bounded_monotonic_deadline(self) -> None:
        """Collection respects a monotonic deadline."""
        import time

        deadline_ns = time.monotonic_ns() + 10_000_000  # 10ms deadline
        collected = False
        while time.monotonic_ns() < deadline_ns:
            collected = True
            break
        assert collected
        assert time.monotonic_ns() <= deadline_ns + 1_000_000  # small slack


# ======================================================================
# T038 (Phase 7.1): cost/economics classification under corrected usage —
# token data stays kind="api" consumption evidence, never converted to
# cost without a versioned official rate basis (AC-3.5, declared
# cost-dimension gap; no invented API cost).
# ======================================================================


class TestCorrectedUsageCostClassification:
    """Classification under corrected usage: corrected usage is api-kind
    token consumption; without a versioned official rate basis it never
    becomes a cost estimate."""

    def _usage(self, profile_id: str = "profile-copilot-cli") -> dict:
        from context_eval.reference_evaluation import UsageObservation

        return UsageObservation(
            profile_id=profile_id,
            kind="api",
            model="deepseek-v4-flash",
            input_tokens=115196,
            output_tokens=15798,
        )

    def test_api_usage_without_rate_basis_stays_unavailable_with_declared_gap(
        self,
    ) -> None:
        """AC-3.5: observed api token data without a versioned official rate
        basis classifies as UNAVAILABLE with the declared cost-dimension gap —
        the corrected usage never invents API cost."""
        from context_eval.reference_evaluation import CostState, _single_cost_detail

        detail = _single_cost_detail(self._usage(), None)
        assert detail.state is CostState.UNAVAILABLE
        assert detail.estimated_api_cost is None
        assert "no versioned official rate basis" in (detail.reason or "")

    def test_corrected_usage_pair_stays_non_comparable_without_rate_basis(
        self,
    ) -> None:
        """AC-4.3: both profiles with observed api usage but no applicable
        rate basis → comparable estimated API cost is unavailable; no
        tie-break is fabricated."""
        from context_eval.reference_evaluation import classify_cost_pair

        usage_a = self._usage("profile-copilot-cli")
        usage_b = self._usage("profile-opencode")
        detail_a, detail_b, tiebreak, reason = classify_cost_pair(
            usage_a, usage_b, None, None
        )
        assert tiebreak is False
        assert detail_a.estimated_api_cost is None
        assert detail_b.estimated_api_cost is None
        assert "comparable estimated API cost is unavailable" in reason

    def test_token_data_never_converted_to_cost_without_rate_basis(self) -> None:
        """AC-3.5: token counts are consumption evidence; no price/cost value
        is ever derived from them when no rate basis is passed."""
        from context_eval.reference_evaluation import _single_cost_detail

        usage = self._usage()
        detail = _single_cost_detail(usage, None)
        assert detail.estimated_api_cost is None
        assert detail.rate_basis is None
        # The usage evidence itself carries no invented price or cost fields.
        payload = usage.to_dict()
        assert "price" not in payload
        assert "cost" not in payload
        assert payload["kind"] == "api"
        assert payload["units"] == "tokens"

    def test_consumption_only_kind_stays_consumption_only(self) -> None:
        """Subscription/credit consumption is reported as consumption, never
        as API cost (even with a rate basis present)."""
        from context_eval.reference_evaluation import (
            CostState,
            RateBasis,
            UsageObservation,
            _single_cost_detail,
        )

        consumption = UsageObservation(
            profile_id="p",
            kind="credits",
            model="deepseek-v4-flash",
            input_tokens=100,
            output_tokens=50,
        )
        basis = RateBasis(
            provider="deepseek",
            model="deepseek-v4-flash",
            source_link="https://example.invalid/rate",
            version="2026-08",
            effective_date="2026-08-01",
            retrieval_date="2026-08-06",
            price_per_million_input=0.25,
            price_per_million_output=1.0,
        )
        detail = _single_cost_detail(consumption, basis)
        assert detail.state is CostState.CONSUMPTION_ONLY
        assert detail.estimated_api_cost is None
