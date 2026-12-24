"""Deterministic fixture coverage for the reference-evaluation flow.

Covers AC-1.1..AC-1.4 (T002), AC-2.1..AC-2.4 (T007), AC-3.1..AC-3.4 (T015),
and AC-4.1..AC-4.6 (T021) of the reference-evaluation specification. All
scenarios are deterministic: no live harness, no credentials, no network.
"""

from __future__ import annotations

import dataclasses
import json
import sys

import pytest

from context_eval.pack_contract import PackManifest
from context_eval.reference_evaluation import (
    PLANNED_ATTEMPT_BUDGET,
    SELECTED_TASK_IDS,
    AttemptOutcomeKind,
    AttemptSchedule,
    CommonOuterBoundary,
    ComparabilityDeclaration,
    ComparisonClass,
    CostDetail,
    CostState,
    DecisionRecord,
    ModelProviderConfig,
    PolicyVerdict,
    PreflightBlocker,
    ProfileAggregate,
    ProfilePreflight,
    RateBasis,
    RawAttemptResult,
    ReferencePack,
    ReferenceTask,
    SetupProfile,
    UsageObservation,
    VerifierInvocationResult,
    aggregate_by_profile,
    build_schedule,
    classify_cost_pair,
    evaluate_reference_policy,
    preflight_profile,
    render_brief_markdown,
    run_reference_evaluation,
    validate_native_restrictions,
    validate_reference_pack,
)

# ---------------------------------------------------------------------------
# Fixture factories
# ---------------------------------------------------------------------------


def _task(task_id: str, pr: str) -> ReferenceTask:
    return ReferenceTask(
        task_id=task_id,
        upstream_pr=pr,
        base_revision=f"{task_id}-base",
        solution_revision=f"{task_id}-solution",
        sealed_selector=f"selector-{task_id}",
        nearby_checks=(f"{task_id}-check-a", f"{task_id}-check-b"),
    )


def _pack(
    *,
    resolved_revision: str = "a1b2c3d4",
    task_ids: tuple[str, ...] | None = None,
) -> ReferencePack:
    ids = task_ids or SELECTED_TASK_IDS
    prs = ("#2909", "#2903", "#2902", "#2937")
    tasks = tuple(_task(tid, prs[i]) for i, tid in enumerate(ids))
    return ReferencePack(
        declared_source="https://example.invalid/context-eval-reference-pack",
        requested_revision="v1.0.0",
        resolved_revision=resolved_revision,
        tasks=tasks,
    )


def _profile(profile_id: str, harness: str) -> SetupProfile:
    return SetupProfile(
        profile_id=profile_id,
        harness=harness,
        model_provider=ModelProviderConfig(
            model="deepseek-v4-pro",
            provider="deepseek",
            api_base="https://api.example.invalid",
            configuration_version="2026-08",
        ),
        repository_context="repo: context-eval@8ea5513",
        environment={"LANG": "C.UTF-8"},
        permissions_posture="workspace_only",
        network_posture="no_external_network",
        native_restrictions=(),
    )


def _profiles() -> tuple[SetupProfile, SetupProfile]:
    return (
        _profile("profile-copilot-cli", "github-copilot-cli"),
        _profile("profile-opencode", "opencode"),
    )


def _boundary() -> CommonOuterBoundary:
    return CommonOuterBoundary(
        write_access="workspace_only",
        allowed_commands=("git", "python3", "pytest"),
        network_posture="no_external_network",
        timeout_seconds=300.0,
        credential_forwarding=False,
    )


def _declaration() -> ComparabilityDeclaration:
    return ComparabilityDeclaration(
        items={
            "model_identity": (ComparisonClass.DECISION_CRITICAL, "deepseek-v4-pro"),
            "provider_identity": (ComparisonClass.DECISION_CRITICAL, "deepseek"),
            "repository_context": (
                ComparisonClass.DECISION_CRITICAL,
                "context-eval@8ea5513",
            ),
            "outer_boundary": (
                ComparisonClass.DECISION_CRITICAL,
                "no_external_network/workspace_only",
            ),
            "shell_theme": (
                ComparisonClass.DECLARED_NONCRITICAL,
                "copilot:default / opencode:default",
            ),
        }
    )


def _owner() -> DecisionRecord:
    return DecisionRecord(
        owner="reference-team",
        owner_type="human_team_role",
        adoption_state="pending_human_decision",
        rationale="first public reference decision for the reference team",
        reconsideration_trigger="12 weeks from publication or next marshmallow release",
        created_at="2026-08-01T00:00:00Z",
    )


def _passing_preflight(profile: SetupProfile) -> ProfilePreflight:
    return preflight_profile(
        profile,
        observed_model=profile.model_provider.model,
        observed_provider=profile.model_provider.provider,
        repository_context=profile.repository_context,
        environment=dict(profile.environment),
        permissions_posture=profile.permissions_posture,
        network_posture=profile.network_posture,
    )


def _success_executor(patch_text: str = "def fix(): return 42"):
    """An attempt executor that always completes with a captured patch."""

    def _exec(entry, workspace):
        return RawAttemptResult(
            status="success",
            detail="completed",
            patch_text=patch_text,
            elapsed_seconds=1.5,
        )

    return _exec


def _verifier(*, selector_passed: bool = True, check_pass: bool = True):
    """A deterministic verifier that passes or fails every check."""

    def _invoke(
        attempt_id,
        task_id,
        profile_id,
        attempt_index,
        patch_text,
        sealed_selector,
        nearby_checks,
        verifier_workspace,
    ):
        return VerifierInvocationResult(
            status="verified" if selector_passed and check_pass else "failed",
            selector_passed=selector_passed,
            checks_passed=tuple((c, check_pass) for c in nearby_checks),
            detail="deterministic fixture verifier",
        )

    return _invoke


def _run(
    run_root,
    *,
    executor=None,
    probe=None,
    verifier=None,
    pack=None,
    profiles=None,
    publish=True,
    rate_bases=None,
):
    """Convenience wrapper: run a full reference evaluation with defaults."""
    p1, p2 = profiles or _profiles()
    return run_reference_evaluation(
        run_id="ref-run-1",
        run_root=run_root,
        pack=pack or _pack(),
        profiles=(p1, p2),
        comparability=_declaration(),
        boundary=_boundary(),
        decision_owner=_owner(),
        preflight_probe=probe or (lambda profile: _passing_preflight(profile)),
        attempt_executor=executor or _success_executor(),
        verifier_invoker=verifier or _verifier(),
        publish=publish,
        rate_bases=rate_bases,
    )


# ---------------------------------------------------------------------------
# AC-1.1: fixed 4 tasks x 3 attempts x 2 profiles schedule (T002)
# ---------------------------------------------------------------------------


def test_schedule_has_exactly_24_planned_attempts():
    """AC-1.1: the declared budget is 4 tasks x 3 attempts x 2 profiles."""
    assert PLANNED_ATTEMPT_BUDGET == 24
    schedule = build_schedule(_pack(), _profiles())
    assert isinstance(schedule, AttemptSchedule)
    assert schedule.planned_budget == 24
    assert len(schedule.entries) == 24
    sequences = [e.sequence for e in schedule.entries]
    assert sequences == list(range(1, 25))


def test_schedule_assigns_three_attempts_per_task_per_profile():
    """AC-1.1: each (task, profile) pair gets exactly three attempts."""
    schedule = build_schedule(_pack(), _profiles())
    counts: dict[tuple[str, str], list[int]] = {}
    for entry in schedule.entries:
        counts.setdefault((entry.task_id, entry.profile_id), []).append(
            entry.attempt_index
        )
    assert len(counts) == 8  # 4 tasks x 2 profiles
    for key, indexes in counts.items():
        assert sorted(indexes) == [1, 2, 3], key
    assert {e.profile_id for e in schedule.entries} == {
        "profile-copilot-cli",
        "profile-opencode",
    }


def test_completed_run_executes_the_full_24_attempt_budget(tmp_path):
    """AC-1.1: a passing preflight leads to exactly 24 executed attempts."""
    result = _run(tmp_path)
    assert result.status == "completed"
    assert result.blocker is None
    assert result.schedule is not None
    assert len(result.schedule.entries) == 24
    assert len(result.ledger) == 24
    for entry in result.ledger:
        assert entry.outcome_kind == AttemptOutcomeKind.VERIFIED_SUCCESS


def test_schedule_is_built_only_after_preflight_passes(tmp_path):
    """The schedule is constructed only after preflight; a blocked preflight
    produces no schedule and no agent workspaces."""
    blocked_probe = lambda profile: dataclasses.replace(  # noqa: E731
        _passing_preflight(profile),
        blocker=PreflightBlocker(
            code="MODEL_IDENTITY_MISMATCH",
            message=f"{profile.profile_id} observed model differs from declared",
        ),
    )
    result = _run(tmp_path, probe=blocked_probe)
    assert result.status == "blocked"
    assert result.schedule is None
    assert result.ledger == ()
    assert not (tmp_path / "agent_workspaces").exists()
    assert not (tmp_path / "verifier_workspaces").exists()


# ---------------------------------------------------------------------------
# AC-1.2: declared repository context and observed conditions (T002)
# ---------------------------------------------------------------------------


def test_attempts_use_declared_repository_context_and_record_conditions(tmp_path):
    """AC-1.2: every attempt runs with the same declared native repository
    context and records its observed conditions."""
    result = _run(tmp_path)
    for entry in result.ledger:
        profile = "profile-copilot-cli" if "copilot" in entry.profile_id else "profile-opencode"
        assert entry.repository_context == _profile(entry.profile_id, "x").repository_context
        assert entry.sandbox.enforced is True
        assert entry.sandbox.boundary.network_posture == "no_external_network"
        assert entry.sandbox.boundary.credential_forwarding is False
        assert profile in entry.profile_id


def test_preflight_records_observed_model_provider_and_posture(tmp_path):
    """AC-1.2: preflight records model/provider identity, repository context,
    environment, and permissions/network posture for both profiles."""
    result = _run(tmp_path)
    assert set(result.preflight_records) == {"profile-copilot-cli", "profile-opencode"}
    for profile_id, record in result.preflight_records.items():
        assert record.observed_model == "deepseek-v4-pro"
        assert record.observed_provider == "deepseek"
        assert record.repository_context.startswith("repo:")
        assert record.environment == {"LANG": "C.UTF-8"}
        assert record.permissions_posture == "workspace_only"
        assert record.network_posture == "no_external_network"
        assert record.blocker is None


# ---------------------------------------------------------------------------
# AC-1.3: specific compatibility/blocker outcome, no substitution (T002)
# ---------------------------------------------------------------------------


def test_model_identity_mismatch_is_a_specific_blocker_without_substitution(tmp_path):
    """AC-1.3: an observable model identity mismatch produces a specific
    structured blocker; the run never substitutes a profile, model, or claim."""
    probe = lambda profile: dataclasses.replace(  # noqa: E731
        _passing_preflight(profile),
        observed_model="some-other-model",
        blocker=PreflightBlocker(
            code="MODEL_IDENTITY_MISMATCH",
            message=(
                f"{profile.profile_id} observed model 'some-other-model' does not "
                f"match declared 'deepseek-v4-pro'"
            ),
        ),
    )
    result = _run(tmp_path, probe=probe)
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "MODEL_IDENTITY_MISMATCH"
    assert result.schedule is None
    assert result.ledger == ()
    # No substitution: no attempt, no profile renamed, no verified successes.
    assert result.aggregates == {}
    assert result.brief.verified_successes == {}
    assert "some-other-model" not in {p.model_provider.model for p in _profiles()}
    assert result.brief.policy.recommendation is None
    assert result.brief.policy.critical_failure == result.blocker.message


def test_missing_critical_capability_blocks_before_attempts(tmp_path):
    """AC-1.3: an unsupported required capability (e.g. usage evidence) is a
    specific blocker rather than a substituted comparison."""
    probe = lambda profile: dataclasses.replace(  # noqa: E731
        _passing_preflight(profile),
        capability_gaps=("usage_evidence_unavailable",),
        blocker=PreflightBlocker(
            code="CRITICAL_CAPABILITY_MISSING",
            message=f"{profile.profile_id} cannot expose required usage evidence",
        ),
    )
    result = _run(tmp_path, probe=probe)
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "CRITICAL_CAPABILITY_MISSING"
    assert result.schedule is None
    assert result.ledger == ()


def test_preflight_profile_function_detects_identity_mismatch():
    """The preflight builder itself detects declared/observed identity
    mismatch and emits a structured blocker."""
    profile = _profile("profile-copilot-cli", "github-copilot-cli")
    preflight = preflight_profile(
        profile,
        observed_model="gpt-5.2",
        observed_provider=profile.model_provider.provider,
        repository_context=profile.repository_context,
        environment={},
        permissions_posture="workspace_only",
        network_posture="no_external_network",
    )
    assert preflight.blocker is not None
    assert preflight.blocker.code == "MODEL_IDENTITY_MISMATCH"
    assert "deepseek-v4-pro" in preflight.blocker.message
    assert "gpt-5.2" in preflight.blocker.message


# ---------------------------------------------------------------------------
# AC-1.4: failure outcomes are retained as structured evidence (T002)
# ---------------------------------------------------------------------------


def _sequence_executor(results):
    """An attempt executor that returns the given results in schedule order.

    Exception items are raised (simulating an interrupted attempt).
    """
    iterator = iter(results)

    def _exec(entry, workspace):
        try:
            item = next(iterator)
        except StopIteration:
            return RawAttemptResult(status="success", detail="ok", patch_text="p")
        if isinstance(item, Exception):
            raise item
        return item

    return _exec


def test_non_blocking_failures_are_retained_never_verified_success(tmp_path):
    """AC-1.4: timeout, malformed output, missing capability, and interruption
    are retained as structured attempt evidence and never count as success."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    results = [ok] * (PLANNED_ATTEMPT_BUDGET - 4)
    results.append(RawAttemptResult(status="timeout", detail="attempt deadline exceeded"))
    results.append(RawAttemptResult(status="malformed", detail="output failed validation"))
    results.append(RawAttemptResult(status="missing_capability", detail="no usage evidence"))
    interrupted = RuntimeError("interrupted after partial raw evidence capture")
    executor = _sequence_executor(results + [interrupted])
    result = _run(tmp_path, executor=executor)
    assert result.status == "completed"
    assert len(result.ledger) == 24
    kinds = {e.outcome_kind for e in result.ledger}
    assert kinds == {
        AttemptOutcomeKind.VERIFIED_SUCCESS,
        AttemptOutcomeKind.TIMEOUT,
        AttemptOutcomeKind.MALFORMED_OUTPUT,
        AttemptOutcomeKind.MISSING_CAPABILITY,
        AttemptOutcomeKind.INTERRUPTED,
    }
    assert sum(1 for e in result.ledger if e.outcome_kind == AttemptOutcomeKind.TIMEOUT) == 1
    assert sum(1 for e in result.ledger if e.outcome_kind == AttemptOutcomeKind.MALFORMED_OUTPUT) == 1
    assert sum(1 for e in result.ledger if e.outcome_kind == AttemptOutcomeKind.MISSING_CAPABILITY) == 1
    assert sum(1 for e in result.ledger if e.outcome_kind == AttemptOutcomeKind.INTERRUPTED) == 1
    # Only the 20 genuine successes count as verified.
    for aggregate in result.aggregates.values():
        assert aggregate.verified_successes + aggregate.incomplete == 12
    total_verified = sum(a.verified_successes for a in result.aggregates.values())
    assert total_verified == 20


def test_unresolved_revision_blocks_the_affected_run_with_evidence(tmp_path):
    """Edge: an unresolved task revision terminates the run with provenance
    evidence; the run does not continue against an unspecified revision."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    results = [ok] * (PLANNED_ATTEMPT_BUDGET - 2)
    results.append(
        RawAttemptResult(
            status="unresolved_revision",
            detail="task marshmallow-pr-2937 revision differs from declared",
        )
    )
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "UNRESOLVED_REVISION"
    assert len(result.ledger) == 23
    assert result.ledger[-1].outcome_kind == AttemptOutcomeKind.UNRESOLVED_REVISION
    assert result.ledger[-1].block_reason is not None
    # The final scheduled attempt never ran and is reported as missing.
    missing = sum(a.missing_attempts for a in result.aggregates.values())
    assert missing == 1
    assert result.brief.policy.no_recommendation_reason is not None


def test_non_comparable_profile_outcome_blocks_and_is_retained(tmp_path):
    """Edge: an attempt that exposes a non-comparable profile condition is
    retained and the run issues a blocker rather than a comparative winner."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    results = [ok] * (PLANNED_ATTEMPT_BUDGET - 1)
    results.append(
        RawAttemptResult(
            status="non_comparable_profile",
            detail="profile-copilot-cli permissions posture differs from declared",
        )
    )
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "NON_COMPARABLE_PROFILE"
    assert len(result.ledger) == 24
    assert result.ledger[-1].outcome_kind == AttemptOutcomeKind.NON_COMPARABLE_PROFILE
    assert result.brief.policy.recommendation is None


def test_unresolved_pack_revision_blocks_before_scheduling(tmp_path):
    """Edge: an unresolved or missing pack revision blocks the affected run."""
    pack = _pack(resolved_revision="")
    blocker = validate_reference_pack(pack)
    assert blocker is not None
    assert blocker.code == "UNRESOLVED_REFERENCE_PACK"
    result = _run(tmp_path, pack=pack)
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "UNRESOLVED_REFERENCE_PACK"
    assert result.schedule is None
    assert result.ledger == ()


def test_pack_with_wrong_task_set_is_rejected():
    """The four-task pack identity is validated: a different task set cannot
    be silently scheduled as the selected reference pack."""
    bad = _pack(task_ids=("marshmallow-pr-9999",) + SELECTED_TASK_IDS[1:])
    blocker = validate_reference_pack(bad)
    assert blocker is not None
    assert "marshmallow-pr-2909" in blocker.message


# ---------------------------------------------------------------------------
# AC-2.1..AC-2.4: isolated deterministic verification (T007)
# ---------------------------------------------------------------------------


def test_agent_and_verifier_workspaces_are_distinct_and_disposable(tmp_path):
    """AC-2.1: verification uses a fresh disposable verifier workspace, never
    the agent workspace or an active checkout."""
    agent_workspaces: list = []
    verifier_workspaces: list = []

    def _exec(entry, workspace):
        agent_workspaces.append(workspace)
        return RawAttemptResult(status="success", detail="ok", patch_text="patch", elapsed_seconds=1.0)

    def _ver(attempt_id, task_id, profile_id, attempt_index, patch_text, sealed_selector, nearby_checks, verifier_workspace):
        verifier_workspaces.append(verifier_workspace)
        return VerifierInvocationResult(
            status="verified",
            selector_passed=True,
            checks_passed=tuple((c, True) for c in nearby_checks),
        )

    result = _run(tmp_path, executor=_exec, verifier=_ver)
    assert result.status == "completed"
    assert len(agent_workspaces) == 24
    assert len(verifier_workspaces) == 24
    for agent_ws, verifier_ws in zip(agent_workspaces, verifier_workspaces):
        assert agent_ws != verifier_ws
        assert "agent_workspaces" in agent_ws.parts
        assert "verifier_workspaces" in verifier_ws.parts
    # Disposable: both workspace families are cleaned up after the run.
    assert not (tmp_path / "agent_workspaces").exists()
    assert not (tmp_path / "verifier_workspaces").exists()


def test_verifier_receives_only_captured_patch_selector_and_nearby_checks(tmp_path):
    """AC-2.2: only the captured patch plus the sealed selector and declared
    nearby checks are supplied to the verifier."""
    received: list[tuple] = []

    def _ver(attempt_id, task_id, profile_id, attempt_index, patch_text, sealed_selector, nearby_checks, verifier_workspace):
        received.append((patch_text, sealed_selector, nearby_checks, task_id))
        return VerifierInvocationResult(
            status="verified",
            selector_passed=True,
            checks_passed=tuple((c, True) for c in nearby_checks),
        )

    result = _run(tmp_path, executor=_success_executor(patch_text="PATCH-42"), verifier=_ver)
    assert result.status == "completed"
    assert len(received) == 24
    for patch_text, selector, checks, task_id in received:
        assert patch_text == "PATCH-42"
        assert selector == f"selector-{task_id}"
        assert checks == (f"{task_id}-check-a", f"{task_id}-check-b")


def test_verifier_outcome_is_authoritative_not_agent_workspace_tests(tmp_path):
    """AC-2.3: the fresh-verifier outcome is the authoritative functional
    result; agent-workspace tests are advisory only."""
    def _exec_with_agent_pass(entry, workspace):
        (workspace / "agent_tests.txt").write_text("agent-side tests pass")
        return RawAttemptResult(status="success", detail="ok", patch_text="patch", elapsed_seconds=1.0)

    failing_verifier = _verifier(selector_passed=False, check_pass=False)
    result = _run(tmp_path, executor=_exec_with_agent_pass, verifier=failing_verifier)
    assert len(result.ledger) == 24
    assert all(e.outcome_kind == AttemptOutcomeKind.DETERMINISTIC_CHECK_FAILED for e in result.ledger)
    assert all(a.verified_successes == 0 for a in result.aggregates.values())

    def _exec_with_agent_fail(entry, workspace):
        (workspace / "agent_tests.txt").write_text("agent-side tests fail")
        return RawAttemptResult(status="success", detail="ok", patch_text="patch", elapsed_seconds=1.0)

    passing_verifier = _verifier()
    result = _run(tmp_path, executor=_exec_with_agent_fail, verifier=passing_verifier)
    assert all(e.outcome_kind == AttemptOutcomeKind.VERIFIED_SUCCESS for e in result.ledger)


@pytest.mark.parametrize(
    "verifier_status,expected_kind",
    [
        ("patch_application_failed", AttemptOutcomeKind.PATCH_APPLICATION_FAILED),
        ("setup_failure", AttemptOutcomeKind.VERIFIER_SETUP_FAILURE),
        ("cleanup_failure", AttemptOutcomeKind.VERIFIER_CLEANUP_FAILURE),
        ("selector_unavailable", AttemptOutcomeKind.SELECTOR_UNAVAILABLE),
        ("check_unavailable", AttemptOutcomeKind.CHECK_UNAVAILABLE),
    ],
)
def test_verifier_failures_are_explicit_non_success_records(tmp_path, verifier_status, expected_kind):
    """AC-2.4: patch application, setup, cleanup, selector, and check failures
    each produce an explicit verifier outcome and never count as success."""
    def _ver(*args):
        return VerifierInvocationResult(status=verifier_status, detail=verifier_status)

    result = _run(tmp_path, verifier=_ver)
    assert len(result.ledger) == 24
    for entry in result.ledger:
        assert entry.outcome_kind == expected_kind
        assert entry.verifier is not None
        assert entry.verifier.authoritative is False
        assert entry.verifier.failure_code == verifier_status.upper()
    assert all(a.verified_successes == 0 for a in result.aggregates.values())


def test_no_patch_attempt_gets_non_success_record_without_verifier(tmp_path):
    """Edge: an attempt with no patch receives a deterministic non-success
    record and never reaches the verifier."""
    def _exec(entry, workspace):
        return RawAttemptResult(status="success", detail="completed", patch_text=None)

    result = _run(tmp_path, executor=_exec)
    assert len(result.ledger) == 24
    assert all(e.outcome_kind == AttemptOutcomeKind.NO_PATCH for e in result.ledger)
    assert all(e.verifier is None for e in result.ledger)


def test_sealed_assets_are_never_exposed_to_agent_workspaces(tmp_path):
    """Edge: sealed verifier assets stay outside every agent workspace."""
    sealed_dir = tmp_path / "sealed"
    sealed_dir.mkdir()
    (sealed_dir / "selector-2909.json").write_text("SEALED-CONTENT")
    observed_contents: list[list[str]] = []

    def _exec(entry, workspace):
        observed_contents.append(sorted(p.name for p in workspace.iterdir()))
        return RawAttemptResult(status="success", detail="ok", patch_text="patch", elapsed_seconds=1.0)

    _run(tmp_path, executor=_exec)
    assert len(observed_contents) == 24
    for names in observed_contents:
        assert "selector-2909.json" not in names
        assert not any(name.startswith("selector-") for name in names)


def test_active_checkout_is_never_used_as_workspace(tmp_path):
    """Edge: an active developer checkout cannot be reused for attempts."""
    active_checkout = tmp_path / "active_checkout"
    active_checkout.mkdir()
    (active_checkout / "MARKER").write_text("do not touch")
    used: list = []

    def _exec(entry, workspace):
        used.append(workspace)
        return RawAttemptResult(status="success", detail="ok", patch_text="patch", elapsed_seconds=1.0)

    _run(tmp_path, executor=_exec)
    for workspace in used:
        assert workspace != active_checkout
        assert not (workspace / "MARKER").exists()


def test_common_outer_boundary_and_additive_native_restrictions_recorded(tmp_path):
    """T008: the same enforced outer boundary is recorded for both profiles
    and additive native restrictions are retained."""
    p1, p2 = _profiles()
    p2 = dataclasses.replace(p2, native_restrictions=("network: loopback_only",))
    result = _run(tmp_path, profiles=(p1, p2))
    assert result.status == "completed"
    for entry in result.ledger:
        assert entry.sandbox.enforced is True
        assert entry.sandbox.boundary.write_access == "workspace_only"
        assert entry.sandbox.boundary.allowed_commands == ("git", "python3", "pytest")
        assert entry.sandbox.boundary.network_posture == "no_external_network"
        assert entry.sandbox.boundary.timeout_seconds == 300.0
        assert entry.sandbox.boundary.credential_forwarding is False
        if entry.profile_id == "profile-opencode":
            assert entry.sandbox.native_restrictions == ("network: loopback_only",)
        else:
            assert entry.sandbox.native_restrictions == ()


@pytest.mark.parametrize(
    "restriction",
    ["network: full", "write_access: any", "credential_forwarding: true", "timeout_seconds: 0"],
)
def test_one_sided_relaxation_is_rejected_as_blocker(tmp_path, restriction):
    """T008: native controls cannot relax the common outer boundary; a
    relaxation attempt is a documented blocker, never a one-sided exception."""
    p1, p2 = _profiles()
    p2 = dataclasses.replace(p2, native_restrictions=(restriction,))
    result = _run(tmp_path, profiles=(p1, p2))
    assert result.status == "blocked"
    assert result.blocker is not None
    assert result.blocker.code == "SANDBOX_RELAXATION_REJECTED"
    assert result.schedule is None
    assert result.ledger == ()


def test_validate_native_restrictions_unit():
    """T008: validate_native_restrictions records additive restrictions and
    rejects relaxation with a specific reason."""
    boundary = _boundary()
    ok, recorded, failure = validate_native_restrictions(
        _profile("profile-opencode", "opencode"), boundary
    )
    assert ok is True
    assert recorded == ()
    assert failure is None
    p2 = dataclasses.replace(
        _profile("profile-opencode", "opencode"),
        native_restrictions=("network: loopback_only",),
    )
    ok, recorded, failure = validate_native_restrictions(p2, boundary)
    assert ok is True
    assert recorded == ("network: loopback_only",)
    p3 = dataclasses.replace(
        _profile("profile-opencode", "opencode"),
        native_restrictions=("network: full",),
    )
    ok, recorded, failure = validate_native_restrictions(p3, boundary)
    assert ok is False
    assert failure is not None
    assert "relax" in failure


@pytest.mark.parametrize(
    "restriction",
    [
        "",  # empty string is harmless, should not trigger relaxation
        "network",  # bare key without colon must not crash the parser
        "network:",  # colon with no value is a no-op
        "network: no_external_network",  # exact boundary match is non-relaxing
        "network: loopback_only",  # additive restriction
    ],
)
def test_validate_native_restrictions_non_relaxing_edge_cases(restriction):
    """T008: restrictions matching or tighter than the boundary are accepted
    and malformed restriction formats never crash the relaxation parser."""
    boundary = _boundary()
    p = dataclasses.replace(
        _profile("profile-opencode", "opencode"),
        native_restrictions=(restriction,),
    )
    ok, recorded, failure = validate_native_restrictions(p, boundary)
    assert ok is True
    assert recorded == (restriction,)
    assert failure is None


# ---------------------------------------------------------------------------
# T010/T011: external pack process boundary and isolation guard
# ---------------------------------------------------------------------------

_VERIFY_RECORD_SCRIPT = (
    "import sys,json,os; r=json.loads(sys.stdin.read()); "
    "out=os.environ.get('FAKE_PACK_OUT'); f=open(out,'a') if out else None; "
    "f and f.write(json.dumps(r)+'\\n'); f and f.close(); "
    "checks={c:'pass' for c in r.get('nearby_checks',[])}; "
    "print(json.dumps({'protocol':{'major':1,'minor':0}, "
    "'request_id':r['request_id'], 'operation':r['operation'], "
    "'outcome':'success', 'result':{'verdicts':{'selector':'pass',"
    "'checks':checks},'metrics':{'ok':1}}}))"
)


def _verify_manifest() -> PackManifest:
    from context_eval.pack_contract import PackManifest

    return PackManifest(
        identity="marshmallow-reference-pack",
        version="1.0.0",
        contract={"major": 1, "minor": 0},
        fixtures={t: t for t in SELECTED_TASK_IDS},
        tasks={t: t for t in SELECTED_TASK_IDS},
        command=(sys.executable, "-c", _VERIFY_RECORD_SCRIPT),
        operations=frozenset({"verify"}),
        deadline_seconds=5,
    )


def _pack_request(**overrides) -> dict:
    base = {
        "run_id": "ref-run-1",
        "resolved_pack": {"declared_source": "x", "resolved_revision": "abc"},
        "fixture": "f",
        "task": "t",
        "workspace": "/tmp/ws",
        "normalized_artifacts": {},
        "execution_result": {},
        "transcript_links": [],
    }
    base.update(overrides)
    return base


def test_verifier_invokes_pack_only_through_process_boundary(tmp_path, monkeypatch):
    """T010: the verifier reaches the external pack only through the existing
    process boundary and supplies only patch, selector, and nearby checks."""
    from context_eval.reference_evaluation import pack_boundary_verifier_invoker

    out_path = tmp_path / "pack_requests.jsonl"
    monkeypatch.setenv("FAKE_PACK_OUT", str(out_path))
    manifest = _verify_manifest()
    invoker = pack_boundary_verifier_invoker(
        manifest,
        run_id="ref-run-1",
        cwd=tmp_path,
        resolved_pack={"declared_source": "x", "resolved_revision": "abc"},
    )
    result = _run(tmp_path, executor=_success_executor(patch_text="PATCH-CONTENT"), verifier=invoker)
    assert result.status == "completed"
    assert all(e.outcome_kind == AttemptOutcomeKind.VERIFIED_SUCCESS for e in result.ledger)

    requests = [
        json.loads(line)
        for line in out_path.read_text().splitlines()
        if line.strip()
    ]
    assert len(requests) == 24
    for request in requests:
        assert request["workspace_kind"] == "verifier"
        assert request["captured_patch"] == "PATCH-CONTENT"
        assert request["sealed_selector"].startswith("selector-")
        assert len(request["nearby_checks"]) == 2
        assert "verifier_only_assets" not in request
        assert "agent_workspaces" not in request["workspace"]
        assert "verifier_workspaces" in request["workspace"]


def test_pack_protocol_rejects_verifier_only_exposure_to_agent_workspace(tmp_path):
    """T011: the process boundary rejects requests that would expose
    verifier-only assets to an agent workspace."""
    from context_eval.pack_contract import PackFailure
    from context_eval.pack_protocol import invoke_extension

    manifest = _verify_manifest()
    result = invoke_extension(
        manifest,
        "verify",
        _pack_request(
            workspace_kind="agent",
            sealed_selector="selector-marshmallow-pr-2909",
            captured_patch="PATCH",
            nearby_checks=["check-a"],
        ),
        cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.phase == "isolation"
    assert "verifier-only" in result.reason
    assert "sealed_selector" in result.reason
    # The extension subprocess is never launched for a rejected request.
    assert not (tmp_path / "pack_requests.jsonl").exists()


def test_pack_protocol_verifier_request_requires_captured_patch(tmp_path):
    """T011: a verifier-workspace request without the captured patch fails."""
    from context_eval.pack_contract import PackFailure
    from context_eval.pack_protocol import invoke_extension

    result = invoke_extension(
        _verify_manifest(),
        "verify",
        _pack_request(workspace_kind="verifier", sealed_selector="s"),
        cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "request"
    assert "captured patch" in result.reason


def test_pack_protocol_accepts_legacy_requests_without_workspace_kind(tmp_path):
    """T011: requests without a declared workspace_kind remain accepted."""
    from context_eval.pack_contract import ExtensionResult
    from context_eval.pack_protocol import invoke_extension

    result = invoke_extension(
        _verify_manifest(),
        "verify",
        _pack_request(),
        cwd=tmp_path,
    )
    assert isinstance(result, ExtensionResult)


# ---------------------------------------------------------------------------
# AC-3.1..AC-3.4: provenance ledger and auditable brief (T015)
# ---------------------------------------------------------------------------


def test_ledger_retains_full_provenance_per_attempt(tmp_path):
    """AC-3.1: task-, attempt-, profile-, sandbox-, time-, verifier-, usage-,
    and capability-gap provenance is retained for every attempt."""
    executor = _sequence_executor(
        [RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=2.5)] * 24
    )
    result = _run(tmp_path, executor=executor)
    assert result.status == "completed"
    for entry in result.ledger:
        assert entry.attempt_id.startswith("ref-run-1-")
        assert entry.task_id in SELECTED_TASK_IDS
        assert entry.profile_id in {"profile-copilot-cli", "profile-opencode"}
        assert 1 <= entry.attempt_index <= 3
        assert entry.sandbox.boundary.network_posture == "no_external_network"
        assert entry.repository_context.startswith("repo:")
        assert entry.outcome_kind is AttemptOutcomeKind.VERIFIED_SUCCESS
        assert entry.elapsed_seconds == 2.5
        assert entry.verifier is not None
        assert entry.verifier.authoritative is True
        assert entry.capability_gaps == ()
        assert entry.capture_time
        # Raw evidence is linked (captured patch artifact).
        assert len(entry.raw_links) >= 1
        assert entry.raw_links[0]["relative_path"].startswith("raw/")


def test_published_ledger_retains_resolved_pack_and_task_revisions(tmp_path):
    """AC-3.1: the published ledger carries resolved pack/task revision
    provenance together with the attempt evidence."""
    _run(tmp_path)
    ledger_path = tmp_path / "reference_ledger.json"
    assert ledger_path.exists()
    published = json.loads(ledger_path.read_text())
    assert published["run_id"] == "ref-run-1"
    provenance = published.get("provenance", {})
    assert provenance["pack"]["resolved_revision"] == "a1b2c3d4"
    task_ids = {t["task_id"] for t in provenance["tasks"]}
    assert task_ids == set(SELECTED_TASK_IDS)
    assert len(published["entries"]) == 24


def test_aggregation_retains_all_profiles_when_one_fails(tmp_path):
    """AC-3.2: a failing profile is aggregated with its attempted evidence and
    reported as no verified successes rather than omitted."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    timeout = RawAttemptResult(status="timeout", detail="deadline exceeded")
    results = [ok] * 12 + [timeout] * 12  # profile-a succeeds, profile-b times out
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "completed"
    assert set(result.aggregates) == {"profile-copilot-cli", "profile-opencode"}
    assert result.aggregates["profile-copilot-cli"].verified_successes == 12
    assert result.aggregates["profile-opencode"].verified_successes == 0
    assert result.aggregates["profile-opencode"].incomplete == 12
    assert result.brief.verified_successes == {
        "profile-copilot-cli": 12,
        "profile-opencode": 0,
    }
    # per-task map for the failing profile is present with zeros, not omitted
    assert result.brief.per_task_successes["profile-opencode"] == {
        task_id: 0 for task_id in SELECTED_TASK_IDS
    }


def test_aggregation_reports_missing_attempts_after_terminal_blocker(tmp_path):
    """Edge: only a subset of the 24 planned attempts can run before a
    terminal blocker; the brief identifies the missing attempts."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    results = [ok] * (PLANNED_ATTEMPT_BUDGET - 6)
    results.append(
        RawAttemptResult(
            status="non_comparable_profile",
            detail="profile-b exposed permissions differ from declared",
        )
    )
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "blocked"
    missing = sum(a.missing_attempts for a in result.aggregates.values())
    assert missing == 5
    assert any("did not run" in item for item in result.brief.uncertainty)
    assert result.brief.policy.no_recommendation_reason is not None


def test_invalid_normalized_records_are_retained_not_silently_dropped():
    """Error: invalid normalized records are recorded as invalid evidence and
    never silently discarded or counted as success."""
    ledger_entries = _valid_ledger_entries(2)
    malformed = {"profile_id": "profile-copilot-cli"}  # missing required fields
    bad_kind = {
        "attempt_id": "bad-1",
        "task_id": "marshmallow-pr-2909",
        "profile_id": "profile-opencode",
        "attempt_index": 1,
        "outcome_kind": "not-a-real-kind",
    }
    aggregates, invalid = aggregate_by_profile(
        tuple(ledger_entries) + (malformed, bad_kind), None
    )
    assert len(invalid) == 2
    assert aggregates["profile-copilot-cli"].invalid_evidence == 1
    assert aggregates["profile-copilot-cli"].verified_successes == 2
    # The invalid profile record is retained as invalid evidence, never as a
    # verified success and never silently dropped.
    assert aggregates["profile-opencode"].invalid_evidence == 1
    assert aggregates["profile-opencode"].verified_successes == 0


def _valid_ledger_entries(count: int) -> list[dict]:
    """Build valid ledger entry dicts for aggregation tests."""

    entries = []
    for index in range(count):
        entry = _run_ledger_entry_fixture(index)
        entries.append(entry.to_dict())
    return entries


def _run_ledger_entry_fixture(seed: int = 0):
    """Build a valid AttemptLedgerEntry for direct aggregation tests."""
    from context_eval.reference_evaluation import (
        AttemptLedgerEntry,
        SandboxRecord,
        VerifierOutcome,
    )

    return AttemptLedgerEntry(
        attempt_id=f"ref-run-1-{seed + 1:03d}",
        task_id="marshmallow-pr-2909",
        profile_id="profile-copilot-cli",
        attempt_index=1,
        sandbox=SandboxRecord(
            boundary=_boundary(),
            native_restrictions=(),
            enforced=True,
            relaxation_attempted=False,
        ),
        repository_context="repo: context-eval@8ea5513",
        outcome_kind=AttemptOutcomeKind.VERIFIED_SUCCESS,
        detail="ok",
        elapsed_seconds=1.0,
        usage=None,
        rate_basis=None,
        verifier=VerifierOutcome(
            verifier_workspace_id="v1",
            patch_applied=True,
            selector_result=True,
            check_results=(("c", True),),
            authoritative=True,
            failure_code=None,
            failure_detail=None,
        ),
        capability_gaps=(),
        raw_links=(),
        capture_time="2026-08-01T00:00:00Z",
    )


def test_brief_reports_successes_time_gaps_and_cost_status(tmp_path):
    """AC-3.2: the brief reports verified successes by profile and task,
    elapsed time, capability gaps, and cost-evidence status."""
    result = _run(tmp_path)
    brief = result.brief
    assert brief.verified_successes == {
        "profile-copilot-cli": 12,
        "profile-opencode": 12,
    }
    assert brief.elapsed_time_seconds == pytest.approx(24 * 1.5)
    assert set(brief.cost_evidence) == {"profile-copilot-cli", "profile-opencode"}
    assert all(state in {c.value for c in CostState} for state in brief.cost_evidence.values())
    assert isinstance(brief.per_task_successes["profile-copilot-cli"], dict)


def test_brief_distinguishes_observed_facts_from_unknowns(tmp_path):
    """AC-3.3: uncertainty and gaps are labelled without claiming hidden
    provider routing, delegation, intervention, or harness internals."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    results = [ok] * (PLANNED_ATTEMPT_BUDGET - 2)
    results.append(RawAttemptResult(status="timeout", detail="deadline"))
    results.append(RuntimeError("interrupted after partial evidence"))
    result = _run(tmp_path, executor=_sequence_executor(results))
    brief = result.brief
    assert any("not a statistical guarantee" in u for u in brief.uncertainty)
    assert any("not observed and are not inferred" in u for u in brief.uncertainty)
    assert any("interrupted" in u for u in brief.uncertainty)
    # The brief never claims hidden behavior as fact: any mention of routing,
    # delegation, hidden internals, or intervention must be a non-claim.
    for item in brief.uncertainty:
        lowered = item.lower()
        if any(
            term in lowered
            for term in ("routing", "delegat", "hidden", "internals", "intervention")
        ):
            assert "not observed" in lowered or "not inferred" in lowered
    assert "shell_theme" in " ".join(brief.declared_differences)
    # No capability gaps observed in a clean fixture run
    assert brief.capability_gaps == ()


def test_brief_and_ledger_are_publication_safe(tmp_path):
    """AC-3.4: the public brief/ledger surface excludes private session and
    issue material."""
    result = _run(tmp_path)
    brief_json = (tmp_path / "reference_brief.json").read_text()
    ledger_json = (tmp_path / "reference_ledger.json").read_text()
    markdown = (tmp_path / "reference_brief.md").read_text()
    for text in (brief_json, ledger_json, markdown):
        assert ".session" not in text
        assert "issue #23" not in text
        assert "SESSION" not in text
        assert "api.example.invalid/secret" not in text
    assert result.published
    assert set(result.published) == {"brief_json", "brief_markdown", "ledger_json"}


def test_publish_reference_decision_validates_before_writing(tmp_path):
    """T019: publication validates the brief and ledger before any file is
    written; validation failures are all-or-nothing."""
    from context_eval.reference_evaluation import render_brief_markdown
    from context_eval.writer import publish_reference_decision

    brief = _run(tmp_path, publish=False).brief.to_dict()
    entries = [
        e.to_dict()
        for e in _run(tmp_path, publish=False).ledger
    ]
    good = publish_reference_decision(
        tmp_path / "good",
        run_id="ref-run-1",
        brief=brief,
        ledger=entries,
        render_markdown=render_brief_markdown,
    )
    assert good["complete"] is True
    assert set(good["paths"]) == {"brief_json", "brief_markdown", "ledger_json"}
    assert (tmp_path / "good" / "reference_brief.json").exists()

    bad_brief = dict(brief)
    bad_brief["run_id"] = "other-run"
    bad_dir = tmp_path / "bad"
    outcome = publish_reference_decision(
        bad_dir,
        run_id="ref-run-1",
        brief=bad_brief,
        ledger=entries,
        render_markdown=render_brief_markdown,
    )
    assert outcome["complete"] is False
    assert not (bad_dir / "reference_brief.json").exists()
    assert not (bad_dir / "reference_ledger.json").exists()
    assert outcome["failures"][0]["code"] == "REFERENCE_PUBLICATION_VALIDATION_FAILURE"

    bad_ledger = [dict(entries[0])]
    del bad_ledger[0]["outcome_kind"]
    outcome = publish_reference_decision(
        tmp_path / "bad2",
        run_id="ref-run-1",
        brief=brief,
        ledger=bad_ledger,
        render_markdown=render_brief_markdown,
    )
    assert outcome["complete"] is False
    assert "outcome_kind" in outcome["failures"][0]["message"]


def test_publish_reference_decision_cleans_up_partial_writes_on_failure(tmp_path, monkeypatch):
    """T019: a write failure after earlier files were written removes the
    partial surface so publication stays all-or-nothing."""
    from context_eval import writer as writer_module
    from context_eval.reference_evaluation import render_brief_markdown
    from context_eval.writer import publish_reference_decision

    brief = _run(tmp_path, publish=False).brief.to_dict()
    entries = [
        e.to_dict()
        for e in _run(tmp_path, publish=False).ledger
    ]
    run_root = tmp_path / "cleanup"
    run_root.mkdir()
    real_write_json = writer_module._atomic_write_json

    def fail_ledger_write(target_path, data):
        if target_path.name == "reference_ledger.json":
            raise OSError("simulated ledger write failure")
        return real_write_json(target_path, data)

    monkeypatch.setattr(writer_module, "_atomic_write_json", fail_ledger_write)
    outcome = publish_reference_decision(
        run_root,
        run_id="ref-run-1",
        brief=brief,
        ledger=entries,
        render_markdown=render_brief_markdown,
    )
    assert outcome["complete"] is False
    assert outcome["failures"][0]["code"] == "REFERENCE_PUBLICATION_WRITE_FAILURE"
    assert not (run_root / "reference_brief.json").exists()
    assert not (run_root / "reference_brief.md").exists()
    assert not (run_root / "reference_ledger.json").exists()


# ---------------------------------------------------------------------------
# AC-4.1..AC-4.6: conditional reference-team policy (T021)
# ---------------------------------------------------------------------------


def _agg(
    profile_id: str,
    successes: int,
    missing_tasks: tuple[str, ...] = (),
    cost: CostDetail | None = None,
    total: int | None = None,
) -> ProfileAggregate:
    """Build an internally consistent ProfileAggregate for policy tests."""
    per_task = {task_id: 0 for task_id in SELECTED_TASK_IDS}
    remaining = successes
    index = 0
    while remaining > 0 and index < 1000:
        task_id = SELECTED_TASK_IDS[index % len(SELECTED_TASK_IDS)]
        if task_id not in missing_tasks:
            per_task[task_id] += 1
            remaining -= 1
        index += 1
    return ProfileAggregate(
        profile_id=profile_id,
        verified_successes=successes,
        per_task_successes=per_task,
        total_attempts=total if total is not None else successes,
        blocked=0,
        incomplete=0,
        missing_attempts=0,
        invalid_evidence=0,
        capability_gaps=(),
        cost=cost,
    )


def _policy(
    *,
    a: ProfileAggregate,
    b: ProfileAggregate,
    critical_passed: bool = True,
    critical_failure: str | None = None,
):
    from context_eval.reference_evaluation import evaluate_reference_policy

    return evaluate_reference_policy(
        aggregates={"profile-a": a, "profile-b": b},
        comparability=_declaration(),
        critical_passed=critical_passed,
        critical_failure=critical_failure,
        decision_owner=_owner(),
    )


@pytest.mark.parametrize(
    "successes,missing_tasks,qualified",
    [
        (12, (), True),   # 12/12, every task
        (9, (), True),    # exactly 9/12, every task
        (9, ("marshmallow-pr-2909",), False),  # 9/12 but none on one task
        (8, (), False),   # below 9/12
        (10, ("marshmallow-pr-2937",), False),  # 10/12 but none on one task
    ],
)
def test_policy_qualification_table(successes, missing_tasks, qualified):
    """AC-4.1: qualification requires >= 9/12 and >= 1 verified success on
    every selected task."""
    verdict = _policy(
        a=_agg("profile-a", successes, missing_tasks=missing_tasks),
        b=_agg("profile-b", 12),
    )
    assert verdict.qualified["profile-a"] is qualified
    if not qualified:
        # NC-4 (decision-owner approved): profile-b is the single qualifying
        # profile, so the policy yields a conditional recommendation for it
        # with profile-a's evidence/gaps recorded.
        assert verdict.recommendation == "profile-b"
        assert verdict.basis == "conditional_single_qualifying_profile"
        assert verdict.no_recommendation_reason is not None
        assert "profile-a" in verdict.no_recommendation_reason


def test_policy_reliability_decides_differences_above_one():
    """AC-4.2: a difference above one verified success selects the more
    successful profile on reliability grounds."""
    verdict = _policy(a=_agg("profile-a", 12), b=_agg("profile-b", 10))
    assert verdict.recommendation == "profile-a"
    assert verdict.basis == "reliability"
    verdict = _policy(a=_agg("profile-a", 9), b=_agg("profile-b", 12))
    assert verdict.recommendation == "profile-b"
    assert verdict.basis == "reliability"


def test_policy_exactly_one_tie_requires_comparable_cost():
    """AC-4.3: within-one success ties are decided only by comparable
    estimated API cost; otherwise the policy declines to recommend."""
    basis = RateBasis(
        provider="deepseek",
        model="deepseek-v4-pro",
        source_link="https://example.invalid/rates",
        version="2026-08-01",
        effective_date="2026-08-01",
        retrieval_date="2026-08-02",
        price_per_million_input=1.0,
        price_per_million_output=2.0,
    )
    cost_a = CostDetail(
        state=CostState.COMPARABLE_ESTIMATED_API_COST,
        usage=UsageObservation(profile_id="profile-a", kind="api", model="deepseek-v4-pro", input_tokens=100000, output_tokens=50000),
        rate_basis=basis,
        estimated_api_cost=0.2,
        reason="observed usage on versioned official rate basis",
    )
    cost_b = CostDetail(
        state=CostState.COMPARABLE_ESTIMATED_API_COST,
        usage=UsageObservation(profile_id="profile-b", kind="api", model="deepseek-v4-pro", input_tokens=500000, output_tokens=500000),
        rate_basis=basis,
        estimated_api_cost=1.5,
        reason="observed usage on versioned official rate basis",
    )
    verdict = _policy(
        a=_agg("profile-a", 11, cost=cost_a),
        b=_agg("profile-b", 10, cost=cost_b),
    )
    assert verdict.recommendation == "profile-a"  # lower estimated API cost
    assert verdict.basis == "comparable_estimated_api_cost"
    assert verdict.no_recommendation_reason is None

    verdict = _policy(a=_agg("profile-a", 11), b=_agg("profile-b", 10))
    assert verdict.recommendation is None
    assert "within one verified success" in verdict.no_recommendation_reason


def test_policy_consumption_only_is_never_used_as_api_cost():
    """AC-4.4: subscription/credit consumption is labelled consumption and
    cannot decide a tie."""
    consumption = CostDetail(
        state=CostState.CONSUMPTION_ONLY,
        usage=UsageObservation(profile_id="profile-a", kind="subscription"),
        reason="subscription consumption is not API cost",
    )
    verdict = _policy(
        a=_agg("profile-a", 11, cost=consumption),
        b=_agg("profile-b", 10),
    )
    assert verdict.recommendation is None
    assert verdict.no_recommendation_reason is not None
    assert "consumption_only" not in verdict.basis if verdict.basis else True


def test_policy_no_recommendation_when_critical_comparability_fails():
    """AC-4.5: a critical comparability failure yields an explicit
    no-recommendation/blocker outcome with its reason."""
    verdict = _policy(
        a=_agg("profile-a", 12),
        b=_agg("profile-b", 12),
        critical_passed=False,
        critical_failure="profile-b observed provider does not match declared",
    )
    assert verdict.recommendation is None
    assert verdict.critical_failure == "profile-b observed provider does not match declared"
    assert "critical comparability failed" in verdict.no_recommendation_reason
    assert verdict.qualified == {"profile-a": False, "profile-b": False}


def test_policy_single_qualifying_profile_yields_conditional_recommendation():
    """NC-4 (decision-owner approved, 2026-08-06): when only one profile
    qualifies, the policy yields a conditional recommendation for the
    qualifying profile with the non-qualifier's evidence and gaps recorded."""
    verdict = _policy(
        a=_agg("profile-a", 9),
        b=_agg("profile-b", 8),
    )
    assert verdict.qualified == {"profile-a": True, "profile-b": False}
    assert verdict.recommendation == "profile-a"
    assert verdict.basis == "conditional_single_qualifying_profile"
    assert verdict.critical_failure is None
    # The non-qualifier's evidence/gaps are recorded, never dropped.
    assert "profile-b" in (verdict.no_recommendation_reason or "")
    assert "8/12" in (verdict.no_recommendation_reason or "")


def test_policy_single_qualifying_profile_other_profile_recommended():
    """NC-4: the qualifying profile is recommended whichever side it is on."""
    verdict = _policy(
        a=_agg("profile-a", 8),
        b=_agg("profile-b", 12),
    )
    assert verdict.qualified == {"profile-a": False, "profile-b": True}
    assert verdict.recommendation == "profile-b"
    assert verdict.basis == "conditional_single_qualifying_profile"
    assert "profile-a" in (verdict.no_recommendation_reason or "")


def test_policy_single_qualifier_records_capability_gaps_of_non_qualifier():
    """NC-4: the non-qualifier's capability gaps are recorded in the
    conditional-recommendation verdict."""
    aggregate_b = dataclasses.replace(
        _agg("profile-b", 8),
        capability_gaps=("provider_auth_unavailable",),
    )
    verdict = _policy(
        a=_agg("profile-a", 10),
        b=aggregate_b,
    )
    assert verdict.recommendation == "profile-a"
    assert verdict.basis == "conditional_single_qualifying_profile"
    assert "provider_auth_unavailable" in (verdict.no_recommendation_reason or "")



def test_policy_no_recommendation_on_inconsistent_inputs():
    """Error: internally inconsistent policy inputs emit an explicit policy
    failure instead of a recommendation."""
    inconsistent = _agg("profile-a", 10, total=12)
    # per-task successes sum to 8 while verified_successes claims 10
    inconsistent = dataclasses.replace(
        inconsistent,
        per_task_successes={"marshmallow-pr-2909": 8},
    )
    verdict = _policy(a=inconsistent, b=_agg("profile-b", 12))
    assert verdict.recommendation is None
    assert "policy evaluation failure" in verdict.no_recommendation_reason


def test_policy_no_recommendation_on_missing_profile_inputs():
    """Error: incomplete policy inputs emit an explicit failure."""
    from context_eval.reference_evaluation import evaluate_reference_policy

    verdict = evaluate_reference_policy(
        aggregates={"profile-a": _agg("profile-a", 12)},
        comparability=_declaration(),
        critical_passed=True,
        critical_failure=None,
        decision_owner=_owner(),
    )
    assert verdict.recommendation is None
    assert "policy inputs incomplete" in verdict.no_recommendation_reason


def test_decision_record_is_human_owned_with_reconsideration_trigger(tmp_path):
    """AC-4.6: the decision record is owned by the named requesting/reviewing
    human or human team role (never the tool), stays separate from the
    policy verdict, and retains a reconsideration trigger."""
    result = _run(tmp_path)
    record = result.brief.decision_record
    assert record.owner == "reference-team"
    assert record.owner_type == "human_team_role"
    assert record.adoption_state == "pending_human_decision"
    assert record.reconsideration_trigger
    assert record.owner not in ("context-eval", "harness", "tool")
    assert result.brief.policy != record  # brief guidance vs decision record
    assert result.brief.policy.recommendation in {
        "profile-copilot-cli",
        "profile-opencode",
        None,
    }


# ---------------------------------------------------------------------------
# T023: four cost states and pricing provenance
# ---------------------------------------------------------------------------


def _basis(version: str = "2026-08-01") -> RateBasis:
    return RateBasis(
        provider="deepseek",
        model="deepseek-v4-pro",
        source_link="https://example.invalid/rates",
        version=version,
        effective_date="2026-08-01",
        retrieval_date="2026-08-02",
        price_per_million_input=1.0,
        price_per_million_output=2.0,
    )


def _api_usage(profile_id: str, input_tokens: int, output_tokens: int) -> UsageObservation:
    return UsageObservation(
        profile_id=profile_id,
        kind="api",
        model="deepseek-v4-pro",
        input_tokens=input_tokens,
        output_tokens=output_tokens,
    )


def test_cost_states_all_four_classifications():
    """T023: the four cost-report states behave exactly as specified."""
    api_a = _api_usage("profile-a", 100000, 100000)
    api_b = _api_usage("profile-b", 100000, 100000)
    # 1. comparable: observable usage + same applicable versioned rate basis
    da, db, tiebreak, reason = classify_cost_pair(api_a, api_b, _basis(), _basis())
    assert da.state is CostState.COMPARABLE_ESTIMATED_API_COST
    assert db.state is CostState.COMPARABLE_ESTIMATED_API_COST
    assert tiebreak is True
    assert "versioned official rate basis" in reason
    # 2. non-comparable: estimates exist but the rate bases differ
    da, db, tiebreak, reason = classify_cost_pair(api_a, api_b, _basis("2026-08-01"), _basis("2026-09-01"))
    assert da.state is CostState.NON_COMPARABLE_ESTIMATED_API_COST
    assert db.state is CostState.NON_COMPARABLE_ESTIMATED_API_COST
    assert tiebreak is False
    assert "differ" in reason
    # 3. consumption-only
    sub = UsageObservation(profile_id="profile-a", kind="credits")
    da, db, tiebreak, _reason = classify_cost_pair(sub, api_b, _basis(), _basis())
    assert da.state is CostState.CONSUMPTION_ONLY
    assert da.estimated_api_cost is None
    assert tiebreak is False
    # 4. unavailable: no usage evidence or no versioned rate basis
    da, db, tiebreak, _reason = classify_cost_pair(None, api_b, None, _basis())
    assert da.state is CostState.UNAVAILABLE
    assert "no observed usage" in da.reason
    assert tiebreak is False
    da, db, tiebreak, _reason = classify_cost_pair(api_a, api_b, None, _basis())
    assert da.state is CostState.UNAVAILABLE
    assert "versioned official rate basis" in da.reason
    assert tiebreak is False


def test_full_run_cost_tiebreak_recommends_lower_api_cost(tmp_path):
    """AC-4.3 end to end: only observable usage plus a versioned official rate
    basis produces a comparable API-cost tiebreak."""
    basis = _basis()
    usage_a = _api_usage("profile-copilot-cli", 100000, 100000)
    usage_b = _api_usage("profile-opencode", 1000000, 1000000)

    def _exec(entry, workspace):
        usage = usage_a if entry.profile_id == "profile-copilot-cli" else usage_b
        return RawAttemptResult(
            status="success", detail="ok", patch_text="p", elapsed_seconds=1.0, usage=usage
        )

    result = _run(
        tmp_path,
        executor=_exec,
        rate_bases={
            "profile-copilot-cli": basis,
            "profile-opencode": basis,
        },
    )
    assert result.status == "completed"
    assert result.brief.policy.qualified == {
        "profile-copilot-cli": True,
        "profile-opencode": True,
    }
    assert result.brief.policy.basis == "comparable_estimated_api_cost"
    assert result.brief.policy.recommendation == "profile-copilot-cli"
    cost_a = result.aggregates["profile-copilot-cli"].cost
    cost_b = result.aggregates["profile-opencode"].cost
    assert cost_a.rate_basis.version == "2026-08-01"
    # #49 AC109: the whole ledger is summed, not one attempt. The public run has
    # 12 attempts per profile, so 100,000 input per attempt totals 1,200,000.
    assert cost_a.usage.input_tokens == 1_200_000
    assert cost_b.usage.input_tokens == 12_000_000
    assert cost_a.estimated_api_cost < cost_b.estimated_api_cost


def test_full_run_without_cost_evidence_never_decides(tmp_path):
    """AC-4.5: a within-one tie with unavailable cost evidence produces no
    recommendation, not a guessed winner."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    timeout = RawAttemptResult(status="timeout", detail="deadline")
    results = [ok] * 11 + [timeout] + [ok] * 10 + [timeout] * 2
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "completed"
    assert result.brief.policy.qualified == {
        "profile-copilot-cli": True,
        "profile-opencode": True,
    }
    assert result.brief.policy.recommendation is None
    assert result.brief.policy.basis is None
    assert result.brief.policy.no_recommendation_reason is not None
    assert "within one verified success" in result.brief.policy.no_recommendation_reason


def test_full_run_reliability_recommendation(tmp_path):
    """AC-4.2 end to end: a difference above one verified success selects the
    more reliable profile on reliability grounds."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    timeout = RawAttemptResult(status="timeout", detail="deadline")
    # profile-copilot-cli: 12 successes; profile-opencode: 9 successes with
    # at least one per task (3,2,2,2) and 3 timeouts.
    results = [ok] * 12 + [
        ok, ok, ok,
        ok, ok, timeout,
        ok, ok, timeout,
        ok, ok, timeout,
    ]
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "completed"
    assert result.brief.policy.qualified == {
        "profile-copilot-cli": True,
        "profile-opencode": True,
    }
    assert result.brief.policy.recommendation == "profile-copilot-cli"
    assert result.brief.policy.basis == "reliability"


def test_full_run_no_recommendation_when_profile_not_qualified(tmp_path):
    """NC-4 end to end (decision-owner approved): with one qualifying profile,
    the policy yields a conditional recommendation for it and records the
    non-qualifier's evidence in the reason."""
    ok = RawAttemptResult(status="success", detail="ok", patch_text="p", elapsed_seconds=1.0)
    timeout = RawAttemptResult(status="timeout", detail="deadline")
    results = [ok] * 12 + [ok] * 8 + [timeout] * 4
    result = _run(tmp_path, executor=_sequence_executor(results))
    assert result.status == "completed"
    assert result.brief.policy.qualified == {
        "profile-copilot-cli": True,
        "profile-opencode": False,
    }
    assert result.brief.policy.recommendation == "profile-copilot-cli"
    assert result.brief.policy.basis == "conditional_single_qualifying_profile"
    assert result.brief.policy.no_recommendation_reason is not None
    assert "profile-opencode" in result.brief.policy.no_recommendation_reason


# ---------------------------------------------------------------------------
# Phase 7.2 (T042): rollup gap normalization — counted per-call
# `aggregation_path_unavailable` never surfaces as a profile-level capability
# gap or in the brief's no-recommendation reason; whole-attempt aggregation
# failure still does; partial data + counted gaps never overstate
# unavailability and real failures are never hidden.
# ---------------------------------------------------------------------------


def _fixture_entry_with_gaps(*gaps: str):
    """One valid verified-success ledger entry carrying the given gaps."""
    import dataclasses

    return dataclasses.replace(
        _run_ledger_entry_fixture(0), capability_gaps=tuple(gaps)
    )


def _aggregate_with_gaps(*gaps_per_profile: tuple[str, ...]):
    """Aggregate two single-entry profiles (a=*gaps_per_profile[0],
    b=*gaps_per_profile[1]) via the real aggregate_by_profile rollup."""
    entry_a = _fixture_entry_with_gaps(*gaps_per_profile[0])
    entry_b = dataclasses_replace_profile(
        _run_ledger_entry_fixture(1), "profile-opencode"
    )
    entry_b = dataclasses_replace_profile(entry_b, "profile-opencode", *gaps_per_profile[1])
    aggregates, invalid = aggregate_by_profile((entry_a, entry_b), None)
    assert invalid == ()
    return aggregates


def dataclasses_replace_profile(entry, profile_id: str, *gaps: str):
    import dataclasses

    return dataclasses.replace(
        dataclasses.replace(entry, profile_id=profile_id),
        capability_gaps=tuple(gaps),
    )


def test_rollup_filters_per_call_aggregation_gaps_from_profile_level():
    """Counted per-call `aggregation_path_unavailable` markers in ledger rows
    never surface as profile-level capability gaps — the rollup treats them as
    counted records, not attempt-level unavailability (AC-1.4 no overstatement)."""
    aggregates = _aggregate_with_gaps(
        ("aggregation_path_unavailable", "process_timed_out"),
        ("aggregation_path_unavailable",),
    )
    # The real failure (process_timed_out) still surfaces; the counted
    # per-call marker does not.
    assert aggregates["profile-copilot-cli"].capability_gaps == ("process_timed_out",)
    assert aggregates["profile-opencode"].capability_gaps == ()


def test_rollup_keeps_whole_attempt_aggregation_failure():
    """A genuine whole-attempt aggregation failure (`aggregation_failed`)
    still surfaces as a profile-level capability gap — real failures are
    never hidden by the per-call normalization."""
    aggregates = _aggregate_with_gaps(
        ("aggregation_failed",),
        ("aggregation_path_unavailable",),
    )
    assert "aggregation_failed" in aggregates["profile-copilot-cli"].capability_gaps
    assert aggregates["profile-opencode"].capability_gaps == ()


def test_rollup_partial_data_plus_counted_gaps_never_overstate_unavailability():
    """Partial aggregation data with counted per-call gaps never degrades the
    profile: verified-success counting and other real evidence are untouched
    by the normalization."""
    aggregates = _aggregate_with_gaps(
        ("aggregation_path_unavailable", "usage_metrics_unavailable"),
        (),
    )
    # Verified successes are unaffected by the normalized gaps.
    assert aggregates["profile-copilot-cli"].verified_successes == 1
    assert aggregates["profile-opencode"].verified_successes == 1
    # The profile-level gaps carry only the real failures.
    assert aggregates["profile-copilot-cli"].capability_gaps == (
        "usage_metrics_unavailable",
    )


def test_brief_no_recommendation_reason_excludes_per_call_gaps():
    """The brief's no-recommendation reason reflects the normalized rollup:
    counted per-call gaps never appear; whole-attempt aggregation failures
    still do."""
    aggregates = _aggregate_with_gaps(
        ("aggregation_path_unavailable", "process_timed_out"),
        ("aggregation_failed",),
    )
    verdict = evaluate_reference_policy(
        aggregates=aggregates,
        comparability=_declaration(),
        critical_passed=True,
        critical_failure=None,
        decision_owner=_owner(),
    )
    reason = verdict.no_recommendation_reason or ""
    assert "aggregation_path_unavailable" not in reason
    assert "process_timed_out" in reason
    assert "aggregation_failed" in reason


# ---------------------------------------------------------------------------
# Phase 7.3 (T046): per-task comparison table — render_brief_markdown shows a
# 4-task × 2-profile outcome table with per-profile totals and >=1-per-task
# threshold markers; decision-brief.json mirrors it via per_task_comparison;
# the policy verdict text is untouched (presentation only).
# ---------------------------------------------------------------------------


def _comparison_brief_dict(
    per_task_successes: dict[str, dict[str, int]],
    *,
    verified_successes: dict[str, int] | None = None,
) -> dict:
    """A full brief dict (DecisionBrief.to_dict) carrying the given
    per-task successes, so render_brief_markdown and the JSON mirror can be
    tested deterministically."""
    from context_eval.reference_evaluation import DecisionBrief

    return DecisionBrief(
        run_id="ref-run-1",
        status="completed",
        verified_successes=verified_successes
        or {
            profile_id: sum(per.values())
            for profile_id, per in per_task_successes.items()
        },
        per_task_successes=per_task_successes,
        elapsed_time_seconds=12.0,
        uncertainty=(),
        declared_differences=(),
        capability_gaps=(),
        cost_evidence={
            pid: CostState.UNAVAILABLE.value for pid in per_task_successes
        },
        raw_evidence_links=(),
        policy=PolicyVerdict(
            qualified={pid: False for pid in per_task_successes},
            recommendation=None,
            basis=None,
            no_recommendation_reason="no recommendation: fixture verdict",
            critical_failure=None,
        ),
        decision_record=_owner(),
    ).to_dict()


def test_per_task_comparison_rows_totals_and_threshold_markers():
    """The per-task comparison mirrors the 4x2 outcome matrix with totals and
    >=1-per-task threshold markers (0/1/3 boundary cells)."""
    per_task = {
        "profile-copilot-cli": {
            "marshmallow-pr-2909": 1,
            "marshmallow-pr-2903": 3,
            "marshmallow-pr-2902": 3,
            "marshmallow-pr-2937": 0,
        },
        "profile-opencode": {
            "marshmallow-pr-2909": 2,
            "marshmallow-pr-2903": 2,
            "marshmallow-pr-2902": 1,
            "marshmallow-pr-2937": 2,
        },
    }
    brief = _comparison_brief_dict(per_task)
    comparison = brief["per_task_comparison"]

    assert comparison["min_per_task"] == 1
    assert comparison["totals"] == {
        "profile-copilot-cli": 7,
        "profile-opencode": 7,
    }
    rows = {row["task_id"]: row for row in comparison["rows"]}
    assert list(rows) == list(SELECTED_TASK_IDS)
    # 0-success boundary cell fails the threshold; 1- and 3-success cells pass.
    assert rows["marshmallow-pr-2937"]["successes"] == {
        "profile-copilot-cli": 0,
        "profile-opencode": 2,
    }
    assert rows["marshmallow-pr-2937"]["threshold_met"] == {
        "profile-copilot-cli": False,
        "profile-opencode": True,
    }
    assert rows["marshmallow-pr-2909"]["successes"] == {
        "profile-copilot-cli": 1,
        "profile-opencode": 2,
    }
    assert all(
        rows[task]["threshold_met"]["profile-copilot-cli"] is True
        for task in ("marshmallow-pr-2909", "marshmallow-pr-2903", "marshmallow-pr-2902")
    )


def test_brief_markdown_renders_comparison_table_with_totals_and_markers():
    per_task = {
        "profile-copilot-cli": {
            "marshmallow-pr-2909": 1,
            "marshmallow-pr-2903": 3,
            "marshmallow-pr-2902": 3,
            "marshmallow-pr-2937": 0,
        },
        "profile-opencode": {
            "marshmallow-pr-2909": 2,
            "marshmallow-pr-2903": 2,
            "marshmallow-pr-2902": 1,
            "marshmallow-pr-2937": 2,
        },
    }
    markdown = render_brief_markdown(_comparison_brief_dict(per_task))

    assert "## Per-task verified successes" in markdown
    assert "| Task | profile-copilot-cli | profile-opencode |" in markdown
    # All four task rows with their cells.
    assert "| marshmallow-pr-2909 | 1 ✓ | 2 ✓ |" in markdown
    assert "| marshmallow-pr-2903 | 3 ✓ | 2 ✓ |" in markdown
    assert "| marshmallow-pr-2902 | 3 ✓ | 1 ✓ |" in markdown
    # 0-success boundary cell carries the not-met marker.
    assert "| marshmallow-pr-2937 | 0 ✗ | 2 ✓ |" in markdown
    # Per-profile totals row.
    assert "| **Total** | **7** | **7** |" in markdown


def test_brief_json_mirrors_markdown_comparison_table():
    """decision-brief.json mirrors the markdown table: per_task_comparison is
    part of the brief dict that the writer publishes."""
    per_task = {
        "profile-copilot-cli": {
            "marshmallow-pr-2909": 1,
            "marshmallow-pr-2903": 3,
            "marshmallow-pr-2902": 3,
            "marshmallow-pr-2937": 0,
        },
        "profile-opencode": {
            "marshmallow-pr-2909": 2,
            "marshmallow-pr-2903": 2,
            "marshmallow-pr-2902": 1,
            "marshmallow-pr-2937": 2,
        },
    }
    brief = _comparison_brief_dict(per_task)
    comparison = brief["per_task_comparison"]

    # The JSON mirror equals the transposed per_task_successes with markers.
    for row in comparison["rows"]:
        task_id = row["task_id"]
        for profile_id, per_task_counts in per_task.items():
            assert row["successes"][profile_id] == per_task_counts[task_id]
            assert row["threshold_met"][profile_id] == (
                per_task_counts[task_id] >= comparison["min_per_task"]
            )
    for profile_id, per_task_counts in per_task.items():
        assert comparison["totals"][profile_id] == sum(per_task_counts.values())


def test_comparison_table_does_not_change_policy_verdict_text():
    """Presentation only: the policy JSON block in the markdown is identical
    with or without the comparison table (policy behavior untouched)."""
    per_task = {
        "profile-copilot-cli": {
            "marshmallow-pr-2909": 1,
            "marshmallow-pr-2903": 3,
            "marshmallow-pr-2902": 3,
            "marshmallow-pr-2937": 0,
        },
        "profile-opencode": {
            "marshmallow-pr-2909": 2,
            "marshmallow-pr-2903": 2,
            "marshmallow-pr-2902": 1,
            "marshmallow-pr-2937": 2,
        },
    }
    brief = _comparison_brief_dict(per_task)
    policy_block = "## Policy"
    markdown = render_brief_markdown(brief)
    rendered_policy = markdown[markdown.index(policy_block):]
    # The verdict text is exactly the fixture verdict, unmodified.
    assert 'no recommendation: fixture verdict' in rendered_policy
    assert brief["policy"]["recommendation"] is None
    assert brief["policy"]["basis"] is None
