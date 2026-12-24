"""Bounded user-facing runner for the fixed public reference evaluation.

This module delivers the runnable configuration path required by the
independent audit of session 2026-08-01-1: a console entrypoint
(``context-eval-reference``) that resolves the external four-task reference
pack through the existing pack boundary, probes and invokes the two native
profiles (GitHub Copilot CLI and OpenCode) within the common boundary,
captures their observable evidence/usage, and emits the existing structured
blocker/no-recommendation whenever live prerequisites or parity are
unavailable.

Truthfulness contract (see ``spec.md`` AC-1.2/AC-1.3 and ``plan.md``):

- The delivered First Public Reference Decision (the 2026-08-06 24-run)
  produced an explicit no-recommendation with stated uncertainty: both
  profiles scored 7/12 verified successes, below the 9/12 qualification
  threshold, with cost non-comparable (no versioned official rate basis;
  declared gap, no invented API cost). The runner prefers a truthful
  diagnostic / no-recommendation over substitution: it never invents a
  Copilot CLI integration, never fabricates a model/provider identity, and
  never records a fake comparison.
- GitHub Copilot CLI: a bounded, credential-free probe records its
  unavailability (binary missing, probe failure, or unobservable model
  identity) as structured evidence. When the live prerequisites are present,
  each attempt runs one bounded turn through the ``CopilotCliAdapter``
  (least-privilege prompt mode, fresh ``COPILOT_HOME``, JSONL identity
  evidence, redacted candidate-bound raw evidence, exact-key leak scan) in a
  disposable agent workspace materialized from the declared immutable local
  Git source at the task's base revision.
- OpenCode: when ``OPENCODE_API_KEY`` (environment or root ``.env``) and the
  ``opencode`` CLI are both present, the preflight probe and each attempt run
  one bounded turn through the existing ``OpenCodeAdapter``, reusing the
  ``opencode_live_check`` patterns (isolated server HOME, exact-key leak
  scan, key never printed/stored). Without those prerequisites, the probe
  records a specific ``LIVE_PREREQUISITE_UNAVAILABLE`` blocker.
- ``--check`` is a preflight-only dry run: it never schedules attempts, never
  publishes artifacts, and is safe to run with no credentials.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence

from context_eval.adapters.copilot import (
    COPILOT_CACHE_RATIONALE,
    COPILOT_PROVIDER_BASE_URL,
    COPILOT_PROVIDER_TYPE,
    CopilotCliAdapter,
    CopilotToolPolicy,
    _cli_grace_timeout,
    build_copilot_command,
    build_copilot_environment,
    extract_identity,
    parse_copilot_jsonl,
    read_copilot_credential_scan,
    read_copilot_execution_identity,
    read_copilot_isolated_state_manifest,
    read_copilot_metrics,
    read_copilot_quarantine,
    resolve_observed_model,
)
from context_eval.adapters.opencode import (
    ADAPTER_KIND,
    ADAPTER_VERSION,
    OpenCodeAdapter,
    read_opencode_normalized_identity,
    retain_readiness_wire_evidence,
)
from context_eval.opencode_live_check import _exact_key_leak_scan, _read_env_key
from context_eval.pack_contract import PackFailure, PackIdentity, PackManifest
from context_eval.pack_protocol import invoke_extension  # noqa: F401  (boundary contract)
from context_eval.pack_resolution import resolve_and_validate
from context_eval.reference_evaluation import (
    ATTEMPTS_PER_TASK,
    CommonOuterBoundary,
    ComparabilityDeclaration,
    ComparisonClass,
    DecisionBrief,
    DecisionRecord,
    ModelProviderConfig,
    PolicyVerdict,
    PreflightBlocker,
    ProfilePreflight,
    RateBasis,
    RawAttemptResult,
    ReferenceEvaluationResult,
    ReferencePack,
    ReferenceTask,
    ScheduleEntry,
    SetupProfile,
    UsageObservation,
    VerifierInvocationResult,
    build_blocked_result,
    build_schedule,
    pack_boundary_verifier_invoker,
    preflight_profile,
    qualify_preflight_record,
    run_reference_evaluation,
    validate_native_restrictions,
)

# ---------------------------------------------------------------------------
# Exit codes and structured blocker vocabulary
# ---------------------------------------------------------------------------

EXIT_COMPLETED = 0
EXIT_ERROR = 1
EXIT_BLOCKED = 2

LIVE_PREREQUISITE_UNAVAILABLE = "LIVE_PREREQUISITE_UNAVAILABLE"
LIVE_PROBE_FAILURE = "LIVE_PROBE_FAILURE"
LIVE_PROBE_TIMEOUT = "LIVE_PROBE_TIMEOUT"
PACK_RESOLUTION_FAILED = "PACK_RESOLUTION_FAILED"
UNSUPPORTED_HARNESS = "UNSUPPORTED_HARNESS"
COPILOT_CONFIGURATION_REJECTED = "COPILOT_CONFIGURATION_REJECTED"

DEFAULT_COPILOT_BINARY = "copilot"
DEFAULT_COPILOT_PROMPT_ARGS: tuple[str, ...] = ("-p",)

_PROBE_PROMPT = (
    "Reference-evaluation preflight probe: reply with a single short "
    "confirmation sentence only."
)

_OPENCODE_HARNESS_NAMES = frozenset({"opencode"})
_COPILOT_HARNESS_NAMES = frozenset({"github-copilot-cli", "copilot-cli", "github_copilot_cli"})

_REDACTED = "<redacted>"


# ---------------------------------------------------------------------------
# Observation contracts
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class SubprocessObservation:
    """Structured result of one bounded subprocess probe."""

    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False


# ---------------------------------------------------------------------------
# Configuration path
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ReferenceRunConfig:
    """Bounded user-facing configuration for one reference evaluation.

    Declares the two complete native setup profiles, the repository context,
    the common outer sandbox policy, the external pack source/revision and
    task-admission location, the human-owned decision record, and the
    evidence-budget and probe limits.
    """

    run_id: str
    run_root: str
    pack_source: str
    pack_requested_revision: str | None
    task_admission: str
    profiles: tuple[SetupProfile, SetupProfile]
    comparability: ComparabilityDeclaration
    boundary: CommonOuterBoundary
    decision_owner: DecisionRecord
    attempts_per_task: int = ATTEMPTS_PER_TASK
    publish: bool = True
    probe_timeout_seconds: float = 30.0
    turn_timeout_seconds: float = 120.0
    copilot_cli_binary: str = DEFAULT_COPILOT_BINARY
    copilot_prompt_args: tuple[str, ...] = DEFAULT_COPILOT_PROMPT_ARGS
    git_workspace_source: str | None = None
    rate_bases: Mapping[str, RateBasis] | None = None


def _require_str(raw: Any, field: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{field} must be a non-empty string")
    return raw


def _require_mapping(raw: Any, field: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field} must be a mapping")
    return dict(raw)


def _parse_model_provider(raw: Any, path: str) -> ModelProviderConfig:
    raw = _require_mapping(raw, path)
    return ModelProviderConfig(
        model=_require_str(raw.get("model"), f"{path}.model"),
        provider=_require_str(raw.get("provider"), f"{path}.provider"),
        api_base=raw.get("api_base") or None,
        configuration_version=_require_str(
            raw.get("configuration_version"), f"{path}.configuration_version"
        ),
    )


def _parse_profile(raw: Any, path: str) -> SetupProfile:
    raw = _require_mapping(raw, path)
    environment = raw.get("environment")
    if not isinstance(environment, Mapping):
        raise ValueError(f"{path}.environment must be a mapping")
    restrictions = raw.get("native_restrictions") or ()
    if not isinstance(restrictions, Sequence) or isinstance(restrictions, (str, bytes)):
        raise ValueError(f"{path}.native_restrictions must be a list of strings")
    effort = raw.get("reasoning_effort")
    if effort is not None:
        effort = _require_str(effort, f"{path}.reasoning_effort")
    return SetupProfile(
        profile_id=_require_str(raw.get("profile_id"), f"{path}.profile_id"),
        harness=_require_str(raw.get("harness"), f"{path}.harness"),
        model_provider=_parse_model_provider(raw.get("model_provider"), f"{path}.model_provider"),
        repository_context=_require_str(raw.get("repository_context"), f"{path}.repository_context"),
        environment=dict(environment),
        permissions_posture=_require_str(raw.get("permissions_posture"), f"{path}.permissions_posture"),
        network_posture=_require_str(raw.get("network_posture"), f"{path}.network_posture"),
        native_restrictions=tuple(str(r) for r in restrictions),
        reasoning_effort=effort,
    )


def _parse_boundary(raw: Any) -> CommonOuterBoundary:
    raw = _require_mapping(raw, "boundary")
    commands = raw.get("allowed_commands")
    if not isinstance(commands, Sequence) or isinstance(commands, (str, bytes)) or not commands:
        raise ValueError("boundary.allowed_commands must be a non-empty list of strings")
    timeout = raw.get("timeout_seconds")
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("boundary.timeout_seconds must be a positive number")
    forwarding = raw.get("credential_forwarding")
    if not isinstance(forwarding, bool):
        raise ValueError("boundary.credential_forwarding must be a boolean")
    return CommonOuterBoundary(
        write_access=_require_str(raw.get("write_access"), "boundary.write_access"),
        allowed_commands=tuple(str(c) for c in commands),
        network_posture=_require_str(raw.get("network_posture"), "boundary.network_posture"),
        timeout_seconds=float(timeout),
        credential_forwarding=forwarding,
    )


def _parse_comparability(raw: Any) -> ComparabilityDeclaration:
    raw = _require_mapping(raw, "comparability")
    items_raw = raw.get("items")
    if not isinstance(items_raw, Mapping):
        raise ValueError("comparability.items must be a mapping")
    items: dict[str, tuple[ComparisonClass, str]] = {}
    for name, entry in items_raw.items():
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise ValueError(f"comparability.items.{name} must be [classification, value]")
        classification, value = entry
        if classification == ComparisonClass.DECISION_CRITICAL.value:
            cls = ComparisonClass.DECISION_CRITICAL
        elif classification == ComparisonClass.DECLARED_NONCRITICAL.value:
            cls = ComparisonClass.DECLARED_NONCRITICAL
        else:
            raise ValueError(
                f"comparability.items.{name} has unknown classification {classification!r}"
            )
        if not isinstance(value, str):
            raise ValueError(f"comparability.items.{name} value must be a string")
        items[str(name)] = (cls, value)
    return ComparabilityDeclaration(items=items)


def _parse_decision_owner(raw: Any) -> DecisionRecord:
    raw = _require_mapping(raw, "decision_owner")
    return DecisionRecord(
        owner=_require_str(raw.get("owner"), "decision_owner.owner"),
        owner_type=_require_str(raw.get("owner_type"), "decision_owner.owner_type"),
        adoption_state=_require_str(raw.get("adoption_state"), "decision_owner.adoption_state"),
        rationale=_require_str(raw.get("rationale"), "decision_owner.rationale"),
        reconsideration_trigger=_require_str(
            raw.get("reconsideration_trigger"), "decision_owner.reconsideration_trigger"
        ),
        created_at=_require_str(raw.get("created_at"), "decision_owner.created_at"),
    )


def _parse_rate_bases(raw: Any) -> Mapping[str, RateBasis] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("rate_bases must be a mapping of profile_id to rate basis")
    bases: dict[str, RateBasis] = {}
    for profile_id, entry in raw.items():
        entry = _require_mapping(entry, f"rate_bases.{profile_id}")
        price_input = entry.get("price_per_million_input")
        price_output = entry.get("price_per_million_output")
        if not isinstance(price_input, (int, float)) or not isinstance(price_output, (int, float)):
            raise ValueError(
                f"rate_bases.{profile_id} price fields must be numbers"
            )
        bases[str(profile_id)] = RateBasis(
            provider=_require_str(entry.get("provider"), f"rate_bases.{profile_id}.provider"),
            model=_require_str(entry.get("model"), f"rate_bases.{profile_id}.model"),
            source_link=_require_str(entry.get("source_link"), f"rate_bases.{profile_id}.source_link"),
            version=_require_str(entry.get("version"), f"rate_bases.{profile_id}.version"),
            effective_date=_require_str(
                entry.get("effective_date"), f"rate_bases.{profile_id}.effective_date"
            ),
            retrieval_date=_require_str(
                entry.get("retrieval_date"), f"rate_bases.{profile_id}.retrieval_date"
            ),
            price_per_million_input=float(price_input),
            price_per_million_output=float(price_output),
            applicability_note=entry.get("applicability_note") or "",
        )
    return bases


def load_reference_run_config(source: str | pathlib.Path | Mapping[str, Any]) -> ReferenceRunConfig:
    """Load and validate a reference-run configuration.

    Accepts a JSON file path or a mapping. Raises ``ValueError`` with a clear
    message for any invalid or missing field.
    """
    if isinstance(source, Mapping):
        raw = dict(source)
    else:
        path = pathlib.Path(source)
        try:
            loaded = json.loads(path.read_text())
        except FileNotFoundError as exc:
            raise ValueError(f"configuration file not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"configuration file is not valid JSON: {exc}") from exc
        if not isinstance(loaded, Mapping):
            raise ValueError("configuration file must contain a JSON object")
        raw = dict(loaded)

    pack_raw = _require_mapping(raw.get("pack"), "pack")
    profiles_raw = raw.get("profiles")
    if not isinstance(profiles_raw, Sequence) or isinstance(profiles_raw, (str, bytes)):
        raise ValueError("profiles must be a list of exactly two profile mappings")
    if len(profiles_raw) != 2:
        raise ValueError(f"profiles must contain exactly two profiles, got {len(profiles_raw)}")
    profiles = tuple(_parse_profile(p, f"profiles[{i}]") for i, p in enumerate(profiles_raw))
    if len({p.profile_id for p in profiles}) != 2:
        raise ValueError("profiles must have distinct profile_id values")

    attempts = raw.get("attempts_per_task", ATTEMPTS_PER_TASK)
    if not isinstance(attempts, int) or attempts <= 0:
        raise ValueError("attempts_per_task must be a positive integer")
    publish = raw.get("publish", True)
    if not isinstance(publish, bool):
        raise ValueError("publish must be a boolean")
    probe_timeout = raw.get("probe_timeout_seconds", 30.0)
    turn_timeout = raw.get("turn_timeout_seconds", 120.0)
    if (
        not isinstance(probe_timeout, (int, float))
        or probe_timeout <= 0
        or not isinstance(turn_timeout, (int, float))
        or turn_timeout <= 0
    ):
        raise ValueError("probe_timeout_seconds and turn_timeout_seconds must be positive numbers")
    prompt_args = raw.get("copilot_prompt_args") or ["-p"]
    if not isinstance(prompt_args, Sequence) or isinstance(prompt_args, (str, bytes)):
        raise ValueError("copilot_prompt_args must be a list of strings")
    git_workspace_source = raw.get("git_workspace_source") or None
    if git_workspace_source is not None and (
        not isinstance(git_workspace_source, str) or not git_workspace_source.strip()
    ):
        raise ValueError("git_workspace_source must be a non-empty string")

    return ReferenceRunConfig(
        run_id=_require_str(raw.get("run_id"), "run_id"),
        run_root=_require_str(raw.get("run_root"), "run_root"),
        pack_source=_require_str(pack_raw.get("source"), "pack.source"),
        pack_requested_revision=pack_raw.get("requested_revision") or None,
        task_admission=_require_str(
            pack_raw.get("task_admission") or "reference-tasks.json", "pack.task_admission"
        ),
        profiles=profiles,
        comparability=_parse_comparability(raw.get("comparability")),
        boundary=_parse_boundary(raw.get("boundary")),
        decision_owner=_parse_decision_owner(raw.get("decision_owner")),
        attempts_per_task=attempts,
        publish=publish,
        probe_timeout_seconds=float(probe_timeout),
        turn_timeout_seconds=float(turn_timeout),
        copilot_cli_binary=_require_str(raw.get("copilot_cli_binary") or DEFAULT_COPILOT_BINARY, "copilot_cli_binary"),
        copilot_prompt_args=tuple(str(a) for a in prompt_args),
        git_workspace_source=git_workspace_source,
        rate_bases=_parse_rate_bases(raw.get("rate_bases")),
    )


# ---------------------------------------------------------------------------
# Bounded live primitives (reuse opencode_live_check patterns; never print keys)
# ---------------------------------------------------------------------------


def _run_bounded_subprocess(
    args: tuple[str, ...], timeout_seconds: float, *, env: Mapping[str, str] | None = None,
    cwd: pathlib.Path | None = None,
) -> SubprocessObservation:
    """Run one bounded subprocess with an explicit, narrow environment."""
    try:
        proc = subprocess.run(
            list(args), text=True, capture_output=True, timeout=timeout_seconds,
            env=dict(env) if env is not None else None, cwd=str(cwd) if cwd else None,
        )
        return SubprocessObservation(
            returncode=proc.returncode, stdout=proc.stdout or "", stderr=proc.stderr or ""
        )
    except FileNotFoundError:
        return SubprocessObservation(
            returncode=None, stdout="", stderr="executable not found"
        )
    except subprocess.TimeoutExpired as exc:
        return SubprocessObservation(
            returncode=None,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or "") if isinstance(exc.stderr, str) else "",
            timed_out=True,
        )


def _unavailable_preflight(
    profile: SetupProfile, *, missing: Sequence[str], reason: str
) -> ProfilePreflight:
    return ProfilePreflight(
        profile=profile,
        observed_model="",
        observed_provider="",
        repository_context=profile.repository_context,
        environment=dict(profile.environment),
        permissions_posture=profile.permissions_posture,
        network_posture=profile.network_posture,
        capability_gaps=("live_harness_unavailable",),
        blocker=PreflightBlocker(
            code=LIVE_PREREQUISITE_UNAVAILABLE,
            message=reason
            + (f" missing: {', '.join(missing)}" if missing else "")
            + "; no live probe was attempted and no comparison is substituted",
        ),
    )


def _read_copilot_key() -> str | None:
    """Read the configured DeepSeek BYOK key from the environment only.

    The key value is never printed or retained; only its presence is
    recorded in evidence.
    """
    key = os.environ.get("COPILOT_PROVIDER_API_KEY", "")
    return key.strip() or None


def _retain_preflight_artifact(
    config: ReferenceRunConfig,
    profile: SetupProfile,
    payload: Mapping[str, Any],
    *,
    key: str | None = None,
) -> None:
    """Retain a redacted operation record for a live configured preflight."""
    if not config.publish:
        return
    redacted = json.dumps(payload, sort_keys=True, default=str)
    for name in ("COPILOT_PROVIDER_API_KEY", "OPENCODE_API_KEY"):
        value = os.environ.get(name)
        if value:
            redacted = redacted.replace(value, "<redacted>")
    if key:
        redacted = redacted.replace(key, "<redacted>")
    directory = pathlib.Path(config.run_root).resolve() / "preflight-evidence"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{profile.profile_id}.json").write_text(redacted + "\n")


def _probe_copilot_cli(
    profile: SetupProfile, config: ReferenceRunConfig, seams: "RunnerSeams"
) -> ProfilePreflight:
    """Run one bounded configured Copilot CLI turn through the same launch
    contract the adapter uses (least-privilege tool policy, JSON output, a
    fresh per-probe ``COPILOT_HOME``, the declared DeepSeek BYOK
    environment).

    The preflight never launches with a weaker command or a legacy
    ``COPILOT_MODEL_MAX_*`` environment: it reuses the adapter's command and
    environment builders and derives identity only from the machine-readable
    event stream, failing closed when identity is missing or conflicting.
    """
    binary = seams.binary_lookup(config.copilot_cli_binary)
    if binary is None:
        _retain_preflight_artifact(
            config, profile, {"operation": "copilot_configured_turn", "command": config.copilot_cli_binary,
                              "status": "binary_unavailable"}
        )
        return _unavailable_preflight(
            profile,
            missing=(f"{config.copilot_cli_binary} CLI",),
            reason=(
                f"GitHub Copilot CLI {config.copilot_cli_binary!r} is not on PATH "
                "for the declared configured-turn invocation"
            ),
        )
    try:
        command = build_copilot_command(
            binary,
            _PROBE_PROMPT,
            model=profile.model_provider.model,
            prompt_args=config.copilot_prompt_args,
        )
    except ValueError as exc:
        return ProfilePreflight(
            profile=profile,
            observed_model="",
            observed_provider="",
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=("configuration_rejected",),
            blocker=PreflightBlocker(
                code=COPILOT_CONFIGURATION_REJECTED,
                message=(
                    f"Copilot probe configuration rejected: {exc}; no live "
                    "probe was attempted and no comparison is substituted"
                ),
            ),
        )
    copilot_home = pathlib.Path(tempfile.mkdtemp(prefix="copilot_probe_home_"))
    probe_key = seams.copilot_key_reader()
    try:
        env = build_copilot_environment(
            copilot_home=copilot_home,
            api_key=probe_key,
            task_wait_timeout_seconds=_cli_grace_timeout(config.probe_timeout_seconds),
            base_env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
            # The probe environment must carry the DECLARED profile model —
            # consistent with the command built above (AC-1.6 / V-6).
            model=profile.model_provider.model,
        )
    except ValueError as exc:
        return ProfilePreflight(
            profile=profile,
            observed_model="",
            observed_provider="",
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=("configuration_rejected",),
            blocker=PreflightBlocker(
                code=COPILOT_CONFIGURATION_REJECTED,
                message=(
                    f"Copilot probe environment rejected: {exc}; no live "
                    "probe was attempted and no comparison is substituted"
                ),
            ),
        )
    try:
        workspace = pathlib.Path(config.run_root).resolve()
        workspace.mkdir(parents=True, exist_ok=True)
        observation = seams.command_runner(
            command,
            config.probe_timeout_seconds,
            env=env,
            cwd=workspace,
        )
    finally:
        shutil.rmtree(copilot_home, ignore_errors=True)
    if observation.timed_out:
        _retain_preflight_artifact(
            config, profile, {"operation": "copilot_configured_turn", "command": list(command),
                              "status": "timed_out", "stdout": observation.stdout, "stderr": observation.stderr},
            key=probe_key,
        )
        return ProfilePreflight(
            profile=profile,
            observed_model="",
            observed_provider="",
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=("probe_timed_out",),
            blocker=PreflightBlocker(
                code=LIVE_PROBE_TIMEOUT,
                message=(
                    f"bounded configured Copilot CLI turn timed out after "
                    f"{config.probe_timeout_seconds}s; unavailability recorded as "
                    "structured evidence"
                ),
            ),
        )
    if observation.returncode != 0:
        _retain_preflight_artifact(
            config, profile, {"operation": "copilot_configured_turn", "command": list(command),
                              "status": "failed", "returncode": observation.returncode,
                              "stdout": observation.stdout, "stderr": observation.stderr},
            key=probe_key,
        )
        return _unavailable_preflight(
            profile,
            missing=(),
            reason=(
                f"bounded configured Copilot CLI turn failed (exit {observation.returncode}): "
                f"{observation.stderr.strip()[:300] or observation.stdout.strip()[:300]}"
            ),
        )
    observed_model = ""
    gaps: tuple[str, ...] = ("model_identity_unavailable",)
    identity = None
    try:
        identity = extract_identity(parse_copilot_jsonl(observation.stdout))
        observed_model = resolve_observed_model(identity, profile.model_provider.model)
        gaps = ()
    except ValueError:
        # Missing or conflicting event identity fails closed below.
        pass
    if identity is not None and not observed_model:
        # Preserve a single conflicting observed value so the blocker names
        # the runtime identity instead of reporting an empty observation.
        values = [
            v
            for v in (
                *identity.model_observations,
                identity.selected_model,
                identity.current_model,
            )
            if v
        ]
        if len(set(values)) == 1:
            observed_model = values[0]
    observed_provider = profile.model_provider.provider
    _retain_preflight_artifact(
        config, profile, {"operation": "copilot_configured_turn", "command": list(command),
                          "status": "completed", "returncode": observation.returncode,
                          "stdout": observation.stdout, "stderr": observation.stderr,
                          "observed_model": observed_model, "observed_provider": observed_provider},
        key=probe_key,
    )
    return preflight_profile(
        profile,
        observed_model=observed_model,
        observed_provider=observed_provider,
        repository_context=profile.repository_context,
        environment=dict(profile.environment),
        permissions_posture=profile.permissions_posture,
        network_posture=profile.network_posture,
        capability_gaps=gaps,
    )


def _probe_opencode(
    profile: SetupProfile, config: ReferenceRunConfig, seams: "RunnerSeams"
) -> ProfilePreflight:
    """Bounded OpenCode preflight probe (one turn) when live-configured.

    Without OPENCODE_API_KEY or the opencode CLI, records a specific
    ``LIVE_PREREQUISITE_UNAVAILABLE`` blocker. With them, runs one bounded
    turn through the adapter and observes model/provider identity and
    capability gaps; the configured key is never printed or stored and the
    probe evidence is scanned for the exact key.
    """
    key = seams.env_key_reader()
    binary = seams.binary_lookup("opencode")
    missing: list[str] = []
    if not key:
        missing.append("OPENCODE_API_KEY")
    if not binary:
        missing.append("opencode CLI")
    if missing:
        _retain_preflight_artifact(
            config, profile, {"operation": "opencode_configured_turn", "status": "prerequisite_unavailable",
                              "missing": missing}
        )
        return _unavailable_preflight(
            profile,
            missing=missing,
            reason="live OpenCode prerequisites are missing",
        )

    evidence_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_ref_probe_"))
    server_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_ref_probe_srv_"))
    adapter = seams.adapter_factory(run_root=evidence_dir, turn_timeout=config.turn_timeout_seconds)
    try:
        endpoint, error_hint = adapter.start_real_server(workspace_dir=server_dir, api_key=key)
        if endpoint is None:
            _retain_preflight_artifact(
                config, profile, {"operation": "opencode_configured_turn", "status": "server_unavailable",
                                  "error_hint": error_hint}
            )
            return _unavailable_preflight(
                profile,
                missing=(),
                reason=(
                    f"opencode serve is unavailable ({error_hint}); its unavailability "
                    "is recorded as structured evidence"
                ),
            )
        adapter.reserve_identity(
            adapter_kind=ADAPTER_KIND,
            adapter_version=ADAPTER_VERSION,
            requested_model=profile.model_provider.model,
        )
        result = adapter.run(
            user_text=_PROBE_PROMPT,
            model_id=profile.model_provider.model,
            provider_id=profile.model_provider.provider,
        )
        leaks = seams.leak_scan(key, evidence_dir)
        if leaks:
            return ProfilePreflight(
                profile=profile,
                observed_model="",
                observed_provider="",
                repository_context=profile.repository_context,
                environment=dict(profile.environment),
                permissions_posture=profile.permissions_posture,
                network_posture=profile.network_posture,
                capability_gaps=("credential_leak_detected",),
                blocker=PreflightBlocker(
                    code=LIVE_PROBE_FAILURE,
                    message=(
                        f"bounded OpenCode probe retained the configured credential in "
                        f"{len(leaks)} file(s); evidence retained for inspection, no "
                        "comparison substituted"
                    ),
                ),
            )
        matrix = adapter.to_matrix_arm_inputs()
        norm = matrix.get("normalized_run", {}) if isinstance(matrix, Mapping) else {}
        observed = norm.get("observed_model") if isinstance(norm, Mapping) else None
        observed_model = (
            observed.get("value")
            if isinstance(observed, Mapping) and observed.get("state") == "observed"
            else ""
        )
        gaps_raw = norm.get("capability_gaps", []) if isinstance(norm, Mapping) else []
        gaps = tuple(
            sorted(
                {
                    str(g.get("capability_gap"))
                    for g in gaps_raw
                    if isinstance(g, Mapping) and g.get("capability_gap")
                }
            )
        )
        status = result.get("status") if isinstance(result, Mapping) else None
        _retain_preflight_artifact(
            config, profile, {"operation": "opencode_configured_turn", "status": status,
                              "requested_model": profile.model_provider.model,
                              "requested_provider": profile.model_provider.provider,
                              "observed_model": observed_model, "observed_provider": profile.model_provider.provider,
                              "raw_links": _matrix_raw_links(adapter)}
        )
        if status != "completed":
            return ProfilePreflight(
                profile=profile,
                observed_model=observed_model,
                observed_provider=profile.model_provider.provider,
                repository_context=profile.repository_context,
                environment=dict(profile.environment),
                permissions_posture=profile.permissions_posture,
                network_posture=profile.network_posture,
                capability_gaps=gaps or ("live_probe_failed",),
                blocker=PreflightBlocker(
                    code=LIVE_PROBE_FAILURE,
                    message=(
                        f"bounded OpenCode probe did not complete (status {status}); "
                        "evidence retained, no comparison substituted"
                    ),
                ),
            )
        return preflight_profile(
            profile,
            observed_model=observed_model,
            observed_provider=profile.model_provider.provider,
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=gaps,
        )
    except Exception as exc:  # bounded probe failure is evidence, not a crash
        return ProfilePreflight(
            profile=profile,
            observed_model="",
            observed_provider="",
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=("live_probe_failed",),
            blocker=PreflightBlocker(
                code=LIVE_PROBE_FAILURE,
                message=f"bounded OpenCode probe failed: {exc}",
            ),
        )
    finally:
        try:
            adapter._stop_server()
        except Exception:
            pass
        shutil.rmtree(evidence_dir, ignore_errors=True)
        shutil.rmtree(server_dir, ignore_errors=True)


def default_probe_builder(
    config: ReferenceRunConfig, seams: "RunnerSeams"
) -> Callable[[SetupProfile], ProfilePreflight]:
    """Build the profile preflight probe for both native profiles."""

    def probe(profile: SetupProfile) -> ProfilePreflight:
        harness = profile.harness.strip().lower()
        if harness in _OPENCODE_HARNESS_NAMES:
            return _probe_opencode(profile, config, seams)
        if harness in _COPILOT_HARNESS_NAMES:
            return _probe_copilot_cli(profile, config, seams)
        return ProfilePreflight(
            profile=profile,
            observed_model="",
            observed_provider="",
            repository_context=profile.repository_context,
            environment=dict(profile.environment),
            permissions_posture=profile.permissions_posture,
            network_posture=profile.network_posture,
            capability_gaps=(f"unsupported_harness:{profile.harness}",),
            blocker=PreflightBlocker(
                code=UNSUPPORTED_HARNESS,
                message=(
                    f"no bounded probe exists for harness {profile.harness!r}; "
                    "the run is blocked without substitution"
                ),
            ),
        )

    return probe


# ---------------------------------------------------------------------------
# Disposable agent workspace materialization (fresh immutable local Git source)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class WorkspaceMaterialization:
    """Structured result of materializing a fresh agent checkout.

    ``ok`` is True only when the resolved ``HEAD`` of *target_dir* equals the
    declared task *revision*. Missing, non-Git, or mismatched sources fail
    closed with a structured reason that is retained as launch/provenance
    evidence.
    """

    ok: bool
    revision: str = ""
    detail: str = ""


def materialize_git_workspace(
    source: str | None,
    revision: str | None,
    target_dir: pathlib.Path,
    *,
    timeout_seconds: float = 30.0,
) -> WorkspaceMaterialization:
    """Clone *source* into *target_dir* and check out the task *revision*.

    The source must be an existing local Git repository and the resolved
    ``HEAD`` of the fresh checkout must equal the declared revision. The
    workspace is a disposable, non-shared clone: the agent workspace never
    reuses the source directory itself.
    """
    if not source:
        return WorkspaceMaterialization(
            ok=False,
            detail="no git workspace source declared for the live attempt",
        )
    source_path = pathlib.Path(source)
    if not source_path.is_dir():
        return WorkspaceMaterialization(
            ok=False,
            detail=f"git workspace source is not a directory: {source}",
        )
    probe = _run_bounded_subprocess(
        ("git", "-C", str(source_path), "rev-parse", "--is-inside-work-tree"),
        timeout_seconds,
    )
    if probe.returncode != 0:
        return WorkspaceMaterialization(
            ok=False,
            detail=(
                f"git workspace source {source} is not a Git repository"
                f"{('; ' + probe.stderr.strip()[:200]) if probe.stderr.strip() else ''}"
            ),
        )
    if not revision:
        return WorkspaceMaterialization(
            ok=False,
            detail="no base revision declared for the live attempt task",
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    clone = _run_bounded_subprocess(
        ("git", "clone", "--quiet", "--no-checkout", str(source_path), str(target_dir)),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
    )
    if clone.timed_out:
        return WorkspaceMaterialization(
            ok=False, detail=f"git clone timed out after {timeout_seconds}s"
        )
    if clone.returncode != 0:
        return WorkspaceMaterialization(
            ok=False,
            detail=(
                f"git clone of {source} failed: "
                f"{clone.stderr.strip()[:300] or clone.stdout.strip()[:300]}"
            ),
        )
    checkout = _run_bounded_subprocess(
        ("git", "-C", str(target_dir), "checkout", "--quiet", revision),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
    )
    if checkout.timed_out:
        return WorkspaceMaterialization(
            ok=False, detail=f"git checkout timed out after {timeout_seconds}s"
        )
    if checkout.returncode != 0:
        return WorkspaceMaterialization(
            ok=False,
            detail=(
                f"git checkout of revision {revision} failed: "
                f"{checkout.stderr.strip()[:300] or checkout.stdout.strip()[:300]}"
            ),
        )
    head = _run_bounded_subprocess(
        ("git", "-C", str(target_dir), "rev-parse", "HEAD"),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
    )
    resolved = head.stdout.strip() if head.returncode == 0 else ""
    if not resolved:
        return WorkspaceMaterialization(
            ok=False,
            detail="resolved HEAD of the fresh checkout could not be read",
        )
    if resolved != revision:
        return WorkspaceMaterialization(
            ok=False,
            detail=(
                f"resolved workspace HEAD {resolved[:12]} does not match the "
                f"declared task base revision {revision[:12]}"
            ),
        )
    return WorkspaceMaterialization(ok=True, revision=resolved)


# ---------------------------------------------------------------------------
# Bounded attempt executor
# ---------------------------------------------------------------------------


def _opencode_live_available(seams: "RunnerSeams") -> bool:
    return bool(seams.env_key_reader() and seams.binary_lookup("opencode"))


def _matrix_raw_links(adapter: Any) -> tuple[dict[str, Any], ...]:
    matrix = adapter.to_matrix_arm_inputs()
    norm = matrix.get("normalized_run", {}) if isinstance(matrix, Mapping) else {}
    links = norm.get("raw_links", []) if isinstance(norm, Mapping) else []
    return tuple(dict(link) for link in links if isinstance(link, Mapping))


def _int_or_none(value) -> int | None:
    """Preserve the old integer normalization for provider-supplied counts."""
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _usage_from_matrix(profile_id: str, matrix: Any) -> UsageObservation | None:
    """Map observable adapter economics into a usage observation (if any).

    The mapping preserves the native counting convention instead of treating
    every block as an API bill. OpenCode's native input excludes cache and its
    output excludes reasoning, so the inclusive totals are reconstructed; a
    Codex-shaped block already includes those partitions. The kind is never
    assumed to be ``api``: a subscription route stays subscription, and an
    undeclared route stays ``unknown``.
    """
    norm = matrix.get("normalized_run", {}) if isinstance(matrix, Mapping) else {}
    if not isinstance(norm, Mapping):
        return None
    economics = norm.get("economics") or {}
    if not isinstance(economics, Mapping):
        return None
    value = economics.get("value")
    if not isinstance(value, Mapping):
        return None
    tokens = value.get("tokens")
    if not isinstance(tokens, Mapping):
        return None
    context = economics.get("context") if isinstance(economics.get("context"), Mapping) else {}
    kind = context.get("kind") or economics.get("kind") or "unknown"
    adapter_kind = norm.get("adapter_kind")
    flat_input = tokens.get("input_tokens")
    exclusive = (context.get("counter_convention") in ("opencode_exclusive",)
                 or tokens.get("counter_convention") == "opencode_exclusive"
                 or (adapter_kind == "opencode" and flat_input is None))
    if exclusive:
        native_input = _int_or_none(tokens.get("input", flat_input))
        native_output = _int_or_none(tokens.get("output", tokens.get("output_tokens")))
        cache = tokens.get("cache") if isinstance(tokens.get("cache"), Mapping) else {}
        cache_read = _int_or_none(cache.get("read", tokens.get("cache_read")))
        cache_write = _int_or_none(cache.get("write", tokens.get("cache_write")))
        reasoning = _int_or_none(tokens.get("reasoning", tokens.get("reasoning_tokens", 0)))
        if native_input is not None:
            input_total = native_input + (cache_read or 0) + (cache_write or 0)
        else:
            input_total = None
        if native_output is not None:
            output_total = native_output + (reasoning or 0)
        else:
            output_total = None
        convention = "opencode-step-exclusive"
    elif flat_input is not None:
        native_input = _int_or_none(flat_input)
        native_output = _int_or_none(tokens.get("output_tokens", tokens.get("output")))
        cache_read = _int_or_none(tokens.get("cached_input_tokens", tokens.get("cache_read")))
        cache_write = _int_or_none(tokens.get("cache_write_input_tokens", tokens.get("cache_write")))
        reasoning = _int_or_none(tokens.get("reasoning_output_tokens", tokens.get("reasoning", 0)))
        input_total = native_input
        output_total = native_output
        convention = "codex-token-count-inclusive"
    else:
        native_input = _int_or_none(tokens.get("input"))
        native_output = _int_or_none(tokens.get("output"))
        cache_read = _int_or_none(tokens.get("cache_read"))
        cache_write = _int_or_none(tokens.get("cache_write"))
        reasoning = _int_or_none(tokens.get("reasoning"))
        input_total = native_input
        output_total = native_output
        convention = "unknown"
    if native_input is None and native_output is None:
        return None
    coverage = ("complete-session"
                if context.get("scope") == "attempt" and convention != "unknown"
                else "response-only")
    model = tokens.get("model") or norm.get("requested_model")
    return UsageObservation(
        profile_id=profile_id,
        kind=kind,
        model=model,
        input_tokens=input_total,
        output_tokens=output_total,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        reasoning_tokens=reasoning,
        input_total_tokens=input_total,
        output_total_tokens=output_total,
        convention=convention,
        coverage=coverage,
        source="observed",
    )


def _attempt_prompt(entry: ScheduleEntry, profile: SetupProfile) -> str:
    return (
        f"Reference task {entry.task_id} for profile {profile.profile_id} "
        f"({profile.repository_context}): produce the minimal source patch that "
        "fixes the bug in the task's base revision. Output only the patch diff."
    )


def _live_opencode_attempt(
    entry: ScheduleEntry,
    profile: SetupProfile,
    config: ReferenceRunConfig,
    seams: "RunnerSeams",
) -> RawAttemptResult:
    """One bounded OpenCode attempt through the adapter (single turn)."""
    key = seams.env_key_reader()
    evidence_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_ref_attempt_"))
    server_dir = pathlib.Path(tempfile.mkdtemp(prefix="context_eval_ref_attempt_srv_"))
    started = time.monotonic()
    adapter = seams.adapter_factory(run_root=evidence_dir, turn_timeout=config.turn_timeout_seconds)
    try:
        endpoint, error_hint = adapter.start_real_server(workspace_dir=server_dir, api_key=key)
        if endpoint is None:
            return RawAttemptResult(
                status="launch_failure",
                detail=f"opencode serve is unavailable ({error_hint})",
                elapsed_seconds=time.monotonic() - started,
            )
        adapter.reserve_identity(
            adapter_kind=ADAPTER_KIND,
            adapter_version=ADAPTER_VERSION,
            requested_model=profile.model_provider.model,
        )
        result = adapter.run(
            user_text=_attempt_prompt(entry, profile),
            model_id=profile.model_provider.model,
            provider_id=profile.model_provider.provider,
        )
        elapsed = time.monotonic() - started
        raw_links = _matrix_raw_links(adapter)
        usage = _usage_from_matrix(entry.profile_id, adapter.to_matrix_arm_inputs())
        if not isinstance(result, Mapping) or result.get("status") != "completed":
            return RawAttemptResult(
                status="launch_failure",
                detail=(
                    f"bounded OpenCode attempt did not complete "
                    f"(status {result.get('status') if isinstance(result, Mapping) else 'unknown'})"
                ),
                raw_links=raw_links,
                elapsed_seconds=elapsed,
                usage=usage,
            )
        leaks = seams.leak_scan(key, evidence_dir)
        if leaks:
            return RawAttemptResult(
                status="launch_failure",
                detail=(
                    f"credential leak detected in attempt evidence ({len(leaks)} "
                    "file(s)); evidence retained for inspection"
                ),
                raw_links=raw_links,
                elapsed_seconds=elapsed,
                usage=usage,
            )
        patch_text = adapter.last_chat_content or ""
        if not patch_text.strip():
            return RawAttemptResult(
                status="no_patch",
                detail="bounded OpenCode turn produced no patch content",
                raw_links=raw_links,
                elapsed_seconds=elapsed,
                usage=usage,
            )
        return RawAttemptResult(
            status="success",
            detail="bounded OpenCode attempt completed",
            patch_text=patch_text,
            raw_links=raw_links,
            elapsed_seconds=elapsed,
            usage=usage,
        )
    except TimeoutError as exc:
        return RawAttemptResult(
            status="timeout",
            detail=f"bounded OpenCode attempt timed out: {exc}",
            elapsed_seconds=config.turn_timeout_seconds,
        )
    except Exception as exc:  # a failed attempt is structured evidence
        return RawAttemptResult(
            status="launch_failure",
            detail=f"bounded OpenCode attempt failed: {exc}",
            elapsed_seconds=time.monotonic() - started,
        )
    finally:
        try:
            adapter._stop_server()
        except Exception:
            pass
        shutil.rmtree(evidence_dir, ignore_errors=True)
        shutil.rmtree(server_dir, ignore_errors=True)


def _live_copilot_attempt(
    entry: ScheduleEntry,
    profile: SetupProfile,
    config: ReferenceRunConfig,
    seams: "RunnerSeams",
    workspace: pathlib.Path,
    *,
    base_revision: str,
) -> RawAttemptResult:
    """One bounded Copilot attempt through the least-privilege adapter.

    Materializes a fresh disposable agent workspace from the declared
    immutable local Git source at the task's base revision, launches one
    bounded prompt-mode turn with a fresh per-attempt ``COPILOT_HOME``,
    captures the workspace diff, and retains redacted candidate-bound
    evidence (observed model vs configured-provider provenance distinct).
    """
    binary = seams.binary_lookup(config.copilot_cli_binary)
    if binary is None:
        return RawAttemptResult(
            status="missing_capability",
            detail=(
                f"GitHub Copilot CLI {config.copilot_cli_binary!r} is not on "
                "PATH; the bounded probe records its unavailability"
            ),
        )
    key = seams.copilot_key_reader()
    if not key:
        return RawAttemptResult(
            status="missing_capability",
            detail=(
                "COPILOT_PROVIDER_API_KEY is not set; the configured DeepSeek "
                "BYOK provider cannot be reached without it"
            ),
        )
    materialization = materialize_git_workspace(
        config.git_workspace_source, base_revision, workspace
    )
    if not materialization.ok:
        return RawAttemptResult(
            status="unresolved_revision",
            detail=f"agent workspace materialization failed: {materialization.detail}",
            capability_gaps=("workspace_source_unavailable",),
        )
    # Immutable per-attempt evidence root: every attempt retains its own
    # redacted bundle, so a multi-attempt comparison can attribute each
    # ledger entry to its candidate-bound artifacts.
    evidence_root = (
        pathlib.Path(config.run_root).resolve()
        / "evidence"
        / "live-copilot-fixture"
        / f"attempt-{entry.sequence:03d}"
    )
    adapter = CopilotCliAdapter(
        run_root=evidence_root,
        run_id=f"attempt-{entry.sequence:03d}",
        binary=binary,
        prompt_args=config.copilot_prompt_args,
        turn_timeout=config.turn_timeout_seconds,
        api_key=key,
        policy=CopilotToolPolicy(),
    )
    raw = adapter.run_attempt(
        prompt=_attempt_prompt(entry, profile),
        workspace=workspace,
        expected_model=profile.model_provider.model,
        profile_id=entry.profile_id,
        host_network_posture=profile.network_posture,
    )
    return _attach_copilot_terminal_evidence(raw, evidence_root)


def default_executor_builder(
    config: ReferenceRunConfig,
    seams: "RunnerSeams",
    *,
    task_base_revisions: Mapping[str, str] | None = None,
) -> Callable[[ScheduleEntry, pathlib.Path], RawAttemptResult]:
    """Build the bounded attempt executor for both native profiles.

    ``task_base_revisions`` maps task ids to their declared base revisions
    from the resolved reference pack; the Copilot path materializes a fresh
    immutable local Git workspace at that revision for every attempt.
    """
    revisions = dict(task_base_revisions or {})

    def executor(entry: ScheduleEntry, workspace: pathlib.Path) -> RawAttemptResult:
        profile = next(p for p in config.profiles if p.profile_id == entry.profile_id)
        harness = profile.harness.strip().lower()
        if harness in _OPENCODE_HARNESS_NAMES:
            if _opencode_live_available(seams):
                return _live_opencode_attempt(entry, profile, config, seams)
            return RawAttemptResult(
                status="missing_capability",
                detail=(
                    "OpenCode live execution is unavailable (OPENCODE_API_KEY or "
                    "the opencode CLI is missing); the preflight blocker records this"
                ),
            )
        if harness in _COPILOT_HARNESS_NAMES:
            return _live_copilot_attempt(
                entry,
                profile,
                config,
                seams,
                workspace,
                base_revision=revisions.get(entry.task_id, ""),
            )
        return RawAttemptResult(
            status="missing_capability",
            detail=f"unsupported harness {profile.harness!r}",
        )

    return executor


# ---------------------------------------------------------------------------
# Verifier wiring through the pack process boundary only
# ---------------------------------------------------------------------------


def default_verifier_builder(
    config: ReferenceRunConfig,
    identity: PackIdentity,
    manifest: PackManifest,
    run_root: pathlib.Path,
    run_id: str,
    capture=None,
) -> Callable[..., VerifierInvocationResult]:
    """Build the verifier invoker that reaches the external pack only through
    its existing process boundary (AC-2.2)."""
    resolved_pack: dict[str, Any] = {
        "declared_source": identity.declared_source,
        "requested_revision": identity.requested_revision,
        "resolved_revision": identity.resolved_revision,
        "local_path": identity.local_path,
        "identity": manifest.identity,
        "version": manifest.version,
    }
    return pack_boundary_verifier_invoker(
        manifest,
        run_id=run_id,
        cwd=run_root,
        resolved_pack=resolved_pack,
        capture=capture,
    )


# ---------------------------------------------------------------------------
# Runner seams (deterministic tests inject fakes; no live behavior by default
# in tests is guaranteed because the seams default to the real primitives)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RunnerSeams:
    """Injection points for deterministic integration coverage.

    The defaults are the real bounded primitives. Deterministic tests inject
    fake resolver/probe/executor/verifier/binary/adapter seams so that no
    test ever touches real credentials, a real harness, or the network.
    """

    resolver: Callable[
        [str, str | None], tuple[PackIdentity, PackManifest] | PackFailure
    ] = resolve_and_validate
    probe_builder: Callable[
        [ReferenceRunConfig, "RunnerSeams"], Callable[[SetupProfile], ProfilePreflight]
    ] = default_probe_builder
    executor_builder: Callable[
        [ReferenceRunConfig, "RunnerSeams"],
        Callable[[ScheduleEntry, pathlib.Path], RawAttemptResult],
    ] = default_executor_builder
    verifier_builder: Callable[
        [ReferenceRunConfig, PackIdentity, PackManifest, pathlib.Path, str],
        Callable[..., VerifierInvocationResult],
    ] = default_verifier_builder
    binary_lookup: Callable[[str], str | None] = shutil.which
    command_runner: Callable[
        [tuple[str, ...], float], SubprocessObservation
    ] = _run_bounded_subprocess
    adapter_factory: Callable[..., Any] = OpenCodeAdapter
    env_key_reader: Callable[[], str | None] = _read_env_key
    copilot_key_reader: Callable[[], str | None] = _read_copilot_key
    leak_scan: Callable[[str, pathlib.Path], list[dict[str, Any]]] = _exact_key_leak_scan


# ---------------------------------------------------------------------------
# Readiness gate (US-1..US-3): neutral smoke-task contract, deterministic
# verifier, bounded repair policy, and sealed-task authorization guard
# ---------------------------------------------------------------------------

SMOKE_TASK_ID = "neutral-smoke-marker"
SMOKE_MARKER_FILENAME = "smoke-marker.txt"
SMOKE_MARKER_EXPECTED = "context-eval neutral smoke marker\n"


def _sha256_hex(text: str) -> str:
    """Bare SHA-256 hex digest of *text* (session evidence convention)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


SMOKE_MARKER_EXPECTED_SHA256 = _sha256_hex(SMOKE_MARKER_EXPECTED)


def build_smoke_task_prompt(
    *,
    filename: str = SMOKE_MARKER_FILENAME,
    expected: str = SMOKE_MARKER_EXPECTED,
) -> str:
    """Build the neutral marker-file smoke task prompt (AC-1.1).

    The task is deliberately neutral: create one named file whose content
    matches the required bytes exactly. The deterministic verifier is the
    byte-for-byte marker check; no sealed historical task is involved.
    """
    return (
        f"Neutral smoke task {SMOKE_TASK_ID}: create a file named {filename!r} in "
        f"the workspace root whose content is exactly the following text, byte for "
        f"byte (no extra leading/trailing bytes):\n"
        f"---BEGIN REQUIRED CONTENT---\n{expected}---END REQUIRED CONTENT---\n"
        "Do not modify any other file."
    )


_COPILOT_REQUIRED_CONTENT_MARKER = "---REQUIRED CONTENT (JSON-ENCODED)---"


def build_copilot_readiness_smoke_prompt(
    *,
    filename: str = SMOKE_MARKER_FILENAME,
    expected: str = SMOKE_MARKER_EXPECTED,
) -> str:
    """Build the Copilot-adapter-local readiness smoke prompt (AC-2.1 repair).

    The shared smoke prompt displays the required content between delimiter
    lines; a real generative model reads the content line and drops the
    trailing newline that the byte-for-byte verifier requires (observed live:
    the Copilot CLI model wrote the marker as 33 bytes without the trailing
    newline, actual sha256 d9bb795d..., expected 34 bytes sha256 dc87169b...).
    This adapter-local prompt appends an explicit, machine-parseable
    JSON-encoded representation of the exact required bytes so a compliant
    executor reproduces the content byte-for-byte, trailing newline included.
    The shared prompt and every other profile are unchanged.
    """
    encoded = json.dumps(expected)
    return (
        build_smoke_task_prompt(filename=filename, expected=expected)
        + "\n\nCopilot CLI byte-exactness note: the required content is the "
        "JSON-encoded string below; decode it and write exactly those decoded "
        f"bytes ({len(expected.encode('utf-8'))} bytes, including the trailing "
        "newline):\n"
        + _COPILOT_REQUIRED_CONTENT_MARKER
        + "\n"
        + encoded
        + "\n"
        + _COPILOT_REQUIRED_CONTENT_MARKER
    )


def extract_marker_required_bytes(prompt: str) -> str:
    """Deterministic extraction of the exact required marker bytes from a
    copilot readiness smoke prompt.

    The documented rule a well-behaved executor follows: the JSON-encoded
    string literal between the two ``---REQUIRED CONTENT (JSON-ENCODED)---``
    delimiter lines is decoded and returned byte-for-byte. Raises
    ``ValueError`` when the literal is absent or malformed.
    """
    lines = prompt.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != _COPILOT_REQUIRED_CONTENT_MARKER:
            continue
        if index + 1 >= len(lines):
            break
        encoded = lines[index + 1].strip()
        try:
            decoded = json.loads(encoded)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "copilot readiness smoke prompt carries a malformed "
                "required-content literal"
            ) from exc
        if not isinstance(decoded, str):
            raise ValueError(
                "copilot readiness smoke prompt required-content literal is "
                "not a string"
            )
        return decoded
    raise ValueError(
        "copilot readiness smoke prompt carries no required-content literal"
    )


@dataclasses.dataclass(frozen=True)
class MarkerVerification:
    """Byte-for-byte deterministic verification of the neutral marker file."""

    ok: bool
    expected_sha256: str
    actual_sha256: str
    detail: str


def verify_marker_file(
    workspace: pathlib.Path,
    *,
    filename: str = SMOKE_MARKER_FILENAME,
    expected: str = SMOKE_MARKER_EXPECTED,
) -> MarkerVerification:
    """Verify *filename* under *workspace* byte-for-byte against *expected*."""
    expected_sha = _sha256_hex(expected)
    path = pathlib.Path(workspace) / filename
    try:
        actual_bytes = path.read_bytes()
    except FileNotFoundError:
        return MarkerVerification(
            ok=False,
            expected_sha256=expected_sha,
            actual_sha256="",
            detail=f"marker file {filename!r} does not exist in the agent workspace",
        )
    except OSError as exc:
        return MarkerVerification(
            ok=False,
            expected_sha256=expected_sha,
            actual_sha256="",
            detail=f"marker file {filename!r} could not be read: {exc}",
        )
    actual_sha = _sha256_hex(actual_bytes.decode("utf-8", errors="replace"))
    if actual_bytes != expected.encode("utf-8"):
        return MarkerVerification(
            ok=False,
            expected_sha256=expected_sha,
            actual_sha256=actual_sha,
            detail=(
                f"marker file {filename!r} content does not match the required "
                "content byte-for-byte"
            ),
        )
    return MarkerVerification(
        ok=True,
        expected_sha256=expected_sha,
        actual_sha256=actual_sha,
        detail=f"marker file {filename!r} matched the required content byte-for-byte",
    )


@dataclasses.dataclass(frozen=True)
class ReadinessEvidence:
    """Retained redacted readiness evidence for one profile smoke turn.

    ``artifact_hashes`` names every retained artifact under the profile's
    readiness evidence directory with its bare SHA-256 hex digest, so the
    retained bundle is candidate-bound and independently hashable.
    """

    harness: str
    profile_id: str
    evidence_dir: str
    artifact_hashes: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "profile_id": self.profile_id,
            "evidence_dir": self.evidence_dir,
            "artifact_hashes": list(self.artifact_hashes),
        }


def retain_readiness_evidence(
    run_root: pathlib.Path,
    *,
    profile_id: str,
    harness_kind: str,
    identity: Mapping[str, Any],
    verification: MarkerVerification,
    posture: Mapping[str, Any],
    secret_values: Sequence[str] = (),
) -> ReadinessEvidence:
    """Retain redacted readiness evidence under ``evidence/readiness/<kind>``.

    Writes ``verification.json`` (deterministic marker result), ``identity.json``
    (declared vs observed model identity), and ``posture.json`` (repository
    context, disposable workspace revision, sandbox/network posture), then
    returns the evidence record with hashes of every retained artifact.
    """
    evidence_dir = run_root.resolve() / "evidence" / "readiness" / harness_kind
    evidence_dir.mkdir(parents=True, exist_ok=True)

    def _write(name: str, payload: Mapping[str, Any]) -> pathlib.Path:
        text = json.dumps(payload, sort_keys=True, indent=2)
        for secret in secret_values:
            if secret:
                text = text.replace(secret, _REDACTED)
        path = evidence_dir / name
        path.write_text(text + "\n")
        return path

    _write(
        "verification.json",
        {
            "task_id": SMOKE_TASK_ID,
            "filename": SMOKE_MARKER_FILENAME,
            "expected_sha256": verification.expected_sha256,
            "actual_sha256": verification.actual_sha256,
            "ok": verification.ok,
            "detail": verification.detail,
            "workspace_removed": True,
        },
    )
    _write("identity.json", dict(identity))
    _write("posture.json", dict(posture))
    hashes: list[dict[str, str]] = []
    for path in sorted(evidence_dir.rglob("*")):
        if path.is_file():
            hashes.append(
                {
                    "path": str(path.relative_to(run_root.resolve())),
                    "sha256": _sha256_hex(path.read_bytes().decode("utf-8", errors="replace")),
                }
            )
    return ReadinessEvidence(
        harness=harness_kind,
        profile_id=profile_id,
        evidence_dir=str(evidence_dir.relative_to(run_root.resolve())),
        artifact_hashes=tuple(hashes),
    )


@dataclasses.dataclass(frozen=True)
class ProfileReadiness:
    """Observed readiness conditions for one declared profile."""

    profile_id: str
    harness: str
    declared_model: str
    observed_model: str
    identity_matches: bool
    repository_context: str
    workspace_revision: str
    permissions_posture: str
    network_posture: str
    posture_ok: bool
    marker_ok: bool
    marker_detail: str
    expected_sha256: str
    actual_sha256: str
    evidence: ReadinessEvidence | None = None
    capability_gaps: tuple[str, ...] = ()
    defect: str = ""
    rerun: bool = False

    @property
    def ready(self) -> bool:
        """All four readiness conditions hold: identity, common repository/
        context, declared sandbox/network posture, and a verified task result."""
        return bool(
            self.identity_matches
            and self.posture_ok
            and self.marker_ok
            and self.evidence is not None
            and not self.capability_gaps
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "harness": self.harness,
            "declared_model": self.declared_model,
            "observed_model": self.observed_model,
            "identity_matches": self.identity_matches,
            "repository_context": self.repository_context,
            "workspace_revision": self.workspace_revision,
            "permissions_posture": self.permissions_posture,
            "network_posture": self.network_posture,
            "posture_ok": self.posture_ok,
            "marker_ok": self.marker_ok,
            "marker_detail": self.marker_detail,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "evidence": self.evidence.to_dict() if self.evidence else None,
            "capability_gaps": list(self.capability_gaps),
            "defect": self.defect,
            "rerun": self.rerun,
            "ready": self.ready,
        }


@dataclasses.dataclass(frozen=True)
class ReadinessResult:
    """Terminal readiness result: ready, blocked, or repair blocker."""

    status: str  # ready | blocked | repair_blocker
    run_id: str
    profiles: tuple[ProfileReadiness, ...]
    uncertainty: tuple[str, ...]
    blocker: PreflightBlocker | None
    follow_ups: tuple[str, ...]
    repair_occurred: bool
    reruns: tuple[str, ...]
    sealed_schedule_authorized: bool = False
    rendered_at: str = ""
    brief_path: str = ""
    ledger_path: str = ""
    boundary: CommonOuterBoundary | None = None

    @property
    def ready(self) -> bool:
        """Clean dual-profile readiness: never true after any repair."""
        return bool(
            self.status == "ready"
            and self.profiles
            and all(p.ready for p in self.profiles)
            and not self.repair_occurred
        )

    @property
    def readiness_statement(self) -> str:
        return "ready for human authorization" if self.ready else "not ready"


@dataclasses.dataclass(frozen=True)
class DefectClassification:
    """Classification of a readiness defect for the bounded repair policy."""

    surface: str  # adapter_local | shared_condition | beyond_direct_surface
    affected_profile_ids: tuple[str, ...]
    reason: str


_ADAPTER_LOCAL_PREFIX = "adapter:"
_BEYOND_DIRECT_SURFACE_TOKENS = (
    "provider:",
    "provider_change",
    "benchmark",
    "dependency",
    "container",
    "sandbox_design",
    "model_change",
)


def classify_readiness_defect(defect: str) -> DefectClassification:
    """Classify a readiness defect (AC-2.1..AC-2.4).

    - ``adapter:<profile_id>: ...`` is a small direct adapter/configuration
      defect that affects only the named profile.
    - ``shared: ...`` is a shared runner/workspace/sandbox/network condition
      that affects every profile.
    - A provider, benchmark-pack, dependency, or container/sandbox redesign
      exceeds the approved direct surface and stops the run.
    """
    text = defect.strip()
    if not text:
        raise ValueError("readiness defect description must be non-empty")
    lowered = text.lower()
    if any(token in lowered for token in _BEYOND_DIRECT_SURFACE_TOKENS):
        return DefectClassification(
            surface="beyond_direct_surface",
            affected_profile_ids=(),
            reason=(
                f"defect exceeds the approved direct runner/adapter surface: {text}"
            ),
        )
    if text.startswith(_ADAPTER_LOCAL_PREFIX):
        remainder = text[len(_ADAPTER_LOCAL_PREFIX):].strip()
        profile_id = remainder.split(":", 1)[0].strip().split(" ", 1)[0].strip()
        if not profile_id:
            raise ValueError(
                "adapter-local readiness defect must name the affected profile id"
            )
        return DefectClassification(
            surface="adapter_local",
            affected_profile_ids=(profile_id,),
            reason=f"small direct adapter/configuration defect: {text}",
        )
    return DefectClassification(
        surface="shared_condition",
        affected_profile_ids=(),
        reason=f"shared runner/workspace/sandbox condition defect: {text}",
    )


@dataclasses.dataclass(frozen=True)
class RepairPlan:
    """Bounded repair decision: exactly one rerun, or a stop with evidence."""

    allowed: bool
    rerun_profile_ids: tuple[str, ...]
    classification: DefectClassification | None = None
    reason: str = ""


def plan_readiness_repair(
    failures: Mapping[str, str],
    profile_ids: tuple[str, ...],
    *,
    repair_occurred: bool = False,
) -> RepairPlan:
    """Plan the bounded repair cycle (AC-2.1..AC-2.4).

    One rerun of the affected profile for adapter-local defects, one rerun of
    every profile for shared-condition defects, and no rerun at all once a
    rerun already occurred or the defect exceeds the direct surface.
    """
    if repair_occurred:
        return RepairPlan(
            allowed=False,
            rerun_profile_ids=(),
            reason="a rerun already occurred; no further retries are permitted",
        )
    if not failures:
        return RepairPlan(
            allowed=False,
            rerun_profile_ids=(),
            reason="no readiness defect to repair",
        )
    classifications = tuple(classify_readiness_defect(d) for d in failures.values())
    beyond = next(
        (c for c in classifications if c.surface == "beyond_direct_surface"), None
    )
    if beyond is not None:
        return RepairPlan(
            allowed=False,
            rerun_profile_ids=(),
            classification=beyond,
            reason=beyond.reason,
        )
    shared = next(
        (c for c in classifications if c.surface == "shared_condition"), None
    )
    if shared is not None:
        return RepairPlan(
            allowed=True,
            rerun_profile_ids=profile_ids,
            classification=shared,
            reason=shared.reason,
        )
    local = classifications[0]
    return RepairPlan(
        allowed=True,
        rerun_profile_ids=local.affected_profile_ids,
        classification=local,
        reason=local.reason,
    )


@dataclasses.dataclass(frozen=True)
class HumanAuthorization:
    """A recorded human authorization for the sealed-task schedule."""

    owner: str
    created_at: str
    rationale: str


def authorize_sealed_schedule(
    result: ReadinessResult, authorization: HumanAuthorization
) -> ReadinessResult:
    """AC-3.3: mark a clean readiness result as authorized for a sealed-task
    schedule only with a fresh recorded human authorization.

    The authorization must be recorded after the readiness brief was rendered
    and can never repair a non-clean readiness result.
    """
    if result.status != "ready":
        raise ValueError("a sealed-task schedule requires a clean readiness result")
    if not result.rendered_at:
        raise ValueError(
            "the readiness brief must be rendered before a sealed-task schedule "
            "can be authorized"
        )
    if authorization.created_at < result.rendered_at:
        raise ValueError(
            "the human authorization must be recorded after the readiness brief "
            "was rendered"
        )
    return dataclasses.replace(result, sealed_schedule_authorized=True)


def sealed_schedule_gate(result: ReadinessResult) -> tuple[bool, str]:
    """AC-3.3/AC-1.3: no sealed-task schedule without a fresh recorded human
    authorization after a clean readiness result."""
    if result.status != "ready":
        return (
            False,
            f"readiness is {result.status!r}; no sealed-task schedule may be created",
        )
    if not result.sealed_schedule_authorized:
        return (
            False,
            "no fresh recorded human authorization exists for the sealed-task "
            "schedule; the fixed 24-attempt comparison is not scheduled",
        )
    return (
        True,
        "sealed-task schedule authorized by a fresh recorded human authorization "
        "after the readiness brief",
    )


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _resolve_readiness_revision(
    source: str | None, seams: RunnerSeams
) -> str:
    """Resolve the declared workspace source HEAD as the same-revision base."""
    if not source:
        return ""
    observation = seams.command_runner(
        ("git", "-C", source, "rev-parse", "HEAD"), 30.0
    )
    if observation.returncode != 0:
        return ""
    return observation.stdout.strip()


def _readiness_copilot_turn(
    profile: SetupProfile,
    config: ReferenceRunConfig,
    seams: RunnerSeams,
    workspace: pathlib.Path,
) -> tuple[RawAttemptResult, dict[str, Any], str | None]:
    """One bounded Copilot CLI neutral smoke turn (AC-1.1/AC-1.2).

    Launches through the bounded adapter launch contract, captures the
    observable model identity from the retained redacted event record, and
    returns the raw result, identity facts, and the configured key for the
    exact-key leak scan (the key is never printed or retained).
    """
    binary = seams.binary_lookup(config.copilot_cli_binary)
    if binary is None:
        return (
            RawAttemptResult(
                status="missing_capability",
                detail=(
                    f"GitHub Copilot CLI {config.copilot_cli_binary!r} is not on "
                    "PATH for the neutral smoke task"
                ),
            ),
            {},
            None,
        )
    key = seams.copilot_key_reader()
    if not key:
        return (
            RawAttemptResult(
                status="missing_capability",
                detail=(
                    "COPILOT_PROVIDER_API_KEY is not set; the declared DeepSeek "
                    "BYOK provider cannot run the neutral smoke task"
                ),
            ),
            {},
            None,
        )
    evidence_root = (
        pathlib.Path(config.run_root).resolve() / "evidence" / "readiness" / "copilot"
    )
    adapter = CopilotCliAdapter(
        run_root=evidence_root,
        run_id=f"readiness-{profile.profile_id}",
        binary=binary,
        prompt_args=config.copilot_prompt_args,
        turn_timeout=config.turn_timeout_seconds,
        api_key=key,
        policy=CopilotToolPolicy(),
    )
    raw = adapter.run_attempt(
        prompt=build_copilot_readiness_smoke_prompt(),
        workspace=workspace,
        expected_model=profile.model_provider.model,
        profile_id=profile.profile_id,
        host_network_posture=profile.network_posture,
    )
    return raw, read_copilot_execution_identity(evidence_root), key


def _readiness_opencode_turn(
    profile: SetupProfile,
    config: ReferenceRunConfig,
    seams: RunnerSeams,
    workspace: pathlib.Path,
) -> tuple[RawAttemptResult, dict[str, Any], str | None]:
    """One bounded OpenCode neutral smoke turn (AC-1.1/AC-1.2).

    Runs one turn through the adapter against the disposable same-revision
    workspace, retains redacted request/response wire evidence, and derives
    the observable model identity from the adapter's normalized record.
    """
    key = seams.env_key_reader()
    binary = seams.binary_lookup("opencode")
    missing: list[str] = []
    if not key:
        missing.append("OPENCODE_API_KEY")
    if not binary:
        missing.append("opencode CLI")
    if missing:
        return (
            RawAttemptResult(
                status="missing_capability",
                detail="live OpenCode prerequisites are missing: " + ", ".join(missing),
            ),
            {},
            None,
        )
    evidence_root = (
        pathlib.Path(config.run_root).resolve() / "evidence" / "readiness" / "opencode"
    )
    adapter = seams.adapter_factory(
        run_root=evidence_root, turn_timeout=config.turn_timeout_seconds
    )
    try:
        endpoint, error_hint = adapter.start_real_server(
            workspace_dir=workspace, api_key=key
        )
        if endpoint is None:
            return (
                RawAttemptResult(
                    status="missing_capability",
                    detail=f"opencode serve is unavailable ({error_hint})",
                ),
                {},
                key,
            )
        adapter.reserve_identity(
            adapter_kind=ADAPTER_KIND,
            adapter_version=ADAPTER_VERSION,
            requested_model=profile.model_provider.model,
        )
        result = adapter.run(
            user_text=build_smoke_task_prompt(),
            model_id=profile.model_provider.model,
            provider_id=profile.model_provider.provider,
        )
        matrix = adapter.to_matrix_arm_inputs()
        norm = matrix.get("normalized_run", {}) if isinstance(matrix, Mapping) else {}
        observed = norm.get("observed_model") if isinstance(norm, Mapping) else None
        observed_model = (
            observed.get("value")
            if isinstance(observed, Mapping) and observed.get("state") == "observed"
            else ""
        )
        gaps_raw = norm.get("capability_gaps", []) if isinstance(norm, Mapping) else []
        gaps = tuple(
            sorted(
                {
                    str(g.get("capability_gap"))
                    for g in gaps_raw
                    if isinstance(g, Mapping) and g.get("capability_gap")
                }
            )
        )
        status = result.get("status") if isinstance(result, Mapping) else None
        identity = {
            "requested_model": profile.model_provider.model,
            "observed_model": observed_model,
            "observed_model_state": observed.get("state", "unavailable"),
            "session_id": norm.get("session_id", ""),
            "server_version": norm.get("server_version", ""),
            "capability_gaps": gaps,
        }
        file_identity = read_opencode_normalized_identity(evidence_root)
        for field, value in file_identity.items():
            if value and not identity.get(field):
                identity[field] = value
        retain_readiness_wire_evidence(
            evidence_root,
            request_payload={
                "task_id": SMOKE_TASK_ID,
                "prompt": build_smoke_task_prompt(),
                "requested_model": profile.model_provider.model,
                "requested_provider": profile.model_provider.provider,
                "turn_timeout_seconds": config.turn_timeout_seconds,
            },
            response_payload={
                "status": status or "",
                "requested_model": profile.model_provider.model,
                "observed_model": observed_model,
                "observed_model_state": observed.get("state", "unavailable"),
                "session_id": norm.get("session_id", ""),
                "server_version": norm.get("server_version", ""),
                "capability_gaps": list(gaps),
                "raw_links": list(_matrix_raw_links(adapter)),
            },
            secret_values=(key,),
        )
        if status != "completed":
            return (
                RawAttemptResult(
                    status="launch_failure",
                    detail=(
                        f"bounded OpenCode smoke turn did not complete "
                        f"(status {status})"
                    ),
                    capability_gaps=gaps or ("live_probe_failed",),
                ),
                identity,
                key,
            )
        return (
            RawAttemptResult(
                status="success",
                detail="bounded OpenCode smoke turn completed",
                raw_links=_matrix_raw_links(adapter),
            ),
            identity,
            key,
        )
    except TimeoutError as exc:
        return (
            RawAttemptResult(
                status="timeout", detail=f"bounded OpenCode smoke turn timed out: {exc}"
            ),
            {},
            key,
        )
    except Exception as exc:  # a failed smoke turn is structured evidence
        return (
            RawAttemptResult(
                status="launch_failure",
                detail=f"bounded OpenCode smoke turn failed: {exc}",
            ),
            {},
            key,
        )
    finally:
        try:
            adapter._stop_server()
        except Exception:
            pass


def _profile_readiness_record(
    profile: SetupProfile,
    *,
    workspace_revision: str,
    observed_model: str,
    identity_matches: bool,
    posture_ok: bool,
    marker_ok: bool,
    marker_detail: str,
    expected_sha256: str,
    actual_sha256: str,
    evidence: ReadinessEvidence | None,
    capability_gaps: tuple[str, ...] = (),
    defect: str = "",
    rerun: bool = False,
) -> ProfileReadiness:
    return ProfileReadiness(
        profile_id=profile.profile_id,
        harness=profile.harness,
        declared_model=profile.model_provider.model,
        observed_model=observed_model,
        identity_matches=identity_matches,
        repository_context=profile.repository_context,
        workspace_revision=workspace_revision,
        permissions_posture=profile.permissions_posture,
        network_posture=profile.network_posture,
        posture_ok=posture_ok,
        marker_ok=marker_ok,
        marker_detail=marker_detail,
        expected_sha256=expected_sha256,
        actual_sha256=actual_sha256,
        evidence=evidence,
        capability_gaps=capability_gaps,
        defect=defect,
        rerun=rerun,
    )


def _run_readiness_profile(
    profile: SetupProfile,
    config: ReferenceRunConfig,
    seams: RunnerSeams,
    run_root: pathlib.Path,
    revision: str,
    *,
    rerun: bool,
) -> ProfileReadiness:
    """Materialize the disposable same-revision workspace, run one bounded
    neutral smoke turn, verify the marker byte-for-byte, retain redacted
    evidence, and remove the disposable workspace (AC-1.1/AC-1.2)."""
    workspace = run_root / "readiness_workspaces" / (
        f"{profile.profile_id}-rerun" if rerun else profile.profile_id
    )
    materialization = materialize_git_workspace(
        config.git_workspace_source, revision, workspace
    )
    harness = profile.harness.strip().lower()
    if harness in _COPILOT_HARNESS_NAMES:
        harness_kind = "copilot"
    elif harness in _OPENCODE_HARNESS_NAMES:
        harness_kind = "opencode"
    else:
        harness_kind = harness
    if not materialization.ok:
        return _profile_readiness_record(
            profile,
            workspace_revision=revision,
            observed_model="",
            identity_matches=False,
            posture_ok=False,
            marker_ok=False,
            marker_detail="workspace materialization failed: " + materialization.detail,
            expected_sha256=SMOKE_MARKER_EXPECTED_SHA256,
            actual_sha256="",
            evidence=None,
            defect="shared: workspace materialization failed: " + materialization.detail,
            rerun=rerun,
        )
    try:
        if harness in _COPILOT_HARNESS_NAMES:
            raw, identity, turn_key = _readiness_copilot_turn(
                profile, config, seams, workspace
            )
        elif harness in _OPENCODE_HARNESS_NAMES:
            raw, identity, turn_key = _readiness_opencode_turn(
                profile, config, seams, workspace
            )
        else:
            raw = RawAttemptResult(
                status="missing_capability",
                detail=f"unsupported harness {profile.harness!r}",
            )
            identity = {}
            turn_key = None
        verification = verify_marker_file(workspace)
        observed_model = str(identity.get("observed_model", ""))
        identity_matches = bool(observed_model) and (
            observed_model == profile.model_provider.model
        )
        gaps = tuple(sorted(set(raw.capability_gaps)))
        posture = {
            "repository_context": profile.repository_context,
            "workspace_revision": revision,
            "workspace_kind": "disposable_same_revision",
            "permissions_posture": profile.permissions_posture,
            "network_posture": profile.network_posture,
            "boundary": {
                "write_access": config.boundary.write_access,
                "allowed_commands": list(config.boundary.allowed_commands),
                "network_posture": config.boundary.network_posture,
                "timeout_seconds": config.boundary.timeout_seconds,
                "credential_forwarding": config.boundary.credential_forwarding,
            },
        }
        identity_payload = {
            "declared_model": profile.model_provider.model,
            "observed_model": observed_model,
            "identity_matches": identity_matches,
            **{
                key: value
                for key, value in identity.items()
                if key not in ("declared_model", "observed_model", "identity_matches")
            },
        }
        evidence = retain_readiness_evidence(
            run_root,
            profile_id=profile.profile_id,
            harness_kind=harness_kind,
            identity=identity_payload,
            verification=verification,
            posture=posture,
            secret_values=(turn_key,) if turn_key else (),
        )
        leaks = (
            seams.leak_scan(
                turn_key, run_root / "evidence" / "readiness" / harness_kind
            )
            if turn_key
            else []
        )
        if leaks:
            raw = dataclasses.replace(
                raw,
                status="launch_failure",
                detail=(
                    f"credential leak detected in retained readiness evidence "
                    f"({len(leaks)} file(s))"
                ),
                capability_gaps=tuple(sorted(set(raw.capability_gaps) | {"credential_leak_detected"})),
            )
        if raw.status == "missing_capability":
            return _profile_readiness_record(
                profile,
                workspace_revision=revision,
                observed_model=observed_model,
                identity_matches=identity_matches,
                posture_ok=True,
                marker_ok=verification.ok,
                marker_detail=verification.detail,
                expected_sha256=verification.expected_sha256,
                actual_sha256=verification.actual_sha256,
                evidence=evidence,
                capability_gaps=gaps,
                defect=f"adapter:{profile.profile_id}: {raw.detail}",
                rerun=rerun,
            )
        if not verification.ok:
            return _profile_readiness_record(
                profile,
                workspace_revision=revision,
                observed_model=observed_model,
                identity_matches=identity_matches,
                posture_ok=True,
                marker_ok=False,
                marker_detail=verification.detail,
                expected_sha256=verification.expected_sha256,
                actual_sha256=verification.actual_sha256,
                evidence=evidence,
                capability_gaps=gaps,
                defect=(
                    f"adapter:{profile.profile_id}: marker verification failed: "
                    f"{verification.detail}"
                ),
                rerun=rerun,
            )
        if not identity_matches:
            return _profile_readiness_record(
                profile,
                workspace_revision=revision,
                observed_model=observed_model,
                identity_matches=False,
                posture_ok=True,
                marker_ok=True,
                marker_detail=verification.detail,
                expected_sha256=verification.expected_sha256,
                actual_sha256=verification.actual_sha256,
                evidence=evidence,
                capability_gaps=gaps,
                defect=(
                    f"adapter:{profile.profile_id}: observed model {observed_model!r} "
                    f"does not match the declared model {profile.model_provider.model!r}"
                ),
                rerun=rerun,
            )
        if raw.status != "success":
            return _profile_readiness_record(
                profile,
                workspace_revision=revision,
                observed_model=observed_model,
                identity_matches=identity_matches,
                posture_ok=True,
                marker_ok=verification.ok,
                marker_detail=verification.detail,
                expected_sha256=verification.expected_sha256,
                actual_sha256=verification.actual_sha256,
                evidence=evidence,
                capability_gaps=gaps,
                defect=f"adapter:{profile.profile_id}: {raw.status}: {raw.detail}",
                rerun=rerun,
            )
        return _profile_readiness_record(
            profile,
            workspace_revision=revision,
            observed_model=observed_model,
            identity_matches=True,
            posture_ok=True,
            marker_ok=True,
            marker_detail=verification.detail,
            expected_sha256=verification.expected_sha256,
            actual_sha256=verification.actual_sha256,
            evidence=evidence,
            capability_gaps=gaps,
            rerun=rerun,
        )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def render_readiness_result(
    *,
    run_id: str,
    run_root: pathlib.Path,
    profiles: tuple[ProfileReadiness, ...],
    repair_occurred: bool,
    reruns: tuple[str, ...],
    decision_owner: DecisionRecord,
    boundary: CommonOuterBoundary,
) -> ReadinessResult:
    """Render the session-local readiness brief and ledger (AC-3.1..AC-3.4).

    A clean dual-profile result is ``ready for human authorization`` with
    evidence and uncertainty and never a policy recommendation; any repair,
    failure, or evidence gap is a structured blocker with follow-ups.
    """
    run_root = pathlib.Path(run_root).resolve()
    evidence_root = run_root / "evidence" / "readiness"
    evidence_root.mkdir(parents=True, exist_ok=True)
    rendered_at = _now_iso()
    all_ready = bool(profiles) and all(p.ready for p in profiles)
    follow_ups: list[str] = []
    uncertainty: list[str] = []
    if repair_occurred:
        status = "repair_blocker"
        failing = [
            f"{p.profile_id}: {p.defect or p.marker_detail}"
            for p in profiles
            if not p.ready
        ]
        blocker = PreflightBlocker(
            code="READINESS_REPAIR_BLOCKER",
            message=(
                "readiness required a bounded repair (rerun profile(s): "
                f"{', '.join(reruns) or 'none'}{('; still failing: ' + '; '.join(failing)) if failing else ''}); "
                "the repaired result is an explicit readiness-repair blocker with a "
                "follow-up, never a ready/comparable result"
            ),
        )
        follow_ups.append(
            "record the repair and its review; a future readiness run without any "
            "repair is required before a ready result"
        )
        follow_ups.extend(failing)
    elif not all_ready:
        status = "blocked"
        missing = [
            f"{p.profile_id} missing "
            + (
                "identity"
                if not p.identity_matches
                else "posture"
                if not p.posture_ok
                else "marker"
                if not p.marker_ok
                else "evidence"
            )
            for p in profiles
            if not p.ready
        ]
        blocker = PreflightBlocker(
            code="READINESS_BLOCKED",
            message="readiness not established: " + "; ".join(missing),
        )
        for p in profiles:
            if not p.ready:
                follow_ups.append(f"{p.profile_id}: {p.defect or p.marker_detail}")
    else:
        status = "ready"
        blocker = None
        uncertainty.append(
            "both declared profiles produced a passing neutral smoke turn under "
            "the declared common conditions; no policy recommendation is made "
            "from readiness evidence alone"
        )
    common = {
        "repository_context": profiles[0].repository_context if profiles else "",
        "workspace_revision": profiles[0].workspace_revision if profiles else "",
        "permissions_posture": profiles[0].permissions_posture if profiles else "",
        "network_posture": profiles[0].network_posture if profiles else "",
        "boundary": {
            "write_access": boundary.write_access,
            "allowed_commands": list(boundary.allowed_commands),
            "network_posture": boundary.network_posture,
            "timeout_seconds": boundary.timeout_seconds,
            "credential_forwarding": boundary.credential_forwarding,
        },
    }
    evidence_links = [
        {
            "profile_id": profile.profile_id,
            "harness": profile.harness,
            **dict(artifact),
        }
        for profile in profiles
        if profile.evidence is not None
        for artifact in profile.evidence.artifact_hashes
    ]
    brief = {
        "run_id": run_id,
        "status": status,
        "readiness_statement": "ready for human authorization" if status == "ready" else "not ready",
        "rendered_at": rendered_at,
        "profiles": [
            {
                "profile_id": p.profile_id,
                "harness": p.harness,
                "ready": p.ready,
                "declared_model": p.declared_model,
                "observed_model": p.observed_model,
                "identity_matches": p.identity_matches,
                "marker_ok": p.marker_ok,
                "rerun": p.rerun,
            }
            for p in profiles
        ],
        "common_conditions": common,
        "evidence": evidence_links,
        "uncertainty": list(uncertainty),
        "blocker": dataclasses.asdict(blocker) if blocker else None,
        "follow_ups": list(follow_ups),
        "repair_occurred": repair_occurred,
        "reruns": list(reruns),
        "policy_recommendation": None,
        "sealed_task_schedule": {
            "admitted": False,
            "reason": (
                "no sealed historical-task attempt is used for readiness; a "
                "sealed-task schedule requires a fresh recorded human "
                "authorization after this brief"
            ),
        },
        "decision_owner": decision_owner.to_dict(),
    }
    ledger = {
        "run_id": run_id,
        "status": status,
        "rendered_at": rendered_at,
        "entries": [p.to_dict() for p in profiles],
    }
    brief_path = evidence_root / "brief.json"
    ledger_path = evidence_root / "ledger.json"
    brief_path.write_text(json.dumps(brief, indent=2, sort_keys=True) + "\n")
    ledger_path.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    return ReadinessResult(
        status=status,
        run_id=run_id,
        profiles=profiles,
        uncertainty=tuple(uncertainty),
        blocker=blocker,
        follow_ups=tuple(follow_ups),
        repair_occurred=repair_occurred,
        reruns=reruns,
        rendered_at=rendered_at,
        brief_path=str(brief_path),
        ledger_path=str(ledger_path),
        boundary=boundary,
    )


def _readiness_blocked_result(
    config: ReferenceRunConfig,
    run_root: pathlib.Path,
    *,
    blocker: PreflightBlocker,
    follow_ups: tuple[str, ...] = (),
) -> ReadinessResult:
    return ReadinessResult(
        status="blocked",
        run_id=config.run_id,
        profiles=(),
        uncertainty=(blocker.message,),
        blocker=blocker,
        follow_ups=follow_ups,
        repair_occurred=False,
        reruns=(),
        rendered_at=_now_iso(),
    )


def run_readiness_check(
    config: ReferenceRunConfig, *, seams: RunnerSeams | None = None
) -> ReadinessResult:
    """Run the bounded neutral readiness gate for both declared profiles.

    Resolves the same-revision disposable workspaces, runs one neutral smoke
    turn per profile, verifies the marker file byte-for-byte, retains redacted
    readiness evidence, applies the bounded repair policy (one rerun maximum),
    and renders the readiness brief and ledger. No sealed-task schedule is
    ever created here (AC-3.3).
    """
    seams = seams or RunnerSeams()
    run_root = pathlib.Path(config.run_root).resolve()
    run_root.mkdir(parents=True, exist_ok=True)
    revision = _resolve_readiness_revision(config.git_workspace_source, seams)
    if not revision:
        return _readiness_blocked_result(
            config,
            run_root,
            blocker=PreflightBlocker(
                code="READINESS_WORKSPACE_UNAVAILABLE",
                message=(
                    "no resolvable git workspace source/revision is declared; the "
                    "neutral smoke task cannot materialize a same-revision "
                    "disposable workspace"
                ),
            ),
            follow_ups=("declare a local git workspace source for the readiness smoke task",),
        )
    profile_ids = tuple(p.profile_id for p in config.profiles)
    records: list[ProfileReadiness] = []
    failures: dict[str, str] = {}
    for profile in config.profiles:
        record = _run_readiness_profile(
            profile, config, seams, run_root, revision, rerun=False
        )
        records.append(record)
        if not record.ready:
            failures[profile.profile_id] = record.defect or record.marker_detail
    repair_occurred = False
    reruns: tuple[str, ...] = ()
    if failures:
        plan = plan_readiness_repair(failures, profile_ids)
        if plan.allowed:
            repair_occurred = True
            reruns = plan.rerun_profile_ids
            for profile_id in reruns:
                profile = next(p for p in config.profiles if p.profile_id == profile_id)
                record = _run_readiness_profile(
                    profile, config, seams, run_root, revision, rerun=True
                )
                records = [
                    record if r.profile_id == profile_id else r for r in records
                ]
    return render_readiness_result(
        run_id=config.run_id,
        run_root=run_root,
        profiles=tuple(records),
        repair_occurred=repair_occurred,
        reruns=reruns,
        decision_owner=config.decision_owner,
        boundary=config.boundary,
    )


def _emit_readiness(result: ReadinessResult, *, json_output: bool) -> None:
    payload = {
        "run_id": result.run_id,
        "status": result.status,
        "readiness": result.readiness_statement,
        "blocker": dataclasses.asdict(result.blocker) if result.blocker else None,
        "follow_ups": list(result.follow_ups),
        "sealed_schedule_authorized": result.sealed_schedule_authorized,
        "brief_path": result.brief_path,
        "ledger_path": result.ledger_path,
    }
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    print(f"run_id={result.run_id}")
    print(f"status={result.status}")
    print(f"readiness={result.readiness_statement}")
    if result.blocker is not None:
        print(f"blocker={result.blocker.code}: {result.blocker.message}")
    for follow_up in result.follow_ups:
        print(f"follow_up={follow_up}")


# ---------------------------------------------------------------------------
# Copilot DeepSeek retest lifecycle (US-3) and decision-owner audit (US-4)
# ---------------------------------------------------------------------------

# Retained redacted retest bundle location (execution-capability contract).
RETEST_EVIDENCE_DIR = "evidence/live/copilot-deepseek-retest"

RETEST_PROVENANCE_SOURCES = ("authorized_live", "fixture", "unattributable")

RETEST_TERMINAL_LOCK_FILENAME = "terminal-lock.json"


def _redact_text(text: str, secret_values: Sequence[str]) -> str:
    for secret in secret_values:
        if secret:
            text = text.replace(secret, _REDACTED)
    return text


def _read_json_record(path: pathlib.Path) -> dict[str, Any]:
    """Read one retained JSON record; missing or malformed evidence is empty."""
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, Mapping) else {}


def _retest_evidence_dir(run_root: pathlib.Path) -> pathlib.Path:
    return pathlib.Path(run_root).resolve() / RETEST_EVIDENCE_DIR


def _attach_copilot_terminal_evidence(
    raw: RawAttemptResult, evidence_root: pathlib.Path
) -> RawAttemptResult:
    """Fold the retained isolated-state records into the attempt result.

    Passes the authoritative Copilot attempt boundary and the structured
    retained outcome through the terminal lifecycle (T010): the runner sees
    the same manifest, metrics/gap, and credential-safety facts the adapter
    retained, so downstream rendering never re-reads host state.
    """
    evidence_root = pathlib.Path(evidence_root)
    manifest = read_copilot_isolated_state_manifest(evidence_root)
    metrics = read_copilot_metrics(evidence_root)
    scan = read_copilot_credential_scan(evidence_root)
    merged = set(raw.capability_gaps)
    if manifest:
        merged.update(str(g) for g in manifest.get("capability_gaps", []))
    if metrics:
        merged.update(str(g) for g in metrics.get("capability_gaps", []))
    notes: list[str] = []
    if manifest:
        notes.append(
            f"isolated-state manifest retained for {manifest.get('copilot_home', '')}"
        )
    if scan and scan.get("status") == "detected":
        merged.add("credential_detected_quarantined")
        notes.append("credential detection quarantined without secret retention")
    detail = raw.detail
    if notes:
        detail = f"{detail}; {'; '.join(notes)}" if detail else "; ".join(notes)
    return dataclasses.replace(raw, capability_gaps=tuple(sorted(merged)), detail=detail)


@dataclasses.dataclass(frozen=True)
class CopilotRetestAuthorization:
    """Fresh human authorization for exactly one DeepSeek live retest.

    ``attempt_limit`` is fixed at 1: the #23 retest admits one live attempt,
    and any terminal outcome ends the authorization (AC-3.1/AC-3.4).
    """

    owner: str
    authorized_at: str
    retest_id: str
    attempt_limit: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "authorized_at": self.authorized_at,
            "retest_id": self.retest_id,
            "attempt_limit": self.attempt_limit,
        }


def authorize_copilot_retest(
    owner: str, *, authorized_at: str, retest_id: str, attempt_limit: int = 1
) -> CopilotRetestAuthorization:
    """Create the one-attempt retest authorization (AC-3.1).

    Rejects any attempt limit other than 1: a fixture substitute or an
    additional retry can never satisfy the #23 live-retest requirement.
    """
    if attempt_limit != 1:
        raise ValueError("the #23 retest authorization admits exactly one live attempt")
    if not owner or not authorized_at or not retest_id:
        raise ValueError(
            "the retest authorization must name the owner, the authorization "
            "timestamp, and the retest id"
        )
    return CopilotRetestAuthorization(
        owner=owner, authorized_at=authorized_at, retest_id=retest_id, attempt_limit=attempt_limit
    )


def check_copilot_retest_authorization(
    authorization: CopilotRetestAuthorization, evidence_dir: pathlib.Path
) -> tuple[bool, str]:
    """One-attempt gate: no additional live retest under #23 once any terminal
    outcome is recorded (AC-3.1/AC-3.4)."""
    if authorization.attempt_limit != 1:
        return False, "the #23 authorization admits exactly one live attempt"
    terminal = pathlib.Path(evidence_dir) / RETEST_TERMINAL_LOCK_FILENAME
    if terminal.exists():
        return (
            False,
            "a terminal outcome is already recorded for the #23 retest; no "
            "additional DeepSeek live Copilot retest is initiated",
        )
    return True, ""


def record_copilot_retest_terminal(
    evidence_dir: pathlib.Path, outcome: Mapping[str, Any]
) -> pathlib.Path:
    """Durably record the single terminal retest outcome.

    Refuses a second record: any terminal branch locks out a retry
    (AC-3.3/AC-3.4).
    """
    path = pathlib.Path(evidence_dir) / RETEST_TERMINAL_LOCK_FILENAME
    if path.exists():
        raise ValueError(
            "the #23 retest already reached a terminal outcome; no retry is permitted"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "terminal": True,
        "outcome_status": str(outcome.get("status", "")),
        "recorded_at": str(outcome.get("recorded_at", _now_iso())),
    }
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    return path


def build_copilot_retest_provenance(
    *,
    source: str,
    attempt_id: str = "",
    binary: str = "",
    isolated_home: str = "",
    observed_model: str = "",
    configured_provider: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build the retest provenance record distinguishing live from fixture.

    ``source`` is ``authorized_live`` (the single human-authorized retest),
    ``fixture`` (deterministic/test material that can never satisfy the live
    requirement), or ``unattributable``.
    """
    if source not in RETEST_PROVENANCE_SOURCES:
        raise ValueError(
            f"retest provenance source {source!r} is not one of "
            f"{RETEST_PROVENANCE_SOURCES}"
        )
    return {
        "source": source,
        "attempt_id": attempt_id,
        "binary": binary,
        "isolated_home": isolated_home,
        "observed_model": observed_model,
        "configured_provider": dict(configured_provider or {}),
    }


def verify_deepseek_attribution(
    *,
    observed_model: str,
    declared_model: str,
    configured_provider: Mapping[str, Any],
) -> tuple[bool, str]:
    """Fail closed unless the observed model matches the DECLARED per-profile
    model and the configured provider is the declared DeepSeek BYOK
    configuration (AC-2.1/AC-2.2/AC-3.2). The comparison is declared-based —
    the module default is never substituted; an absent/empty declared model
    fails closed (spec:62)."""
    provider = dict(configured_provider or {})
    declared = (declared_model or "").strip()
    if not declared:
        return (
            False,
            "no declared DeepSeek model was configured for this run",
        )
    if observed_model != declared:
        return (
            False,
            f"observed model {observed_model!r} does not match the declared "
            f"DeepSeek model {declared!r}",
        )
    if provider.get("provider_type") != COPILOT_PROVIDER_TYPE:
        return (
            False,
            f"configured provider type {provider.get('provider_type')!r} is not "
            f"the declared DeepSeek BYOK provider type {COPILOT_PROVIDER_TYPE!r}",
        )
    if provider.get("base_url") != COPILOT_PROVIDER_BASE_URL:
        return (
            False,
            "configured provider endpoint is not the declared DeepSeek endpoint "
            f"{COPILOT_PROVIDER_BASE_URL}",
        )
    return True, "attributed to the declared DeepSeek BYOK configuration"


def retain_copilot_retest_evidence(
    run_root: pathlib.Path,
    *,
    outcome: Mapping[str, Any],
    manifest: Mapping[str, Any],
    provenance: Mapping[str, Any],
    metrics: Mapping[str, Any],
    credential_scan: Mapping[str, Any],
    quarantine: Mapping[str, Any],
    leak_scan: Mapping[str, Any] | None = None,
    secret_values: Sequence[str] = (),
) -> dict[str, str]:
    """Retain only redacted retest records under ``evidence/live/
    copilot-deepseek-retest/`` (T012): outcome, manifest, provenance, metrics,
    credential scan, safe quarantine metadata, and the exact-key leak scan.

    Returns ``{filename: relative_path}`` for every retained record. Secret
    values are redacted from every record before writing.
    """
    directory = _retest_evidence_dir(run_root)
    directory.mkdir(parents=True, exist_ok=True)
    records: dict[str, Mapping[str, Any]] = {
        "outcome.json": outcome,
        "manifest.json": manifest,
        "provenance.json": provenance,
        "metrics.json": metrics,
        "credential-scan.json": credential_scan,
        "quarantine.json": quarantine,
    }
    if leak_scan is not None:
        records["leak-scan.json"] = leak_scan
    retained: dict[str, str] = {}
    for name, payload in records.items():
        text = _redact_text(json.dumps(payload, sort_keys=True, indent=2), secret_values)
        path = directory / name
        path.write_text(text + "\n")
        retained[name] = str(path.relative_to(pathlib.Path(run_root).resolve()))
    return retained


def retain_copilot_retest_from_attempt(
    run_root: pathlib.Path,
    *,
    attempt_id: str,
    evidence_root: pathlib.Path,
    authorization: CopilotRetestAuthorization,
    source: str,
    secret_values: Sequence[str] = (),
) -> dict[str, str]:
    """Mechanical handoff from one terminal adapter attempt to the redacted
    retest bundle (T012/T014).

    Reads the adapter-retained isolated-state records, attributes the
    configured DeepSeek launch, and retains the redacted bundle. The one
    attempt is authorized by *authorization* and the one-attempt gate is
    enforced: a terminal record must not already exist (AC-3.1/AC-3.4).
    """
    evidence_root = pathlib.Path(evidence_root)
    allowed, reason = check_copilot_retest_authorization(
        authorization, _retest_evidence_dir(run_root)
    )
    if not allowed:
        raise ValueError(reason)
    manifest = read_copilot_isolated_state_manifest(evidence_root)
    metrics = read_copilot_metrics(evidence_root)
    credential_scan = read_copilot_credential_scan(evidence_root)
    quarantine = read_copilot_quarantine(evidence_root)
    execution = read_copilot_execution_identity(evidence_root)
    raw_execution = _read_json_record(evidence_root / "execution.json")
    observed_model = str(execution.get("observed_model", ""))
    configured_provider = dict(execution.get("configured_provider", {}) or {})
    attributed, attribution_reason = verify_deepseek_attribution(
        observed_model=observed_model,
        # The DECLARED per-profile configuration is threaded from the
        # execution record — never the module default (AC-2.3 / V-7).
        declared_model=configured_provider.get("model", ""),
        configured_provider=configured_provider,
    )
    provenance = build_copilot_retest_provenance(
        source=source,
        attempt_id=attempt_id,
        binary=execution.get("binary", ""),
        isolated_home=str(manifest.get("copilot_home", "")),
        observed_model=observed_model,
        configured_provider=configured_provider,
    )
    provenance["attribution"] = {"ok": attributed, "reason": attribution_reason}
    adapter_leak_scan = _read_json_record(evidence_root / "leak-scan.json")
    outcome_status = (
        "observed"
        if str(execution.get("status", "")) == "success"
        else "blocked"
    )
    return retain_copilot_retest_evidence(
        run_root,
        outcome={
            "status": outcome_status,
            "detail": str(raw_execution.get("detail", "")),
            "terminal": True,
            "recorded_at": _now_iso(),
        },
        manifest=manifest,
        provenance=provenance,
        metrics=metrics,
        credential_scan=credential_scan,
        quarantine=quarantine,
        leak_scan={
            "scan": "exact_key",
            "detections": [dict(d) for d in adapter_leak_scan.get("raw_detections", [])],
            "retained_leaks": [dict(d) for d in adapter_leak_scan.get("retained_leaks", [])],
        },
        secret_values=secret_values,
    )


# ---------------------------------------------------------------------------
# US-4: audit the single retained retest for the human decision owner
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CopilotRetestAudit:
    """Audit record of the single retained retest (AC-4.1..AC-4.3).

    ``verdict`` is ``trustworthy`` only when every check passes: evidence is
    attributable to one authorized live DeepSeek attempt, uses isolated
    rather than host state, contains a complete manifest and redacted
    artifacts, records the outcome and metrics-or-gap, and names the human
    decision owner. Anything else is a specific fail-closed audit blocker —
    never a publication-readiness authorization.
    """

    verdict: str  # trustworthy | blocked
    source_isolation_ok: bool
    manifest_complete: bool
    redaction_safety_ok: bool
    deepseek_attribution_ok: bool
    observed_outcome: Mapping[str, Any]
    metrics_or_gap: Mapping[str, Any]
    decision_owner: DecisionRecord
    fixture_or_live: str
    blocker: PreflightBlocker | None = None
    detail: str = ""
    rendered_at: str = ""
    audit_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "source_isolation_ok": self.source_isolation_ok,
            "manifest_complete": self.manifest_complete,
            "redaction_safety_ok": self.redaction_safety_ok,
            "deepseek_attribution_ok": self.deepseek_attribution_ok,
            "fixture_or_live": self.fixture_or_live,
            "observed_outcome": dict(self.observed_outcome),
            "metrics_or_gap": dict(self.metrics_or_gap),
            "decision_owner": self.decision_owner.to_dict(),
            "blocker": dataclasses.asdict(self.blocker) if self.blocker else None,
            "detail": self.detail,
            "rendered_at": self.rendered_at,
            "audit_path": self.audit_path,
        }


def _quarantine_entries_are_safe_metadata(quarantine: Mapping[str, Any]) -> bool:
    """Quarantine metadata is safe only when entries carry no values."""
    for entry in quarantine.get("quarantined", []):
        if not isinstance(entry, Mapping):
            return False
        if not set(entry) <= {"path", "pattern"}:
            return False
    return True


def render_copilot_retest_audit(
    run_root: pathlib.Path,
    *,
    decision_owner: DecisionRecord,
    secret_values: Sequence[str] = (),
) -> CopilotRetestAudit:
    """Audit the single retained retest record (AC-4.1..AC-4.3).

    Reads ``evidence/live/copilot-deepseek-retest/*.json``; missing,
    inconsistent, or untrustworthy material produces a specific fail-closed
    audit blocker. The audit distinguishes observed facts from capability
    gaps and names the human decision owner; it never authorizes
    publication — that decision stays with the human (AC-4.3).
    """
    directory = _retest_evidence_dir(run_root)
    records: dict[str, dict[str, Any]] = {
        name: _read_json_record(directory / name)
        for name in (
            "outcome.json",
            "manifest.json",
            "provenance.json",
            "metrics.json",
            "credential-scan.json",
            "quarantine.json",
            "leak-scan.json",
        )
    }
    missing = [name for name, record in records.items() if not record]
    rendered_at = _now_iso()
    if missing:
        blocker = PreflightBlocker(
            code="RETEST_AUDIT_BLOCKER",
            message=(
                "the retained retest audit material is missing or unreadable: "
                + ", ".join(missing)
            ),
        )
        return CopilotRetestAudit(
            verdict="blocked",
            source_isolation_ok=False,
            manifest_complete=False,
            redaction_safety_ok=False,
            deepseek_attribution_ok=False,
            observed_outcome={},
            metrics_or_gap={},
            decision_owner=decision_owner,
            fixture_or_live="",
            blocker=blocker,
            detail=blocker.message,
            rendered_at=rendered_at,
            audit_path="",
        )
    manifest = records["manifest.json"]
    provenance = records["provenance.json"]
    outcome = records["outcome.json"]
    metrics = records["metrics.json"]
    credential_scan = records["credential-scan.json"]
    quarantine = records["quarantine.json"]
    leak_scan = records["leak-scan.json"]

    source_isolation_ok = bool(
        manifest.get("host_state_used") is False
        and manifest.get("copilot_home")
        and provenance.get("isolated_home") == manifest.get("copilot_home")
    )
    entries = manifest.get("entries") or []
    known_statuses = {"captured", "excluded_cache", "absent_cache"}
    unapproved = [
        entry
        for entry in entries
        if isinstance(entry, Mapping)
        and entry.get("status") == "excluded_cache"
        and entry.get("rationale") != COPILOT_CACHE_RATIONALE
    ]
    manifest_complete = bool(
        all(isinstance(e, Mapping) and e.get("status") in known_statuses for e in entries)
        and not unapproved
    )

    scan_status = str(credential_scan.get("status", ""))
    leak_detections = leak_scan.get("detections") or []
    safe_detected = (
        scan_status == "detected"
        and quarantine.get("status") == "detected"
        and _quarantine_entries_are_safe_metadata(quarantine)
        and outcome.get("status") == "blocked"
    )
    redaction_safety_ok = bool(
        scan_status in ("clean", "detected") and not leak_detections
    ) and (scan_status == "clean" or safe_detected)

    source = str(provenance.get("source", ""))
    configured_provider = provenance.get("configured_provider") or {}
    attributed, attribution_reason = verify_deepseek_attribution(
        observed_model=str(provenance.get("observed_model", "")),
        # Declared per-profile configuration threaded from the provenance
        # record; empty/absent fails closed (AC-2.3 / V-7 / spec:62).
        declared_model=configured_provider.get("model", "") if isinstance(configured_provider, Mapping) else "",
        configured_provider=configured_provider,
    )
    if not provenance.get("attempt_id"):
        attributed, attribution_reason = False, "retest provenance carries no attempt id"
    if source == "fixture":
        attributed, attribution_reason = (
            False,
            "fixture evidence can never satisfy the #23 live-retest requirement",
        )
    elif source == "unattributable":
        attributed, attribution_reason = (
            False,
            "retest provenance is unattributable to a live attempt",
        )
    deepseek_attribution_ok = attributed

    outcome_recorded = outcome.get("status") in ("observed", "blocked") and bool(
        outcome.get("detail")
    )
    metrics_or_gap_ok = bool(metrics.get("metrics")) or bool(metrics.get("capability_gaps"))
    owner_named = bool(decision_owner.owner)

    failures: list[str] = []
    if not source_isolation_ok:
        failures.append(
            "source isolation not proved: manifest/provenance disagree or host "
            "state was used"
        )
    if not manifest_complete:
        failures.append(
            "snapshot manifest incomplete: unapproved exclusion rationale or "
            "unaccounted status present"
        )
    if not redaction_safety_ok:
        failures.append(
            "redaction/quarantine safety not proved: scan status, quarantine "
            "metadata, or leak scan is unsafe"
        )
    if not deepseek_attribution_ok:
        failures.append(f"DeepSeek attribution not proved: {attribution_reason}")
    if not outcome_recorded:
        failures.append("no recorded observed or fail-closed retest outcome")
    if not metrics_or_gap_ok:
        failures.append("no recorded metrics or explicit metrics capability gap")
    if not owner_named:
        failures.append("no named human decision owner recorded")

    verdict = "trustworthy" if not failures else "blocked"
    blocker = None
    if failures:
        blocker = PreflightBlocker(
            code="RETEST_AUDIT_BLOCKER",
            message="retained retest evidence is not publication-ready: "
            + "; ".join(failures),
        )
    audit_path = directory / "audit.json"
    audit_path.write_text(
        _redact_text(
            json.dumps(
                CopilotRetestAudit(
                    verdict=verdict,
                    source_isolation_ok=source_isolation_ok,
                    manifest_complete=manifest_complete,
                    redaction_safety_ok=redaction_safety_ok,
                    deepseek_attribution_ok=deepseek_attribution_ok,
                    observed_outcome=dict(outcome),
                    metrics_or_gap=dict(metrics),
                    decision_owner=decision_owner,
                    fixture_or_live=source,
                    blocker=blocker,
                    detail="; ".join(failures) if failures else "complete and trustworthy",
                    rendered_at=rendered_at,
                    audit_path=str(
                        audit_path.relative_to(pathlib.Path(run_root).resolve())
                    ),
                ).to_dict(),
                sort_keys=True,
                indent=2,
            ),
            secret_values,
        )
        + "\n"
    )
    return CopilotRetestAudit(
        verdict=verdict,
        source_isolation_ok=source_isolation_ok,
        manifest_complete=manifest_complete,
        redaction_safety_ok=redaction_safety_ok,
        deepseek_attribution_ok=deepseek_attribution_ok,
        observed_outcome=dict(outcome),
        metrics_or_gap=dict(metrics),
        decision_owner=decision_owner,
        fixture_or_live=source,
        blocker=blocker,
        detail="; ".join(failures) if failures else "complete and trustworthy",
        rendered_at=rendered_at,
        audit_path=str(audit_path.relative_to(pathlib.Path(run_root).resolve())),
    )


# ---------------------------------------------------------------------------
# Runner orchestration
# ---------------------------------------------------------------------------


def _tasks_from_admission(raw: Mapping[str, Any]) -> tuple[ReferenceTask, ...]:
    tasks_raw = raw.get("tasks")
    if not isinstance(tasks_raw, Sequence) or isinstance(tasks_raw, (str, bytes)) or not tasks_raw:
        raise ValueError("task admission file must declare a non-empty 'tasks' list")
    tasks: list[ReferenceTask] = []
    for i, item in enumerate(tasks_raw):
        if not isinstance(item, Mapping):
            raise ValueError(f"task admission entry {i} must be a mapping")
        nearby = item.get("nearby_checks") or ()
        if not isinstance(nearby, Sequence) or isinstance(nearby, (str, bytes)):
            raise ValueError(f"task admission entry {i} nearby_checks must be a list")
        tasks.append(
            ReferenceTask(
                task_id=_require_str(item.get("task_id"), f"tasks[{i}].task_id"),
                upstream_pr=_require_str(item.get("upstream_pr"), f"tasks[{i}].upstream_pr"),
                base_revision=_require_str(item.get("base_revision"), f"tasks[{i}].base_revision"),
                solution_revision=_require_str(
                    item.get("solution_revision"), f"tasks[{i}].solution_revision"
                ),
                sealed_selector=_require_str(
                    item.get("sealed_selector"), f"tasks[{i}].sealed_selector"
                ),
                nearby_checks=tuple(str(c) for c in nearby),
            )
        )
    return tuple(tasks)


def _build_reference_pack(
    config: ReferenceRunConfig, identity: PackIdentity, manifest: PackManifest
) -> ReferencePack:
    """Load the pack-owned task admission and build the resolved ReferencePack."""
    pack_root = pathlib.Path(identity.local_path) if identity.local_path else None
    if pack_root is None or not pack_root.is_dir():
        raise ValueError("resolved pack has no readable local path")
    admission_path = (pack_root / config.task_admission).resolve()
    if pack_root.resolve() not in admission_path.parents:
        raise ValueError("task admission file must live inside the resolved pack")
    try:
        raw = json.loads(admission_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"task admission unavailable at {config.task_admission}: {exc}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise ValueError("task admission file must contain a JSON object")
    return ReferencePack(
        declared_source=identity.declared_source,
        requested_revision=identity.requested_revision,
        resolved_revision=identity.resolved_revision,
        tasks=_tasks_from_admission(raw),
    )


def _resolve_or_block(
    config: ReferenceRunConfig, seams: RunnerSeams
) -> tuple[ReferenceEvaluationResult | None, tuple[PackIdentity, PackManifest] | None]:
    """Resolve the external pack; a failure is an evidenced blocker, never a
    crash and never a substitute comparison."""
    try:
        resolved = seams.resolver(config.pack_source, config.pack_requested_revision)
    except Exception as exc:
        return (
            build_blocked_result(
                run_id=config.run_id,
                run_root=pathlib.Path(config.run_root).resolve(),
                blocker=PreflightBlocker(
                    code=PACK_RESOLUTION_FAILED,
                    message=f"pack resolution raised an error: {exc}",
                ),
                comparability=config.comparability,
                decision_owner=config.decision_owner,
                publish=config.publish,
            ),
            None,
        )
    if isinstance(resolved, PackFailure):
        return (
            build_blocked_result(
                run_id=config.run_id,
                run_root=pathlib.Path(config.run_root).resolve(),
                blocker=PreflightBlocker(
                    code=PACK_RESOLUTION_FAILED,
                    message=(
                        f"pack resolution failed ({resolved.phase}/{resolved.field}): "
                        f"{resolved.reason}"
                    ),
                ),
                comparability=config.comparability,
                decision_owner=config.decision_owner,
                publish=config.publish,
            ),
            None,
        )
    return None, resolved


def run_reference_evaluation_cli(
    config: ReferenceRunConfig, *, seams: RunnerSeams | None = None
) -> ReferenceEvaluationResult:
    """Run the bounded reference evaluation from a user-facing configuration.

    Order: resolve the external pack and its task admission, preflight both
    native profiles, execute the fixed 24-attempt budget, verify through the
    pack boundary, aggregate, apply the named policy, and publish the brief
    and ledger through the writer boundary. Any failure at resolution,
    admission, or preflight produces the existing structured blocker with no
    substitution.
    """
    seams = seams or RunnerSeams()
    run_root = pathlib.Path(config.run_root).resolve()

    blocked, resolved = _resolve_or_block(config, seams)
    if blocked is not None:
        return blocked
    assert resolved is not None
    identity, manifest = resolved

    try:
        pack = _build_reference_pack(config, identity, manifest)
    except ValueError as exc:
        return build_blocked_result(
            run_id=config.run_id,
            run_root=run_root,
            blocker=PreflightBlocker(
                code="UNRESOLVED_REFERENCE_PACK",
                message=str(exc),
            ),
            comparability=config.comparability,
            decision_owner=config.decision_owner,
            publish=config.publish,
        )

    probe = seams.probe_builder(config, seams)
    executor = seams.executor_builder(
        config,
        seams,
        task_base_revisions={t.task_id: t.base_revision for t in pack.tasks},
    )
    verifier = seams.verifier_builder(config, identity, manifest, run_root, config.run_id)
    return run_reference_evaluation(
        run_id=config.run_id,
        run_root=run_root,
        pack=pack,
        profiles=config.profiles,
        comparability=config.comparability,
        boundary=config.boundary,
        decision_owner=config.decision_owner,
        preflight_probe=probe,
        attempt_executor=executor,
        verifier_invoker=verifier,
        publish=config.publish,
        rate_bases=config.rate_bases,
    )


def run_reference_check(
    config: ReferenceRunConfig, *, seams: RunnerSeams | None = None
) -> ReferenceEvaluationResult:
    """Preflight-only check: emits the structured blocker or a ``dry_run``
    status, never schedules attempts and never publishes reports.

    Configured live probes may call providers and spend credits; this is not
    an offline rehearsal or a budget-authorization gate.
    """
    seams = seams or RunnerSeams()
    # A dry run must neither publish reports nor retain live-operation files.
    config = dataclasses.replace(config, publish=False)
    run_root = pathlib.Path(config.run_root).resolve()

    blocked, resolved = _resolve_or_block(config, seams)
    if blocked is not None:
        return blocked
    assert resolved is not None
    identity, manifest = resolved

    try:
        pack = _build_reference_pack(config, identity, manifest)
    except ValueError as exc:
        return build_blocked_result(
            run_id=config.run_id,
            run_root=run_root,
            blocker=PreflightBlocker(code="UNRESOLVED_REFERENCE_PACK", message=str(exc)),
            comparability=config.comparability,
            decision_owner=config.decision_owner,
            publish=False,
        )

    probe = seams.probe_builder(config, seams)
    records: dict[str, ProfilePreflight] = {}
    first_blocker: tuple[str, PreflightBlocker] | None = None
    for profile in config.profiles:
        record = qualify_preflight_record(profile, probe(profile))
        ok, _recorded, relaxation_failure = validate_native_restrictions(
            profile, config.boundary
        )
        if not ok:
            record = dataclasses.replace(
                record,
                blocker=PreflightBlocker(
                    code="SANDBOX_RELAXATION_REJECTED",
                    message=relaxation_failure or "native restriction rejected",
                ),
            )
        records[profile.profile_id] = record
        if record.blocker is not None and first_blocker is None:
            first_blocker = (profile.profile_id, record.blocker)

    if first_blocker is not None:
        _profile_id, blocker = first_blocker
        return build_blocked_result(
            run_id=config.run_id,
            run_root=run_root,
            blocker=blocker,
            comparability=config.comparability,
            decision_owner=config.decision_owner,
            preflight_records=records,
            publish=False,
        )

    gaps = tuple(sorted({gap for record in records.values() for gap in record.capability_gaps}))
    policy = PolicyVerdict(
        qualified={},
        recommendation=None,
        basis=None,
        no_recommendation_reason=(
            "dry-run: preflight passed; run the full evaluation to produce "
            "attempt evidence"
        ),
        critical_failure=None,
    )
    brief = DecisionBrief(
        run_id=config.run_id,
        status="dry_run",
        verified_successes={},
        per_task_successes={},
        elapsed_time_seconds=0.0,
        uncertainty=(
            "dry-run: preflight passed, no attempts executed; the fixed "
            f"{len(build_schedule(pack, config.profiles).entries)}-attempt budget "
            "is planned but not run",
        ),
        declared_differences=tuple(
            f"{name}: {value}"
            for name, (cls, value) in config.comparability.items.items()
            if cls is ComparisonClass.DECLARED_NONCRITICAL
        ),
        capability_gaps=gaps,
        cost_evidence={},
        raw_evidence_links=(),
        policy=policy,
        decision_record=config.decision_owner,
    )
    return ReferenceEvaluationResult(
        run_id=config.run_id,
        status="dry_run",
        blocker=None,
        schedule=None,
        ledger=(),
        aggregates={},
        brief=brief,
        published={},
        preflight_records=records,
        invalid_records=(),
        cleanup_failures=(),
    )


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def _emit(result: ReferenceEvaluationResult, *, json_output: bool) -> None:
    payload: dict[str, Any] = {
        "run_id": result.run_id,
        "status": result.status,
        "blocker": dataclasses.asdict(result.blocker) if result.blocker else None,
        "recommendation": result.brief.policy.recommendation,
        "basis": result.brief.policy.basis,
        "no_recommendation_reason": result.brief.policy.no_recommendation_reason,
        "published": dict(result.published),
    }
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    print(f"run_id={result.run_id}")
    print(f"status={result.status}")
    if result.blocker is not None:
        print(f"blocker={result.blocker.code}: {result.blocker.message}")
    if result.brief.policy.recommendation:
        print(f"recommendation={result.brief.policy.recommendation} (basis={result.brief.policy.basis})")
    elif result.brief.policy.no_recommendation_reason:
        print(f"no_recommendation={result.brief.policy.no_recommendation_reason}")
    if result.published:
        print(f"published={len(result.published)} artifact(s)")


def main(argv: Sequence[str] | None = None, *, seams: RunnerSeams | None = None) -> int:
    """Console entrypoint for ``context-eval-reference``.

    Exit codes: 0 = run completed (or a passing dry-run preflight), 2 = run
    blocked because live prerequisites/parity are unavailable (structured
    blocker emitted), 1 = configuration or unexpected failure.
    """
    parser = argparse.ArgumentParser(
        prog="context-eval-reference",
        description=(
            "Run the bounded public reference evaluation (four selected "
            "marshmallow tasks, two native profiles, 24 planned attempts) or "
            "emit its evidenced blocker."
        ),
    )
    parser.add_argument("--config", required=True, help="JSON configuration file path")
    parser.add_argument("--run-id", default=None, help="override the configured run id")
    parser.add_argument("--run-root", default=None, help="override the configured run root")
    parser.add_argument(
        "--check",
        action="store_true",
        help="preflight only: no benchmark attempts or reports; live probes may spend credits",
    )
    parser.add_argument(
        "--readiness",
        action="store_true",
        help=(
            "run the bounded neutral readiness gate instead of the fixed "
            "evaluation; never schedules a sealed-task attempt"
        ),
    )
    parser.add_argument(
        "--no-publish", action="store_true", help="do not publish brief/ledger artifacts"
    )
    parser.add_argument("--json", dest="json_output", action="store_true", help="emit JSON outcome")
    args = parser.parse_args(argv)

    try:
        config = load_reference_run_config(args.config)
    except (ValueError, OSError) as exc:
        print(f"error: invalid reference-run configuration: {exc}", file=sys.stderr)
        return EXIT_ERROR
    config = dataclasses.replace(
        config,
        run_id=args.run_id or config.run_id,
        run_root=args.run_root or config.run_root,
        publish=config.publish and not args.no_publish,
    )

    try:
        if args.check:
            result = run_reference_check(config, seams=seams)
        elif args.readiness:
            readiness = run_readiness_check(config, seams=seams)
            _emit_readiness(readiness, json_output=args.json_output)
            return EXIT_COMPLETED if readiness.ready else EXIT_BLOCKED
        else:
            result = run_reference_evaluation_cli(config, seams=seams)
    except Exception as exc:
        print(f"error: reference evaluation failed: {exc}", file=sys.stderr)
        return EXIT_ERROR

    _emit(result, json_output=args.json_output)
    if result.status in ("completed", "dry_run"):
        return EXIT_COMPLETED
    if result.status == "blocked":
        return EXIT_BLOCKED
    return EXIT_ERROR
