"""GitHub Copilot CLI adapter: bounded least-privilege prompt-mode executor.

Owns the Copilot-specific command policy, launch environment, JSONL event
parsing, workspace-diff capture, and retained redacted evidence for one
bounded reference-task attempt. The adapter is the only module that maps the
GitHub Copilot CLI vocabulary; neutral core contracts stay harness-neutral.

Documented compatibility contract (adapter version 0.1.0):

- Invocation: ``copilot -p <prompt>`` programmatic prompt mode with
  ``--output-format=json`` (JSONL: one JSON object per line).
- Permission policy: the model may only choose read/search/edit/write tools
  (``--available-tools=view, grep, glob, edit, create``) with explicit
  permission grants limited to the read/write kinds
  (``--allow-tool=read, write``); ``--deny-tool=shell, url, memory`` (deny
  rules always win); built-in MCP servers are disabled
  (``--disable-builtin-mcps``) and the ``ask_user`` tool is disabled
  (``--no-ask-user``). The configured key is additionally redacted by the
  CLI itself (``--secret-env-vars``). The permissive options
  ``--allow-all-tools``, ``--allow-all``, ``--yolo``, ``--allow-all-paths``,
  ``--allow-all-urls``, ``--allow-url``, ``--allow-untrusted-url`` and the
  ``COPILOT_ALLOW_ALL`` environment are always rejected.
- Declared DeepSeek BYOK launch configuration: provider type ``anthropic``,
  base URL ``https://api.deepseek.com/anthropic``, default model
  ``deepseek-v4-flash`` (the DECLARED model is exclusive and config-overridable
  per run), token limits
  ``COPILOT_PROVIDER_MAX_PROMPT_TOKENS=840000`` and
  ``COPILOT_PROVIDER_MAX_OUTPUT_TOKENS=128000``. Legacy
  ``COPILOT_MODEL_MAX_*`` names are rejected, never accepted.
- Isolation: a fresh per-attempt ``COPILOT_HOME`` (with ``HOME`` pointed at
  it), a narrow launch environment, and a bounded subprocess timeout.
- Event contract (machine-readable JSONL, verified against GitHub Copilot
  CLI 1.0.77): the stdout JSONL stream carries ``model.call_start`` events
  with the model identity in ``data.model`` and a terminal ``result`` event
  with ``sessionId`` and an opaque ``usage`` payload — it carries NO
  ``session-shutdown`` and NO ``modelMetrics``. The authoritative usage
  metrics live in the retained per-attempt internal log
  ``session-state/<session-id>/events.jsonl`` (dotted internal-log
  vocabulary: ``session.start`` / ``assistant.message`` /
  ``session.shutdown``) under
  ``session.shutdown.data.modelMetrics.<model>.usage``. Legacy dashed
  ``session-start`` (``sessionId``/``selectedModel``) and
  ``session-shutdown`` (``currentModel``/``modelMetrics``) fields remain
  accepted as equally machine-observable aliases. Identity is derived from
  those events and fails closed when absent or conflicting.
- Metrics: the retained session-state ``events.jsonl`` is the authoritative
  usage source, parsed by ``parse_nested_metrics`` (per-model + totals,
  ``token_usage_source = "session.shutdown.modelMetrics"``, session metadata,
  timing, file provenance, and fail-closed gaps); stdout
  ``assistant.message.data.outputTokens`` serves only the output-token
  cross-check (AC-1.3) and is never a usage source. When no modelMetrics is
  available anywhere, the result records the ``usage_metrics_unavailable``
  capability gap and never fabricates API cost. The CLI's raw
  ``result.usage`` payload is retained as attributable evidence without token
  interpretation.
- Evidence: a redacted launch record, the redacted JSONL event stream,
  execution output, the captured workspace diff, and an exact-key leak-scan
  result are retained and linked from the returned result. Provider
  configuration is labelled ``configured`` provenance, distinct from
  event-observed model identity. The configured API key is never printed,
  never stored in evidence, and any exact-key leak in retained output is a
  structured failure.
- Isolated-state retention (#23, US-1/US-2): every terminal attempt collects
  its supplied per-attempt ``COPILOT_HOME`` before cleanup, manifests every
  path (only ``.cache/copilot/pkg/`` is excluded as the reproducible
  downloaded package cache, and it is manifested even when absent), parses
  attributable nested metrics or records an explicit capability gap, and
  applies the configured credential scan — quarantining detections without
  persisting secret values and failing closed whenever isolation,
  completeness, or scan coverage cannot be proved. Host ``~/.copilot`` state
  is never read, copied, or recovered.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from typing import Any, Callable, Mapping, Sequence

from context_eval.evidence import RawArtifactCapture, RawLink
from context_eval.reference_evaluation import RawAttemptResult, UsageObservation

ADAPTER_KIND = "copilot"
ADAPTER_VERSION = "0.1.0"

logger = logging.getLogger(__name__)

# Declared DeepSeek BYOK contract: the default model is deepseek-v4-flash;
# the declared model threaded from the run profile is authoritative and
# overrides this default per run (see validate_declared_model).
COPILOT_MODEL = "deepseek-v4-flash"
COPILOT_PROVIDER_TYPE = "anthropic"
COPILOT_PROVIDER_BASE_URL = "https://api.deepseek.com/anthropic"
COPILOT_PROVIDER_MAX_PROMPT_TOKENS = "840000"
COPILOT_PROVIDER_MAX_OUTPUT_TOKENS = "128000"

# JSON output mode and programmatic invocation vocabulary.
JSON_OUTPUT_FORMAT = "json"
PROMPT_MODE_ARGS = ("-p",)

# Least-privilege native tool policy (read/search/edit/write only).
AVAILABLE_TOOLS = ("view", "grep", "glob", "edit", "create")
ALLOWED_TOOL_KINDS = ("read", "write")
DENIED_TOOL_KINDS = ("shell", "url", "memory")

# Permissive / unbounded options that are always rejected.
FORBIDDEN_FLAGS = frozenset(
    {
        "--allow-all-tools",
        "--allow-all",
        "--yolo",
        "--allow-all-paths",
        "--allow-all-urls",
        "--allow-url",
        "--allow-untrusted-url",
        "--enable-memory",
        "--additional-mcp-config",
        "--enable-all-github-mcp-tools",
        "--connect",
        "--resume",
        "--continue",
        "--autopilot",
        "--plan",
        "--worktree",
        "--share",
        "--sandbox",
    }
)
FORBIDDEN_ENV = frozenset({"COPILOT_ALLOW_ALL"})
LEGACY_MAX_TOKENS_PREFIX = "COPILOT_MODEL_MAX_"

DEFAULT_TURN_TIMEOUT = 120.0
DEFAULT_GIT_TIMEOUT = 30.0

_REDACTED = "<redacted>"

# ---------------------------------------------------------------------------
# Isolated-state snapshot contract (US-1/US-2, #23)
# ---------------------------------------------------------------------------

# The SOLE approved cache allowlist entry: the relative per-attempt path
# ``.cache/copilot/pkg/`` beneath ``COPILOT_HOME``, justified only as the
# reproducible downloaded package cache. It is manifested even when absent;
# every other isolated-home path must be captured/accounted for or
# quarantined, never silently excluded.
COPILOT_CACHE_ALLOWLIST: dict[str, str] = {
    ".cache/copilot/pkg/": "reproducible downloaded package cache",
}
COPILOT_CACHE_RATIONALE = COPILOT_CACHE_ALLOWLIST[".cache/copilot/pkg/"]

# Documented nested-metrics material inside the isolated home: a JSON file
# whose basename is ``usage.json`` or ``metrics.json`` may carry
# ``{"input_tokens": int, "output_tokens": int}`` (snake or camel case).
METRIC_CAPABLE_BASENAMES = frozenset({"usage.json", "metrics.json"})

# Retained session-state metrics material: the per-attempt internal log at
# ``session-state/<session-id>/events.jsonl`` carries the authoritative usage
# under ``session.shutdown.data.modelMetrics.<model>.usage`` (dotted internal-
# log vocabulary). The stdout stream never carries modelMetrics; it serves
# only the output-token cross-check.
SESSION_STATE_EVENTS_BASENAME = "events.jsonl"
SESSION_STATE_TOKEN_USAGE_SOURCE = "session.shutdown.modelMetrics"

# Structured capability-gap vocabulary for isolated-state retention.
GAP_ISOLATED_HOME_UNAVAILABLE = "isolated_home_unavailable"
GAP_SNAPSHOT_INCOMPLETE_UNREADABLE = "snapshot_incomplete_unreadable"
GAP_NESTED_METRICS_UNAVAILABLE = "nested_metrics_unavailable"
GAP_NESTED_METRICS_MALFORMED = "nested_metrics_malformed"
GAP_CREDENTIAL_DETECTED_QUARANTINED = "credential_detected_quarantined"
GAP_CREDENTIAL_SCAN_UNAVAILABLE = "credential_scan_unavailable"
GAP_CREDENTIAL_SCAN_FAILED = "credential_scan_failed"
GAP_QUARANTINE_RETENTION_BLOCKED = "quarantine_retention_blocked"


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---------------------------------------------------------------------------
# Tool policy
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CopilotToolPolicy:
    """Explicit least-privilege Copilot tool policy for one attempt.

    ``available_tools`` restricts the tool set the model may choose from
    (read/search/edit/write only). ``allowed_kinds`` grants permission for
    those kinds without prompting (required for non-interactive writes);
    ``denied_kinds`` are deny rules that win over any approval (shell, URL,
    and memory access are never granted).
    """

    available_tools: tuple[str, ...] = AVAILABLE_TOOLS
    allowed_kinds: tuple[str, ...] = ALLOWED_TOOL_KINDS
    denied_kinds: tuple[str, ...] = DENIED_TOOL_KINDS

    def __post_init__(self) -> None:
        if not self.available_tools:
            raise ValueError("available_tools must not be empty")
        if any(tool in self.available_tools for tool in ("shell", "bash", "task", "web_fetch", "web_search")):
            raise ValueError(
                "available_tools must not include shell, delegation, or web tools"
            )
        if not self.allowed_kinds or not set(self.allowed_kinds) <= {"read", "write"}:
            raise ValueError("allowed_kinds only supports read and write")
        if any(kind not in ("shell", "url", "memory") for kind in self.denied_kinds):
            raise ValueError("denied_kinds only supports shell, url, and memory")

    def available_csv(self) -> str:
        return ", ".join(self.available_tools)

    def allowed_csv(self) -> str:
        return ", ".join(self.allowed_kinds)

    def denied_csv(self) -> str:
        return ", ".join(self.denied_kinds)


DEFAULT_TOOL_POLICY = CopilotToolPolicy()


# ---------------------------------------------------------------------------
# Command and environment construction (pure, deterministic)
# ---------------------------------------------------------------------------


def validate_copilot_command(args: Sequence[str]) -> None:
    """Reject any permissive or unbounded flag in *args*.

    Raises ``ValueError`` naming the offending flag. The adapter never
    launches with an unrestricted permission switch; only read/write tool
    kinds may be granted explicitly.
    """
    for arg in args:
        if arg in FORBIDDEN_FLAGS:
            raise ValueError(f"forbidden permissive Copilot flag: {arg}")
        if arg.startswith("--allow-tool="):
            kinds = {
                kind.strip()
                for kind in arg.split("=", 1)[1].split(",")
                if kind.strip()
            }
            if not kinds or not kinds <= {"read", "write"}:
                raise ValueError(f"forbidden permissive Copilot flag: {arg}")
            continue
        if arg.startswith("--allow-") or arg.startswith("--add-dir") or arg.startswith("--deny-url"):
            raise ValueError(f"forbidden permissive Copilot flag: {arg}")


def build_copilot_command(
    binary: str,
    prompt: str,
    *,
    model: str = COPILOT_MODEL,
    policy: CopilotToolPolicy = DEFAULT_TOOL_POLICY,
    prompt_args: Sequence[str] = PROMPT_MODE_ARGS,
) -> tuple[str, ...]:
    """Build the bounded Copilot CLI command for one prompt-mode attempt.

    Validates the declared model and rejects any permissive/unbounded flag
    smuggled through *prompt_args* (for example ``--yolo``). The prompt is
    emitted directly after the programmatic prompt-mode argument so the CLI
    receives it as the value of ``-p``; the bounded policy flags follow.
    """
    validate_declared_model(model)
    if not prompt or not prompt.strip():
        raise ValueError("prompt must be a non-empty string")
    args = list(prompt_args)
    validate_copilot_command(args)
    # The prompt must immediately follow -p/--prompt; the real CLI rejects a
    # prompt that is not the direct value of the -p option.
    args.append(prompt)
    args.extend(
        [
            "--model", model,
            "--output-format", JSON_OUTPUT_FORMAT,
            f"--available-tools={policy.available_csv()}",
            f"--allow-tool={policy.allowed_csv()}",
            f"--deny-tool={policy.denied_csv()}",
            "--disable-builtin-mcps",
            "--no-ask-user",
            "--no-color",
            "--no-auto-update",
            "--secret-env-vars=COPILOT_PROVIDER_API_KEY",
        ]
    )
    return (binary, *args)


# Accepted declared-model shape: a lowercase ``deepseek-v4-*`` slug (D-2).
_DECLARED_MODEL_SLUG = re.compile(r"^deepseek-v4-[a-z0-9]+(-[a-z0-9]+)*$")


def validate_declared_model(model: str) -> None:
    """Fail closed unless *model* is a well-formed declared DeepSeek v4 slug.

    Accepts any lowercase ``deepseek-v4-*`` identifier (for example
    ``deepseek-v4-flash`` or ``deepseek-v4-pro``); rejects empty,
    whitespace-only, unexpectedly-cased, or malformed values (for example
    ``gpt-5.4``) with a structured ``ValueError`` naming the offending
    value. The declared model is authoritative — this never silently falls
    back to the module default.
    """
    if (
        not isinstance(model, str)
        or not model.strip()
        or not _DECLARED_MODEL_SLUG.match(model)
    ):
        raise ValueError(
            f"declared model {model!r} is not a well-formed DeepSeek v4 model "
            "slug; expected a lowercase 'deepseek-v4-*' identifier"
        )


def build_copilot_environment(
    *,
    copilot_home: pathlib.Path,
    api_key: str | None,
    task_wait_timeout_seconds: float,
    base_env: Mapping[str, str] | None = None,
    model: str = COPILOT_MODEL,
    provider_type: str = COPILOT_PROVIDER_TYPE,
    base_url: str = COPILOT_PROVIDER_BASE_URL,
    max_prompt_tokens: str = COPILOT_PROVIDER_MAX_PROMPT_TOKENS,
    max_output_tokens: str = COPILOT_PROVIDER_MAX_OUTPUT_TOKENS,
) -> dict[str, str]:
    """Build the narrow declared DeepSeek BYOK launch environment.

    The environment is deliberately narrow: only PATH/LANG from *base_env*,
    the fresh per-attempt ``COPILOT_HOME``/``HOME``, the declared provider
    configuration, and the bounded task-wait timeout. Ambient
    ``COPILOT_*`` variables are never inherited. Legacy
    ``COPILOT_MODEL_MAX_*`` names and ``COPILOT_ALLOW_ALL`` are rejected.
    """
    validate_declared_model(model)
    base = dict(base_env) if base_env is not None else {}
    for name, value in base.items():
        if name.startswith(LEGACY_MAX_TOKENS_PREFIX):
            raise ValueError(
                f"legacy Copilot token-limit variable {name!r} is not accepted "
                "by the adapter contract; use COPILOT_PROVIDER_MAX_PROMPT_TOKENS/"
                "COPILOT_PROVIDER_MAX_OUTPUT_TOKENS"
            )
        if name in FORBIDDEN_ENV and str(value).strip().lower() in ("1", "true", "yes"):
            raise ValueError(f"forbidden Copilot environment variable {name!r}")
    env = {
        "PATH": base.get("PATH", ""),
        "LANG": base.get("LANG", "C.UTF-8"),
        "HOME": str(copilot_home),
        "COPILOT_HOME": str(copilot_home),
        "COPILOT_MODEL": model,
        "COPILOT_PROVIDER_TYPE": provider_type,
        "COPILOT_PROVIDER_BASE_URL": base_url,
        "COPILOT_PROVIDER_MAX_PROMPT_TOKENS": max_prompt_tokens,
        "COPILOT_PROVIDER_MAX_OUTPUT_TOKENS": max_output_tokens,
        "COPILOT_TASK_WAIT_TIMEOUT_SECONDS": str(int(max(1, task_wait_timeout_seconds))),
    }
    if api_key:
        env["COPILOT_PROVIDER_API_KEY"] = api_key
    return env


# ---------------------------------------------------------------------------
# JSONL event parsing and identity extraction (pure, deterministic)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CopilotEventIdentity:
    """Model/session identity derived from the machine-readable event stream.

    The primary machine-observable sources are the ``model.call_start``
    events (``data.model``) and the terminal ``result`` event
    (``sessionId``). Legacy ``session-start``/``session-shutdown``
    ``selectedModel``/``currentModel`` fields are accepted as equally
    machine-observable aliases.
    """

    session_id: str | None = None
    cli_version: str | None = None
    selected_model: str | None = None
    current_model: str | None = None
    metrics: Mapping[str, Any] | None = None
    model_observations: tuple[str, ...] = ()
    usage_payload: Mapping[str, Any] | None = None

    @property
    def observed_model(self) -> str:
        """Resolve the observed model, failing closed when identity is absent
        or conflicting. Raises ``ValueError`` with a structured reason."""
        values = [
            v
            for v in (*self.model_observations, self.selected_model, self.current_model)
            if v
        ]
        if not values:
            raise ValueError(
                "no attributable model identity in the Copilot event stream; "
                "neither model.call_start data.model nor a legacy "
                "selectedModel/currentModel field was machine-observable"
            )
        if len(set(values)) > 1:
            raise ValueError(
                "conflicting model identity in the Copilot event stream: "
                f"{sorted(set(values))}"
            )
        return values[0]


def parse_copilot_jsonl(text: str) -> list[dict[str, Any]]:
    """Parse the JSONL event stream, skipping non-JSON noise lines.

    Returns a list of event mappings in stream order. Raises ``ValueError``
    when the stream contains no parseable events.
    """
    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, Mapping):
            events.append(dict(payload))
    if not events:
        raise ValueError("Copilot JSONL event stream contained no parseable events")
    return events


def _first(events: Sequence[Mapping[str, Any]], key: str, alias: str | None = None) -> Any:
    for event in events:
        if key in event:
            return event[key]
        if alias and alias in event:
            return event[alias]
    return None


def extract_identity(events: Sequence[Mapping[str, Any]]) -> CopilotEventIdentity:
    """Extract session/model identity from the machine-readable event stream.

    Documented contract (verified against GitHub Copilot CLI 1.0.77):

    - ``model.call_start`` events carry the model identity in
      ``data.model``; every model call is machine-observable.
    - the terminal ``result`` event carries ``sessionId`` and an opaque
      ``usage`` payload (no token accounting is fabricated from it).
    - legacy ``session-start`` (``sessionId``/``selectedModel``) and
      ``session-shutdown`` (``currentModel``/``modelMetrics``) fields are
      accepted as equally machine-observable aliases, with snake_case
      variants.
    """
    session_id = None
    cli_version = None
    selected_model = None
    current_model = None
    metrics: Mapping[str, Any] | None = None
    usage_payload: Mapping[str, Any] | None = None
    model_observations: list[str] = []
    for event in events:
        event_type = str(event.get("type") or event.get("kind") or "")
        data = event.get("data")
        if isinstance(data, Mapping):
            model = data.get("model")
            if isinstance(model, str) and model:
                model_observations.append(model)
        if cli_version is None:
            cli_version = (
                _first([event], "version", "cli_version") or _first([event], "cliVersion")
            )
        if event_type == "session-start":
            session_id = session_id or (
                _first([event], "sessionId", "session_id") or None
            )
            if selected_model is None:
                selected_model = _first([event], "selectedModel", "selected_model")
        elif event_type == "session-shutdown":
            if current_model is None:
                current_model = _first([event], "currentModel", "current_model")
            if metrics is None:
                raw = _first([event], "modelMetrics", "model_metrics")
                metrics = dict(raw) if isinstance(raw, Mapping) else None
        elif event_type == "result":
            session_id = session_id or (
                _first([event], "sessionId", "session_id") or None
            )
            if usage_payload is None:
                raw = event.get("usage")
                usage_payload = dict(raw) if isinstance(raw, Mapping) else None
    return CopilotEventIdentity(
        session_id=session_id or None,
        cli_version=cli_version or None,
        selected_model=str(selected_model) if selected_model else None,
        current_model=str(current_model) if current_model else None,
        metrics=metrics,
        model_observations=tuple(model_observations),
        usage_payload=usage_payload,
    )


def resolve_observed_model(
    identity: CopilotEventIdentity, expected_model: str
) -> str:
    """Resolve the event-observed model, failing closed on mismatch/absence.

    Raises ``ValueError`` naming the conflict when the observed model differs
    from *expected_model* or when no attributable identity exists.
    """
    validate_declared_model(expected_model)
    observed = identity.observed_model
    if observed != expected_model:
        raise ValueError(
            f"observed Copilot model {observed!r} conflicts with the declared "
            f"model {expected_model!r}"
        )
    return observed


def extract_usage_observation(
    identity: CopilotEventIdentity,
    *,
    profile_id: str,
    observed_model: str,
) -> tuple[UsageObservation | None, tuple[str, ...]]:
    """Map emitted ``modelMetrics`` to a usage observation.

    An unavailable metric is a recorded capability gap, never a fabricated
    cost. Returns ``(usage, capability_gaps)``.
    """
    metrics = identity.metrics or {}
    input_tokens = metrics.get("inputTokens", metrics.get("input_tokens"))
    output_tokens = metrics.get("outputTokens", metrics.get("output_tokens"))
    usable = (
        isinstance(input_tokens, int)
        and isinstance(output_tokens, int)
        and input_tokens >= 0
        and output_tokens >= 0
    )
    if not usable:
        return None, ("usage_metrics_unavailable",)
    return (
        UsageObservation(
            profile_id=profile_id,
            kind="api",
            model=observed_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            source="observed",
        ),
        (),
    )


def usage_observation_from_metrics(
    metrics: Mapping[str, Any],
    *,
    profile_id: str,
    observed_model: str,
) -> tuple[UsageObservation | None, tuple[str, ...]]:
    """Resolve the usage observation from the retained metrics record.

    The retained ``metrics.json`` (``read_copilot_metrics(evidence_root)``) is
    the authoritative usage source (AC-3.5): the stdout JSONL stream never
    carries ``modelMetrics``. Per-model + aggregate totals parsed from the
    retained ``session-state/<id>/events.jsonl`` via ``parse_nested_metrics``
    (or a retained legacy ``usage.json`` nested record) resolve to an observed
    api-kind usage observation with the record's totals and provenance.

    ``usage_metrics_unavailable`` is recorded only when no authoritative usage
    exists: no retained record, a retained record that itself recorded a
    metrics gap (absent/malformed/identity conflict — the retained
    ``capability_gaps`` are authoritative), or a record without usable integer
    token totals. Usage is never invented.
    """
    if not isinstance(metrics, Mapping) or not metrics:
        return None, ("usage_metrics_unavailable",)
    retained_gaps = metrics.get("capability_gaps")
    if isinstance(retained_gaps, list) and retained_gaps:
        return None, ("usage_metrics_unavailable",)
    records = metrics.get("metrics")
    if not isinstance(records, list) or not records:
        return None, ("usage_metrics_unavailable",)

    def _record_totals(record: Mapping[str, Any]) -> Mapping[str, Any] | None:
        """Extract usable token totals from one retained metrics record.

        ``None`` when the record has no usable integer token totals; a
        record's own retained capability gaps are authoritative and make it
        unusable (the gap was recorded at retention time).
        """
        record_gaps = record.get("capability_gaps")
        if isinstance(record_gaps, list) and record_gaps:
            return None
        # Session-state shape: token_usage.totals; legacy shape: direct
        # snake-case token keys. Values are never coerced (AC-1.6).
        token_usage = record.get("token_usage")
        if isinstance(token_usage, Mapping):
            totals = token_usage.get("totals")
            if not isinstance(totals, Mapping):
                return None
        else:
            totals = record
        input_tokens = totals.get("inputTokens", totals.get("input_tokens"))
        output_tokens = totals.get("outputTokens", totals.get("output_tokens"))
        usable = (
            isinstance(input_tokens, int)
            and not isinstance(input_tokens, bool)
            and isinstance(output_tokens, int)
            and not isinstance(output_tokens, bool)
            and input_tokens >= 0
            and output_tokens >= 0
        )
        return totals if usable else None

    def _record_matches_model(record: Mapping[str, Any]) -> bool:
        """True when the retained record's model identity matches the observed
        model, so multi-record/multi-model retention cannot attribute usage to
        the wrong model (OCR feedback on first-usable-record selection)."""
        if not observed_model:
            return True
        declared = record.get("current_model")
        if isinstance(declared, str) and declared == observed_model:
            return True
        used = record.get("models_used")
        if isinstance(used, list) and observed_model in used:
            return True
        per_model = record.get("metrics")
        if isinstance(per_model, list):
            for entry in per_model:
                if isinstance(entry, Mapping) and entry.get("model") == observed_model:
                    return True
        return False

    for record in records:
        if not isinstance(record, Mapping):
            continue
        totals = _record_totals(record)
        if totals is None:
            continue
        if _record_matches_model(record):
            input_tokens = totals.get("inputTokens", totals.get("input_tokens"))
            output_tokens = totals.get("outputTokens", totals.get("output_tokens"))
            return (
                UsageObservation(
                    profile_id=profile_id,
                    kind="api",
                    model=observed_model,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    source="observed",
                ),
                (),
            )
    # No record matched the observed model; fall back to the first record
    # with usable totals so authoritative retained usage is never discarded
    # when the retained record simply lacks model identity fields.
    for record in records:
        if not isinstance(record, Mapping):
            continue
        totals = _record_totals(record)
        if totals is None:
            continue
        input_tokens = totals.get("inputTokens", totals.get("input_tokens"))
        output_tokens = totals.get("outputTokens", totals.get("output_tokens"))
        return (
            UsageObservation(
                profile_id=profile_id,
                kind="api",
                model=observed_model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                source="observed",
            ),
            (),
        )
    return None, ("usage_metrics_unavailable",)


# ---------------------------------------------------------------------------
# Bounded subprocess primitive
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CopilotSubprocessResult:
    """Structured result of one bounded subprocess run."""

    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False


def _run_bounded_subprocess(
    args: tuple[str, ...],
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
    cwd: pathlib.Path | None = None,
) -> CopilotSubprocessResult:
    """Run one bounded subprocess with an explicit, narrow environment."""
    try:
        proc = subprocess.run(
            list(args),
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            env=dict(env) if env is not None else None,
            cwd=str(cwd) if cwd else None,
        )
        return CopilotSubprocessResult(
            returncode=proc.returncode, stdout=proc.stdout or "", stderr=proc.stderr or ""
        )
    except FileNotFoundError:
        return CopilotSubprocessResult(returncode=None, stdout="", stderr="executable not found")
    except subprocess.TimeoutExpired as exc:
        return CopilotSubprocessResult(
            returncode=None,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or "") if isinstance(exc.stderr, str) else "",
            timed_out=True,
        )


# ---------------------------------------------------------------------------
# Workspace diff capture
# ---------------------------------------------------------------------------


def capture_workspace_diff(
    workspace: pathlib.Path, *, timeout_seconds: float = DEFAULT_GIT_TIMEOUT,
    process_runner: Callable[..., CopilotSubprocessResult] = _run_bounded_subprocess,
) -> tuple[str, str]:
    """Capture tracked and non-ignored untracked workspace changes.

    ``git diff`` deliberately excludes untracked files.  A bounded agent can
    legitimately create a new deliverable, so append a no-index patch for
    each Git-reported, non-ignored untracked file.  The paths come from Git,
    are resolved beneath *workspace*, and never use shell interpolation.

    Returns ``(diff_text, error)``; one of them is always empty.
    """
    result = process_runner(
        ("git", "-C", str(workspace), "diff", "--no-color"),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
        cwd=workspace,
    )
    if result.timed_out:
        return "", f"git diff timed out after {timeout_seconds}s"
    if result.returncode != 0:
        return "", (
            f"git diff failed (exit {result.returncode}): "
            f"{result.stderr.strip()[:300] or result.stdout.strip()[:300]}"
        )
    tracked_diff = result.stdout
    untracked = process_runner(
        ("git", "-C", str(workspace), "ls-files", "--others", "--exclude-standard", "-z"),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
        cwd=workspace,
    )
    if untracked.timed_out:
        return "", f"git ls-files timed out after {timeout_seconds}s"
    if untracked.returncode != 0:
        return "", (
            f"git ls-files failed (exit {untracked.returncode}): "
            f"{untracked.stderr.strip()[:300] or untracked.stdout.strip()[:300]}"
        )

    workspace_root = workspace.resolve()
    patches = [tracked_diff] if tracked_diff else []
    for relative_path in filter(None, untracked.stdout.split("\0")):
        candidate = workspace / relative_path
        try:
            candidate.resolve().relative_to(workspace_root)
        except ValueError:
            return "", f"git reported untracked path outside workspace: {relative_path!r}"
        patch = process_runner(
            ("git", "diff", "--no-index", "--no-color", "--", "/dev/null", str(candidate)),
            timeout_seconds,
            env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
            cwd=workspace,
        )
        if patch.timed_out:
            return "", f"untracked-file diff timed out after {timeout_seconds}s: {relative_path}"
        # git diff --no-index returns 1 when it successfully found a diff.
        if patch.returncode not in (0, 1):
            return "", (
                f"untracked-file diff failed (exit {patch.returncode}): "
                f"{patch.stderr.strip()[:300] or patch.stdout.strip()[:300]}"
            )
        if patch.stdout:
            patches.append(patch.stdout)
    return "".join(patches), ""


def _read_cli_version(
    binary: str,
    *,
    timeout_seconds: float = 10.0,
    process_runner: Callable[..., CopilotSubprocessResult] = _run_bounded_subprocess,
) -> str | None:
    """Resolve the installed CLI version (``copilot --version``), if emitted.

    Returns the version string or ``None`` when the CLI cannot be read
    (binary missing, non-zero exit, timeout, or unparseable output).
    """
    result = process_runner(
        (binary, "--version"),
        timeout_seconds,
        env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
    )
    if result.timed_out or result.returncode != 0:
        return None
    version = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    for prefix in ("GitHub Copilot CLI ", "GitHub Copilot "):
        if version.startswith(prefix):
            return version[len(prefix):].strip()
    return version or None


def read_copilot_execution_identity(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained redacted execution record for observable identity.

    The retained ``execution.json`` is the attribution source for the
    readiness gate: observed model, session id, CLI version, configured
    provider provenance, status, and capability gaps. Missing or malformed
    evidence yields an empty mapping, which fails closed downstream.
    """
    path = pathlib.Path(evidence_root) / "execution.json"
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return {
        "observed_model": str(payload.get("observed_model", "")),
        "session_id": str(payload.get("session_id", "")),
        "cli_version": str(payload.get("cli_version", "")),
        "status": str(payload.get("status", "")),
        "configured_provider": dict(payload.get("configured_provider", {}) or {}),
        "capability_gaps": sorted(str(g) for g in payload.get("capability_gaps", [])),
    }


# ---------------------------------------------------------------------------
# Isolated-state collection (US-1: pre-cleanup manifest + nested metrics)
# ---------------------------------------------------------------------------


def _sha256_hex_bytes(data: bytes) -> str:
    """Bare SHA-256 hex digest of *data* (session evidence convention)."""
    return hashlib.sha256(data).hexdigest()


@dataclasses.dataclass(frozen=True)
class IsolatedStateEntry:
    """One accounted path of the per-attempt isolated ``COPILOT_HOME``.

    ``status`` is one of ``captured``, ``excluded_cache`` (approved cache
    allowlist), ``absent_cache`` (approved cache path that did not exist), or
    ``unreadable`` (content could not be read). ``rationale`` is present only
    for cache exclusions.
    """

    relative_path: str
    kind: str  # "file" | "dir"
    status: str  # captured | excluded_cache | absent_cache | unreadable
    rationale: str = ""
    sha256: str = ""
    size_bytes: int = 0


@dataclasses.dataclass(frozen=True)
class IsolatedStateManifest:
    """Snapshot manifest of the supplied per-attempt ``COPILOT_HOME``.

    ``host_state_used`` is always False by construction: the collector walks
    only the supplied per-attempt home and never reads host ``~/.copilot``.
    ``capability_gaps`` names any isolation or completeness failure.
    """

    copilot_home: str
    host_state_used: bool
    entries: tuple[IsolatedStateEntry, ...]
    capability_gaps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "copilot_home": self.copilot_home,
            "host_state_used": self.host_state_used,
            "entries": [dataclasses.asdict(entry) for entry in self.entries],
            "capability_gaps": list(self.capability_gaps),
        }


def validate_cache_exclusion(relative_path: str) -> str:
    """Return the approved cache rationale for *relative_path*.

    Rejects every path not on the sole allowlist (AC-1.3/AC-2.1): any other
    isolated-home path must be captured subject to credential safety, or the
    attempt fails closed; it is never silently excluded.
    """
    normalized = relative_path.strip().rstrip("/")
    for allowed, rationale in COPILOT_CACHE_ALLOWLIST.items():
        allowed_norm = allowed.strip().rstrip("/")
        if normalized == allowed_norm or normalized.startswith(allowed_norm + "/"):
            return rationale
    raise ValueError(
        f"isolated-home path {relative_path!r} is not on the approved Copilot "
        f"cache allowlist ({', '.join(COPILOT_CACHE_ALLOWLIST)}); it must be "
        "captured subject to credential safety or fail closed, never silently "
        "excluded"
    )


def collect_isolated_state(copilot_home: pathlib.Path) -> IsolatedStateManifest:
    """Walk the supplied per-attempt ``COPILOT_HOME`` and account for every path.

    - Every non-cache path is captured (file entries carry sha256 and size).
    - ``.cache/copilot/pkg/`` is manifested with its reproducible-downloaded-
      package-cache rationale even when absent (status ``absent_cache``) and
      is never descended into.
    - No other exclusion exists; an unreadable path is recorded and the
      manifest carries the ``snapshot_incomplete_unreadable`` gap.
    - Host ``~/.copilot`` state is never read: ``host_state_used`` is always
      False by construction (AC-1.2).
    """
    home = pathlib.Path(copilot_home)
    if not home.is_dir():
        return IsolatedStateManifest(
            copilot_home=str(home),
            host_state_used=False,
            entries=(),
            capability_gaps=(GAP_ISOLATED_HOME_UNAVAILABLE,),
        )
    cache_rel = next(iter(COPILOT_CACHE_ALLOWLIST))
    cache_prefix = pathlib.PurePosixPath(cache_rel)
    entries: list[IsolatedStateEntry] = []
    cache_seen = False
    for dirpath, dirnames, filenames in os.walk(home):
        rel_dir = pathlib.PurePosixPath(pathlib.Path(dirpath).relative_to(home).as_posix())
        if rel_dir == cache_prefix:
            cache_seen = True
            entries.append(
                IsolatedStateEntry(
                    relative_path=cache_rel,
                    kind="dir",
                    status="excluded_cache",
                    rationale=COPILOT_CACHE_ALLOWLIST[cache_rel],
                )
            )
            dirnames[:] = []  # never descend into the approved package cache
            continue
        if str(rel_dir) != ".":
            entries.append(
                IsolatedStateEntry(
                    relative_path=rel_dir.as_posix(), kind="dir", status="captured"
                )
            )
        for name in sorted(filenames):
            path = pathlib.Path(dirpath) / name
            relative = (rel_dir / name).as_posix()
            try:
                data = path.read_bytes()
            except OSError:
                entries.append(
                    IsolatedStateEntry(
                        relative_path=relative, kind="file", status="unreadable"
                    )
                )
                continue
            entries.append(
                IsolatedStateEntry(
                    relative_path=relative,
                    kind="file",
                    status="captured",
                    sha256=_sha256_hex_bytes(data),
                    size_bytes=len(data),
                )
            )
    if not cache_seen:
        entries.append(
            IsolatedStateEntry(
                relative_path=cache_rel,
                kind="dir",
                status="absent_cache",
                rationale=COPILOT_CACHE_ALLOWLIST[cache_rel],
            )
        )
    gaps = (
        (GAP_SNAPSHOT_INCOMPLETE_UNREADABLE,)
        if any(entry.status == "unreadable" for entry in entries)
        else ()
    )
    return IsolatedStateManifest(
        copilot_home=str(home),
        host_state_used=False,
        entries=tuple(entries),
        capability_gaps=gaps,
    )


@dataclasses.dataclass(frozen=True)
class NestedMetricRecord:
    """One attributable nested metric parsed from retained state material."""

    source: str
    input_tokens: int | None
    output_tokens: int | None
    duration_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "duration_ms": self.duration_ms,
        }


@dataclasses.dataclass(frozen=True)
class SessionStateMetricRecord:
    """One attributable usage record parsed from a retained session-state
    ``events.jsonl`` (dotted internal-log vocabulary, AC-1.1/AC-1.2).

    Carries per-model + aggregate usage totals, session metadata, timing and
    clean-shutdown facts, ``token_usage_source`` and the events.jsonl path as
    file provenance. ``malformed_fields`` names any usage field that was
    present but non-integer/negative (never coerced, AC-1.6); ``cross_check``
    records the stdout output-token comparison when a stdout stream existed
    (AC-1.3). ``to_dict()`` keeps the ``metrics`` / ``capability_gaps`` keys
    so ``read_copilot_metrics`` and audit consumers stay compatible.
    """

    source: str
    session_id: str | None
    copilot_version: str | None
    models_used: tuple[str, ...]
    current_model: str | None
    session_started_at: str | None
    session_ended_at: str | None
    wall_clock_duration_ms: int | None
    api_duration_ms: int | None
    total_premium_requests: int | None
    session_completed_cleanly: bool | None
    per_model: dict[str, dict[str, int]]
    totals: dict[str, int]
    token_usage_source: str = SESSION_STATE_TOKEN_USAGE_SOURCE
    malformed_fields: tuple[str, ...] = ()
    cross_check: dict[str, Any] | None = None

    def with_stdout_cross_check(self, stdout_output_tokens: int) -> "SessionStateMetricRecord":
        internal_output_tokens = self.totals.get("outputTokens", 0)
        cross_check: dict[str, Any] = {
            "status": "match" if stdout_output_tokens == internal_output_tokens else "mismatch",
            "stdout_output_tokens": stdout_output_tokens,
            "internal_output_tokens": internal_output_tokens,
        }
        if cross_check["status"] == "mismatch":
            cross_check["note"] = (
                "stdout assistant.message outputTokens do not match the internal "
                "session-state output total; internal authoritative values are "
                "retained (stdout never overwrites usage)"
            )
        return dataclasses.replace(self, cross_check=cross_check)

    def to_dict(self) -> dict[str, Any]:
        per_model_summary = [
            {
                "source": self.source,
                "model": model,
                "inputTokens": usage.get("inputTokens"),
                "outputTokens": usage.get("outputTokens"),
                "reasoningTokens": usage.get("reasoningTokens"),
                "cacheReadTokens": usage.get("cacheReadTokens"),
                "cacheWriteTokens": usage.get("cacheWriteTokens"),
            }
            for model, usage in sorted(self.per_model.items())
        ]
        payload: dict[str, Any] = {
            "source": self.source,
            "session_id": self.session_id,
            "copilot_version": self.copilot_version,
            "models_used": list(self.models_used),
            "current_model": self.current_model,
            "session_started_at": self.session_started_at,
            "session_ended_at": self.session_ended_at,
            "wall_clock_duration_ms": self.wall_clock_duration_ms,
            "api_duration_ms": self.api_duration_ms,
            "total_premium_requests": self.total_premium_requests,
            "session_completed_cleanly": self.session_completed_cleanly,
            "token_usage_source": self.token_usage_source,
            "token_usage": {
                "available": True,
                "per_model": self.per_model,
                "totals": self.totals,
            },
            "metrics": per_model_summary,
            "capability_gaps": [],
        }
        if self.malformed_fields:
            payload["malformed_fields"] = list(self.malformed_fields)
        if self.cross_check is not None:
            payload["cross_check"] = self.cross_check
        return payload


def _parse_iso8601_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 event/data timestamp (e.g. ``2026-08-04T16:00:48.536Z``)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _event_timestamp(event: Mapping[str, Any]) -> datetime | None:
    return _parse_iso8601_timestamp(event.get("timestamp"))


def _token_usage_totals(per_model: Mapping[str, Mapping[str, int]]) -> dict[str, int]:
    """Aggregate per-model usage into totals across models (reference
    ``_token_usage_totals`` semantics: a key absent from a model's usage
    contributes 0)."""
    totals: dict[str, int] = {}
    for usage in per_model.values():
        for key, value in usage.items():
            totals[key] = totals.get(key, 0) + value
    return totals


def _stdout_output_tokens(stdout_text: str) -> int | None:
    """Sum of stdout ``assistant.message.data.outputTokens``; None when none.

    The stdout JSONL stream carries per-message output tokens but never
    modelMetrics; its sum serves only the cross-check (AC-1.3), never as a
    usage source.
    """
    total = 0
    found = False
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, Mapping):
            continue
        if str(payload.get("type") or "") != "assistant.message":
            continue
        data = payload.get("data")
        if not isinstance(data, Mapping):
            continue
        value = data.get("outputTokens")
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            total += value
            found = True
    return total if found else None


def _session_state_record_from_events(
    events: Sequence[Mapping[str, Any]], *, source_path: str
) -> tuple[SessionStateMetricRecord | None, str | None]:
    """Derive one session-state usage record from dotted internal-log events.

    Ports the nodl-internal reference semantics (``session_metrics_from_events``
    / ``_token_usage_totals``) for the retained per-attempt session-state
    ``events.jsonl``: per-model usage from
    ``session.shutdown.data.modelMetrics.<model>.usage`` plus aggregate
    totals, session metadata, timings, clean-shutdown, and fail-closed gaps.

    Usage values are never coerced (AC-1.6): a non-integer or negative value
    yields a structured malformed-field note while any remaining usable values
    are still recorded. A usage key that is absent contributes 0; a falsy 0 is
    recorded as 0. Missing ``session.start``/``session.shutdown`` material
    omits the corresponding timestamps/durations/clean-shutdown fields —
    never invented. Returns ``(record, None)`` or ``(None, gap_code)``.
    """
    earliest_start: datetime | None = None
    latest_shutdown: datetime | None = None
    started_at_text: str | None = None
    ended_at_text: str | None = None
    copilot_version: str | None = None
    session_id: str | None = None
    selected_model: str | None = None
    current_model: str | None = None
    models_used: list[str] = []
    api_duration_ms = 0
    premium_requests = 0
    saw_shutdown = False
    completed_cleanly = False
    per_model_usage: dict[str, dict[str, int]] = {}
    malformed_fields: list[str] = []
    usable_usage_seen = False

    def _remember_model(model_name: Any) -> None:
        model = str(model_name or "").strip()
        if model and model not in models_used:
            models_used.append(model)

    for event in events:
        event_type = str(event.get("type") or "")
        data = event.get("data")
        if not isinstance(data, Mapping):
            continue
        if event_type == "session.start":
            start_text = data.get("startTime")
            start = _parse_iso8601_timestamp(start_text) or _event_timestamp(event)
            if start is not None and (earliest_start is None or start < earliest_start):
                earliest_start = start
                if _parse_iso8601_timestamp(start_text) is not None:
                    started_at_text = str(start_text)
                else:
                    started_at_text = str(event.get("timestamp") or "") or None
            if session_id is None:
                candidate = str(data.get("sessionId") or "").strip()
                if candidate:
                    session_id = candidate
            if copilot_version is None:
                candidate = str(data.get("copilotVersion") or "").strip()
                if candidate:
                    copilot_version = candidate
            if selected_model is None:
                selected_model = str(data.get("selectedModel") or "").strip() or None
            _remember_model(data.get("selectedModel"))
        elif event_type == "assistant.message":
            _remember_model(data.get("model"))
        elif event_type == "session.shutdown":
            saw_shutdown = True
            end = _event_timestamp(event)
            if end is not None and (latest_shutdown is None or end > latest_shutdown):
                latest_shutdown = end
                ended_at_text = str(event.get("timestamp") or "") or None
            candidate = str(data.get("currentModel") or "").strip()
            if candidate:
                current_model = candidate
                _remember_model(candidate)
            duration = data.get("totalApiDurationMs")
            api_duration_ms += (
                duration if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0 else 0
            )
            premium = data.get("totalPremiumRequests")
            premium_requests += (
                premium if isinstance(premium, int) and not isinstance(premium, bool) and premium >= 0 else 0
            )
            completed_cleanly = str(data.get("shutdownType") or "").strip() == "routine"
            model_metrics = data.get("modelMetrics")
            if isinstance(model_metrics, Mapping):
                for model_name, model_payload in model_metrics.items():
                    _remember_model(model_name)
                    if not isinstance(model_payload, Mapping):
                        continue
                    usage = model_payload.get("usage")
                    if not isinstance(usage, Mapping):
                        continue
                    aggregated = per_model_usage.setdefault(str(model_name), {})
                    for key, raw_value in usage.items():
                        if (
                            isinstance(raw_value, int)
                            and not isinstance(raw_value, bool)
                            and raw_value >= 0
                        ):
                            aggregated[key] = aggregated.get(key, 0) + raw_value
                            usable_usage_seen = True
                        else:
                            malformed_fields.append(
                                f"modelMetrics.{model_name}.usage.{key}"
                            )

    # Fail-closed identity (error scenarios): an unresolvable
    # selectedModel/currentModel conflict means the modelMetrics cannot be
    # attributed, so metrics parsing does not proceed.
    if selected_model and current_model and selected_model != current_model:
        return None, GAP_NESTED_METRICS_UNAVAILABLE

    if not usable_usage_seen:
        if malformed_fields:
            return None, GAP_NESTED_METRICS_MALFORMED
        return None, GAP_NESTED_METRICS_UNAVAILABLE

    wall_clock_ms = None
    if earliest_start is not None and latest_shutdown is not None:
        wall_clock_ms = int((latest_shutdown - earliest_start).total_seconds() * 1000)
    return (
        SessionStateMetricRecord(
            source=source_path,
            session_id=session_id,
            copilot_version=copilot_version,
            models_used=tuple(models_used),
            current_model=current_model,
            session_started_at=started_at_text,
            session_ended_at=ended_at_text,
            wall_clock_duration_ms=wall_clock_ms,
            api_duration_ms=api_duration_ms if saw_shutdown else None,
            total_premium_requests=premium_requests if saw_shutdown else None,
            session_completed_cleanly=completed_cleanly if saw_shutdown else None,
            per_model=per_model_usage,
            totals=_token_usage_totals(per_model_usage),
            malformed_fields=tuple(malformed_fields),
        ),
        GAP_NESTED_METRICS_MALFORMED if malformed_fields else None,
    )


def parse_nested_metrics(
    files: Mapping[str, str],
    *,
    stdout: str = "",
) -> tuple[
    tuple[NestedMetricRecord | SessionStateMetricRecord, ...], tuple[str, ...]
]:
    """Parse attributable nested metrics from retained isolated-state files.

    Two metric sources are recognized (US-1, AC-1.1/AC-1.5):

    - legacy JSON metric files whose basename is ``usage.json`` or
      ``metrics.json`` carrying ``{"input_tokens": int, "output_tokens": int}``
      (snake or camel case) and optionally ``duration_ms``;
    - retained session-state ``session-state/<session-id>/events.jsonl``
      internal logs carrying ``session.shutdown.data.modelMetrics.<model>.usage``
      (dotted vocabulary; per-model + totals, metadata, timings, provenance,
      stdout cross-check, fail-closed gaps). One record per events.jsonl,
      each with its own session id and path provenance.

    Every record carries its source path as provenance. Malformed or partial
    values are recorded as the explicit ``nested_metrics_malformed`` capability
    gap; retained state without any documented metric material records
    ``nested_metrics_unavailable``; no retained state at all produces no nested
    claim. Usage data is never invented. ``stdout`` is the per-attempt stdout
    JSONL stream (never a usage source): its ``assistant.message`` output-token
    sum cross-checks the internal session-state output total (AC-1.3).
    """
    metric_files = {
        path: text
        for path, text in files.items()
        if pathlib.PurePosixPath(path).name in METRIC_CAPABLE_BASENAMES
    }
    session_state_files = {
        path: text
        for path, text in files.items()
        if pathlib.PurePosixPath(path).name == SESSION_STATE_EVENTS_BASENAME
    }
    if not metric_files and not session_state_files:
        if files:
            return (), (GAP_NESTED_METRICS_UNAVAILABLE,)
        return (), ()
    records: list[NestedMetricRecord | SessionStateMetricRecord] = []
    gaps: list[str] = []
    for path in sorted(metric_files):
        try:
            payload = json.loads(metric_files[path])
        except json.JSONDecodeError:
            gaps.append(GAP_NESTED_METRICS_MALFORMED)
            continue
        if not isinstance(payload, Mapping):
            gaps.append(GAP_NESTED_METRICS_MALFORMED)
            continue
        input_tokens = payload.get("input_tokens", payload.get("inputTokens"))
        output_tokens = payload.get("output_tokens", payload.get("outputTokens"))
        duration_ms = payload.get("duration_ms", payload.get("durationMs"))
        if not (
            isinstance(input_tokens, int)
            and isinstance(output_tokens, int)
            and input_tokens >= 0
            and output_tokens >= 0
        ):
            gaps.append(GAP_NESTED_METRICS_MALFORMED)
            continue
        records.append(
            NestedMetricRecord(
                source=path,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                duration_ms=duration_ms if isinstance(duration_ms, int) else None,
            )
        )
    if session_state_files:
        stdout_output_tokens = _stdout_output_tokens(stdout) if stdout else None
        for path in sorted(session_state_files):
            try:
                events = parse_copilot_jsonl(session_state_files[path])
            except ValueError:
                gaps.append(GAP_NESTED_METRICS_MALFORMED)
                continue
            record, gap_code = _session_state_record_from_events(
                events, source_path=path
            )
            if record is None:
                gaps.append(gap_code)
                continue
            if gap_code:
                gaps.append(gap_code)
            if stdout_output_tokens is not None:
                record = record.with_stdout_cross_check(stdout_output_tokens)
            records.append(record)
    if not records and metric_files:
        gaps.append(GAP_NESTED_METRICS_MALFORMED)
    return tuple(records), tuple(sorted(set(gaps)))


# ---------------------------------------------------------------------------
# Configured credential scanning and quarantine (US-2)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CredentialScanPolicy:
    """Configured credential patterns for isolated-state scanning.

    ``patterns`` maps a stable pattern name to a compiled regular expression.
    Detections are recorded by name and path only — the matched value is
    never included in retained records.
    """

    patterns: Mapping[str, "re.Pattern[str]"] = dataclasses.field(default_factory=dict)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self.patterns))


def build_default_credential_scan_policy(api_key: str | None) -> CredentialScanPolicy:
    """Configured default coverage: the exact configured key plus the
    documented DeepSeek BYOK API-key shape pattern."""
    patterns: dict[str, re.Pattern[str]] = {
        "configured_api_key_shape": re.compile(r"sk-[A-Za-z0-9_\-]{16,}")
    }
    if api_key:
        patterns["configured_api_key_exact"] = re.compile(re.escape(api_key))
    return CredentialScanPolicy(patterns=patterns)


@dataclasses.dataclass(frozen=True)
class CredentialScanOutcome:
    """Safe result of one configured credential scan.

    ``status`` is ``clean``, ``detected``, ``scanner_unavailable``, or
    ``scan_failed``. ``detections`` entries carry only ``{"path", "pattern"}``
    — never the matched value.
    """

    status: str
    scanned_paths: tuple[str, ...] = ()
    detections: tuple[dict[str, Any], ...] = ()
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "scanned_paths": list(self.scanned_paths),
            "detections": [dict(d) for d in self.detections],
            "detail": self.detail,
        }

    def quarantine_metadata(self) -> dict[str, Any]:
        """Safe quarantine metadata: status and non-secret detection records."""
        return {
            "status": self.status,
            "quarantined": [dict(d) for d in self.detections],
        }


def scan_isolated_state_credentials(
    captured: Mapping[str, bytes],
    *,
    policy: CredentialScanPolicy,
    exact_values: Sequence[str] = (),
) -> CredentialScanOutcome:
    """Scan every captured artifact for configured credential patterns.

    Detections record only ``{"path", "pattern"}``. When no configured
    coverage exists at all (no patterns and no exact values), the scan
    reports ``scanner_unavailable``: scanning that cannot detect anything
    must not be claimed complete (AC-2.4).
    """
    if not policy.patterns and not exact_values:
        return CredentialScanOutcome(
            status="scanner_unavailable",
            detail="no configured credential scan coverage: no patterns and no "
            "exact values were configured",
        )
    scanned = tuple(sorted(captured))
    detections: list[dict[str, Any]] = []
    for relative, content in sorted(captured.items()):
        text = content.decode("utf-8", errors="replace")
        for name, pattern in sorted(policy.patterns.items()):
            if pattern.search(text):
                detections.append({"path": relative, "pattern": name})
        for value in exact_values:
            if value and value in text:
                detections.append({"path": relative, "pattern": "configured_api_key_exact"})
    if detections:
        return CredentialScanOutcome(
            status="detected", scanned_paths=scanned, detections=tuple(detections)
        )
    return CredentialScanOutcome(status="clean", scanned_paths=scanned)


def _read_json_record(path: pathlib.Path) -> dict[str, Any]:
    """Read one retained JSON record; missing or malformed evidence is empty."""
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, Mapping) else {}


def read_copilot_isolated_state_manifest(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained isolated-state manifest (empty when absent)."""
    return _read_json_record(pathlib.Path(evidence_root) / "manifest.json")


def read_copilot_metrics(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained nested-metrics record (empty when absent)."""
    return _read_json_record(pathlib.Path(evidence_root) / "metrics.json")


def read_copilot_credential_scan(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained credential-scan record (empty when absent)."""
    return _read_json_record(pathlib.Path(evidence_root) / "credential-scan.json")


def read_copilot_quarantine(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained safe quarantine metadata (empty when absent)."""
    return _read_json_record(pathlib.Path(evidence_root) / "quarantine.json")


def read_copilot_aggregation(evidence_root: pathlib.Path) -> dict[str, Any]:
    """Read the retained per-attempt file-access aggregation (issue #37).

    Returns the retained ``execution.json`` record (its ``files_read``,
    ``files_written`` and ``opaque_targets`` keys are always present after
    the aggregation wiring) so the aggregation is readable without
    reconstructing the event stream. Empty when the record is absent.
    """
    return _read_json_record(pathlib.Path(evidence_root) / "execution.json")


# ---------------------------------------------------------------------------
# Issue #37: per-attempt file-access aggregation (files_read / files_written
# / opaque_targets)
#
# Pure, deterministic aggregation of the retained event stream (AC-1.1..1.7):
# - reads: ``view``/``grep``/``glob`` tool requests with ``arguments.path``
# - writes: ``create``/``edit`` tool requests with ``arguments.path``
# - one occurrence per tool-call id, request records authoritative (AC-1.4)
# - paths beneath the per-attempt isolated COPILOT_HOME collapse into one
#   annotated ``harness_state`` entry (open-question 3 resolution)
# - shell-type tool calls become opaque command entries, never parsed paths
#   (US-3 defensive case; the launch policy denies shell tools)
# - credential-policy suppression with fail-closed semantics (AC-4.3)
# Entries are never fabricated; failures are structured capability gaps.
# ---------------------------------------------------------------------------

GAP_AGGREGATION_FAILED = "aggregation_failed"
GAP_AGGREGATION_PATH_UNAVAILABLE = "aggregation_path_unavailable"

_COPILOT_READ_TOOLS = frozenset({"view", "grep", "glob"})
_COPILOT_WRITE_TOOLS = frozenset({"create", "edit"})
_COPILOT_SHELL_TOOLS = frozenset({"bash"})
_HARNESS_STATE_ENTRY_PATH = "harness_state"
_HARNESS_STATE_NOTE = (
    "harness-internal isolated-home state writes (config/log/db/snapshot/"
    "cache); collapsed to keep the record readable"
)

# Duplicate-separator collapse used by path normalization (precompiled).
_DUPLICATE_SEP_RE = re.compile(r"/{2,}")


def _normalize_declared_path(raw: Any) -> str | None:
    """Normalize a declared path argument; None when not usable.

    Whitespace/padding is stripped, duplicate separators collapse, and
    ``..`` traversal components are canonicalized so identical paths
    compare equal and count together (US-1 edge cases).
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    # Lexical, deterministic canonicalization: posixpath.normpath resolves
    # ``..`` components without touching the filesystem. os.path.realpath is
    # deliberately NOT used — it resolves symlinks via the host filesystem,
    # which would make the aggregation machine-dependent (AC-1.7 determinism)
    # and would fail for declared paths that do not exist on this host.
    return posixpath.normpath(_DUPLICATE_SEP_RE.sub("/", text))


def _is_beneath(path: str, root: str) -> bool:
    """True when *path* is at or beneath the directory *root*."""
    if not root:
        return False
    prefix = root.rstrip("/")
    if path == prefix:
        return True
    return path.startswith(prefix + "/")


def _entry_key(entry: Mapping[str, Any], kind: str) -> str:
    return str(entry.get("path" if kind in ("files_read", "files_written") else "command"))


def aggregate_copilot_file_access(
    events: Sequence[Mapping[str, Any]] | None,
    *,
    workspace_root: str | None = None,
    copilot_home_root: str | None = None,
    credential_policy: Mapping[str, "re.Pattern[str]"] | None = None,
) -> dict[str, Any]:
    """Aggregate the Copilot event stream into per-path read/write entries.

    Returns ``{"files_read", "files_written", "opaque_targets",
    "path_unavailable_calls", "capability_gaps"}``. Entry shape:
    ``{"path"|"command", "count", "provenance"}`` with provenance a sorted
    deduped list of tool-call ids; paths beneath *copilot_home_root* collapse
    into one ``harness_state`` entry inside ``files_written``. Paths beneath
    *workspace_root* are recorded relative to it; others are recorded as
    declared. Entries whose path/command matches *credential_policy* are
    suppressed fail-closed.

    Gap semantics (Phase 7.2, AC-1.4 no overstatement): per-call
    ``aggregation_path_unavailable`` events (missing/blank/unnormalizable
    path, missing tool-call id) become the structured counted record
    ``path_unavailable_calls`` (``count`` + attributable ``provenance`` ids)
    while partial entries are retained — they never surface as capability
    gaps. ``capability_gaps`` carries ``aggregation_path_unavailable`` only
    for whole-attempt failure: an unreadable stream (``events`` is None) or
    an unexpected exception (``aggregation_failed``) yields empty lists plus
    the gap — entries are never fabricated.
    """
    if events is None:
        return {
            "files_read": [],
            "files_written": [],
            "opaque_targets": [],
            "path_unavailable_calls": {"count": 0, "provenance": []},
            "capability_gaps": [GAP_AGGREGATION_PATH_UNAVAILABLE],
        }
    try:
        return _aggregate_copilot_file_access_impl(
            events,
            workspace_root=workspace_root,
            copilot_home_root=copilot_home_root,
            credential_policy=credential_policy,
        )
    except Exception:
        logger.exception(
            "copilot file-access aggregation failed; returning aggregation_failed"
        )
        return {
            "files_read": [],
            "files_written": [],
            "opaque_targets": [],
            "path_unavailable_calls": {"count": 0, "provenance": []},
            "capability_gaps": [GAP_AGGREGATION_FAILED],
        }


def _aggregate_copilot_file_access_impl(
    events: Sequence[Mapping[str, Any]],
    *,
    workspace_root: str | None,
    copilot_home_root: str | None,
    credential_policy: Mapping[str, "re.Pattern[str]"] | None,
) -> dict[str, Any]:
    reads: dict[str, list[str]] = {}
    writes: dict[str, list[str]] = {}
    opaque: dict[str, list[str]] = {}
    harness_ids: list[str] = []
    gaps: list[str] = []
    seen_ids: set[str] = set()
    # Phase 7.2 (T043): per-call path-unavailability events become a counted
    # record with attributable provenance ids — never a capability gap.
    path_unavailable_ids: list[str] = []

    def _suppressed(value: str) -> bool:
        if not credential_policy:
            return False
        return any(pattern.search(value) for pattern in credential_policy.values())

    def _record(kind: str, path: str, tool_call_id: str) -> None:
        if copilot_home_root and _is_beneath(path, copilot_home_root):
            harness_ids.append(tool_call_id)
            if _suppressed(path):
                gaps.append("credential_detected_quarantined")
            return
        if _suppressed(path):
            gaps.append("credential_detected_quarantined")
            return
        display = path
        if workspace_root and _is_beneath(path, workspace_root):
            display = os.path.relpath(path, workspace_root)
        bucket = reads if kind == "read" else writes
        bucket.setdefault(display, []).append(tool_call_id)

    def _record_opaque(command: str, tool_call_id: str) -> None:
        if _suppressed(command):
            gaps.append("credential_detected_quarantined")
            return
        opaque.setdefault(command, []).append(tool_call_id)

    def _process_call(tool_call_id: Any, name: Any, arguments: Any) -> None:
        """Process one tool-call declaration; request records are
        authoritative, execution records never add a second occurrence.

        Per-call path unavailability (missing tool-call id, missing/blank/
        unnormalizable path) is a counted record, never a capability gap
        (Phase 7.2, AC-1.4)."""
        call_id = str(tool_call_id or "").strip()
        if not call_id:
            # The call is counted but no id can be attributed as provenance.
            path_unavailable_ids.append("")
            return
        if call_id in seen_ids:
            return
        # The first record of a call id is authoritative; ids are consumed
        # for unrecognized tool names too, so no later record of the same
        # call can double-count (AC-1.4).
        seen_ids.add(call_id)
        tool_name = str(name or "")
        if not isinstance(arguments, Mapping):
            arguments = {}
        if tool_name in _COPILOT_READ_TOOLS:
            path = _normalize_declared_path(arguments.get("path"))
            if path is None:
                path_unavailable_ids.append(call_id)
            else:
                _record("read", path, call_id)
        elif tool_name in _COPILOT_WRITE_TOOLS:
            path = _normalize_declared_path(arguments.get("path"))
            if path is None:
                path_unavailable_ids.append(call_id)
            else:
                _record("write", path, call_id)
        elif tool_name in _COPILOT_SHELL_TOOLS:
            command = arguments.get("command")
            if isinstance(command, str) and command.strip():
                _record_opaque(command.strip(), call_id)
            # whitespace-only/empty commands emit nothing (US-3 edge)

    for event in events:
        if not isinstance(event, Mapping):
            continue
        event_type = str(event.get("type") or "")
        data = event.get("data")
        if not isinstance(data, Mapping):
            continue
        if event_type == "assistant.message":
            requests = data.get("toolRequests")
            if not isinstance(requests, list):
                continue
            for request in requests:
                if not isinstance(request, Mapping):
                    continue
                _process_call(
                    request.get("toolCallId"),
                    request.get("name"),
                    request.get("arguments"),
                )
        elif event_type in ("tool.execution_start", "tool.execution_complete"):
            # Defensive completeness: an execution record for an id never
            # seen in a request still proves a call happened; for seen ids
            # this is a no-op (single-counting, AC-1.4).
            _process_call(
                data.get("toolCallId"),
                data.get("toolName"),
                data.get("arguments"),
            )

    def _build_entries(bucket: Mapping[str, list[str]]) -> list[dict[str, Any]]:
        return [
            {
                "path": path,
                "count": len(ids),
                "provenance": sorted(set(ids)),
            }
            for path, ids in sorted(bucket.items())
        ]

    files_written = _build_entries(writes)
    if harness_ids:
        files_written.append(
            {
                "path": _HARNESS_STATE_ENTRY_PATH,
                "count": len(harness_ids),
                "provenance": sorted(set(harness_ids)),
                "note": _HARNESS_STATE_NOTE,
            }
        )
        files_written.sort(key=lambda entry: _entry_key(entry, "files_written"))

    return {
        "files_read": _build_entries(reads),
        "files_written": files_written,
        "opaque_targets": [
            {
                "command": command,
                "count": len(ids),
                "provenance": sorted(set(ids)),
            }
            for command, ids in sorted(opaque.items())
        ],
        "path_unavailable_calls": {
            "count": len(path_unavailable_ids),
            "provenance": sorted(set(id for id in path_unavailable_ids if id)),
        },
        "capability_gaps": sorted(set(gaps)),
    }


# ---------------------------------------------------------------------------
# Retained evidence
# ---------------------------------------------------------------------------


def _redact(text: str, key: str | None) -> str:
    if not key:
        return text
    return text.replace(key, _REDACTED)


def _cli_grace_timeout(outer_timeout_seconds: float) -> int:
    """Bounded CLI-level wait timeout, shorter than the outer kill timeout.

    The CLI's ``COPILOT_TASK_WAIT_TIMEOUT_SECONDS`` must leave the process
    time to flush its JSONL output before the outer subprocess timeout
    terminates it; an equal inner timeout can truncate the event stream.
    """
    return max(1, int(outer_timeout_seconds) - 15)


class CopilotEvidenceRetainer:
    """Writes redacted candidate-bound evidence and scans for exact-key leaks.

    Never stores the API key: launch records only the presence of the key,
    output/event streams are redacted before retention, and every retained
    artifact is scanned for the exact key afterwards.
    """

    def __init__(
        self,
        run_root: pathlib.Path,
        *,
        api_key: str | None,
        run_id: str = "live-copilot-fixture",
    ) -> None:
        self._run_root = run_root.resolve()
        self._run_root.mkdir(parents=True, exist_ok=True)
        self._api_key = api_key
        self._capture = RawArtifactCapture(run_root, run_id)
        self._retained: list[pathlib.Path] = []

    def _write(self, filename: str, text: str) -> pathlib.Path:
        path = self._run_root / filename
        path.write_text(text)
        self._retained.append(path)
        return path

    def retain_launch(self, payload: Mapping[str, Any]) -> RawLink:
        redacted = _redact(json.dumps(payload, sort_keys=True, indent=2), self._api_key)
        path = self._write("launch.json", redacted + "\n")
        return self._capture.capture_file(path, filename="launch.json", mime_type="application/json")

    def retain_events(self, event_text: str) -> RawLink:
        redacted = _redact(event_text, self._api_key)
        path = self._write("events.jsonl", redacted)
        return self._capture.capture_file(path, filename="events.jsonl", mime_type="application/jsonl")

    def retain_execution(self, payload: Mapping[str, Any]) -> RawLink:
        redacted = _redact(json.dumps(payload, sort_keys=True, indent=2), self._api_key)
        path = self._write("execution.json", redacted + "\n")
        return self._capture.capture_file(path, filename="execution.json", mime_type="application/json")

    def retain_patch(self, diff_text: str) -> RawLink:
        redacted = _redact(diff_text, self._api_key)
        path = self._write("patch.diff", redacted)
        return self._capture.capture_file(path, filename="patch.diff", mime_type="text/x-patch")

    def retain_leak_scan(self, payload: Mapping[str, Any]) -> RawLink:
        path = self._write("leak-scan.json", json.dumps(payload, sort_keys=True, indent=2) + "\n")
        return self._capture.capture_file(path, filename="leak-scan.json", mime_type="application/json")

    def retain_manifest(self, payload: Mapping[str, Any]) -> RawLink:
        """Retain the isolated-state snapshot manifest (US-1)."""
        redacted = _redact(json.dumps(payload, sort_keys=True, indent=2), self._api_key)
        path = self._write("manifest.json", redacted + "\n")
        return self._capture.capture_file(path, filename="manifest.json", mime_type="application/json")

    def retain_metrics(self, payload: Mapping[str, Any]) -> RawLink:
        """Retain the nested-metrics record or explicit gap (AC-1.4)."""
        redacted = _redact(json.dumps(payload, sort_keys=True, indent=2), self._api_key)
        path = self._write("metrics.json", redacted + "\n")
        return self._capture.capture_file(path, filename="metrics.json", mime_type="application/json")

    def retain_credential_scan(self, payload: Mapping[str, Any]) -> RawLink:
        """Retain the safe credential-scan record (AC-2.3/AC-2.4)."""
        path = self._write(
            "credential-scan.json", json.dumps(payload, sort_keys=True, indent=2) + "\n"
        )
        return self._capture.capture_file(
            path, filename="credential-scan.json", mime_type="application/json"
        )

    def retain_quarantine(self, payload: Mapping[str, Any]) -> RawLink:
        """Retain safe quarantine metadata; never a credential value."""
        path = self._write(
            "quarantine.json", json.dumps(payload, sort_keys=True, indent=2) + "\n"
        )
        return self._capture.capture_file(
            path, filename="quarantine.json", mime_type="application/json"
        )

    def retain_isolated_state_file(
        self, relative_path: str, content: bytes, *, api_key: str | None = None
    ) -> RawLink:
        """Retain one redacted captured isolated-state file.

        The exact configured key is redacted from the content before
        retention; the retained copy is additionally covered by the exact-key
        leak scan over every retained artifact.
        """
        key_bytes = (api_key or self._api_key or "").encode("utf-8")
        redacted = content.replace(key_bytes, _REDACTED.encode("utf-8"))
        path = self._run_root / "isolated-state" / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(redacted)
        self._retained.append(path)
        # capture_file does not create nested destination directories; the
        # raw namespace mirrors the isolated-home layout under raw/<run_id>.
        raw_dest_parent = (
            self._capture.raw_dir / self._capture.run_id / "isolated-state"
        ) / pathlib.Path(relative_path).parent
        raw_dest_parent.mkdir(parents=True, exist_ok=True)
        return self._capture.capture_file(
            path,
            filename=f"isolated-state/{relative_path}",
            mime_type="application/octet-stream",
        )

    def scan_for_leaks(self) -> list[dict[str, Any]]:
        """Return exact-key leak detections across retained artifacts.

        The key value is never disclosed; detections name only the file.
        """
        if not self._api_key:
            return []
        key_bytes = self._api_key.encode("utf-8")
        leaks: list[dict[str, Any]] = []
        for path in self._retained:
            if not path.exists():
                continue
            try:
                if key_bytes in path.read_bytes():
                    leaks.append({"file": path.name, "detected": True})
            except OSError:
                continue
        return leaks

    @property
    def retained_files(self) -> tuple[str, ...]:
        return tuple(path.name for path in self._retained if path.exists())


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


def _retain_isolated_state_evidence(
    *,
    retainer: CopilotEvidenceRetainer,
    copilot_home: pathlib.Path,
    api_key: str | None,
    policy: CredentialScanPolicy | None,
    scanner: Callable[..., CredentialScanOutcome],
    stdout: str = "",
) -> dict[str, Any]:
    """Collect, scan, quarantine, and retain the supplied per-attempt home.

    Runs inside the attempt's ``try`` so collection happens before the owned
    home is cleaned up (AC-1.1). Returns the retained links, parsed nested
    metrics, metric gaps, and structured fail-closed blockers. Never retains
    a credential value: detections produce only safe quarantine metadata.
    ``stdout`` is the per-attempt stdout JSONL stream: it feeds the session-
    state output-token cross-check (AC-1.3) and is never a usage source.
    """
    manifest = collect_isolated_state(copilot_home)
    gaps: list[str] = list(manifest.capability_gaps)
    blockers: list[str] = list(manifest.capability_gaps)
    captured: dict[str, bytes] = {}
    for entry in manifest.entries:
        if entry.kind != "file" or entry.status != "captured":
            continue
        try:
            captured[entry.relative_path] = (
                pathlib.Path(copilot_home) / entry.relative_path
            ).read_bytes()
        except OSError:
            gaps.append(GAP_SNAPSHOT_INCOMPLETE_UNREADABLE)
            blockers.append(GAP_SNAPSHOT_INCOMPLETE_UNREADABLE)
    scan: CredentialScanOutcome
    try:
        scan = scanner(
            captured,
            policy=policy if policy is not None else build_default_credential_scan_policy(api_key),
            exact_values=(api_key,) if api_key else (),
        )
    except Exception as exc:  # a crashing scanner is a structured fail-closed outcome
        scan = CredentialScanOutcome(
            status="scan_failed", scanned_paths=tuple(sorted(captured)), detail=str(exc)
        )
    if scan.status == "detected":
        gaps.append(GAP_CREDENTIAL_DETECTED_QUARANTINED)
        blockers.append(GAP_CREDENTIAL_DETECTED_QUARANTINED)
    elif scan.status == "scanner_unavailable":
        gaps.append(GAP_CREDENTIAL_SCAN_UNAVAILABLE)
        blockers.append(GAP_CREDENTIAL_SCAN_UNAVAILABLE)
    elif scan.status == "scan_failed":
        gaps.append(GAP_CREDENTIAL_SCAN_FAILED)
        blockers.append(GAP_CREDENTIAL_SCAN_FAILED)

    metric_texts = {
        relative: text.decode("utf-8", errors="replace") for relative, text in captured.items()
    }
    metrics, metric_gaps = parse_nested_metrics(metric_texts, stdout=stdout)
    gaps.extend(metric_gaps)

    links: list[dict[str, Any]] = []
    quarantine: dict[str, Any] = {"status": "clean", "quarantined": []}
    if scan.status == "clean":
        for relative, content in sorted(captured.items()):
            link = retainer.retain_isolated_state_file(relative, content, api_key=api_key)
            links.append(dataclasses.asdict(link))
    elif scan.status == "detected":
        quarantine = scan.quarantine_metadata()
    try:
        links.append(dataclasses.asdict(retainer.retain_manifest(manifest.to_dict())))
        links.append(
            dataclasses.asdict(
                retainer.retain_metrics(
                    {
                        "source": (
                            "isolated-state nested metrics"
                            if captured
                            else "none (no captured isolated-state files)"
                        ),
                        "metrics": [record.to_dict() for record in metrics],
                        "capability_gaps": sorted(set(metric_gaps)),
                    }
                )
            )
        )
        links.append(dataclasses.asdict(retainer.retain_credential_scan(scan.to_dict())))
        links.append(dataclasses.asdict(retainer.retain_quarantine(quarantine)))
    except OSError as exc:
        gaps.append(GAP_QUARANTINE_RETENTION_BLOCKED)
        blockers.append(f"{GAP_QUARANTINE_RETENTION_BLOCKED}: {exc}")
    return {
        "links": tuple(links),
        "gap_codes": tuple(sorted(set(gaps))),
        "blockers": tuple(sorted(set(blockers))),
        "quarantine": quarantine,
    }


class CopilotCliAdapter:
    """Bounded GitHub Copilot CLI executor for one reference-task attempt.

    Launches the resolved Copilot CLI in prompt mode with a fresh
    per-attempt ``COPILOT_HOME``, JSON output, an explicit least-privilege
    tool policy, and a bounded timeout. Parses the machine-readable event
    stream for session/model identity, captures the workspace Git diff, and
    retains redacted candidate-bound evidence.

    Args:
        run_root: Evidence root for the retained redacted artifacts.
        run_id: Capture id used for the raw evidence namespace under
            *run_root*; distinct per attempt so ledger links stay unique.
        binary: Resolved Copilot CLI path (or command name).
        prompt_args: Programmatic prompt-mode arguments (default ``("-p",)``).
        turn_timeout: Bounded subprocess timeout in seconds.
        api_key: Configured DeepSeek BYOK key; never printed or stored.
        policy: Explicit least-privilege tool policy.
        copilot_home: Fresh per-attempt configuration directory. When None a
            disposable directory is created and removed after the attempt.
        process_runner: Subprocess seam (deterministic tests only).
        diff_runner: Workspace diff-capture seam (deterministic tests only).
        credential_scan_policy: Configured credential patterns for the
            isolated-state scan (defaults to the exact key plus the documented
            API-key shape pattern).
        credential_scanner: Isolated-state scan seam (deterministic tests
            only); defaults to the configured-pattern scanner.
    """

    def __init__(
        self,
        *,
        run_root: pathlib.Path,
        run_id: str = "live-copilot-fixture",
        binary: str = "copilot",
        prompt_args: Sequence[str] = PROMPT_MODE_ARGS,
        turn_timeout: float = DEFAULT_TURN_TIMEOUT,
        api_key: str | None = None,
        policy: CopilotToolPolicy = DEFAULT_TOOL_POLICY,
        copilot_home: pathlib.Path | None = None,
        process_runner: Callable[..., CopilotSubprocessResult] = _run_bounded_subprocess,
        diff_runner: Callable[..., tuple[str, str]] = capture_workspace_diff,
        credential_scan_policy: CredentialScanPolicy | None = None,
        credential_scanner: Callable[
            ..., CredentialScanOutcome
        ] = scan_isolated_state_credentials,
    ) -> None:
        self._run_root = pathlib.Path(run_root)
        self._run_id = run_id
        self._binary = binary
        self._prompt_args = tuple(prompt_args)
        self._turn_timeout = float(turn_timeout)
        self._api_key = api_key
        self._policy = policy
        self._copilot_home = pathlib.Path(copilot_home) if copilot_home else None
        self._process_runner = process_runner
        self._diff_runner = diff_runner
        self._credential_scan_policy = credential_scan_policy
        self._credential_scanner = credential_scanner

    # -- public surface -----------------------------------------------------

    def run_attempt(
        self,
        *,
        prompt: str,
        workspace: pathlib.Path,
        expected_model: str = COPILOT_MODEL,
        profile_id: str = "",
        host_network_posture: str = "",
        container_level_enforcement: bool = False,
    ) -> RawAttemptResult:
        """Run one bounded Copilot turn in *workspace*.

        Returns the existing ``RawAttemptResult`` shape: a captured Git diff
        as ``patch_text``, candidate-bound raw links, elapsed time, observable
        usage when emitted, and explicit capability gaps.
        """
        started = time.monotonic()
        workspace = pathlib.Path(workspace)
        workspace.mkdir(parents=True, exist_ok=True)
        owned_home = self._copilot_home is None
        copilot_home = self._copilot_home or pathlib.Path(
            tempfile.mkdtemp(prefix="copilot-home-")
        )
        try:
            return self._run_bounded(
                prompt=prompt,
                workspace=workspace,
                expected_model=expected_model,
                profile_id=profile_id,
                host_network_posture=host_network_posture,
                container_level_enforcement=container_level_enforcement,
                copilot_home=copilot_home,
                started=started,
            )
        finally:
            if owned_home:
                shutil.rmtree(copilot_home, ignore_errors=True)

    def _run_bounded(
        self,
        *,
        prompt: str,
        workspace: pathlib.Path,
        expected_model: str,
        profile_id: str,
        host_network_posture: str,
        container_level_enforcement: bool,
        copilot_home: pathlib.Path,
        started: float,
    ) -> RawAttemptResult:
        try:
            command = build_copilot_command(
                self._binary,
                prompt,
                model=expected_model,
                policy=self._policy,
                prompt_args=self._prompt_args,
            )
        except ValueError as exc:
            return RawAttemptResult(
                status="launch_failure",
                detail=f"Copilot launch configuration rejected: {exc}",
                elapsed_seconds=time.monotonic() - started,
            )
        try:
            env = build_copilot_environment(
                copilot_home=copilot_home,
                api_key=self._api_key,
                task_wait_timeout_seconds=_cli_grace_timeout(self._turn_timeout),
                base_env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
                # The declared model threaded from run_attempt's expected_model
                # is authoritative: COPILOT_MODEL carries it, never the module
                # default (AC-1.6 / V-6).
                model=expected_model,
            )
        except ValueError as exc:
            return RawAttemptResult(
                status="launch_failure",
                detail=f"Copilot launch environment rejected: {exc}",
                elapsed_seconds=time.monotonic() - started,
            )

        retainer = CopilotEvidenceRetainer(
            self._run_root, api_key=self._api_key, run_id=self._run_id
        )
        resolved_cli_version = _read_cli_version(
            self._binary, process_runner=self._process_runner
        )
        launch_payload = {
            "adapter_kind": ADAPTER_KIND,
            "adapter_version": ADAPTER_VERSION,
            "resolved_binary": self._binary,
            "cli_version": resolved_cli_version,
            "command": list(command),
            "environment": {
                name: (_REDACTED if name == "COPILOT_PROVIDER_API_KEY" else value)
                for name, value in sorted(env.items())
            },
            "configured_provider": {
                "provider_type": env["COPILOT_PROVIDER_TYPE"],
                "base_url": env["COPILOT_PROVIDER_BASE_URL"],
                "model": env["COPILOT_MODEL"],
                "provenance": "configured",
            },
            "tool_policy": {
                "available_tools": list(self._policy.available_tools),
                "allowed_kinds": list(self._policy.allowed_kinds),
                "denied_kinds": list(self._policy.denied_kinds),
                "builtin_mcps": "disabled",
                "ask_user": "disabled",
                "forbidden_flags": sorted(FORBIDDEN_FLAGS),
            },
            "workspace": str(workspace),
            "copilot_home": str(copilot_home),
            "timeout_seconds": self._turn_timeout,
            "json_output": JSON_OUTPUT_FORMAT,
            "host_network_posture": host_network_posture,
            "container_level_enforcement": container_level_enforcement,
        }
        launch_link = retainer.retain_launch(launch_payload)

        raw_links = [dataclasses.asdict(launch_link)]
        gaps: list[str] = []
        usage: UsageObservation | None = None
        usage_payload: Mapping[str, Any] | None = None
        observed_model = ""
        session_id = ""
        cli_version = ""
        stdout = ""
        stderr = ""
        returncode: int | None = None
        timed_out = False
        status = "launch_failure"
        detail = ""

        observation = self._process_runner(
            command,
            self._turn_timeout,
            env=env,
            cwd=workspace,
        )
        elapsed = time.monotonic() - started
        returncode = observation.returncode
        timed_out = observation.timed_out
        stdout = observation.stdout
        stderr = observation.stderr
        event_link = retainer.retain_events(
            f"# copilot event stream (redacted, candidate-bound)\n{stdout}"
        )
        raw_links.append(dataclasses.asdict(event_link))

        diff_text = ""
        diff_error = ""
        if not timed_out and returncode == 0:
            diff_text, diff_error = self._diff_runner(workspace)

        if timed_out:
            status = "timeout"
            detail = (
                f"bounded Copilot turn timed out after {self._turn_timeout}s; "
                "evidence retained"
            )
            gaps.append("process_timed_out")
        elif returncode is None:
            status = "launch_failure"
            detail = "Copilot CLI could not be launched or was interrupted"
        elif returncode != 0:
            status = "launch_failure"
            detail = (
                f"Copilot CLI exited {returncode}: "
                f"{stderr.strip()[:300] or stdout.strip()[:300]}"
            )
        parsed_events: list[dict[str, Any]] = []
        if not timed_out and returncode == 0:
            try:
                parsed_events = parse_copilot_jsonl(stdout)
                identity = extract_identity(parsed_events)
            except ValueError as exc:
                status = "malformed"
                detail = f"Copilot event stream is malformed: {exc}"
                gaps.append("event_stream_unavailable")
            else:
                session_id = identity.session_id or ""
                cli_version = identity.cli_version or resolved_cli_version
                usage_payload = identity.usage_payload
                try:
                    observed_model = resolve_observed_model(identity, expected_model)
                except ValueError as exc:
                    status = "launch_failure"
                    detail = f"Copilot model identity rejected: {exc}"
                    gaps.append("model_identity_unavailable")
                else:
                    usage, usage_gaps = extract_usage_observation(
                        identity, profile_id=profile_id, observed_model=observed_model
                    )
                    gaps.extend(usage_gaps)
                    if diff_error:
                        status = "launch_failure"
                        detail = f"workspace diff capture failed: {diff_error}"
                    elif not diff_text.strip():
                        status = "no_patch"
                        detail = (
                            "bounded Copilot turn completed but produced no "
                            "workspace diff"
                        )
                    else:
                        status = "success"
                        detail = "bounded Copilot turn completed with a workspace diff"

        # Issue #37: aggregate per-attempt file accesses from the retained
        # event stream (additive keys only). A malformed/unparseable stream
        # keeps the existing fail-closed handling above and contributes
        # empty lists — entries are never fabricated. The stream is parsed
        # once and reused for both identity extraction and this aggregation;
        # runs that skipped the identity path (timeout/launch failure) parse
        # their own partial output exactly as before.
        aggregation: dict[str, Any] | None = None
        stream_events = parsed_events
        if not stream_events and (timed_out or returncode != 0 or returncode is None):
            try:
                stream_events = parse_copilot_jsonl(stdout)
            except ValueError:
                stream_events = []
        if stream_events:
            scan_policy = self._credential_scan_policy
            if scan_policy is None:
                scan_policy = build_default_credential_scan_policy(self._api_key)
            aggregation = aggregate_copilot_file_access(
                stream_events,
                workspace_root=str(workspace),
                copilot_home_root=str(copilot_home),
                credential_policy=scan_policy.patterns,
            )
            gaps.extend(aggregation["capability_gaps"])

        execution_payload = {
            "adapter_kind": ADAPTER_KIND,
            "adapter_version": ADAPTER_VERSION,
            "status": status,
            "detail": detail,
            "returncode": returncode,
            "timed_out": timed_out,
            "elapsed_seconds": round(elapsed, 3),
            "session_id": session_id,
            "cli_version": cli_version,
            "observed_model": observed_model,
            "configured_provider": {
                "provider_type": env["COPILOT_PROVIDER_TYPE"],
                "base_url": env["COPILOT_PROVIDER_BASE_URL"],
                "model": env["COPILOT_MODEL"],
                "provenance": "configured",
            },
            "usage": (
                {
                    "state": "observed",
                    "tokens": {
                        "input_tokens": usage.input_tokens,
                        "output_tokens": usage.output_tokens,
                    },
                }
                if usage is not None
                else {"state": "unavailable"}
            ),
            "usage_payload": usage_payload,
            "files_read": (aggregation or {}).get("files_read", []),
            "files_written": (aggregation or {}).get("files_written", []),
            "opaque_targets": (aggregation or {}).get("opaque_targets", []),
            "capability_gaps": sorted(set(gaps)),
            "stdout": stdout,
            "stderr": stderr,
            "workspace_diff": {"captured": bool(diff_text), "error": diff_error},
        }

        if diff_text:
            patch_link = retainer.retain_patch(diff_text)
            raw_links.append(dataclasses.asdict(patch_link))

        # US-1/US-2 (T008-T011): collect the supplied per-attempt COPILOT_HOME
        # before the owned state is cleaned up, manifest every path, apply the
        # configured credential scan, quarantine detections, and retain only
        # safe redacted state. Any isolation/completeness/safety failure is a
        # structured fail-closed blocker; the attempt is never reported as
        # observed with incomplete or unsafe evidence.
        isolated = _retain_isolated_state_evidence(
            retainer=retainer,
            copilot_home=copilot_home,
            api_key=self._api_key,
            policy=self._credential_scan_policy,
            scanner=self._credential_scanner,
            stdout=stdout,
        )
        raw_links.extend(isolated["links"])
        gaps.extend(isolated["gap_codes"])
        if isolated["blockers"]:
            blocker_detail = "; ".join(isolated["blockers"])
            if status in ("success", "no_patch", "malformed"):
                status = "launch_failure"
                detail = f"isolated-state retention failed closed: {blocker_detail}"
            else:
                detail = f"{detail}; isolated-state retention failed closed: {blocker_detail}"

        # Phase 7.1 (T039): the authoritative usage observation resolves from
        # the retained session-state metrics record (read_copilot_metrics →
        # metrics.json), never from the stdout-derived identity.metrics (which
        # the real CLI stream never carries). When no retained metrics record
        # exists, the documented legacy ``session-shutdown.modelMetrics``
        # stdout alias (equally machine-observable) is kept as the fallback;
        # `usage_metrics_unavailable` is recorded only when no authoritative
        # usage exists anywhere (no retained record, a retained record
        # carrying its own metrics gap, or no attributable model identity).
        if observed_model:
            retained_usage, _retained_usage_gaps = usage_observation_from_metrics(
                read_copilot_metrics(self._run_root),
                profile_id=profile_id,
                observed_model=observed_model,
            )
            if retained_usage is not None:
                usage = retained_usage
                gaps = [g for g in gaps if g != "usage_metrics_unavailable"]
            elif usage is None and "usage_metrics_unavailable" not in gaps:
                gaps.append("usage_metrics_unavailable")
        else:
            usage = None
            if "usage_metrics_unavailable" not in gaps:
                gaps.append("usage_metrics_unavailable")

        execution_payload["usage"] = (
            {
                "state": "observed",
                "tokens": {
                    "input_tokens": usage.input_tokens,
                    "output_tokens": usage.output_tokens,
                },
            }
            if usage is not None
            else {"state": "unavailable"}
        )
        execution_payload["capability_gaps"] = sorted(set(gaps))
        execution_payload["status"] = status
        execution_payload["detail"] = detail
        execution_link = retainer.retain_execution(execution_payload)
        raw_links.append(dataclasses.asdict(execution_link))

        # Exact-key leak detection runs on the raw output BEFORE redaction:
        # any occurrence of the configured key in the agent's stdout, stderr,
        # or workspace diff is a structured failure, while the retained files
        # themselves are always redacted so the key never persists on disk.
        raw_detections: list[dict[str, Any]] = []
        if self._api_key:
            for source, content in (
                ("stdout", stdout),
                ("stderr", stderr),
                ("workspace_diff", diff_text),
            ):
                if content and self._api_key in content:
                    raw_detections.append({"source": source, "detected": True})
        retained_leaks = retainer.scan_for_leaks()
        leak_payload = {
            "scan": "exact_key",
            "raw_detections": raw_detections,
            "retained_files": list(retainer.retained_files),
            "retained_leaks": retained_leaks,
        }
        leak_link = retainer.retain_leak_scan(leak_payload)
        raw_links.append(dataclasses.asdict(leak_link))
        if raw_detections:
            if status != "launch_failure":
                status = "launch_failure"
                detail = (
                    f"credential leak detected in Copilot output "
                    f"({len(raw_detections)} source(s)); evidence retained redacted"
                )
            gaps.append("credential_leak_detected")

        return RawAttemptResult(
            status=status,
            detail=detail,
            patch_text=diff_text if status == "success" else None,
            raw_links=tuple(raw_links),
            elapsed_seconds=elapsed,
            usage=usage,
            capability_gaps=tuple(sorted(set(gaps))),
        )
