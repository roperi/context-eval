"""Turn one retained attempt into a small, redacted evidence folder.

The layout is the one ``context_eval.walkthrough`` already reads:

``evidence/bundle/manifest.json``
``evidence/bundle/attempts/<id>/{envelope,transcript,patch,verifier,usage,behavior}``
``evidence/report.json`` and ``evidence/report.md``

Only redacted derivatives are written.  The raw native artifact, journal and
receipt stay under the attempt's controller tree.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from context_eval import attempt_trace, redact, transcripts, usage, usage_report

from . import task as sealed
from .errors import LiveError

BUNDLE_SCHEMA = "context-eval-case-study-bundle/v1"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_json(path: Path, what: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read the attempt's %s." % what,
            "Keep the controller tree under runs/; do not delete it during a run.",
        ) from exc
    if not isinstance(value, dict):
        raise LiveError(
            "The attempt's %s has the wrong shape." % what,
            "Keep the controller tree under runs/; do not edit it during a run.",
        )
    return value


def _scrub(value, secrets):
    """Replace each known secret in every string before publication."""
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[redacted]")
        return value
    if isinstance(value, list):
        return [_scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: _scrub(item, secrets) for key, item in value.items()}
    return value


def _discard(evidence: Path) -> None:
    """Remove a just-written attempt folder after a leak is detected."""
    shutil.rmtree(evidence, ignore_errors=True)


def _contains(value, secret: str) -> bool:
    if not secret:
        return False
    if isinstance(value, str):
        return secret in value
    if isinstance(value, list):
        return any(_contains(item, secret) for item in value)
    if isinstance(value, dict):
        return any(_contains(item, secret) for item in value.values())
    return False


def _native_path(attempt_dir: Path):
    for base in (attempt_dir / "evidence", attempt_dir):
        for name in ("opencode.db", "rollout.jsonl"):
            candidate = base / name
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
    for name in ("opencode.db", "rollout.jsonl"):
        for candidate in sorted(attempt_dir.rglob(name)):
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
    return None


def peek_tool_calls(attempt_dir, harness: str, known_secrets=()):
    """The agent's tool calls from the retained harness record, for a quick look.

    Returns ``None`` when no readable record exists yet.  Each call is one short
    line (tool name and a bounded view of its input); full inputs and results go
    to the evidence folder later.
    """
    native = _native_path(Path(attempt_dir))
    if native is None:
        return None
    if native.name == "opencode.db":
        events = transcripts.opencode_transcript(native)
    else:
        events = transcripts.codex_transcript(native)
    events = transcripts.publish_events(_scrub(events, known_secrets))
    calls = []
    for event in events:
        tool = event.get("tool")
        if not tool:
            continue
        raw = event.get("input")
        if raw in (None, {}, ""):
            text = "(input not recorded)"
        else:
            text = raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True)
        text = redact.redact_text(_scrub(" ".join(str(text).split()), known_secrets))
        calls.append({"tool": str(tool), "input": text[:90] + ("…" if len(text) > 90 else "")})
    return calls


def peek_usage(attempt_dir, harness: str):
    """Token totals from the retained harness record (``None`` if unreadable yet)."""
    native = _native_path(Path(attempt_dir))
    if native is None:
        return None
    found = usage.extract_opencode(native) if native.name == "opencode.db" \
        else usage.extract_codex(native)
    if not isinstance(found.get("input_total"), int) or not isinstance(found.get("output_total"), int):
        return None
    return {"input_total": found["input_total"], "output_total": found["output_total"]}


def _task_tree(base: Path) -> dict:
    seal = sealed.verify_seal(base)
    members = sealed.measure_tree(base / "task", "task")
    hashes = {member["path"]: member["sha256"] for member in members}
    tree_sha = hashlib.sha256(
        json.dumps(hashes, sort_keys=True).encode()
    ).hexdigest()
    return {
        "variant": "sealed minimal runtime tree",
        "files": len(members),
        "tree_sha256": tree_sha,
        "task_manifest_sha256": seal["task"]["digest"],
        "base_revision": seal["base_revision"],
        "contains": "the marshmallow source, visible tests, README, licence, pyproject and changelog",
        "evidence": "measured from the committed task folder; every attempt received these bytes",
    }


def build_attempt_evidence(
    *,
    attempt_id: str,
    receipt_path,
    retained_root,
    evidence_root,
    harness: str,
    model: str,
    provider: str,
    known_secrets=(),
    task_folder=None,
) -> dict:
    """Write one attempt's evidence folder and return its paths."""
    receipt = Path(receipt_path)
    retained = Path(retained_root)
    evidence = Path(evidence_root)
    attempt_dir = retained / attempt_id
    envelope = _read_json(receipt, "receipt")
    record = envelope.get("record") if isinstance(envelope.get("record"), dict) else envelope
    evidence.mkdir(parents=True, exist_ok=True)
    bundle = evidence / "bundle"
    target = bundle / "attempts" / attempt_id
    target.mkdir(parents=True, exist_ok=True)

    native = _native_path(attempt_dir)
    patch_path = attempt_dir / "candidate" / "candidate.patch"
    patch_text = ""
    if patch_path.is_file() and not patch_path.is_symlink():
        patch_text = patch_path.read_text(encoding="utf-8", errors="replace")

    public_envelope = transcripts.redacted_envelope(
        envelope, harness=harness, model=model, provider=provider
    )
    public_envelope = _scrub(public_envelope, known_secrets)

    verifier = {
        "functional_verdict": record.get("functional_verdict"),
        "qualified": record.get("qualified"),
        "network_isolation": record.get("network_isolation") or {},
        "errors": envelope.get("errors") or record.get("errors") or [],
        "secondary": record.get("secondary"),
    }
    verifier = _scrub(verifier, known_secrets)
    label, raw = attempt_trace.network_label(verifier)
    if isinstance(verifier.get("network_isolation"), dict):
        verifier["network_isolation"]["label"] = label
        if raw:
            verifier["network_isolation"]["diagnostic"] = raw
    verifier = redact.redact_value(verifier)

    absence_reason = None
    if native is not None and native.name == "opencode.db":
        raw_events = transcripts.opencode_transcript(native)
        try:
            transcripts.check_opencode_tool_inputs(native, raw_events)
        except SystemExit as exc:
            raise LiveError(
                "The OpenCode transcript dropped a tool input the native database still holds.",
                "Keep runs/%s intact and report this as a transcript-reader defect." % attempt_id,
            ) from exc
        raw_events = _scrub(raw_events, known_secrets)
        public_events = transcripts.publish_events(raw_events)
        native_usage = usage.extract_opencode(native)
    elif native is not None:
        raw_events = transcripts.codex_transcript(native)
        raw_events = _scrub(raw_events, known_secrets)
        public_events = transcripts.publish_events(raw_events)
        native_usage = usage.extract_codex(native)
    else:
        failures = (record.get("native") or {}).get("failures") or []
        absence_reason = (
            "no native transcript was retained"
            if not failures
            else "no native transcript was retained: "
            + ", ".join(sorted({str(item.get("reason")) for item in failures
                                if isinstance(item, dict)}))
        )
        public_events = [
            {"ordinal": 0, "role": "system",
             "text": "No native transcript was retained: " + absence_reason}
        ]
        native_usage = usage._record("not supplied")
        native_usage["gap"] = absence_reason

    if native is not None:
        try:
            transcripts.check_tool_outputs(native, public_events)
        except SystemExit as exc:
            raise LiveError(
                "The transcript dropped a tool result the native artifact still holds.",
                "Keep runs/%s intact and report this as a transcript-reader defect." % attempt_id,
            ) from exc
        behavior = attempt_trace.behavior_stats(public_events, harness)
    else:
        behavior = attempt_trace.unknown_behavior(absence_reason or "no native artifact")
    behavior = redact.redact_value(behavior)
    public_patch = redact.redact_text(_scrub(patch_text, known_secrets))
    public_usage = redact.redact_value(_scrub(native_usage, known_secrets))

    task_tree = _task_tree(sealed.task_root(task_folder)) if task_folder is not None else None
    page = attempt_trace.render_attempt_page(
        attempt_id=attempt_id,
        harness=harness,
        transcript=public_events,
        patch=public_patch,
        verifier=verifier,
        behavior=behavior,
        task_tree=task_tree,
        absence=absence_reason,
        verdict_line="`%s`, qualified `%s`" % (
            verifier.get("functional_verdict"), verifier.get("qualified")),
    )

    _write_json(target / "envelope.json", public_envelope)
    _write_json(target / "transcript.json", public_events)
    (target / "transcript.md").write_text(page, encoding="utf-8")
    _write_json(target / "behavior.json", behavior)
    (target / "candidate.patch").write_text(public_patch, encoding="utf-8")
    _write_json(target / "verifier.json", verifier)
    _write_json(target / "usage.json", public_usage)
    private = {"envelope": _sha(receipt)}
    if native is not None:
        private["native"] = _sha(native)
    if patch_path.is_file():
        private["patch"] = _sha(patch_path)
    provenance = {"private_sha256": private}
    if absence_reason:
        provenance["native_absence"] = {"reason": absence_reason}
    _write_json(target / "provenance.json", provenance)

    row = {
        "id": attempt_id,
        "envelope": "attempts/%s/envelope.json" % attempt_id,
        "usage_extract": "attempts/%s/usage.json" % attempt_id,
        "transcript": "attempts/%s/transcript.json" % attempt_id,
        "transcript_md": "attempts/%s/transcript.md" % attempt_id,
        "behavior": "attempts/%s/behavior.json" % attempt_id,
        "patch": "attempts/%s/candidate.patch" % attempt_id,
        "verifier": "attempts/%s/verifier.json" % attempt_id,
    }
    if absence_reason:
        row["native_absence"] = "named absence: " + absence_reason
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "campaign": attempt_id,
        "attempts": [row],
        "notes": [
            "Each file is a redacted derivative of this attempt's retained evidence.",
            "Costs in the report are dated list-price equivalents, not bills.",
            "No key value is written to this folder.",
        ],
        "transcripts": {
            "real": 0 if absence_reason else 1,
            "named_absence": 1 if absence_reason else 0,
            "named_absence_attempts": [attempt_id] if absence_reason else [],
            "summary": (
                "0 real transcripts + 1 named absence (%s)" % attempt_id
                if absence_reason else "1 real transcript + 0 named absences"
            ),
        },
    }
    if task_tree:
        manifest["task_tree"] = task_tree
    _write_json(bundle / "manifest.json", manifest)

    for secret in known_secrets:
        for name, value in (
            ("envelope", public_envelope), ("transcript", public_events),
            ("behavior", behavior), ("patch", public_patch), ("verifier", verifier),
            ("usage", public_usage), ("page", page),
        ):
            if _contains(value, secret):
                _discard(evidence)
                raise LiveError(
                    "A key value survived redaction in the attempt's %s." % name,
                    "The evidence folder was removed; report the leak before sharing anything.",
                )
    leaked = redact.remaining_identifiers({
        "transcript": public_events, "patch": public_patch, "verifier": verifier,
        "usage": public_usage, "envelope": public_envelope, "page": page,
        "behavior": behavior,
    })
    if leaked:
        _discard(evidence)
        raise LiveError(
            "Redaction left %s in the attempt evidence." % ", ".join(leaked),
            "The evidence folder was removed; report the leak before sharing anything.",
        )

    try:
        report = usage_report.build_report(bundle / "manifest.json", evidence)
        report_path, markdown_path = usage_report.write_report(report, evidence)
    except usage_report.ReportRefusedError as exc:
        raise LiveError(
            "I could not build the attempt report: %s." % exc,
            "Keep the evidence folder intact and run the report cell again.",
        ) from exc
    return {
        "root": evidence,
        "bundle": bundle,
        "manifest": bundle / "manifest.json",
        "row": row,
        "report": report,
        "report_path": report_path,
        "report_markdown": markdown_path,
    }
