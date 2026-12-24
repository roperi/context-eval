"""Offline usage report: one evidence manifest in, agreeing JSON and Markdown out.

The report reads contained envelopes and native artifacts by the relative paths
a manifest names. It refuses, by name, before writing anything when an input is
missing, unreadable or escapes the evidence root. It uses no network and no
credential. The Markdown is rendered only from the JSON object.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from context_eval import attempt_trace, usage

SCHEMA = "context-eval-usage-report/v1"
RATE_DIR = Path(__file__).resolve().parent / "rate_basis"
OPENCODE_BASIS = RATE_DIR / "opencode-console-2026-10-29.json"
OPENAI_BASIS = RATE_DIR / "openai-2026-10-30.json"


class ReportRefusedError(Exception):
    """An input is missing, malformed or outside the evidence root."""


def _json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ReportRefusedError("unreadable input: %s (%s)" % (path, exc)) from exc


def _inside(root: Path, relative: str, label: str) -> Path:
    if not isinstance(relative, str) or not relative:
        raise ReportRefusedError("missing %s path in the manifest" % label)
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise ReportRefusedError("%s path escapes the evidence root: %s" % (label, relative)) from exc
    if not path.is_file():
        raise ReportRefusedError("missing %s input: %s" % (label, relative))
    return path


def _record(envelope):
    if isinstance(envelope, dict) and isinstance(envelope.get("record"), dict):
        return envelope["record"]
    return envelope if isinstance(envelope, dict) else {}


def _optional_mapping(value):
    """Return a non-empty mapping unchanged, else ``None`` (A1 optional fields)."""
    return value if isinstance(value, dict) and value else None


def _correctness(record) -> dict:
    verdict = record.get("functional_verdict")
    qualified = record.get("qualified")
    if verdict == "success":
        state = "pass"
    elif verdict in ("failure", "failed"):
        state = "fail"
    else:
        state = "incomplete"
    return {"state": state, "functional_verdict": verdict, "qualified": qualified}


def _basis_for(provider, bases):
    if provider in ("opencode-go", "opencode"):
        return bases.get("opencode")
    if provider in ("openai", "openai-native"):
        return bases.get("openai")
    return None


def _profile_name(harness, model, provider):
    return " · ".join((harness or "unknown", model or "unknown", provider or "unknown"))


def _native_kind(path: Path) -> str | None:
    name = path.name
    if name in ("opencode.db",) or name.startswith("opencode.db"):
        return "opencode"
    if name == "rollout.jsonl" or name.endswith(".jsonl"):
        return "codex"
    return None


def _extract_native(kind, path):
    if kind == "opencode":
        return usage.extract_opencode(path)
    if kind == "codex":
        return usage.extract_codex(path)
    record = usage._record("unknown")
    record["gap"] = "unknown native artifact kind: " + path.name
    return record


def build_report(manifest_path, out_dir, *, rate_dir=RATE_DIR) -> dict:
    """Validate every named input, then assemble the report object."""
    manifest = _json(Path(manifest_path))
    root_value = manifest.get("root") if isinstance(manifest, dict) else None
    root = (Path(root_value) if root_value else Path(manifest_path).resolve().parent)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("attempts"), list) \
            or not manifest["attempts"]:
        raise ReportRefusedError("manifest has no attempts")
    notes = manifest.get("notes", [])
    if not isinstance(notes, list) or any(
            not isinstance(note, str) or not note.strip() for note in notes):
        raise ReportRefusedError("manifest notes must be a list of non-empty strings")
    out_dir = Path(out_dir).resolve()
    bases = {
        "opencode": usage.load_rate_basis(Path(rate_dir) / OPENCODE_BASIS.name),
        "openai": usage.load_rate_basis(Path(rate_dir) / OPENAI_BASIS.name),
    }
    attempts = []
    seen = set()
    for row in manifest["attempts"]:
        if not isinstance(row, dict):
            raise ReportRefusedError("manifest attempt is not an object")
        identity = row.get("id")
        if not isinstance(identity, str) or not identity:
            raise ReportRefusedError("manifest attempt has no id")
        if identity in seen:
            raise ReportRefusedError("duplicate attempt id: " + identity)
        seen.add(identity)
        envelope_path = _inside(root, row.get("envelope"), "envelope")
        native_ref = row.get("native")
        native_path = None if native_ref is None else _inside(root, native_ref, "native")
        extract_ref = row.get("usage_extract")
        extract_path = (None if extract_ref is None
                        else _inside(root, extract_ref, "usage extract"))
        links = {"transcript": row.get("transcript"), "patch": row.get("patch"),
                 "verifier": row.get("verifier"),
                 "transcript_md": row.get("transcript_md")}
        behavior_ref = row.get("behavior")
        behavior = None
        if behavior_ref is not None:
            behavior = _json(_inside(root, behavior_ref, "behavior"))
            if not isinstance(behavior, dict) or behavior.get("status") not in (
                    "known", "unknown"):
                raise ReportRefusedError("malformed behavior record for %s" % identity)
        resolved = {}
        for key, value in links.items():
            if key == "transcript_md" and value is None:
                continue
            if value is None:
                resolved[key] = None
                continue
            resolved[key] = _inside(root, value, key)
        envelope = _json(envelope_path)
        if not isinstance(envelope, dict):
            raise ReportRefusedError(
                "malformed envelope for %s: expected an object" % identity)
        record = _record(envelope)
        kind = row.get("kind")
        if kind not in (None, "opencode", "codex"):
            detected = _native_kind(native_path) if native_path else None
            if detected is None:
                raise ReportRefusedError(
                    "unknown native artifact kind for %s: %r" % (identity, kind))
            kind = detected
        if kind is None and native_path is not None:
            kind = _native_kind(native_path)
        if native_path is not None and kind is None:
            raise ReportRefusedError(
                "unknown native artifact kind for %s: %s" % (identity, native_path.name))
        if native_path is None and extract_path is None:
            native_usage = usage._record("not supplied")
            native_usage["gap"] = "native artifact not supplied"
        elif extract_path is not None:
            # The public replay path reads a redacted extract in the trusted
            # usage-record shape. It never needs the private native artifact.
            native_usage = _json(extract_path)
            if not isinstance(native_usage, dict):
                raise ReportRefusedError(
                    "malformed usage extract for %s: expected an object" % identity)
        else:
            native_usage = _extract_native(kind, native_path)
        harness = (record.get("provenance") or {}).get("harness") if isinstance(
            record.get("provenance"), dict) else None
        harness = harness or envelope.get("harness")
        model = native_usage.get("model") or envelope.get("model")
        provider = native_usage.get("provider") or envelope.get("provider")
        usage_record = native_usage
        if usage_record.get("coverage") == usage.UNAVAILABLE and isinstance(
                envelope.get("usage"), dict):
            usage_record = envelope["usage"]
        timing = usage.timing_from_envelope(record if record else envelope)
        basis = _basis_for(provider, bases)
        cost = usage.cost_for_usage(usage_record, basis)
        attempt = {
            "id": identity,
            "profile": _profile_name(harness, model, provider),
            "harness": harness,
            "model": model,
            "provider": provider,
            "correctness": _correctness(record if record else envelope),
            "qualified": (record if record else envelope).get("qualified"),
            "errors": ((record if record else envelope).get("errors")
                       or envelope.get("errors") or []),
            "agent_seconds": timing["agent_seconds"],
            "verification_seconds": timing["verification_seconds"],
            "verification_gap": timing["verification_gap"],
            "wall_seconds": timing["wall_seconds"],
            "usage": usage_record,
            "cost": cost,
            "links": {},
        }
        for key, path in resolved.items():
            attempt["links"][key] = (
                None if path is None
                else os.path.relpath(path, out_dir).replace(os.sep, "/")
            )
        # A1 extras appear only where the envelope recorded them, so a historical
        # report without them keeps its exact shape.
        secondary = _optional_mapping(
            (record if record else envelope).get("secondary"))
        if secondary is not None:
            attempt["secondary"] = secondary
        if behavior is not None:
            attempt["behavior"] = behavior
        egress = _optional_mapping((record if record else envelope).get("egress"))
        if egress is not None:
            attempt["egress"] = egress
        absence = row.get("native_absence")
        if isinstance(absence, str) and absence:
            attempt["native_absence"] = absence
        attempts.append(attempt)
    report = {
        "schema": SCHEMA,
        "notes": notes,
        "basis": {
            name: (None if basis is None else {
                "file": basis.get("file"), "version": basis.get("version"),
                "captured_at": basis.get("captured_at"), "kind": basis.get("kind"),
                "meaning": basis.get("meaning"), "source_url": basis.get("source_url"),
            })
            for name, basis in bases.items()
        },
        "attempts": attempts,
        "profiles": usage.rollup_profiles(attempts),
    }
    # Behavior rollups appear only when the manifest carried behavior records, so
    # a report without them keeps its exact historical shape.
    if any("behavior" in attempt for attempt in attempts):
        for profile in report["profiles"]:
            members = [a for a in attempts if a.get("profile") == profile["profile"]]
            profile["behavior"] = attempt_trace.rollup_behavior(members)
    if isinstance(manifest.get("task_tree"), dict):
        tree = manifest["task_tree"]
        report["task_tree"] = {
            key: tree[key] for key in (
                "variant", "files", "tree_sha256", "task_manifest_sha256",
                "base_revision", "contains", "evidence", "not_used")
            if isinstance(tree.get(key), (str, int, dict)) and tree.get(key) is not True}
    # A2 keeps the transcript summary explicit: 9 real transcripts + 1 named
    # absence. It never claims that every transcript is real.
    transcripts = manifest.get("transcripts")
    if isinstance(transcripts, dict) and transcripts:
        report["transcripts"] = transcripts
    # A1 keeps the excluded and run-in-error attempts beside the counted rows so
    # the page can list every attempt without treating it as counted.
    for key in ("excluded", "run_in_error"):
        value = manifest.get(key)
        if isinstance(value, list) and value:
            report[key] = value
    return report


def _int(value):
    return "—" if value is None else f"{value:,}"


def _sec(value):
    return "—" if value is None else f"{value:.3f}"


def _cost(cost):
    if not isinstance(cost, dict) or cost.get("state") != "known":
        return "gap: " + (cost or {}).get("reason", "unavailable")
    return f"${cost['cost']:.6f}"


def _cell(value):
    if value is None:
        return "—"
    return str(value).replace("|", "\\|")


def _link(attempt, key, label):
    target = (attempt.get("links") or {}).get(key)
    return "—" if not target else f"[{label}]({target})"


def render_markdown(report) -> str:
    """Render the GitHub-readable report from the JSON object alone."""
    lines = ["# Truthful usage report", ""]
    lines.append(
        "Every value below comes from the report JSON and the native evidence it names. "
        "A missing value is shown as a gap, never as zero. Cost is a list-price equivalent "
        "from a dated price table, not a bill and not a quota debit."
    )
    lines.append("")
    lines.append("## Profiles")
    lines.append("")
    lines.append("| Profile | Attempts | Pass | Fail | Incomplete | Agent s | Verification s | "
                 "Input incl. | Cache read | Cache write | Output incl. | Reasoning | Cost | "
                 "Missing | Partial |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | "
                 "---: | ---: | ---: | --- | --- |")
    for profile in report["profiles"]:
        missing = profile.get("missing") or {}
        missing_text = ", ".join(f"{key}={value}" for key, value in missing.items() if value) or "none"
        lines.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |"
            % (
                _cell(profile["profile"]), profile["attempts"], profile["pass"],
                profile["fail"], profile["incomplete"], _sec(profile["agent_seconds"]),
                _sec(profile["verification_seconds"]),
                _int(profile["usage"]["input_total"]), _int(profile["usage"]["cache_read"]),
                _int(profile["usage"]["cache_write"]), _int(profile["usage"]["output_total"]),
                _int(profile["usage"]["reasoning"]), _cost(profile["cost"]),
                _cell(missing_text), "yes" if profile["partial"] else "no",
            )
        )
    lines.append("")
    lines.append("## Attempts")
    lines.append("")
    lines.append("| Attempt | Profile | Verified | Cause | Agent s | Verification s | Input incl. | "
                 "Cache read | Cache write | Output incl. | Reasoning | Coverage | Cost | Evidence |")
    lines.append("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |")
    for attempt in report["attempts"]:
        record = attempt["usage"]
        lines.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s / %s / %s / %s |"
            % (
                _cell(attempt["id"]), _cell(attempt["profile"]),
                attempt["correctness"]["state"],
                _cell(", ".join(str(e.get("code")) for e in attempt.get("errors") or []
                                if isinstance(e, dict)) or "—"),
                _sec(attempt["agent_seconds"]),
                _sec(attempt["verification_seconds"]), _int(record.get("input_total")),
                _int(record.get("cache_read")), _int(record.get("cache_write")),
                _int(record.get("output_total")), _int(record.get("reasoning")),
                record.get("coverage"), _cost(attempt["cost"]),
                _link(attempt, "transcript", "transcript"), _link(attempt, "patch", "patch"),
                _link(attempt, "verifier", "verifier"),
                _link(attempt, "transcript_md", "readable"),
            )
        )
    lines.append("")
    behavior_rows = [p for p in report["profiles"] if p.get("behavior")]
    if behavior_rows:
        lines.append("## Behavior")
        lines.append("")
        lines.append("Counts use each harness's own tool names and are not comparable across "
                     "harnesses. An attempt with no retained native log is unknown, never zero.")
        lines.append("")
        lines.append("| Profile | Attempts with stats | Unknown | Turns | Tool calls | Calls by tool |")
        lines.append("| --- | ---: | --- | ---: | ---: | --- |")
        for profile in behavior_rows:
            roll = profile["behavior"]
            tools = ", ".join("%s %d" % (k, v) for k, v in roll["calls_by_tool"].items())
            inner = roll.get("calls_by_inner_tool")
            if inner:
                tools += " (inside exec: " + ", ".join(
                    "%s %d" % (k, v) for k, v in inner.items()) + ")"
            known = roll["attempts_with_stats"] > 0
            lines.append("| %s | %d | %s | %s | %s | %s |" % (
                _cell(profile["profile"]), roll["attempts_with_stats"],
                ", ".join(roll["attempts_unknown"]) or "none",
                roll["turns"] if known else "—", roll["tool_calls"] if known else "—",
                _cell(tools or "—")))
        lines.append("")
    lines.append("## Runs and routes")
    lines.append("")
    profiles = sorted({attempt["profile"] for attempt in report["attempts"]})
    for profile in profiles:
        lines.append(
            "- `%s` — %d attempt(s). The harness, model and provider are those recorded in the "
            "evidence; retained runs keep their recorded settings and are not relabelled."
            % (profile, sum(1 for attempt in report["attempts"]
                            if attempt["profile"] == profile))
        )
    lines.append("")
    notes = report.get("notes") or []
    if notes:
        lines.append("## Notes")
        lines.append("")
        for note in notes:
            lines.append("- " + note)
        lines.append("")
    lines.append("## Basis and gaps")
    lines.append("")
    for name in ("opencode", "openai"):
        basis = (report.get("basis") or {}).get(name)
        if basis:
            lines.append(
                "- %s basis: `%s`, captured %s, kind `%s`, version `%s`. %s"
                % (name, basis.get("file"), basis.get("captured_at"), basis.get("kind"),
                   basis.get("version"), basis.get("meaning") or "")
            )
    gaps = []
    for attempt in report["attempts"]:
        if (attempt.get("verification_gap") or None) and attempt.get("verification_seconds") is None:
            gaps.append(f"{attempt['id']}: verification time — {attempt['verification_gap']}")
        if attempt["cost"].get("state") != "known":
            gaps.append(f"{attempt['id']}: cost — {attempt['cost'].get('reason')}")
        if attempt["usage"].get("coverage") != usage.COMPLETE:
            gaps.append(f"{attempt['id']}: usage — {attempt['usage'].get('coverage')}"
                        + (f" ({attempt['usage'].get('gap')})" if attempt["usage"].get("gap") else ""))
    if gaps:
        for gap in gaps:
            lines.append("- Gap: " + gap)
    else:
        lines.append("- No declared gaps.")
    lines.append("")
    lines.append(
        "Input totals include cache read and cache write; output totals include reasoning. "
        "Cache and reasoning rows are partitions already included in those totals, not extra "
        "tokens. A cost with a gap cannot rank or break a tie."
    )
    lines.append("")
    return "\n".join(lines)


def write_report(report, out_dir) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    markdown_path = out_dir / "report.md"
    tmp_json = out_dir / ".report.json.tmp"
    tmp_markdown = out_dir / ".report.md.tmp"
    tmp_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    tmp_markdown.write_text(render_markdown(report))
    os.replace(tmp_json, json_path)
    os.replace(tmp_markdown, markdown_path)
    return json_path, markdown_path


def discover_retained(roots) -> list[dict]:
    """Describe contained attempts found under retained native roots."""
    rows = []
    used = {}
    for root in roots:
        root = Path(root)
        for receipt in sorted(root.glob("*/controller/receipt.json")):
            attempt = receipt.parent.parent.name
            used[attempt] = used.get(attempt, 0) + 1
            identity = attempt
            if used[attempt] > 1:
                identity = "%s/%s#%d" % (root.parent.name, attempt, used[attempt])
            retained = receipt.parent / "retained" / attempt
            native = None
            for candidate in (retained / "evidence" / "opencode.db",
                              retained / "evidence" / "rollout.jsonl"):
                if candidate.is_file():
                    native = candidate
                    break
            patch = retained / "candidate" / "candidate.patch"
            row = {
                "id": identity,
                "envelope": str(receipt),
                "native": str(native) if native else None,
                "transcript": str(receipt),
                "verifier": str(receipt),
                "patch": str(patch) if patch.is_file() else None,
            }
            rows.append(row)
    return rows


def _relative_manifest(rows, base: Path) -> dict:
    base = Path(base).resolve()
    attempts = []
    for row in rows:
        item = {"id": row["id"]}
        for key in ("envelope", "native", "transcript", "patch", "verifier"):
            value = row.get(key)
            if value is None:
                item[key] = None
            else:
                item[key] = os.path.relpath(Path(value).resolve(), base).replace(os.sep, "/")
        attempts.append(item)
    return {"schema": SCHEMA, "attempts": attempts}


def discover_retained_manifest(roots, *, out_dir=None) -> dict:
    """A manifest object plus the path of a temporary manifest file."""
    import tempfile

    if not roots:
        raise ReportRefusedError("no retained roots supplied")
    rows = discover_retained(roots)
    try:
        base = Path(os.path.commonpath([str(Path(root).resolve()) for root in roots]))
    except ValueError as exc:
        raise ReportRefusedError("retained roots share no common path") from exc
    manifest = _relative_manifest(rows, base)
    manifest["root"] = str(base)
    holder = Path(tempfile.mkdtemp(prefix="context-eval-usage-manifest-"))
    path = holder / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    manifest["path"] = str(path)
    return manifest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="context-eval-usage-report",
        description="Write report.json and report.md from retained usage evidence.",
    )
    parser.add_argument("--manifest", required=True,
                        help="manifest naming each attempt's envelope and native artifact")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--rate-dir", default=None, help="directory holding the dated rate files")
    args = parser.parse_args(argv)
    try:
        kwargs = {} if args.rate_dir is None else {"rate_dir": Path(args.rate_dir)}
        report = build_report(args.manifest, args.out, **kwargs)
    except ReportRefusedError as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2
    write_report(report, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
