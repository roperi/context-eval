"""Read a retained native artifact into a redacted transcript.

The published case-study bundle and the live notebook use these readers, so the
two paths cannot drift.  The readers only read a local native file and return
plain events; redaction and output packaging happen through ``redact`` and
``attempt_trace``.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from context_eval import attempt_trace, redact

# Private, transient key: the original tool result, held only until
# ``publish_events`` redacts, caps and hashes it. It is never written.
RAW_OUTPUT = "_raw_output"


def _texts(content) -> list[str]:
    if not isinstance(content, list):
        return []
    out = []
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            out.append(item["text"])
    return out


def _opencode_result(state: dict):
    """The text of an OpenCode tool result, or None when none was recorded."""
    content = state.get("content")
    if not isinstance(content, list):
        return None
    return "\n".join(_texts(content))


def _codex_result(output) -> str:
    if isinstance(output, str):
        return output
    return "\n".join(_texts(output))


def publish_events(events: list[dict]) -> list[dict]:
    """Redact one transcript for publication and package each tool result.

    Text fields are redacted. A tool result is redacted, then re-scanned: if an
    identifier class still matches, the result is replaced by a named withheld
    marker; if it is long it is cut with its original size and hash recorded.
    """
    published = []
    for event in events:
        raw = event.get(RAW_OUTPUT)
        clean = {key: redact.redact_value(value) for key, value in event.items()
                 if key != RAW_OUTPUT}
        if raw is not None:
            redacted = redact.redact_text(raw)
            leaked = redact.remaining_identifiers(redacted)
            clean.update(attempt_trace.package_output(raw, redacted, leaked))
        published.append(clean)
    return published


def opencode_transcript(path: Path) -> list[dict]:
    db = sqlite3.connect(path)
    try:
        roots = [row[0] for row in db.execute(
            "SELECT id FROM session_v2 WHERE parent_id IS NULL")]
        if len(roots) != 1:
            raise ValueError("opencode database does not have one root session")
        root = roots[0]
        events = []
        for kind, seq, data in db.execute(
                "SELECT type,seq,data FROM session_message WHERE session_id=? ORDER BY seq",
                (root,)):
            try:
                body = json.loads(data)
            except ValueError:
                continue
            if not isinstance(body, dict):
                continue
            if kind == "user" and isinstance(body.get("text"), str):
                events.append({"ordinal": seq, "role": "user", "text": body["text"]})
            elif kind == "assistant":
                for item in body.get("content") or []:
                    if not isinstance(item, dict):
                        continue
                    if item.get("type") == "text" and isinstance(item.get("text"), str):
                        events.append({"ordinal": seq, "role": "assistant",
                                       "text": item["text"]})
                    elif item.get("type") == "tool":
                        state = item.get("state") if isinstance(item.get("state"), dict) else {}
                        tool_input = item.get("input")
                        if tool_input is None:
                            tool_input = state.get("input")
                        event = {"ordinal": seq, "role": "assistant",
                                 "tool": item.get("name"),
                                 "input": tool_input}
                        if state.get("status"):
                            event["status"] = state["status"]
                        result = _opencode_result(state)
                        if result is not None:
                            event[RAW_OUTPUT] = result
                        events.append(event)
            elif kind == "idle":
                events.append({"ordinal": seq, "role": "system",
                               "text": "turn completed: " + str(body.get("outcome"))})
        return events
    finally:
        db.close()


def _opencode_tool_inputs(native_path: Path) -> tuple[int, int]:
    """Count native tool items and how many carry a non-null input."""
    db = sqlite3.connect(native_path)
    try:
        roots = [row[0] for row in db.execute(
            "SELECT id FROM session_v2 WHERE parent_id IS NULL")]
        if len(roots) != 1:
            raise SystemExit("opencode.db does not have exactly one root session: %s"
                             % native_path)
        total = with_input = 0
        for (data,) in db.execute(
                "SELECT data FROM session_message WHERE session_id=? ORDER BY seq",
                (roots[0],)):
            try:
                body = json.loads(data)
            except ValueError:
                continue
            if not isinstance(body, dict):
                continue
            content = body.get("content")
            if not isinstance(content, list):
                continue
            for item in content:
                if isinstance(item, dict) and item.get("type") == "tool":
                    total += 1
                    state = item.get("state") if isinstance(item.get("state"), dict) else {}
                    if item.get("input") is not None or state.get("input") is not None:
                        with_input += 1
        return total, with_input
    finally:
        db.close()


def native_tool_results(native_path: Path) -> int:
    """How many tool calls the private native artifact holds a result for."""
    if native_path.name == "opencode.db":
        db = sqlite3.connect(native_path)
        try:
            roots = [row[0] for row in db.execute(
                "SELECT id FROM session_v2 WHERE parent_id IS NULL")]
            if len(roots) != 1:
                raise SystemExit("opencode.db does not have exactly one root session: %s"
                                 % native_path)
            total = 0
            for (data,) in db.execute(
                    "SELECT data FROM session_message WHERE session_id=? ORDER BY seq",
                    (roots[0],)):
                try:
                    body = json.loads(data)
                except ValueError:
                    continue
                for item in (body.get("content") if isinstance(body, dict) else None) or []:
                    if isinstance(item, dict) and item.get("type") == "tool":
                        state = item.get("state") if isinstance(item.get("state"), dict) else {}
                        if isinstance(state.get("content"), list):
                            total += 1
            return total
        finally:
            db.close()
    total = 0
    for line in native_path.read_text().splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        payload = item.get("payload") if isinstance(item, dict) and isinstance(
            item.get("payload"), dict) else {}
        if payload.get("type") == "custom_tool_call_output":
            total += 1
    return total


def check_tool_outputs(native_path: Path, published: list[dict]) -> None:
    """Refuse a transcript that lost a tool result the native artifact holds (#66)."""
    calls = [event for event in published if event.get("tool")]
    with_output = [event for event in calls if "output" in event]
    native = native_tool_results(native_path)
    if native_path.name != "opencode.db":
        call_ids, output_ids = [], []
        for line in native_path.read_text().splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            payload = item.get("payload") if isinstance(item, dict) and isinstance(
                item.get("payload"), dict) else {}
            if payload.get("type") == "custom_tool_call":
                call_ids.append(payload.get("call_id"))
            elif payload.get("type") == "custom_tool_call_output":
                output_ids.append(payload.get("call_id"))
        if (len(set(call_ids)) != len(call_ids) or len(set(output_ids)) != len(output_ids)
                or set(call_ids) != set(output_ids)):
            raise SystemExit("tool call ids and result ids do not pair one-to-one for %s"
                             % native_path.parent.parent.name)
    if len(with_output) != native:
        raise SystemExit(
            "tool outputs were dropped for %s: native %d results, public %d of %d calls"
            % (native_path.parent.parent.name, native, len(with_output), len(calls)))


def check_opencode_tool_inputs(native_path: Path, transcript: list[dict]) -> None:
    """Refuse a public OpenCode transcript that nulls a tool input the native DB has (A1)."""
    total, with_input = _opencode_tool_inputs(native_path)
    public_tools = [event for event in transcript if isinstance(event, dict)
                    and event.get("tool")]
    public_with_input = [event for event in public_tools if event.get("input") is not None]
    if len(public_tools) != total or len(public_with_input) != with_input:
        raise SystemExit(
            "OpenCode transcript tool inputs were dropped for %s: native %d/%d, public %d/%d"
            % (native_path.parent.parent.name, with_input, total,
               len(public_with_input), len(public_tools)))


def codex_transcript(path: Path) -> list[dict]:
    events = []
    results = {}
    lines = path.read_text().splitlines()
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        payload = item.get("payload") if isinstance(item, dict) and isinstance(
            item.get("payload"), dict) else {}
        if payload.get("type") == "custom_tool_call_output" and payload.get("call_id"):
            results[payload["call_id"]] = _codex_result(payload.get("output"))
    for index, line in enumerate(lines, 1):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        if item.get("type") == "response_item" and payload.get("type") == "message":
            role = payload.get("role")
            if role in ("user", "assistant"):
                text = "\n".join(_texts(payload.get("content")))
                if text:
                    events.append({"ordinal": index, "role": role, "text": text})
        elif item.get("type") == "response_item" and payload.get("type") == "custom_tool_call":
            event = {"ordinal": index, "role": "assistant",
                     "tool": payload.get("name"),
                     "input": payload.get("input")}
            names = attempt_trace.inner_tools(payload.get("input"))
            if names:
                event["inner_tools"] = names
            if payload.get("status"):
                event["status"] = payload["status"]
            if payload.get("call_id") in results:
                event[RAW_OUTPUT] = results[payload["call_id"]]
            events.append(event)
        elif item.get("type") == "event_msg" and payload.get("type") in (
                "task_started", "task_complete"):
            events.append({"ordinal": index, "role": "system",
                           "text": payload["type"].replace("_", " ")})
    return events


def workload_egress(record) -> dict:
    """The workload's observed egress control, as the envelope recorded it (V114)."""
    allocations = record.get("allocations") if isinstance(record, dict) else None
    workload = allocations.get("workload") if isinstance(allocations, dict) else None
    controls = workload.get("controls") if isinstance(workload, dict) else None
    egress = controls.get("egress") if isinstance(controls, dict) else None
    return egress if isinstance(egress, dict) else {}


def _provenance(provenance, envelope) -> dict:
    """The public provenance: the harness, plus the placed context files when there are some."""
    value = {"harness": provenance.get("harness") or envelope.get("harness")}
    placed = provenance.get("context")
    if isinstance(placed, list) and placed:
        files = []
        for item in placed:
            if not isinstance(item, dict):
                continue
            path, digest = item.get("path"), item.get("sha256")
            if isinstance(path, str) and isinstance(digest, str):
                files.append({"path": redact.redact_text(path), "sha256_prefix": digest[:16]})
        if files:
            value["context"] = files
    return value


def redacted_envelope(envelope, *, harness=None, model=None, provider=None) -> dict:
    """The small envelope a report is allowed to read, with private paths removed."""
    record = envelope.get("record") if isinstance(envelope, dict) and isinstance(
        envelope.get("record"), dict) else (envelope if isinstance(envelope, dict) else {})
    turns = []
    for turn in record.get("turns") or []:
        if isinstance(turn, dict):
            turns.append({"ordinal": turn.get("ordinal"),
                          "elapsed_seconds": turn.get("elapsed_seconds")})
    provenance = record.get("provenance") if isinstance(record.get("provenance"), dict) else {}
    return {
        "schema": "ce29-redacted-envelope/v1",
        "harness": harness or envelope.get("harness") or provenance.get("harness"),
        "model": model or envelope.get("model"),
        "provider": provider or envelope.get("provider"),
        "record": {
            "functional_verdict": record.get("functional_verdict"),
            "qualified": record.get("qualified"),
            "timing": redact.redact_value(record.get("timing") or {}),
            "turns": turns,
            "provenance": _provenance(provenance, envelope),
            "network_isolation": redact.redact_value(record.get("network_isolation") or {}),
            "egress": redact.redact_value(workload_egress(record)),
            "secondary": redact.redact_value(record.get("secondary")),
            "errors": redact.redact_value(envelope.get("errors") or record.get("errors") or []),
        },
    }
