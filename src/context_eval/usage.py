"""Truthful usage, coverage, timing and cost for contained runs (#49).

One extractor serves the offline report and the in-sandbox native inspectors.
It reads only what the harness already saved and never infers a missing count:
an absent count is ``None``, and an incomplete or absent artifact keeps its
coverage label and reason. Cost is computed only from a dated rate-basis file.
"""

from __future__ import annotations

import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

OPENCODE_CONVENTION = "opencode-step-exclusive"
CODEX_CONVENTION = "codex-token-count-inclusive"

COMPLETE = "complete-session"
RESPONSE_ONLY = "response-only"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
COVERAGE_VALUES = (COMPLETE, RESPONSE_ONLY, INCOMPLETE, UNAVAILABLE)

_COUNT_KEYS = ("native_input", "native_output", "cache_read", "cache_write", "reasoning")


def _record(source, *, convention=None, model=None, provider=None) -> dict:
    return {
        "status": "unavailable",
        "coverage": UNAVAILABLE,
        "convention": convention,
        "source": source,
        "model": model,
        "provider": provider,
        "native_input": None,
        "native_output": None,
        "cache_read": None,
        "cache_write": None,
        "reasoning": None,
        "input_total": None,
        "output_total": None,
        "native_cost_claim": None,
        "turns": [],
        "gap": None,
    }


def _count(value):
    """A non-negative integer count, or ``None`` when the value is not one."""
    if type(value) is int and value >= 0:
        return value
    return None


def _all_counts(value):
    return all(_count(value.get(key)) is not None for key in _COUNT_KEYS)


def _step_error(tokens):
    """The first reason a step's usage cannot be used, or ``None``."""
    if not isinstance(tokens, dict):
        return "step-usage-missing"
    cache = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
    raw = {
        "input": tokens.get("input"),
        "output": tokens.get("output"),
        "reasoning": tokens.get("reasoning") or 0,
        "cache_read": cache.get("read") or 0,
        "cache_write": cache.get("write") or 0,
    }
    for value in raw.values():
        if value is not None and _count(value) is None:
            return "usage-count-invalid"
    if raw["input"] is None or raw["output"] is None:
        return "step-usage-missing"
    return None


def _tokens_from_step(tokens):
    if _step_error(tokens) is not None:
        return None
    cache = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
    values = {
        "native_input": tokens.get("input"),
        "native_output": tokens.get("output"),
        "reasoning": tokens.get("reasoning") or 0,
        "cache_read": cache.get("read") or 0,
        "cache_write": cache.get("write") or 0,
    }
    values["input_total"] = values["native_input"] + values["cache_read"] + values["cache_write"]
    values["output_total"] = values["native_output"] + values["reasoning"]
    return values


def _sum_steps(steps):
    if not steps or any(step is None for step in steps):
        return None
    total = {key: 0 for key in ("native_input", "native_output", "cache_read",
                                "cache_write", "reasoning")}
    for step in steps:
        for key in total:
            total[key] += step[key]
    total["input_total"] = total["native_input"] + total["cache_read"] + total["cache_write"]
    total["output_total"] = total["native_output"] + total["reasoning"]
    return total


def _turn(ordinal, steps, source):
    total = _sum_steps(steps)
    if total is None:
        return {
            "ordinal": ordinal, "coverage": INCOMPLETE, "source": source,
            **{key: None for key in _COUNT_KEYS},
            "input_total": None, "output_total": None,
        }
    return {"ordinal": ordinal, "coverage": COMPLETE, "source": source, **total}


def _open_ro(path: Path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0)


def _tables(db) -> set[str]:
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _opencode_model(rows):
    for row in rows:
        raw = row["model"] if isinstance(row, dict) else row[3]
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                return parsed.get("id"), parsed.get("providerID")
    return None, None


def _extract_opencode_v2(db, path: Path) -> dict:
    sessions = [
        {"id": row[0], "parent_id": row[1], "cost": row[2], "model": row[3]}
        for row in db.execute("SELECT id,parent_id,cost,model FROM session_v2")
    ]
    if not sessions:
        return _record("opencode.db:session_v2", convention=OPENCODE_CONVENTION)
    roots = [row for row in sessions if row["parent_id"] is None]
    identity = sessions[0]["id"] if len(roots) != 1 else roots[0]["id"]
    record = _record("opencode.db:session_message", convention=OPENCODE_CONVENTION,
                     model=_opencode_model(roots or sessions)[0],
                     provider=_opencode_model(roots or sessions)[1])
    if len(roots) != 1:
        record.update(status="available", coverage=INCOMPLETE, gap="root-session-ambiguous")
        return record
    by_id = {row["id"]: row for row in sessions}
    graph, stack = set(), [identity]
    while stack:
        current = stack.pop()
        if current in graph:
            continue
        graph.add(current)
        stack.extend(row["id"] for row in sessions if row["parent_id"] == current)
    cost = by_id[identity]["cost"]
    if type(cost) in (int, float) and math.isfinite(cost):
        record["native_cost_claim"] = cost

    rows = list(db.execute(
        "SELECT id,session_id,type,seq,data FROM session_message ORDER BY session_id,seq"))
    root_steps, root_turns = [], []
    child_steps = []
    current = None
    issue = None
    for identity_row, session, kind, _seq, data in rows:
        if session not in graph:
            continue
        try:
            body = json.loads(data)
        except (TypeError, ValueError):
            issue = issue or "message-data-invalid"
            continue
        if not isinstance(body, dict):
            issue = issue or "message-data-invalid"
            continue
        if kind == "assistant":
            step = _tokens_from_step(body.get("tokens"))
            if step is None:
                issue = issue or _step_error(body.get("tokens")) or "step-usage-missing"
            if session != identity:
                child_steps.append(step)
                continue
            root_steps.append(step)
            if current is not None:
                current.append(step)
        elif session == identity and kind == "user":
            current = []
            root_turns.append(current)
        elif session == identity and kind == "idle":
            if current is None or not current:
                issue = issue or "turn-usage-missing"
            current = None
    if current is not None:
        issue = issue or "turn-not-closed"
    if not root_steps and not child_steps:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "no-step-records")
        return record
    if root_steps and not root_turns:
        issue = issue or "turn-usage-missing"
    for row in root_turns:
        if not row:
            issue = issue or "turn-usage-missing"

    turns = []
    for index, steps in enumerate(root_turns, 1):
        turns.append(_turn(index, steps, "opencode.db:session_message"))
    record["turns"] = turns
    if issue is None and child_steps:
        issue = "child-session-steps-not-attributed"
    total = _sum_steps([step for step in root_steps if step is not None])
    if total is not None and child_steps and all(step is not None for step in child_steps):
        for step in child_steps:
            for key in ("native_input", "native_output", "cache_read", "cache_write",
                        "reasoning", "input_total", "output_total"):
                total[key] += step[key]
    if issue is not None or total is None:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "step-usage-missing")
        return record
    record.update(coverage=COMPLETE, status="available", **total)
    return record


def _extract_opencode_v1(db, path: Path) -> dict:
    sessions = [
        {"id": row[0], "parent_id": row[1], "cost": row[2], "model": row[3]}
        for row in db.execute("SELECT id,parent_id,cost,model FROM session")
    ]
    if not sessions:
        return _record("opencode.db:session", convention=OPENCODE_CONVENTION)
    roots = [row for row in sessions if row["parent_id"] is None]
    identity = sessions[0]["id"] if len(roots) != 1 else roots[0]["id"]
    record = _record("opencode.db:message", convention=OPENCODE_CONVENTION,
                     model=_opencode_model(roots or sessions)[0],
                     provider=_opencode_model(roots or sessions)[1])
    if len(roots) != 1:
        record.update(status="available", coverage=INCOMPLETE, gap="root-session-ambiguous")
        return record
    cost = next(row["cost"] for row in sessions if row["id"] == identity)
    if type(cost) in (int, float) and math.isfinite(cost):
        record["native_cost_claim"] = cost

    rows = list(db.execute("SELECT id,session_id,data FROM message ORDER BY time_created,id"))
    issue, root_steps, root_turns, current = None, [], [], None
    for _identity, session, data in rows:
        if session != identity:
            continue
        try:
            body = json.loads(data)
        except (TypeError, ValueError):
            issue = issue or "message-data-invalid"
            continue
        if not isinstance(body, dict):
            issue = issue or "message-data-invalid"
            continue
        if body.get("role") == "assistant":
            step = _tokens_from_step(body.get("tokens"))
            if step is None:
                issue = issue or _step_error(body.get("tokens")) or "step-usage-missing"
            root_steps.append(step)
            if current is None:
                issue = issue or "turn-usage-missing"
            else:
                current.append(step)
        elif body.get("role") == "user":
            if current is not None and not current:
                issue = issue or "turn-usage-missing"
            current = []
            root_turns.append(current)
    if current is not None and not current:
        issue = issue or "turn-usage-missing"
    if not root_steps:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "no-step-records")
        return record
    for row in root_turns:
        if not row:
            issue = issue or "turn-usage-missing"
    record["turns"] = [_turn(index, steps, "opencode.db:message")
                       for index, steps in enumerate(root_turns, 1)]
    total = _sum_steps([step for step in root_steps if step is not None])
    if issue is not None or total is None:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "step-usage-missing")
        return record
    record.update(coverage=COMPLETE, status="available", **total)
    return record


def extract_opencode(path) -> dict:
    """Read an OpenCode database (2.0.26 or the older session/message shape)."""
    path = Path(path)
    if not path.is_file():
        record = _record("opencode.db", convention=OPENCODE_CONVENTION)
        record["gap"] = "native artifact absent: " + str(path)
        return record
    try:
        # A Connection context manager commits but never closes; the extractor
        # runs over many retained attempts, so close the read-only handle.
        with closing(_open_ro(path)) as db:
            tables = _tables(db)
            if "session_v2" in tables and "session_message" in tables:
                return _extract_opencode_v2(db, path)
            if "session" in tables and "message" in tables:
                return _extract_opencode_v1(db, path)
    except sqlite3.Error as exc:
        record = _record("opencode.db", convention=OPENCODE_CONVENTION)
        record["gap"] = "native database unreadable: " + str(exc)
        return record
    record = _record("opencode.db", convention=OPENCODE_CONVENTION)
    record["gap"] = "native database schema unsupported"
    return record


def _codex_event(line):
    if not isinstance(line, dict) or not isinstance(line.get("type"), str):
        return None
    payload = line.get("payload") if isinstance(line.get("payload"), dict) else {}
    if line["type"] == "event_msg":
        return payload.get("type")
    if line["type"] == "turn_context":
        return "turn_context"
    if line["type"] == "response_item":
        return "response_item"
    return None


def _codex_total(info, key):
    value = info.get(key)
    if not isinstance(value, dict):
        return None
    return {name: value.get(name) for name in (
        "input_tokens", "cached_input_tokens", "cache_write_input_tokens",
        "output_tokens", "reasoning_output_tokens")}


def _codex_valid(total):
    if total is None or not _all_counts({
            "native_input": total["input_tokens"],
            "native_output": total["output_tokens"],
            "cache_read": total["cached_input_tokens"],
            "cache_write": total["cache_write_input_tokens"],
            "reasoning": total["reasoning_output_tokens"]}):
        return "usage-count-invalid"
    if total["cached_input_tokens"] + total["cache_write_input_tokens"] > total["input_tokens"]:
        return "partition-contradictory"
    if total["reasoning_output_tokens"] > total["output_tokens"]:
        return "partition-contradictory"
    return None


def _codex_sums(totals):
    out = {key: 0 for key in ("input_tokens", "cached_input_tokens",
                              "cache_write_input_tokens", "output_tokens",
                              "reasoning_output_tokens")}
    for total in totals:
        for key in out:
            out[key] += total[key]
    return out


def extract_codex(path) -> dict:
    """Read the root thread's rollout ``token_count`` events."""
    path = Path(path)
    record = _record("rollout.jsonl:event_msg/token_count", convention=CODEX_CONVENTION)
    if not path.is_file():
        record["gap"] = "native artifact absent: " + str(path)
        return record
    try:
        lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    except (OSError, ValueError) as exc:
        record["gap"] = "native rollout unreadable: " + str(exc)
        return record
    if not lines or not isinstance(lines[0], dict) or lines[0].get("type") != "session_meta":
        record["gap"] = "native rollout has no root thread"
        return record
    meta = lines[0].get("payload") if isinstance(lines[0].get("payload"), dict) else {}
    provider = meta.get("model_provider")
    model = None
    windows, current = [], None
    final_total = None
    issue = None
    for line in lines[1:]:
        kind = _codex_event(line)
        payload = line.get("payload") if isinstance(line.get("payload"), dict) else {}
        if kind == "task_started":
            if current is not None:
                issue = issue or "turn-not-closed"
            current = {"last": [], "closed": False}
            continue
        if kind == "turn_context" and current is not None:
            model = payload.get("model") or model
            continue
        if kind == "token_count":
            info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
            total = _codex_total(info, "total_token_usage")
            last = _codex_total(info, "last_token_usage")
            if total is not None:
                final_total = total
            if current is None:
                issue = issue or "usage-outside-turn"
            else:
                current["last"].append(last)
            continue
        if kind == "task_complete":
            if current is None:
                issue = issue or "turn-not-closed"
            else:
                current["closed"] = True
                windows.append(current)
                current = None
    if current is not None:
        issue = issue or "turn-not-closed"
    if not windows and final_total is None:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "turn-usage-missing", model=model, provider=provider)
        return record
    record["model"], record["provider"] = model, provider
    turns = []
    for index, window in enumerate(windows, 1):
        if not window["last"] or any(last is None for last in window["last"]):
            issue = issue or "turn-usage-missing"
            turns.append({"ordinal": index, "coverage": INCOMPLETE,
                          "source": "rollout.jsonl:event_msg/token_count",
                          **{key: None for key in _COUNT_KEYS},
                          "input_total": None, "output_total": None})
            continue
        window_issue = None
        for last in window["last"]:
            window_issue = window_issue or _codex_valid(last)
        issue = issue or window_issue
        if window_issue is not None:
            turns.append({"ordinal": index, "coverage": INCOMPLETE,
                          "source": "rollout.jsonl:event_msg/token_count",
                          **{key: None for key in _COUNT_KEYS},
                          "input_total": None, "output_total": None})
            continue
        summed = _codex_sums(window["last"])
        turns.append({
            "ordinal": index, "coverage": COMPLETE,
            "source": "rollout.jsonl:event_msg/token_count",
            "native_input": summed["input_tokens"],
            "native_output": summed["output_tokens"],
            "cache_read": summed["cached_input_tokens"],
            "cache_write": summed["cache_write_input_tokens"],
            "reasoning": summed["reasoning_output_tokens"],
            "input_total": summed["input_tokens"],
            "output_total": summed["output_tokens"],
        })
    record["turns"] = turns
    issue = issue or (None if final_total is not None else "turn-total-missing")
    issue = issue or _codex_valid(final_total)
    if issue is None:
        summed = _codex_sums([last for window in windows for last in window["last"]])
        if summed != {key: final_total[key] for key in summed}:
            issue = "turn-total-mismatch"
    if issue is not None or final_total is None:
        record.update(status="available", coverage=INCOMPLETE, gap=issue or "turn-total-missing")
        return record
    record.update(
        coverage=COMPLETE, status="available",
        native_input=final_total["input_tokens"],
        native_output=final_total["output_tokens"],
        cache_read=final_total["cached_input_tokens"],
        cache_write=final_total["cache_write_input_tokens"],
        reasoning=final_total["reasoning_output_tokens"],
        input_total=final_total["input_tokens"],
        output_total=final_total["output_tokens"],
    )
    return record


def timing_from_envelope(envelope) -> dict:
    """Agent and verification durations, kept separate and never derived."""
    timing = envelope.get("timing") if isinstance(envelope.get("timing"), dict) else {}
    turns = envelope.get("turns") if isinstance(envelope.get("turns"), list) else []
    values = []
    for turn in turns:
        value = turn.get("elapsed_seconds") if isinstance(turn, dict) else None
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            values = None
            break
        values.append(float(value))
    agent = None if not turns else (round(sum(values), 3) if values else None)
    verification = timing.get("verification_seconds")
    if type(verification) not in (int, float) or not math.isfinite(verification):
        verification = None
        gap = "not recorded in the envelope"
    else:
        verification = round(float(verification), 3)
        gap = None
    wall = timing.get("lifetime_seconds")
    if type(wall) not in (int, float) or not math.isfinite(wall):
        wall = None
    return {"agent_seconds": agent, "verification_seconds": verification,
            "verification_gap": gap, "wall_seconds": wall}


def load_rate_basis(path) -> dict | None:
    """Load a dated rate-basis file; an absent or invalid file is a gap."""
    if path is None:
        return None
    path = Path(path)
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if (not isinstance(value, dict) or not isinstance(value.get("models"), dict)
            or not value.get("kind") or not value.get("captured_at")
            or not value.get("version")):
        return None
    value["file"] = path.name
    return value


def _price_for(basis, model):
    if basis is None or not model:
        return None
    return basis.get("models", {}).get(model)


def cost_for_usage(usage, basis) -> dict:
    """A known list-price equivalent or a declared gap; never an invented bill."""
    if not isinstance(usage, dict) or usage.get("status") != "available":
        return {"state": "gap", "cost": None, "reason": "no observed usage"}
    if usage.get("coverage") != COMPLETE:
        return {"state": "gap", "cost": None,
                "reason": "usage coverage is %s, not complete-session"
                          % usage.get("coverage")}
    if basis is None:
        return {"state": "gap", "cost": None,
                "reason": "no dated rate basis applies to this route"}
    model = usage.get("model")
    prices = _price_for(basis, model)
    if prices is None:
        return {"state": "gap", "cost": None,
                "reason": "no price for model %r in %s" % (model, basis.get("file"))}
    convention = usage.get("convention")
    if convention == CODEX_CONVENTION:
        if usage.get("input_total") is None or usage.get("cache_read") is None \
                or usage.get("cache_write") is None:
            return {"state": "gap", "cost": None, "reason": "input counts are unknown"}
        noncached = usage["input_total"] - usage["cache_read"] - usage["cache_write"]
        output = usage.get("output_total")
    elif convention == OPENCODE_CONVENTION:
        noncached = usage.get("native_input")
        output = usage.get("output_total")
    else:
        return {"state": "gap", "cost": None,
                "reason": "unknown native counting convention"}
    components = {
        "input": noncached,
        "cache_read": usage.get("cache_read"),
        "cache_write": usage.get("cache_write"),
        "output": output,
    }
    if any(value is None for value in components.values()):
        return {"state": "gap", "cost": None, "reason": "a billed count is unknown"}
    if noncached < 0:
        return {"state": "gap", "cost": None,
                "reason": "input total is smaller than its cache partition"}
    for name, count in components.items():
        if count > 0 and prices.get(name) is None:
            return {"state": "gap", "cost": None,
                    "reason": "no %s price for %r in %s" % (name, model, basis.get("file"))}
    cost = sum(count * (prices.get(name) or 0.0) for name, count in components.items())
    return {
        "state": "known",
        "cost": round(cost / 1_000_000, 12),
        "components": components,
        "basis": {
            "file": basis.get("file"),
            "version": basis.get("version"),
            "captured_at": basis.get("captured_at"),
            "kind": basis.get("kind"),
            "meaning": basis.get("meaning"),
            "source": basis.get("source"),
            "source_url": basis.get("source_url"),
        },
    }


_USAGE_SUM_KEYS = ("input_total", "output_total", "cache_read", "cache_write", "reasoning")


def rollup_profiles(attempts) -> list[dict]:
    """Roll every supplied attempt up per profile; missing values stay visible.

    A sum is ``None`` when no attempt has a known value for it; a partial sum
    keeps its known total and its missing count. Missing values are never zero.
    """
    order, groups = [], {}
    fields = (*_USAGE_SUM_KEYS, "agent_seconds", "verification_seconds", "cost")
    for attempt in attempts:
        profile = attempt.get("profile") or "unknown"
        if profile not in groups:
            groups[profile] = {
                "profile": profile, "attempts": 0, "pass": 0, "fail": 0,
                "incomplete": 0, "usage": {key: 0 for key in _USAGE_SUM_KEYS},
                "known": {key: 0 for key in fields},
                "missing": {key: 0 for key in (*fields, "usage")},
                "agent_seconds": 0.0, "verification_seconds": 0.0,
                "cost": {"state": "known", "cost": 0.0},
            }
            order.append(profile)
        group = groups[profile]
        group["attempts"] += 1
        correctness = (attempt.get("correctness") or {}).get("state")
        if correctness == "pass":
            group["pass"] += 1
        elif correctness == "fail":
            group["fail"] += 1
        else:
            group["incomplete"] += 1

        usage = attempt.get("usage") or {}
        if usage.get("status") == "available" and usage.get("coverage") == COMPLETE:
            for key in _USAGE_SUM_KEYS:
                value = usage.get(key)
                if type(value) in (int, float) and math.isfinite(value):
                    group["usage"][key] += value
                    group["known"][key] += 1
                else:
                    group["missing"][key] += 1
        else:
            group["missing"]["usage"] += 1
            for key in _USAGE_SUM_KEYS:
                group["missing"][key] += 1

        for key in ("agent_seconds", "verification_seconds"):
            value = attempt.get(key)
            if type(value) in (int, float) and math.isfinite(value):
                group[key] += value
                group["known"][key] += 1
            else:
                group["missing"][key] += 1

        cost = attempt.get("cost") or {"state": "gap"}
        if cost.get("state") == "known" and type(cost.get("cost")) in (int, float):
            # A later gap must not turn the accumulator into None and then
            # receive another known cost; the profile total is a gap anyway.
            if group["cost"].get("state") == "known":
                group["cost"]["cost"] += cost["cost"]
            group["known"]["cost"] += 1
        else:
            group["missing"]["cost"] += 1
            group["cost"] = {"state": "gap", "cost": None,
                             "reason": "at least one attempt has no known cost"}
    profiles = [groups[profile] for profile in order]
    for group in profiles:
        for key in _USAGE_SUM_KEYS:
            if group["known"][key] == 0:
                group["usage"][key] = None
        group["agent_seconds"] = (None if group["known"]["agent_seconds"] == 0
                                  else round(group["agent_seconds"], 3))
        group["verification_seconds"] = (None if group["known"]["verification_seconds"] == 0
                                        else round(group["verification_seconds"], 3))
        if group["cost"]["state"] == "known":
            if group["known"]["cost"] == 0:
                group["cost"] = {"state": "gap", "cost": None,
                                 "reason": "no attempt has a known cost"}
            else:
                group["cost"]["cost"] = round(group["cost"]["cost"], 12)
        group["partial"] = any(group["missing"].values())
        del group["known"]
    return profiles
