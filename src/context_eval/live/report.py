"""Build the experiment report and apply the rule fixed before the first attempt."""

from __future__ import annotations

import json
import shutil
import textwrap
from pathlib import Path

from context_eval import usage_report

from . import plan as frozen
from . import reasons, skill_use
from .errors import LiveError


def _read(path: Path, what: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read the %s at %s." % (what, path),
            "Keep the run folders under runs/ intact, then run the report cell again.",
        ) from exc
    if not isinstance(value, dict):
        raise LiveError(
            "The %s at %s has the wrong shape." % (what, path),
            "Keep the run folders under runs/ intact, then run the report cell again.",
        )
    return value


def total_cost(report: dict, extra_unknown=()) -> dict:
    """Sum known list-price costs; an unknown attempt keeps the total honest.

    ``extra_unknown`` names attempts that were started but left no evidence row: their
    spend is unknown, never zero and never dropped.
    """
    known = 0.0
    unknown = list(dict.fromkeys(extra_unknown))
    for attempt in report.get("attempts") or []:
        cost = attempt.get("cost") or {}
        if cost.get("state") == "known":
            known += float(cost.get("cost") or 0.0)
        else:
            if attempt.get("id") not in unknown:
                unknown.append(attempt.get("id"))
    if unknown and known:
        state = "partial"
    elif unknown:
        state = "unknown"
    else:
        state = "known"
    return {"cost": known, "unknown": unknown, "state": state}


def _tasks_words(labels) -> str:
    return ("task %s" % labels[0]) if len(labels) == 1 else ("tasks %s" % ", ".join(labels))


def apply_rule(report: dict, rule, *, per_task=None, tasks=None) -> dict:
    """Apply ``Rule`` to the graded per-setup pass counts.

    With ``per_task`` rows and the experiment's ``tasks``, a setup with no pass on some task
    is not eligible, the condition #23's rule also had ("at least one verified success on every
    selected task"): the pooled rate alone could hide a task a setup fails entirely.
    """
    rows = []
    for profile in report.get("profiles") or []:
        attempts = int(profile.get("attempts") or 0)
        passes = int(profile.get("pass") or 0)
        rate = (passes / attempts) if attempts else 0.0
        name = profile.get("profile")
        no_pass_on = []
        if per_task is not None and tasks:
            by_task = {row["task"]: int(row.get("pass") or 0)
                       for row in per_task if row.get("setup") == name}
            no_pass_on = [label for label in tasks if by_task.get(label, 0) == 0]
        rows.append({
            "setup": name,
            "attempts": attempts,
            "pass": passes,
            "pass_rate": rate,
            "no_pass_on": no_pass_on,
            "eligible": (attempts > 0 and rate >= rule.pass_rate_at_least
                         and not no_pass_on),
        })
    eligible = [row for row in rows if row["eligible"]]
    if not rows:
        return {"decision": "no-recommendation", "reason": "No attempt has been recorded yet.",
                "rows": rows}
    if not eligible:
        blocked = [row for row in rows
                   if row["attempts"] > 0 and row["pass_rate"] >= rule.pass_rate_at_least
                   and row["no_pass_on"]]
        if blocked:
            row = max(blocked, key=lambda item: (item["pass_rate"], item["pass"]))
            return {
                "decision": "no-recommendation",
                "reason": (
                    "%s passed %d of %d graded attempts, but has no pass on %s (no graded attempt "
                    "passed there, or none was graded), so it cannot be recommended: the rule "
                    "needs at least one pass on every task." % (
                        row["setup"], row["pass"], row["attempts"],
                        _tasks_words(row["no_pass_on"]))
                ),
                "rows": rows,
            }
        best = max(rows, key=lambda row: (row["pass_rate"], row["pass"]))
        return {
            "decision": "no-recommendation",
            "reason": (
                "No setup reached %.0f%% pass rate; the best was %s at %d/%d."
                % (rule.pass_rate_at_least * 100, best["setup"], best["pass"],
                   best["attempts"])
            ),
            "rows": rows,
        }
    if len(eligible) > 1:
        names = ", ".join(row["setup"] for row in eligible)
        return {
            "decision": "no-recommendation",
            "reason": "More than one setup reached the pass-rate threshold (%s), so the "
                      "pre-fixed lead rule cannot pick one." % names,
            "rows": rows,
        }
    winner = eligible[0]
    for row in rows:
        if row is winner or row["attempts"] == 0:
            continue
        if winner["pass"] - row["pass"] < rule.beats_others_by_passes:
            return {
                "decision": "no-recommendation",
                "reason": (
                    "%s reached %.0f%% but leads %s by only %d pass(es); the rule needs %d."
                    % (winner["setup"], winner["pass_rate"] * 100, row["setup"],
                       winner["pass"] - row["pass"], rule.beats_others_by_passes)
                ),
                "rows": rows,
            }
    return {
        "decision": "recommend",
        "setup": winner["setup"],
        "reason": (
            "%s reached %.0f%% and leads every other setup by at least %d pass(es)."
            % (winner["setup"], winner["pass_rate"] * 100, rule.beats_others_by_passes)
        ),
        "rows": rows,
    }


def per_task_rows(experiment, report: dict) -> list[dict]:
    """Graded passes per task and setup (an attempt without a grade is excluded, not a failure)."""
    return decide(experiment, report)["per_task_all"]


_NO_EVIDENCE_REASON = ("It was interrupted or its sandbox failed before it left evidence, so "
                       "its model spend is unknown.")


def decide(experiment, report: dict, reason_of=None) -> dict:
    """Work out what each planned slot gives the decision, then apply the rule.

    A slot is filled by its first attempt when that was graded (pass or fail). An attempt that
    ended without a grade is *lost*: excluded from every count, shown with its reason and its
    spend, and replaced once. A graded replacement fills the slot; a second loss leaves the
    slot excluded; a replacement that has not run yet holds the decision back.
    """
    rows_by_id = {row.get("id"): row for row in report.get("attempts") or []}

    def grade_of(attempt):
        row = rows_by_id.get(attempt.id)
        state = (row.get("correctness") or {}).get("state") if row else None
        return state if state in ("pass", "fail") else None

    profile_of = {}
    for slot in experiment.planned():
        for attempt in (slot, slot.replacement()):
            row = rows_by_id.get(attempt.id)
            if row and row.get("profile"):
                profile_of.setdefault(slot.setup.id, row["profile"])
    # The report names a setup by its profile (harness, model, route). Two setups that share
    # one profile (they differ only in their context) would merge into one row, so then each
    # keeps its own id. Experiments whose setups differ in profile are unchanged.
    if len(set(profile_of.values())) < len(profile_of):
        profile_of = {}
    buckets: dict = {}
    excluded: list = []
    waiting: list = []
    no_row: list = []
    for slot in experiment.planned():
        again = slot.replacement()
        started = [item for item in (slot, again) if item.has_trace() or item.id in rows_by_id]
        if not started:
            continue
        setup_key = profile_of.get(slot.setup.id, slot.setup.id)
        bucket = buckets.setdefault((slot.task_label, setup_key), {
            "task": slot.task_label, "setup": setup_key, "attempts": 0, "pass": 0,
            "fail": 0, "excluded": 0})
        lost = []
        counted = None
        for item in started:
            if item.id not in rows_by_id:
                no_row.append(item.id)
            grade = grade_of(item)
            if grade is not None:
                counted = (item, grade)
                break
            lost.append(item)
        if counted is not None:
            bucket["attempts"] += 1
            bucket[counted[1]] += 1
        replaced = counted is not None and counted[0] is again
        slot_done = counted is not None or (len(lost) == 2)
        if lost and not slot_done:
            waiting.append(slot.id)
        for item in lost:
            row = rows_by_id.get(item.id)
            if row is None:
                cost, reason = {"state": "unknown"}, _NO_EVIDENCE_REASON
            else:
                cost = row.get("cost") or {"state": "unknown"}
                reason = reason_of(item.id) if reason_of else reasons.FALLBACK
            bucket["excluded"] += 1
            excluded.append({
                "id": item.id, "task": slot.task_label, "setup": setup_key,
                "reason": reason, "cost": cost,
                "replacement": (again.id if item is slot and again in started else None),
                "replaced_by_graded": bool(replaced and item is slot),
                "stays_excluded": bool(len(lost) == 2),
            })
    per_task_all = list(buckets.values())
    profiles = []
    for name in dict.fromkeys(row["setup"] for row in per_task_all):
        mine = [row for row in per_task_all if row["setup"] == name]
        profiles.append({"profile": name, "attempts": sum(r["attempts"] for r in mine),
                         "pass": sum(r["pass"] for r in mine)})
    labels = list(experiment.tasks)
    result = apply_rule({"profiles": profiles}, experiment.rule,
                        per_task=per_task_all if experiment.multi else None,
                        tasks=labels if experiment.multi else None)
    if waiting:
        result = {**result, "decision": "no-recommendation", "reason": (
            "%s was lost (it ended without a hidden-test result) and its one replacement, "
            "%s, has not run yet, so this decision is not final: run the attempts cell "
            "again, then the report cell." % (
                ", ".join(waiting), ", ".join(item + "-replace-1" for item in waiting)))}
    return {
        "rule": result,
        "per_task": per_task_all if experiment.multi else [],
        "per_task_all": per_task_all,
        "excluded": excluded,
        "waiting": waiting,
        "cost": total_cost(report, extra_unknown=no_row),
    }


def _read_transcript(bundle, attempt_id):
    """The public transcript of an attempt, or ``None`` when it is missing or marked unknown."""
    folder = Path(bundle) / "attempts" / str(attempt_id)
    try:
        behavior = json.loads((folder / "behavior.json").read_text(encoding="utf-8"))
        events = json.loads((folder / "transcript.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(behavior, dict) or behavior.get("status") != "known" \
            or not isinstance(events, list):
        return None
    return events


def _differences(experiment) -> list[str]:
    """Pairs of setups that differ only in their context, with the package named."""
    def base(setup):
        value = setup.as_dict()
        value.pop("id", None)
        value.pop("context", None)
        return value

    def packages(setup):
        return {item["sha256"]: (own, item) for own, item in zip(setup.context, [
            entry for entry in setup.as_dict().get("context", [])])}

    found = []
    setups = list(experiment.setups)
    for index, first in enumerate(setups):
        for second in setups[index + 1:]:
            if base(first) != base(second):
                continue
            mine, theirs = packages(first), packages(second)
            if set(mine) == set(theirs):
                continue
            parts = []
            for owner, own, other in ((first, mine, theirs), (second, theirs, mine)):
                for digest in own:
                    if digest not in other:
                        item, entry = own[digest]
                        parts.append("%s adds %s (fingerprint %s…)" % (
                            owner.id, item.describe(owner), entry["sha256"][:12]))
            found.append(
                "%s and %s differ only in their context: %s. Their harness version, model, "
                "reasoning and route are the same." % (first.id, second.id, "; ".join(parts)))
    return found


def _per_attempt(experiment, report, lost, attempt_of) -> dict:
    """Mean tokens, cost and agent time per attempt, for each setup (unknown stays unknown)."""
    sums = {setup.id: [] for setup in experiment.setups}
    for row in report.get("attempts") or []:
        attempt = attempt_of.get(row.get("id"))
        if attempt is not None and row["id"] not in lost:
            sums[attempt.setup.id].append(row)
    out = {}
    for setup_id, rows in sums.items():
        if not rows:
            continue

        def mean(values):
            return None if any(v is None for v in values) else sum(values) / len(values)

        cost = mean([row["cost"]["cost"] if (row.get("cost") or {}).get("state") == "known"
                     else None for row in rows])
        seconds = mean([row.get("agent_seconds") if isinstance(
            row.get("agent_seconds"), (int, float)) else None for row in rows])
        usage = [row.get("usage") or {} for row in rows]
        tokens = {key: mean([u.get(key) if isinstance(u.get(key), int) else None for u in usage])
                  for key in ("input_total", "output_total")}
        out[setup_id] = {
            "n": len(rows),
            "input": None if tokens["input_total"] is None else round(tokens["input_total"]),
            "output": None if tokens["output_total"] is None else round(tokens["output_total"]),
            "cost": cost, "seconds": seconds}
    return out


def context_summary(experiment, report, bundle, excluded_ids):
    """What the report says about context packages, or ``None`` when no setup has any."""
    if not any(setup.context for setup in experiment.setups):
        return None
    attempt_of = {attempt.id: attempt
                  for attempt in experiment.planned() + experiment.replacements()}
    skills = {setup.id: skill_use.skills_of(setup) for setup in experiment.setups}
    per_setup = {setup.id: ({"y": 0, "opened": 0, "ran": 0, "unknown": []}
                            if skills[setup.id] else None) for setup in experiment.setups}
    lost = set(excluded_ids or ())
    attempts = {}
    for row in report.get("attempts") or []:
        attempt = attempt_of.get(row.get("id"))
        if attempt is None or row["id"] in lost or not skills[attempt.setup.id]:
            continue
        entry = per_setup[attempt.setup.id]
        events = _read_transcript(bundle, row["id"])
        if events is None:
            entry["unknown"].append(row["id"])
            continue
        found = [skill_use.detect(events, attempt.setup.harness, skill)
                 for skill in skills[attempt.setup.id]]
        opened = any(item["opened"] for item in found)
        ran = any(item["script_run"] for item in found)
        entry["y"] += 1
        entry["opened"] += int(opened)
        entry["ran"] += int(ran)
        attempts[row["id"]] = {"opened": opened, "script_run": ran}
    return {
        "skill_use": per_setup if any(skills.values()) else None,
        "attempts": attempts,
        "differences": _differences(experiment),
        "per_attempt": _per_attempt(experiment, report, lost, attempt_of),
    }


def _context_lines(experiment, context) -> list[str]:
    lines = [" Context packages and skill use:"]
    for sentence in context["differences"]:
        lines += textwrap.wrap(sentence, 96, initial_indent="   ", subsequent_indent="     ",
                               break_on_hyphens=False)
    if context["skill_use"] is not None:
        width = max(len(setup.id) for setup in experiment.setups) + 2
        lines += ["", "   Skill use per setup, next to the pass rate (natural pick-up only):"]
        for setup in experiment.setups:
            lines.append("     %s%s" % (setup.id.ljust(width),
                                        skill_use.line(context["skill_use"][setup.id])))
        lines.append("")
        lines += textwrap.wrap(skill_use.METHOD, 96, initial_indent="   ", subsequent_indent="   ",
                               break_on_hyphens=False)
    if context.get("per_attempt"):
        width = max(len(setup.id) for setup in experiment.setups) + 2
        lines += ["", "   On average per attempt (the attempts counted for each setup):"]
        for setup in experiment.setups:
            mean = context["per_attempt"].get(setup.id)
            if mean is None:
                continue
            lines.append("     %s%s; %s; %s" % (
                setup.id.ljust(width),
                "tokens in %s, out %s" % (_count(mean["input"]), _count(mean["output"])),
                ("cost $%.6f" % mean["cost"]) if mean["cost"] is not None
                else "cost unknown for at least one attempt",
                ("agent time %.0f s" % mean["seconds"]) if mean["seconds"] is not None
                else "agent time unknown"))
    lines += ["",
              "   The agent can read each package but cannot change it: a patch that touches "
              "one is refused,",
              "   and the hidden test never sees it. Each package is part of its setup's "
              "fingerprint,",
              "   frozen with the plan.",
              ""]
    return lines


def build_experiment(experiment, runs_dir="runs") -> dict:
    """Copy each attempt's evidence into one bundle and build its report."""
    runs = Path(runs_dir)
    plan = frozen.check_plan(experiment, runs)
    aggregate = runs / "report"
    bundle = aggregate / "bundle"
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True, exist_ok=True)
    rows = []
    task_tree = None
    task_trees = {}
    transcripts_summary = {"real": 0, "named_absence": 0, "named_absence_attempts": [],
                           "summary": "0 real transcripts + 0 named absences"}
    evidence_roots = []
    # Replacements are not in the frozen plan (it lists slots); their evidence is reported too.
    for attempt_id in plan["attempts"] + [item.id for item in experiment.replacements()]:
        source = runs / attempt_id / "evidence"
        manifest_path = source / "bundle" / "manifest.json"
        if not manifest_path.is_file():
            continue
        manifest = _read(manifest_path, "attempt evidence manifest")
        for row in manifest.get("attempts") or []:
            rows.append(row)
        if isinstance(manifest.get("task_tree"), dict):
            task_tree = manifest["task_tree"]
            label = experiment.task_label_of(attempt_id)
            if label is None:
                raise LiveError(
                    "The evidence for attempt %s names a task I cannot match to the plan."
                    % attempt_id,
                    "Keep the run folders under runs/ intact, then run the report cell again.",
                )
            task_trees[label] = task_tree
        summary = manifest.get("transcripts")
        if isinstance(summary, dict):
            transcripts_summary["real"] += int(summary.get("real") or 0)
            transcripts_summary["named_absence"] += int(
                summary.get("named_absence") or 0)
            transcripts_summary["named_absence_attempts"].extend(
                summary.get("named_absence_attempts") or [])
        source_attempt = source / "bundle" / "attempts" / attempt_id
        target_attempt = bundle / "attempts" / attempt_id
        if source_attempt.is_dir():
            shutil.copytree(source_attempt, target_attempt, dirs_exist_ok=True)
        evidence_roots.append(str(source))
    if not rows:
        raise LiveError(
            "No attempt has evidence yet, so there is nothing to report.",
            "Approve and run at least one attempt first.",
        )
    transcripts_summary["summary"] = "%d real transcripts + %d named absence%s" % (
        transcripts_summary["real"], transcripts_summary["named_absence"],
        "" if transcripts_summary["named_absence"] == 1 else "s")
    manifest = {
        "schema": "context-eval-case-study-bundle/v1",
        "campaign": experiment.name,
        "attempts": rows,
        "notes": [
            "Each file is a redacted derivative of one live attempt.",
            "Costs are dated list-price equivalents, not bills.",
            "No key value is written to this folder.",
        ],
        "transcripts": transcripts_summary,
    }
    if task_tree and not experiment.multi:
        manifest["task_tree"] = task_tree
    elif task_trees and experiment.multi:
        # Each task has its own files; the report does not pretend there is one tree.
        manifest["task_trees"] = task_trees
    (bundle / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    try:
        report = usage_report.build_report(bundle / "manifest.json", aggregate)
        report_path, markdown_path = usage_report.write_report(report, aggregate)
    except usage_report.ReportRefusedError as exc:
        raise LiveError(
            "I could not build the experiment report: %s." % exc,
            "Keep the run folders under runs/ intact, then run the report cell again.",
        ) from exc
    summary = {"report": report, "bundle": bundle, "report_path": report_path}
    outcome = decide(experiment, report, reason_of=lambda attempt_id: _reason_for(
        summary, attempt_id))
    result, cost, per_task = outcome["rule"], outcome["cost"], outcome["per_task"]
    summary = {
        "report": report,
        "rule": result,
        "per_task": per_task,
        "excluded": outcome["excluded"],
        "waiting": outcome["waiting"],
        "cost": cost,
        "bundle": bundle,
        "report_path": report_path,
        "report_markdown": markdown_path,
        "evidence_roots": evidence_roots,
    }
    decision_record = {
        "rule": experiment.rule.as_dict(),
        "decision": result,
        "cost": cost,
        "per_task": per_task,
        "excluded": outcome["excluded"],
        "waiting_for_replacement": outcome["waiting"],
        "attempts": [row.get("id") for row in rows],
    }
    context = context_summary(experiment, report, bundle,
                              [item["id"] for item in outcome["excluded"]])
    if context is not None:
        # Only an experiment with packages gains this key, so earlier reports are unchanged.
        summary["context"] = context
        decision_record["context"] = context
    (aggregate / "decision.json").write_text(
        json.dumps(decision_record, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return summary


def render(experiment, summary: dict) -> str:
    """Plain text for the report cell, from the built report only."""
    report = summary["report"]
    cost = summary["cost"]
    excluded_ids = {item["id"] for item in summary.get("excluded") or []}
    lines = [
        " Experiment report: %s" % experiment.name,
        "",
        " Attempts and outcomes:",
    ]
    for attempt in report.get("attempts") or []:
        use = attempt.get("usage") or {}
        attempt_cost = attempt.get("cost") or {}
        lines.append(
            "   %-18s %-8s hidden test %-5s all checks held %-3s tokens in %s out %s cost %s"
            % (
                attempt.get("id"),
                attempt.get("harness"),
                (attempt.get("correctness") or {}).get("state"),
                "yes" if attempt.get("qualified") else "no",
                _count(use.get("input_total")),
                _count(use.get("output_total")),
                ("$%.6f" % attempt_cost["cost"]
                 if attempt_cost.get("state") == "known" else "unknown"),
            ) + ("  [excluded]" if attempt.get("id") in excluded_ids else "")
        )
    held_not = [a for a in report.get("attempts") or [] if not a.get("qualified")]
    if held_not:
        lines.append("")
        for attempt in held_not:
            lines.append("   %s: checks did not hold. %s"
                         % (attempt.get("id"), _reason_for(summary, attempt.get("id"))))
        lines.append("   " + reasons.COUNTS_NOTE)
    lines += ["", " \"All checks held\" means the attempt's own record is complete, the grader had no",
              " network and both sandboxes were deleted.", ""]
    if summary.get("excluded"):
        lines += [" Excluded attempts (lost: they ended without a hidden-test result, so they are",
                  " not part of any pass rate; each slot is replaced once):"]
        for item in summary["excluded"]:
            spend = item.get("cost") or {}
            lines.append("   %s  %s" % (item["id"], item["reason"]))
            lines.append("       spend %s (still counted against the budget); %s" % (
                ("$%.6f" % spend["cost"]) if spend.get("state") == "known" else "unknown",
                ("replacement also lost; this slot stays excluded" if item["stays_excluded"]
                 else "replaced by %s" % item["replacement"] if item["replaced_by_graded"]
                 else "replacement %s did not give a grade" % item["replacement"]
                 if item["replacement"]
                 else "its replacement has not run yet; run the attempts cell again")))
        lines.append("")
    if summary.get("per_task"):
        lines.append(" Per task and setup (graded attempts only):")
        for row in summary["per_task"]:
            lines.append("   %-12s %-34s %d/%d passed%s"
                         % (row["task"], row["setup"], row["pass"], row["attempts"],
                            ("  (%d excluded)" % row["excluded"]) if row.get("excluded") else ""))
        lines += ["", " Per setup, all tasks together (the decision uses these counts):"]
    else:
        lines.append(" Per setup:")
    for row in summary["rule"]["rows"]:
        lines.append(
            "   %-34s %d/%d passed (%.0f%%)%s"
            % (row["setup"], row["pass"], row["attempts"], row["pass_rate"] * 100,
               ("  not eligible: no pass on %s" % _tasks_words(row["no_pass_on"])
                if row.get("no_pass_on")
                else "" if row["eligible"] else "  below the fixed threshold"))
        )
    if summary.get("context"):
        lines += [""] + _context_lines(experiment, summary["context"])[:-1]
    lines += ["", " The rule, fixed before the first attempt:",
              "   recommend a setup only if it passes at least %.0f%% of its attempts"
              % (experiment.rule.pass_rate_at_least * 100),
              "   and beats every other setup by at least %d pass(es)"
              % experiment.rule.beats_others_by_passes,
              *(["   and has at least one pass on every task (a setup that fails a whole task",
                 "   is never recommended, whatever its overall pass rate)."]
                if experiment.multi else []),
              "", " Decision: " + summary["rule"]["decision"].upper(),
              "   " + summary["rule"]["reason"], ""]
    if cost["state"] == "known":
        lines.append(" List-price-equivalent model cost: $%.6f (not a bill)." % cost["cost"])
    else:
        lines.append(
            " List-price-equivalent model cost: %s."
            % ("partial, $%.6f so far; unknown for %s"
               % (cost["cost"], ", ".join(cost["unknown"]))
               if cost["state"] == "partial"
               else "unknown for %s" % ", ".join(cost["unknown"]))
        )
    lines += [
        " Attempts: %d of the %d you froze." % (
            len(report.get("attempts") or []), len(experiment.planned_ids())),
        "",
        " The report files:",
        "   %s" % summary["report_path"],
        "   %s" % summary["report_markdown"],
        "   %s" % (summary["bundle"] / "manifest.json"),
        "",
        " Limits this run states plainly:",
        "   - the controller is your own computer, so limits on its own CPU and memory are not",
        "     enforced; Daytona deletes sandboxes by itself after a short time as a safety net;",
        "   - the agent's sandbox can reach the internet; the grader's sandbox has no network;",
        "   - %d attempt(s) per setup%s show the process; they are not a statistical comparison."
        % (experiment.attempts, " per task" if experiment.multi else ""),
    ]
    return "\n".join(lines)


def _reason_for(summary, attempt_id) -> str:
    """The plain reason, from the attempt's own redacted envelope in the bundle."""
    path = Path(summary["bundle"]) / "attempts" / str(attempt_id) / "envelope.json"
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        record = envelope.get("record") if isinstance(envelope, dict) else None
        errors = ((envelope.get("errors") or (record or {}).get("errors"))
                  if isinstance(envelope, dict) else [])
    except (OSError, ValueError):
        errors = []
    sentence = reasons.plain_reason(errors)
    if sentence == reasons.FALLBACK:
        # No error code: the usual cause is a sandbox Daytona had not finished deleting.
        folder = Path(summary["report_path"]).parent.parent / str(attempt_id)
        sentence = reasons.deletion_reason(_read_json(folder / "attempt.json"),
                                           _read_json(folder / "cleanup.json")) or sentence
    return sentence


def _read_json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _count(value) -> str:
    return "unknown" if value is None else format(value, ",")
