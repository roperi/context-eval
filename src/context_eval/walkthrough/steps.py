"""The walkthrough steps: one object per thing a reader wants to look at.

``open_replay()`` returns an ``Experiment`` over an evidence folder. Its methods
render one step each as plain text. Every number is read from the evidence (the
published report, or the bundle's own per-attempt files); a value the evidence
does not record prints as "not recorded in the bundle", never a guess.
"""

from __future__ import annotations

import json
import re

from context_eval import usage, usage_report

from ._text import UNRECORDED, bar, bullets, clip, count, join, known, seconds, table, usd, wrap
from .evidence import Evidence, EvidenceError, find_replay_root

_BOILERPLATE = ("Script completed", "Output:")


def _brief_of(transcript):
    """The first user message that is not the harness's own environment note."""
    for entry in transcript:
        text = entry.get("text")
        if entry.get("role") == "user" and isinstance(text, str) \
                and not text.lstrip().startswith("<environment_context>"):
            return text
    return None


def _tool_calls(transcript):
    return [e for e in transcript if e.get("role") == "assistant" and "tool" in e]


def _short_input(call) -> str:
    value = call.get("input")
    if isinstance(value, dict):
        patch = value.get("patchText")
        if isinstance(patch, str):
            files = re.findall(r"\*\*\* (?:Update|Add|Delete) File: ([^\s\\]+)", patch)
            return "edit " + ", ".join(files) if files else "patch"
        if "command" in value:
            return str(value["command"])
        keep = [(k, v) for k, v in value.items() if k not in ("timeout", "workdir")]
        return " ".join("%s=%s" % (k, v) for k, v in keep)
    text = str(value or "")
    files = re.findall(r"\*\*\* (?:Update|Add|Delete) File: ([^\s\\]+)", text)
    if files:
        return "edit " + ", ".join(files)
    cmd = re.search(r"cmd:\s*\"((?:[^\"\\]|\\.)*)\"", text)
    return cmd.group(1).replace('\\"', '"') if cmd else text


def _short_output(call) -> str:
    lines = [line.strip() for line in str(call.get("output") or "").splitlines()]
    lines = [line for line in lines
             if line and line not in _BOILERPLATE and not line.startswith("Wall time")]
    if not lines:
        return "(no output)"
    summary = next((line for line in lines if re.search(r"\b\d+ (passed|failed)\b", line)), None)
    first = (summary or lines[0]).strip("= ")
    more = len(lines) - 1
    return first + (" (+%d more lines)" % more if more else "")


def _leaves(value) -> int:
    if isinstance(value, dict):
        return sum(_leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(_leaves(v) for v in value)
    return 1


def _first_diff(left, right, path="report"):
    """The path of the first difference between two JSON values, or None."""
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left or key not in right:
                return "%s.%s (present on one side only)" % (path, key)
            found = _first_diff(left[key], right[key], "%s.%s" % (path, key))
            if found:
                return found
        return None
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return "%s (length %d vs %d)" % (path, len(left), len(right))
        for i, (a, b) in enumerate(zip(left, right)):
            name = ("[%s]" % a["id"] if isinstance(a, dict) and "id" in a else
                    "[%s]" % a["profile"] if isinstance(a, dict) and "profile" in a else
                    "[%d]" % i)
            found = _first_diff(a, b, path + name)
            if found:
                return found
        return None
    return None if left == right else "%s (%r vs %r)" % (path, left, right)


def show_architecture():
    """Step 0: where things ran, as the published case study actually ran them."""
    return join(
        " As the published case study ran:",
        "",
        "   a controller host ──API──► Daytona (hosted sandboxes)",
        "                               ├─ agent sandbox  : OpenCode or Codex works on /task",
        "                               └─ grader sandbox : applies the patch, runs the sealed test",
        "",
        " Evidence flow:  the agent's own logs ─► redacted transcript, patch, tokens ─► report",
        "",
        " Live runs of your own (notebook 02) go from your own machine instead: there is no",
        " controller host in that path.",
    )


class Task:
    """Step 2: the task the agents were given and the test that judges it."""

    def __init__(self, evidence: Evidence):
        self.ev = evidence
        self.tree = evidence.report.get("task_tree") or {}
        self._briefs = {}
        for attempt_id in evidence.attempt_ids:
            row = evidence.rows[attempt_id]
            if row.get("transcript"):
                brief = _brief_of(evidence.read_json(row["transcript"]))
                if brief is not None:
                    self._briefs[attempt_id] = brief
        text = evidence.section("The task")
        self.name = (re.search(r"`([^`]+)`", text) or [None, None])[1]
        self.solution = (re.search(r"known-good solution is `([0-9a-f]{7,40})`", text)
                         or [None, None])[1]
        selectors = re.findall(r"`(tests/[^`\s]+::[^`\s]+)`", text)
        self.selectors = list(dict.fromkeys(selectors))

    def summary(self):
        tree, rows = self.tree, []
        rows.append(("Task", self.name or UNRECORDED))
        rows.append(("Starting commit", ("%s (the agent starts from this tree)"
                                         % tree["base_revision"][:12]
                                         if tree.get("base_revision") else UNRECORDED)))
        rows.append(("Known-good fix", ("%s (the agent never receives it)" % self.solution[:12]
                                        if self.solution else UNRECORDED)))
        if tree:
            rows.append(("Starting tree", "%s, %s files, digest %s…" % (
                tree.get("variant"), tree.get("files"), str(tree.get("tree_sha256"))[:16])))
            rows.append(("Tree contains", tree.get("contains", UNRECORDED)))
            unused = tree.get("not_used") or {}
            if unused:
                rows.append(("Also prepared", "%s, %s files. %s" % (
                    unused.get("variant"), unused.get("files"), unused.get("note"))))
        width = max(len(label) for label, _ in rows)
        lines = []
        for label, value in rows:
            wrapped = wrap(value, indent="", width=96 - width)
            lines.append(" %s  %s" % (label.ljust(width), wrapped[0] if wrapped else ""))
            lines.extend(" " + " " * width + "  " + more for more in wrapped[1:])
        first = next(iter(self._briefs.values()), None)
        out = [lines]
        if first:
            out += ["", " The bug, as the brief states it:",
                    wrap(first.split("\n\n")[0], indent="   ")]
        out += ["", " Source: %s/index.md, section 'The task', and report.json." % self.ev.root.name]
        return join(*out)

    def brief(self):
        """Exactly what the agents received, from the transcripts."""
        if not self._briefs:
            return join(" No transcript with a brief is retained.")
        distinct = set(self._briefs.values())
        first_id = next(iter(self._briefs))
        header = (" The brief, as recorded in %d transcripts (identical in all of them: %s):"
                  % (len(self._briefs), "yes" if len(distinct) == 1 else "NO, %d versions"
                     % len(distinct)))
        body = [" │ " + line for line in self._briefs[first_id].splitlines()]
        return join(header, "", body)

    def hidden_test(self):
        """What decides pass or fail; the agent never sees it."""
        if not self.selectors:
            return join(" The published page names no test selectors (%s)." % UNRECORDED)
        lines = [" The sealed verifier (the agent never sees it) runs these:", "",
                 "   target   " + self.selectors[0]]
        lines += ["   nearby   " + s for s in self.selectors[1:]]
        lines += ["", wrap("The page says the target comes from the solution revision's test module, "
                           "and the nearby tests are retained checks from the module the upstream "
                           "fix touched."), "",
                  wrap("Not recorded in the bundle: the test source itself (it is sealed), and any "
                       "'original code fails, fix passes' self-check."),
                  " Source: %s/index.md, section 'The task'." % self.ev.root.name]
        return join(lines)


class Attempt:
    """Steps 3 to 8 for one attempt."""

    def __init__(self, evidence: Evidence, attempt_id: str):
        if attempt_id not in evidence.rows:
            raise EvidenceError("unknown attempt %r; counted attempts: %s" % (
                attempt_id, ", ".join(evidence.attempt_ids)))
        self.ev, self.id = evidence, attempt_id
        self.row = evidence.rows[attempt_id]
        self.rep = evidence.report_attempt(attempt_id)
        envelope = evidence.read_json(self.row["envelope"])
        self.rec = envelope.get("record") or envelope
        self.verifier = evidence.read_json(self.row["verifier"])
        self.transcript_data = evidence.read_json(self.row["transcript"])
        self.patch_text = evidence.read_text(self.row["patch"])
        self.harness = self.rep.get("harness")
        self.profile = self.rep.get("profile")

    def _title(self):
        return " attempt %s  (%s)" % (self.id, self.profile)

    # -- step 3 ------------------------------------------------------------------
    def sandboxes(self):
        rep, rec = self.rep, self.rec
        version = self.ev.harness_versions().get(self.harness)
        egress = rec.get("egress") or {}
        probe = rec.get("network_isolation") or self.verifier.get("network_isolation") or {}
        if egress.get("effective"):
            agent_net = "%s (%s)" % (egress["effective"].upper(),
                                     "no allow-list enforced" if egress.get("enforced_by") == "none"
                                     else "enforced by %s" % egress.get("enforced_by"))
        else:
            agent_net = UNRECORDED
        if probe.get("result"):
            grader_net = "%s (by probe, step 6)" % probe["result"].upper()
        else:
            grader_net = UNRECORDED
        rows = [
            ("harness", "%s %s" % (self.harness, version) if version else str(self.harness), "—"),
            ("network", agent_net, grader_net),
            ("time spent", "agent working %s" % seconds(rep.get("agent_seconds")),
             "grading %s" % seconds(rep.get("verification_seconds"))),
            ("image", UNRECORDED, UNRECORDED),
            ("CPU / memory / lifetime limits", UNRECORDED, UNRECORDED),
            ("harness binary hash", UNRECORDED, "—"),
        ]
        wall = rep.get("wall_seconds")
        timing = rec.get("timing") or {}
        return join(
            self._title(), "",
            table(("", "agent sandbox", "grader sandbox"), rows),
            "",
            wrap("Grader network is blocked by `%s`. Whole attempt: %s, measured %s: it covers both "
                 "sandboxes, so it is more than the two times above, and the bundle does not break "
                 "the rest down." % (probe.get("enforced_by", UNRECORDED), seconds(wall),
                                     timing.get("measurement", UNRECORDED))),
            " Source: %s." % self.ev.label(self.row["envelope"]),
        )

    # -- step 4 ------------------------------------------------------------------
    def behavior(self):
        behavior = self.rep.get("behavior") or {}
        if behavior.get("status") != "known":
            return join(self._title(), "", " behavior: unknown (not zero).",
                        wrap(behavior.get("reason", UNRECORDED), indent="   "))
        by_tool = behavior.get("calls_by_tool") or {}
        width = max((len(name) for name in by_tool), default=0)
        lines = [self._title(), "",
                 " turns %s · tool calls %s (%s with recorded output)" % (
                     known(behavior.get("turns")), known(behavior.get("tool_calls")),
                     known(behavior.get("tool_calls_with_output"))), ""]
        for name, n in sorted(by_tool.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append("   %s  %s %d" % (name.ljust(width), "█" * n, n))
        inner = behavior.get("calls_by_inner_tool")
        if inner:
            lines += ["", " Codex wraps its shell and patch calls in one generic `exec` call; the tools",
                      " parsed out of those scripts: " + ", ".join(
                          "%s %d" % (k, v) for k, v in sorted(inner.items()))]
        lines += ["", " " + behavior.get("note", "")]
        return join(lines)

    def transcript(self):
        data = self.transcript_data
        calls = _tool_calls(data)
        if not calls:
            note = next((e.get("text") for e in data if e.get("role") == "system"), UNRECORDED)
            return join(self._title(), "", " No transcript is retained for this attempt.",
                        wrap(note, indent="   "))
        lines = [self._title(),
                 " %d tool calls. The full conversation: %s" % (
                     len(calls), self.ev.label(self.row.get("transcript_md") or self.row["transcript"])),
                 " Use .tool_call(n) to see one call in full.", ""]
        n = 0
        for entry in data:
            if entry.get("role") == "user":
                if entry.get("text") and _brief_of([entry]):
                    lines.append("  brief   (the task brief, step 2)")
            elif entry.get("role") == "assistant" and "tool" in entry:
                n += 1
                lines.append("  %2d  %-6s %s" % (n, entry["tool"], clip(_short_input(entry), 58)))
                lines.append("        → %s" % clip(_short_output(entry), 84))
            elif entry.get("role") == "assistant" and entry.get("text"):
                lines.append("      says: %s" % clip(entry["text"], 88))
        final = next((e for e in reversed(data) if e.get("role") == "assistant"
                      and "tool" not in e and e.get("text")), None)
        if final:
            lines += ["", " The agent's final message:", wrap(final["text"], indent="   ")]
        status = next((e.get("text") for e in reversed(data) if e.get("role") == "system"), None)
        if status:
            lines += ["", " Harness status: " + status]
        return join(lines)

    def tool_call(self, n: int):
        calls = _tool_calls(self.transcript_data)
        if not 1 <= n <= len(calls):
            raise EvidenceError("tool call %s does not exist; this attempt has %d" % (n, len(calls)))
        call = calls[n - 1]
        given = call.get("input")
        given = json.dumps(given, indent=2) if isinstance(given, dict) else str(given)
        lines = [" tool call %d of %d: %s  (status: %s)" % (n, len(calls), call["tool"],
                                                           call.get("status")),
                 "", " input:", [" │ " + line for line in given.splitlines()],
                 "", " output the agent saw:",
                 [" │ " + line for line in str(call.get("output", "")).splitlines()]]
        if call.get("output_truncated"):
            lines += ["", " (cut for length by redaction: the original was %s bytes, sha256 starts %s)"
                      % (call.get("output_bytes"), call.get("output_sha256_prefix"))]
        return join(lines)

    # -- step 5 ------------------------------------------------------------------
    def patch(self):
        text = self.patch_text
        files = re.findall(r"^\+\+\+ b/(\S+)", text, re.M)
        added = sum(1 for ln in text.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in text.splitlines() if ln.startswith("-") and not ln.startswith("---"))
        touched_tests = [f for f in files if f.startswith("tests/")]
        return join(
            self._title(), "",
            [" │ " + line for line in text.rstrip().splitlines()], "",
            " Touched: %s (+%d, -%d lines). Test files touched: %s." % (
                ", ".join(files) or "nothing", added, removed,
                ", ".join(touched_tests) if touched_tests else "none"),
            " Source: %s." % self.ev.label(self.row["patch"]),
        )

    # -- step 6 ------------------------------------------------------------------
    def grade(self):
        ver = self.verifier
        probe = ver.get("network_isolation") or {}
        verifier_text = next((line for line in self.ev.section("Method").splitlines()
                              if line.startswith("- Verifier:")), "")
        lines = [self._title(), ""]
        lines += wrap(verifier_text[2:] if verifier_text else
                      "The verifier description is %s." % UNRECORDED, indent=" ")
        lines += ["", " 1. Grader network check (a probe run inside the grader's no-network namespace)"]
        if probe:
            lines += ["      target  %s" % probe.get("target"),
                      "      error   %s" % probe.get("error"),
                      "      result  %s  — %s" % (probe.get("result"), probe.get("label", ""))]
        else:
            lines.append("      " + UNRECORDED)
        lines += ["", " 2. Apply the patch and run the sealed tests: only the verdict is recorded;",
                  "    per-test lines and the patch-apply step are %s." % UNRECORDED, "",
                  " verdict    %s   qualified: %s" % (ver.get("functional_verdict"),
                                                      "yes" if ver.get("qualified") else "no"),
                  " grading    %s" % seconds(self.rep.get("verification_seconds")),
                  " errors     %s" % ("none" if not ver.get("errors") else ""),
                  bullets(["%s: %s" % (e.get("code"), e.get("message"))
                           for e in ver.get("errors") or []], indent="   "),
                  "", " A test decides; no model judges. Source: %s." % self.ev.label(self.row["verifier"])]
        return join(lines)

    # -- step 7 ------------------------------------------------------------------
    def usage(self):
        use, cost = self.rep.get("usage") or {}, self.rep.get("cost") or {}
        if use.get("status") != "available":
            return join(self._title(), "",
                        " usage: unavailable (this is a gap, not zero)",
                        wrap(use.get("gap") or UNRECORDED, indent="   "), "",
                        " cost: unknown. %s" % cost.get("reason", ""))
        basis = cost.get("basis") or {}
        prices = {}
        if cost.get("state") == "known" and basis.get("file"):
            loaded = usage.load_rate_basis(usage_report.RATE_DIR / basis["file"])
            prices = ((loaded or {}).get("models") or {}).get(use.get("model")) or {}
        comp = cost.get("components") or {}
        rows = []
        for key, label in (("input", "input (not cached)"), ("cache_read", "cache read"),
                           ("cache_write", "cache write"), ("output", "output")):
            n = comp.get(key)
            price = prices.get(key)
            part = None if n is None or price is None else n * price / 1_000_000
            rows.append((label, count(n), "$%.3f" % price if price is not None else "—",
                         usd(part) if part is not None else "—"))
        lines = [self._title(), "",
                 " source: %s (%s; counting convention %s)" % (
                     use.get("source"), use.get("coverage"), use.get("convention")),
                 " input including cache: %s tokens · output including reasoning: %s tokens "
                 "(reasoning alone: %s)" % (count(use.get("input_total")),
                                            count(use.get("output_total")),
                                            count(use.get("reasoning"))), "",
                 table(("", "tokens", "price per 1M", "cost"), rows, right=(1, 2, 3))]
        if cost.get("state") == "known":
            lines += ["", " list-price equivalent  %s   (%s; not a bill)" % (
                usd(cost["cost"]), basis.get("kind"))]
            lines += wrap(basis.get("meaning", ""), indent=" ")
            lines.append(" price table: %s, captured %s (%s)" % (
                basis.get("file"), basis.get("captured_at"), basis.get("source_url")))
        else:
            lines += ["", " cost: unknown. %s" % cost.get("reason", "")]
        if use.get("native_cost_claim") is not None:
            lines.append(" The harness's own cost claim was %s; the report does not use it."
                         % usd(use["native_cost_claim"]))
        return join(lines)

    # -- step 8 ------------------------------------------------------------------
    def record(self):
        rep, rec, use = self.rep, self.rec, self.rep.get("usage") or {}
        egress = rec.get("egress") or {}
        probe = self.verifier.get("network_isolation") or {}
        state = (rep.get("correctness") or {}).get("state")
        observed = ["verdict: %s, qualified: %s" % (state, "yes" if rep.get("qualified") else "no"),
                    "times: agent %s, grading %s, whole attempt %s" % (
                        seconds(rep.get("agent_seconds")), seconds(rep.get("verification_seconds")),
                        seconds(rep.get("wall_seconds")))]
        if use.get("status") == "available":
            observed.append("tokens: %s in, %s out (%s)" % (
                count(use.get("input_total")), count(use.get("output_total")), use.get("source")))
        if probe.get("result"):
            observed.append("grader network: %s (probe)" % probe["result"])
        declared, not_enforced = [], []
        if egress:
            hosts = ", ".join(str(h) for h in egress.get("requested_hosts") or []) or UNRECORDED
            declared.append("agent network hosts requested: %s (redacted in the bundle)" % hosts)
            if egress.get("enforced_by") == "none":
                not_enforced.append("agent network was %s: %s" % (
                    egress.get("effective"), egress.get("reason")))
        unknown = []
        if use.get("status") != "available":
            unknown.append("tokens and cost: " + (use.get("gap") or UNRECORDED))
        behavior = rep.get("behavior") or {}
        if behavior.get("status") != "known":
            unknown.append("behavior: " + behavior.get("reason", UNRECORDED))
        unknown.append("not in the published bundle: sandbox image, CPU/memory limits, harness binary hash")
        errors = ["%s (%s, phase %s)" % (e.get("code"), e.get("message"), e.get("phase"))
                  for e in rep.get("errors") or []]
        lines = [self._title(), ""]
        for name, items in (("OBSERVED", observed), ("DECLARED", declared),
                            ("NOT ENFORCED", not_enforced), ("UNKNOWN", unknown),
                            ("ERRORS", errors)):
            lines += [" " + name, bullets(items or ["nothing for this attempt"], indent="   ")]
        return join(lines)


class Experiment:
    """The whole evidence folder: the question, the setups, every attempt."""

    def __init__(self, evidence: Evidence):
        self.evidence = evidence
        self.ids = list(evidence.attempt_ids)

    # -- step 1 ------------------------------------------------------------------
    def question(self):
        ev = self.evidence
        title = next((ln[2:] for ln in ev.page.splitlines() if ln.startswith("# ")), UNRECORDED)
        method = [ln[2:] for ln in ev.section("Method").splitlines() if ln.startswith("- ")]
        return join(" " + title, "", wrap(ev.section("The question"), indent="   "), "",
                    " The method, as published:", bullets(method, indent="   "),
                    "", " Source: %s/index.md." % ev.root.name)

    def setups(self):
        ev, rows, seen = self.evidence, [], {}
        versions = ev.harness_versions()
        for attempt_id in self.ids:
            rep = ev.report_attempt(attempt_id)
            seen.setdefault(rep["profile"], rep)
        for profile, rep in seen.items():
            harness = rep.get("harness")
            n = sum(1 for p in self.ids if ev.report_attempt(p)["profile"] == profile)
            rows.append((harness, versions.get(harness, UNRECORDED), rep.get("model"),
                         rep.get("provider"), n))
        return join(" The setups compared (the published page says only harness and route differ):",
                    "", table(("harness", "version", "model", "route (provider)", "counted attempts"),
                              rows, right=(4,)),
                    "", " The route is how each harness reaches the model, as recorded per attempt.")

    # -- navigation ----------------------------------------------------------------
    def task(self):
        return Task(self.evidence)

    def attempt(self, attempt_id: str):
        return Attempt(self.evidence, attempt_id)

    # -- step 9 ------------------------------------------------------------------
    def attempts_table(self):
        ev, rows, notes = self.evidence, [], []
        for attempt_id in self.ids:
            rep = ev.report_attempt(attempt_id)
            use, cost = rep.get("usage") or {}, rep.get("cost") or {}
            note = ""
            if rep.get("native_absence"):
                note = "no transcript, no usage (below)"
                notes.append("%s: %s" % (attempt_id, rep["native_absence"].replace(
                    "named absence: ", "")))
            rows.append((attempt_id, rep.get("harness"),
                         (rep.get("correctness") or {}).get("state"),
                         "yes" if rep.get("qualified") else "no",
                         seconds(rep.get("agent_seconds")), count(use.get("input_total")),
                         count(use.get("output_total")),
                         usd(cost.get("cost")) if cost.get("state") == "known" else "unknown", note))
        lines = [" All %d counted attempts:" % len(rows), "",
                 table(("attempt", "harness", "verdict", "qualified", "agent time", "input tok",
                        "output tok", "cost (list price)", "note"), rows, right=(4, 5, 6, 7))]
        for note in notes:
            lines += ["", " Why %s" % note.split(":", 1)[0] + " has gaps:",
                      wrap(note.split(":", 1)[1].strip(), indent="   ")]
        excluded = (ev.report.get("excluded") or []) + (ev.report.get("run_in_error") or [])
        if excluded:
            lines += ["", " Not counted (kept visible, with the cause):"]
            lines += bullets(["%s (%s): %s. %s" % (i["id"], i["harness"], i["cause"], i["detail"])
                              for i in excluded], indent="   ")
        return join(lines)

    def compare(self):
        ev, rows, notes = self.evidence, [], []
        for profile in ev.report["profiles"]:
            members = [ev.report_attempt(i) for i in self.ids
                       if ev.report_attempt(i)["profile"] == profile["profile"]]
            qualified = sum(1 for m in members if (m.get("correctness") or {}).get("state") == "pass"
                            and m.get("qualified"))
            use, cost = profile.get("usage") or {}, profile.get("cost") or {}
            lacking = [m["id"] for m in members if (m.get("usage") or {}).get("status") != "available"]
            star = "*" if lacking or profile.get("partial") else ""
            cost_text = (usd(cost["cost"], 4) if cost.get("state") == "known" else "unknown") + star
            rows.append((profile["profile"], profile["attempts"], profile["pass"], qualified,
                         seconds(profile.get("agent_seconds")),
                         count(use.get("input_total")) + star,
                         count(use.get("output_total")) + star, cost_text))
            if lacking:
                notes.append("* %s: cover %d of %d attempts. %s has no usage (unknown, not zero), so "
                             "these totals are partial and the cost is unknown."
                             % (profile["profile"], len(members) - len(lacking), len(members),
                                ", ".join(lacking) or "an attempt"))
        data = ev.section("What the data says")
        return join(" Per setup:", "",
                    table(("setup", "attempts", "pass", "qualified", "agent time", "input tok",
                           "output tok", "cost (list price)"), rows, right=(1, 2, 3, 4, 5, 6, 7)),
                    "", [wrap(n, indent=" ") for n in notes], "" if notes else [],
                    " What the published page concludes:", wrap(data, indent="   ") if data else
                    [" " + UNRECORDED])

    def chart(self, name: str = "tokens_per_attempt"):
        ev = self.evidence
        if name == "tokens_per_attempt":
            series = [("input tokens incl. cache", "input_total"),
                      ("output tokens incl. reasoning", "output_total")]
            get = lambda rep, key: (rep.get("usage") or {}).get(key)  # noqa: E731
            fmt = count
        elif name == "agent_seconds_per_attempt":
            series = [("agent working time (seconds)", "agent_seconds")]
            get = lambda rep, key: rep.get(key)  # noqa: E731
            fmt = lambda v: "%.1f" % v  # noqa: E731
        else:
            raise EvidenceError("unknown chart %r; try tokens_per_attempt or "
                                "agent_seconds_per_attempt" % name)
        lines = []
        for title, key in series:
            values = {i: get(ev.report_attempt(i), key) for i in self.ids}
            values = {i: (v if isinstance(v, (int, float)) else None) for i, v in values.items()}
            scale = max((v for v in values.values() if v is not None), default=0)
            lines += [" " + title, ""]
            for attempt_id, value in values.items():
                shown = "no data (unknown, not zero)" if value is None else \
                    "%s %s" % (bar(value, scale), fmt(value))
                lines.append("   %s  %s" % (attempt_id.ljust(8), shown))
            lines.append("")
        return join(lines[:-1])

    def limits(self):
        """What this evidence can and cannot support, in the published page's own words."""
        items = [ln[2:] for ln in self.evidence.section("Limits").splitlines() if ln.startswith("- ")]
        return join(" The limits, as published:", "",
                    bullets(items, indent="   ") if items else [" " + UNRECORDED])

    # -- step 10 -----------------------------------------------------------------
    def replay_report(self):
        ev = self.evidence
        manifest = ev.bundle_dir / "manifest.json"
        rebuilt = json.loads(json.dumps(usage_report.build_report(manifest, ev.root)))
        published_path = ev.root / "report.json"
        head = [" Rebuilt the report from %s using only the raw per-attempt files:" % ev.label("manifest.json"),
                "   %d attempts, %d setups, %d excluded, %d run in error." % (
                    len(rebuilt["attempts"]), len(rebuilt["profiles"]),
                    len(rebuilt.get("excluded", [])), len(rebuilt.get("run_in_error", [])))]
        if not published_path.is_file():
            text = join(head, "", " There is no published report.json here to compare with.")
            text.ok = None
            return text
        published = json.loads(published_path.read_text(encoding="utf-8"))
        difference = _first_diff(rebuilt, published)
        if difference is None:
            result = [" Compared with the published report.json, value by value (%d values): "
                      "every one is identical ✔" % _leaves(published)]
        else:
            result = [" MISMATCH with the published report.json. First difference: " + difference]
        rows = [(p["profile"], "%d/%d" % (p["pass"], p["attempts"]), count(p["usage"]["input_total"]),
                 usd(p["cost"].get("cost"), 4) if p["cost"].get("state") == "known" else "unknown")
                for p in rebuilt["profiles"]]
        text = join(head, "", result, "", " From the rebuilt copy:",
                    table(("setup", "pass", "input tokens", "cost"), rows, right=(1, 2, 3)))
        text.ok = difference is None
        return text


def open_replay(path=None) -> Experiment:
    """Open the published case study (found from the working directory) or a folder."""
    root = find_replay_root() if path is None else path
    return Experiment(Evidence(root))
