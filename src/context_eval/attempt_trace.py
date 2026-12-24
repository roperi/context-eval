"""Readable, traceable per-attempt evidence for published case studies (#66).

Plain summary: a published attempt is a redacted transcript, a patch and a
sealed-test result. This module turns those files into two things a reader can
use: a small behavior summary (turns, tool calls, calls by tool) and a Markdown
page that shows what the agent was told, each tool call with what it got back,
the code change and the hidden test's decision. It only reads the redacted
bundle files, so anyone can regenerate the pages and stats.

Tool counts are never comparable across harnesses: OpenCode and Codex name and
group tools differently. Every count here uses the harness's own names.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

# Redacted tool output longer than this many characters is cut; the event keeps
# the original byte count and sha256 so a cut is never silent.
OUTPUT_CAP_CHARS = 4000

ENV_CONTEXT_PREFIX = "<environment_context>"
_INNER_TOOL = re.compile(r"\btools\.([A-Za-z_][A-Za-z0-9_]*)\(")


def is_environment_context(event: dict) -> bool:
    """Codex adds an ``environment_context`` user message before the brief."""
    text = event.get("text")
    return (event.get("role") == "user" and isinstance(text, str)
            and text.lstrip().startswith(ENV_CONTEXT_PREFIX))


def inner_tools(script: Any) -> list[str]:
    """Tool names a Codex ``exec`` script calls, in order (``tools.<name>(``)."""
    if not isinstance(script, str):
        return []
    return _INNER_TOOL.findall(script)


def package_output(raw: str, redacted: str, leaked: list[str]) -> dict:
    """Public output fields for one tool result.

    ``raw`` is the private original (only measured, never published),
    ``redacted`` is the redacted text and ``leaked`` the redaction classes that
    still match it. A result that cannot be made safe is replaced by a named
    withheld marker; it is never dropped and never published raw.
    """
    data = raw.encode("utf-8", errors="replace")
    fields: dict = {
        "output_bytes": len(data),
        # A 16-hex prefix (64 bits) identifies the original without publishing a
        # full digest per result; the attempt's full native digest is in provenance.
        "output_sha256_prefix": hashlib.sha256(data).hexdigest()[:16],
    }
    if leaked:
        fields["output_withheld"] = True
        fields["output"] = "[output withheld: matched %s after redaction]" % ", ".join(
            sorted(leaked))
        return fields
    if len(redacted) > OUTPUT_CAP_CHARS:
        fields["output"] = redacted[:OUTPUT_CAP_CHARS]
        fields["output_truncated"] = True
    else:
        fields["output"] = redacted
    return fields


def behavior_stats(transcript: list, harness: str | None) -> dict:
    """Counts for one attempt, from its public (redacted) transcript."""
    users = [e for e in transcript if isinstance(e, dict) and e.get("role") == "user"]
    env = [e for e in users if is_environment_context(e)]
    calls = [e for e in transcript if isinstance(e, dict) and e.get("tool")]
    by_tool: dict[str, int] = {}
    for event in calls:
        by_tool[event["tool"]] = by_tool.get(event["tool"], 0) + 1
    stats: dict = {
        "status": "known",
        "harness": harness,
        "turns": max(0, len(users) - len(env)),
        "environment_context_messages": len(env),
        "assistant_messages": sum(
            1 for e in transcript if isinstance(e, dict)
            and e.get("role") == "assistant" and "text" in e),
        "tool_calls": len(calls),
        "calls_by_tool": dict(sorted(by_tool.items())),
        "note": ("Tool names are this harness's own. Counts are not comparable "
                 "across harnesses."),
    }
    wrapped = [e for e in calls if "inner_tools" in e]
    if wrapped:
        by_inner: dict[str, int] = {}
        for event in wrapped:
            for name in event["inner_tools"]:
                by_inner[name] = by_inner.get(name, 0) + 1
        stats["wrapper_tool"] = sorted({e["tool"] for e in wrapped})
        stats["calls_by_inner_tool"] = dict(sorted(by_inner.items()))
    with_output = sum(1 for e in calls if "output" in e)
    stats["tool_calls_with_output"] = with_output
    return stats


def unknown_behavior(reason: str) -> dict:
    """Stats for an attempt whose native log is gone: unknown, never zero."""
    return {"status": "unknown", "reason": reason}


def rollup_behavior(rows: list[dict]) -> dict:
    """Per-setup rollup. Unknown attempts are listed and never summed as zero."""
    known = [r for r in rows if isinstance(r.get("behavior"), dict)
             and r["behavior"].get("status") == "known"]
    unknown = [r["id"] for r in rows if r not in known]
    by_tool: dict[str, int] = {}
    by_inner: dict[str, int] = {}
    for row in known:
        for name, count in (row["behavior"].get("calls_by_tool") or {}).items():
            by_tool[name] = by_tool.get(name, 0) + count
        for name, count in (row["behavior"].get("calls_by_inner_tool") or {}).items():
            by_inner[name] = by_inner.get(name, 0) + count
    result = {
        "attempts_with_stats": len(known),
        "attempts_unknown": sorted(unknown),
        "turns": sum(r["behavior"]["turns"] for r in known),
        "tool_calls": sum(r["behavior"]["tool_calls"] for r in known),
        "calls_by_tool": dict(sorted(by_tool.items())),
        "partial": bool(unknown),
    }
    if by_inner:
        result["calls_by_inner_tool"] = dict(sorted(by_inner.items()))
    return result


def network_label(verifier: dict) -> tuple[str, str | None]:
    """Plain label for the verifier's network check, plus the raw diagnostic.

    ``result: blocked`` is the successful outcome of the ``--unshare-net``
    probe; the raw ``error`` text ("Network is unreachable") is that success
    seen from inside the namespace and must not read as a failure.
    """
    iso = verifier.get("network_isolation") if isinstance(verifier, dict) else None
    if not isinstance(iso, dict) or not iso:
        return "network check not recorded", None
    result = iso.get("result")
    if result == "blocked":
        label = "network blocked as expected"
        if iso.get("enforced_by"):
            label += " (probe inside `%s`)" % iso["enforced_by"]
    elif result:
        label = "network check result: %s" % result
    else:
        label = "network check result not recorded"
    error = iso.get("error")
    return label, (error if isinstance(error, str) and error else None)


def _fence(text: str) -> str:
    """A backtick fence longer than any backtick run inside ``text``."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _block(text: str, lang: str = "") -> list[str]:
    # Quoted agent text can hold Markdown link syntax whose target is a sandbox
    # path; a space after ``]`` keeps it inert text, never a link on the page.
    if lang != "diff":
        text = text.replace("](", "] (")
    fence = _fence(text)
    return [fence + lang, text.rstrip("\n"), fence]


def _input_text(value: Any) -> tuple[str, str]:
    """(language, text) for a tool input."""
    if isinstance(value, str):
        return "", value
    import json
    return "json", json.dumps(value, indent=2, sort_keys=True)


def render_attempt_page(*, attempt_id: str, harness: str | None, transcript: list,
                        patch: str, verifier: dict, behavior: dict,
                        task_tree: dict | None = None, absence: str | None = None,
                        verdict_line: str | None = None) -> str:
    """Markdown page for one attempt, built only from bundle files."""
    lines = [
        "# Attempt %s" % attempt_id,
        "",
        "Plain summary: this page shows what the agent was told, each tool it "
        "called with what came back, the code change it made, and what the sealed "
        "test decided. Everything here is a redacted copy of the retained "
        "original. A tool result cut for length says so and keeps its size and "
        "a hash prefix. Counts use this harness's own tool names and are not comparable "
        "with the other harness.",
        "",
        "- Harness: `%s`" % (harness or "unknown"),
    ]
    if verdict_line:
        lines.append("- Verdict: " + verdict_line)
    if task_tree:
        lines.append("- Task tree: %s, %s files, digest starts `%s` (full digest and "
                     "contents in the bundle manifest)" % (
                         task_tree.get("variant", "unknown"), task_tree.get("files", "?"),
                         str(task_tree.get("tree_sha256", "unknown"))[:16]))
    lines.append("")
    lines += ["## Behavior", ""]
    if behavior.get("status") == "known":
        lines.append("- Turns (user messages other than the Codex environment note): %d"
                     % behavior["turns"])
        if behavior.get("environment_context_messages"):
            lines.append("- Codex environment-context messages (not counted as turns): %d"
                         % behavior["environment_context_messages"])
        lines.append("- Assistant messages: %d" % behavior["assistant_messages"])
        lines.append("- Tool calls: %d" % behavior["tool_calls"])
        for name, count in behavior["calls_by_tool"].items():
            lines.append("  - `%s`: %d" % (name, count))
        inner = behavior.get("calls_by_inner_tool")
        if inner:
            lines.append("- Inside the `%s` wrapper (parsed from the scripts):"
                         % "/".join(behavior.get("wrapper_tool") or ["exec"]))
            for name, count in inner.items():
                lines.append("  - `%s`: %d" % (name, count))
    else:
        lines.append("- Unknown: %s. Unknown is not zero." % behavior.get("reason"))
    lines += ["", "## What the agent was told and did", ""]
    if absence:
        lines += ["No native transcript was retained for this attempt.", "",
                  "> " + absence, ""]
    step = 0
    for event in transcript:
        if not isinstance(event, dict):
            continue
        role = event.get("role")
        if event.get("tool"):
            step += 1
            name = event["tool"]
            extra = ""
            if event.get("inner_tools"):
                extra = " (calls %s)" % ", ".join("`%s`" % t for t in event["inner_tools"])
            lines += ["### Tool call %d: `%s`%s" % (step, name, extra), "", "Input:", ""]
            lang, text = _input_text(event.get("input"))
            lines += _block(text, lang) + [""]
            if "output" in event:
                lines += ["Output:", ""]
                lines += _block(event["output"]) + [""]
                if event.get("output_withheld"):
                    lines += ["_Withheld: could not be made safe to publish. Original %d "
                              "bytes, sha256 starts `%s`._" % (event.get("output_bytes", 0),
                                                         event.get("output_sha256_prefix")), ""]
                elif event.get("output_truncated"):
                    lines += ["_Cut for length: showing the first %d characters of %d "
                              "original bytes, sha256 starts `%s`._" % (
                                  OUTPUT_CAP_CHARS, event.get("output_bytes", 0),
                                  event.get("output_sha256_prefix")), ""]
            else:
                lines += ["_No result was recorded for this call._", ""]
        elif role == "user" and "text" in event:
            heading = ("Environment note added by Codex (not the agent's turn)"
                       if is_environment_context(event) else "Brief given to the agent")
            lines += ["### " + heading, ""] + _block(event["text"]) + [""]
        elif role == "assistant" and "text" in event:
            lines += ["### Agent message", ""] + _block(event["text"]) + [""]
        elif role == "system" and "text" in event and not absence:
            lines += ["_%s_" % event["text"], ""]
    lines += ["## Code change", ""]
    if patch.strip():
        lines += _block(patch, "diff") + [""]
    else:
        lines += ["No code change was recorded.", ""]
    lines += ["## What the hidden test decided", ""]
    label, raw = network_label(verifier)
    lines.append("- Sealed verdict: `%s`; qualified: `%s`" % (
        verifier.get("functional_verdict"), verifier.get("qualified")))
    lines.append("- Network check: %s" % label)
    if raw:
        lines.append("- Diagnostic detail from the probe: `%s`" % raw)
    errors = verifier.get("errors") or []
    lines.append("- Errors: %s" % (", ".join(str(e) for e in errors) if errors else "none"))
    lines.append("")
    return "\n".join(lines)
