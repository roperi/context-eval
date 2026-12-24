"""Did the agent use the skill?  Read from the agent's own recorded tool calls.

Plain summary: for each attempt of a setup that carries a skill, the report says whether the agent
*opened* the skill (it loaded it with the harness's own ``skill`` tool, or read its ``SKILL.md``)
and whether it *ran* the skill's script (executed it, not merely displayed it).  Only the agent's
own tool calls are read, from the attempt's public transcript.  A skill name in the system prompt,
in the brief or in the agent's own words is never use.

This measures natural pick-up only: the brief does not mention the skill.  Forced loading is a
different question and is not measured here.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import PurePosixPath

METHOD = (
    "How skill use is detected: from the attempt's recorded tool calls only. A skill counts as "
    "opened when the agent loaded it with the harness's own skill tool, or read its SKILL.md "
    "(with a file-read tool or by showing it in the shell). Its script counts as run when the "
    "agent executed it in the shell; showing or reading the script is not running it. A skill "
    "listed in the system prompt, named in the brief or mentioned in the agent's own words is "
    "never counted. This measures natural pick-up only: the brief does not mention the skill. "
    "An attempt with no readable transcript is listed as unknown, never as \"not used\"."
)

# Tool names that run a shell command (OpenCode `shell`, Codex `exec` with `exec_command`).
_SHELL_TOOLS = frozenset({"shell", "bash", "exec", "exec_command", "run", "terminal", "sh"})
# A command that only shows or inspects a file does not run it.
_VIEWERS = frozenset({
    "cat", "head", "tail", "less", "more", "sed", "nl", "bat", "grep", "egrep", "fgrep", "rg",
    "ls", "stat", "file", "wc", "diff", "cmp", "md5sum", "sha1sum", "sha256sum", "cp", "mv",
    "readlink", "realpath", "find", "xxd", "od", "strings", "awk", "tree", "echo", "printf", "test",
    "[", "touch", "chmod",
})
# Commands that name a file without showing its content: a listing is not opening the skill.
_NOT_SHOWING = frozenset({
    "ls", "stat", "file", "wc", "find", "tree", "test", "[", "touch", "chmod", "cp", "mv",
    "readlink", "realpath", "md5sum", "sha1sum", "sha256sum", "echo", "printf",
})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash"})
_PREFIX_WORDS = frozenset({"sudo", "env", "time", "nohup", "command", "exec"})
_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`')
_CMD = re.compile(r'\bcmd\s*:\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')')
_SPLIT = re.compile(r"&&|\|\||;|\||\n")
_EVIDENCE_CAP = 6


@dataclass(frozen=True)
class Skill:
    """A skill a setup carries: its name, its workspace folder and the files it can run."""

    name: str
    folder: str
    scripts: tuple[str, ...]


def skills_of(setup) -> list[Skill]:
    """The skill packages of a setup (``into="skills"``), with their runnable files."""
    found = []
    for item in setup.context:
        if item.into != "skills":
            continue
        folder = item.destination(setup)
        scripts = tuple("%s/%s" % (folder, relative) for relative, _, _ in item._scan()
                        if relative != "SKILL.md")
        found.append(Skill(name=item.name, folder=folder, scripts=scripts))
    return found


def _decode(literal: str) -> str:
    quote = literal[0]
    body = literal[1:-1]
    if quote == '"':
        try:
            return json.loads(literal)
        except ValueError:
            return body
    return body.replace("\\'", "'").replace("\\\\", "\\")


def _commands(call: dict) -> list[str]:
    """Shell command texts a tool call carries."""
    value = call.get("input")
    out: list[str] = []
    if isinstance(value, dict):
        for key in ("command", "cmd"):
            item = value.get(key)
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, list) and all(isinstance(part, str) for part in item):
                out.append(" ".join(item))
    elif isinstance(value, str):
        out.extend(_decode(match) for match in _CMD.findall(value))
    return out


def _paths(call: dict) -> list[str]:
    """File paths a (non-shell) tool call names, and path-like string literals of a script."""
    value = call.get("input")
    out: list[str] = []
    if isinstance(value, dict):
        for key in ("path", "filePath", "file_path", "file", "filename"):
            item = value.get(key)
            if isinstance(item, str):
                out.append(item)
    elif isinstance(value, str):
        out.extend(_decode(match) for match in _STRING.findall(value))
    return out


def _is_shell(call: dict) -> bool:
    return str(call.get("tool") or "").lower() in _SHELL_TOOLS


def _first_word(tokens: list[str]) -> tuple[str, list[str]]:
    rest = list(tokens)
    while rest and (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", rest[0]) or rest[0] in _PREFIX_WORDS):
        rest.pop(0)
    return (PurePosixPath(rest[0]).name if rest else ""), rest


def _runs(command: str, needles: list[str], depth: int = 3) -> bool:
    """True when some segment of ``command`` executes a file named by ``needles``."""
    for segment in _SPLIT.split(command):
        if not any(needle in segment for needle in needles):
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        word, rest = _first_word(tokens)
        if not word:
            continue
        if word in _SHELLS and "-c" in rest:
            inner = rest[rest.index("-c") + 1:rest.index("-c") + 2]
            if inner and depth > 0 and _runs(inner[0], needles, depth - 1):
                return True
            continue
        if word in _VIEWERS:
            continue
        return True
    return False


def _shows(command: str, needles: list[str]) -> bool:
    """True when some segment that names one of ``needles`` could show its content."""
    for segment in _SPLIT.split(command):
        if not any(needle in segment for needle in needles):
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        word, _ = _first_word(tokens)
        if word and word not in _NOT_SHOWING:
            return True
    return False


def _script_needles(skill: Skill, command: str) -> list[str]:
    """The ways a script may be named in ``command``: its workspace path, or its path inside
    the skill folder when the command also names the skill (``cd <skill> && sh scripts/x.sh``)."""
    needles = []
    for script in skill.scripts:
        needles.append("%s/%s" % (skill.name, script[len(skill.folder) + 1:]))
        inside = script[len(skill.folder) + 1:]
        if skill.name in command:
            needles.append(inside)
    return needles


def detect(transcript, harness: str, skill: Skill) -> dict:
    """``{"opened", "script_run", "evidence"}`` for one attempt's public transcript."""
    opened = ran = False
    evidence: list[str] = []

    def note(text: str) -> None:
        if text not in evidence and len(evidence) < _EVIDENCE_CAP:
            evidence.append(text)

    skill_md = "%s/SKILL.md" % skill.name
    for call in transcript or []:
        if not isinstance(call, dict) or not call.get("tool"):
            continue
        tool = str(call["tool"]).lower()
        value = call.get("input")
        if tool == "skill":
            names = [value] if isinstance(value, str) else (
                [value.get(key) for key in ("id", "name", "skill")] if isinstance(value, dict) else [])
            if skill.name in names:
                opened = True
                note("skill tool: %s" % skill.name)
            continue
        if _is_shell(call):
            for command in _commands(call):
                if _shows(command, [skill_md]) or (
                        "SKILL.md" in command and skill.name in command
                        and _shows(command, ["SKILL.md"])):
                    opened = True
                    note("showed %s" % skill_md)
                needles = _script_needles(skill, command)
                if needles and _runs(command, needles):
                    ran = True
                    note("ran a script of %s" % skill.name)
            for path in _paths(call):
                # a bare path literal; a literal with spaces is a command, judged above
                if " " not in path and (path.endswith("/" + skill_md) or path == skill_md):
                    opened = True
                    note("read %s" % skill_md)
        else:
            for path in _paths(call):
                if path.endswith("/" + skill_md) or path == skill_md:
                    opened = True
                    note("read %s" % skill_md)
    return {"opened": opened, "script_run": ran, "evidence": evidence}


def line(entry) -> str:
    """The per-setup sentence next to the pass rate (``-`` for a setup without a skill)."""
    if entry is None:
        return "-"
    text = "skill opened in %d of %d attempts; script run in %d of %d" % (
        entry["opened"], entry["y"], entry["ran"], entry["y"])
    if entry.get("unknown"):
        text += " (unknown for %s: no readable transcript)" % ", ".join(entry["unknown"])
    return text
