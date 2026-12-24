"""Trusted inspection/verifier helpers and correlated pack responses (F7).

These helpers are authored controller-side and do not execute workload code on
the host. They validate that a returned verifier/inspection response is
correlated with the exact request the controller sent (protocol, operation,
request id and candidate/check digests) before any verdict is accepted, and
they normalize honest correct/wrong/error/unavailable outcomes.

The module doubles as a bounded trusted helper CLI: ``python -m
context_eval.contained.verifier check --request R.json --response P.json
--candidate candidate.patch --checks expected.txt`` validates one response and
prints a normalized verdict. No network or workload execution occurs.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

from context_eval.contained import patch_syntax
from context_eval.contained.safety import open_dir_nofollow

PROTOCOL = {"major": 1, "minor": 0}
HELPER_ENV = "CE29_HELPER_REQUEST"
NETNS_OBSERVATION_ENV = "CE29_NETNS_OBSERVATION"
_NETNS_TARGET = "1.1.1.1:443"
# Shared stdout+stderr budget for one pack exchange when the request does not
# declare its own numeric limit.
DEFAULT_PACK_OUTPUT_BYTES = 1 << 20
# Bounded request delivery to a pack child that may never read its stdin.
DEFAULT_PACK_INPUT_BYTES = 1 << 20
# The in-sandbox harness binary observation is bounded so a malformed or replaced
# file cannot make the helper read or run indefinitely.
HARNESS_BINARY_ROOT = "/usr/local/bin"
MAX_HARNESS_BINARY_BYTES = 1 << 30
HARNESS_VERSION_TIMEOUT_SECONDS = 10.0
_HARNESS_VERSION = re.compile(
    r"(?<![0-9.])(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)")
# Identity fields an inspection reply must echo when the request binds them.
_INSPECTION_IDENTITY_FIELDS = ("protocol", "operation", "request_id", "attempt_id",
                               "session_id", "task_id", "inventory_sha256",
                               "profile", "source_binding")
# Every correlated identity is mandatory, including the structured source
# binding. An omitted expectation must not disable a reply check.
_MANDATORY_INSPECTION_FIELDS = _INSPECTION_IDENTITY_FIELDS
# Versioned label for the currently implemented trusted inspector. It performs
# only captured-file-integrity checks (path/size/hash). Native SQLite inspection
# has a separate pinned profile selected by the OpenCode workflow.
FILE_INTEGRITY_PROFILE = "captured-file-integrity-v1"
OPENCODE_SQLITE_PROFILE = "opencode-sqlite-2.0.26-v1"
CODEX_ROLLOUT_PROFILE = "codex-rollout-v1"
# Profiles whose inspection returns a native witness bound to the captured native log.
NATIVE_WITNESS_PROFILES = (OPENCODE_SQLITE_PROFILE, CODEX_ROLLOUT_PROFILE)
# Requested inspector profiles this helper can actually service; a request for
# anything else is refused instead of being echoed back (R2/T303 F01).
SUPPORTED_INSPECTION_PROFILES = (FILE_INTEGRITY_PROFILE, OPENCODE_SQLITE_PROFILE,
                                 CODEX_ROLLOUT_PROFILE)
# The synthetic closed-graph profile is never certified in-process: it is
# serviceable only through a declared, hash-bound pinned external inspector
# (T308). Without that declaration the profile stays refused.
SYNTHETIC_GRAPH_INSPECTOR_KIND = "synthetic-graph-v1"
# Bounded trusted-child exchange bounds for the pinned graph inspector. The
# helper's request/reply are finite JSON documents; a missing or hung pinned
# witness is refused, never waited on indefinitely.
_INSPECTOR_DEADLINE_SECONDS = 10.0
_INSPECTOR_OUTPUT_BYTES = 1 << 20


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_pack_request(*, request, candidate: bytes, checks: bytes,
                       task_bytes_by_path, attempt_id: str, turns: int,
                       sealed_paths=None, sealed_bytes_by_path=None) -> dict:
    pack = request.get("pack", {})
    task_hashes = {
        path: _sha(data) for path, data in sorted(task_bytes_by_path.items())
    }
    sealed_hashes = {
        path: _sha(data) for path, data in sorted((sealed_bytes_by_path or {}).items())
    }
    sealed_paths = list(sealed_paths or [])
    selector = "/verifier/checks/" + (sealed_paths[0] if sealed_paths else "expected.txt")
    result = {
        "protocol": dict(PROTOCOL),
        "operation": "verify",
        "request_id": "verify-" + _sha(candidate + checks)[:24],
        "workspace_kind": "verifier",
        "run_id": attempt_id,
        "resolved_pack": {"id": pack.get("id"),
                          "manifest_sha256": pack.get("manifest_sha256"),
                          "operation": "verify"},
        "fixture": {"task_id": request.get("task_id"),
                    "base_revision": request.get("base_revision")},
        "task": {"task_id": request.get("task_id"),
                 "manifest": request.get("task_manifest")},
        "workspace": {"kind": "verifier", "root": "/verifier/worktree"},
        "normalized_artifacts": {
            "candidate_sha256": _sha(candidate),
            "checks_sha256": _sha(checks),
            "task_sha256": _sha(json.dumps(task_hashes, sort_keys=True).encode()),
            "sealed_sha256": _sha(json.dumps(sealed_hashes, sort_keys=True).encode()),
        },
        "execution_result": {"status": "captured", "turns": turns},
        "transcript_links": [],
        "captured_patch": "/verifier/candidate.patch",
        "sealed_selector": selector,
    }
    if "bundle" in pack:
        result["resolved_pack"].update(version=pack["version"], protocol=pack["protocol"])
        # Carry identities only; the controller's local pack root is never remote input.
        result["pack_assets"] = {key: pack[key] for key in
                                 ("id", "version", "protocol", "operation", "manifest_path",
                                  "manifest_sha256", "bundle")}
        result["pack_limits"] = {"max_bytes": request["limits"]["verifier_disk_bytes"],
                                 "max_entries": request["limits"]["api_operations"]}
        result["pack_timeout_seconds"] = min(30, request["limits"]["lifetime_seconds"])
        result["pack_output_bytes"] = request["limits"]["frame_bytes"]
    return result


def parse_pack_response(pack_request: dict, candidate: bytes, checks: bytes,
                        reply_value) -> tuple[str, list[str]]:
    """Return ``(verdict, notes)`` where verdict is success/failed/unavailable."""
    notes: list[str] = []
    if not isinstance(reply_value, dict):
        return "unavailable", ["response is not an object"]
    if reply_value.get("protocol") != pack_request.get("protocol"):
        return "unavailable", ["protocol mismatch"]
    if reply_value.get("operation") != pack_request.get("operation"):
        return "unavailable", ["operation mismatch"]
    if reply_value.get("request_id") != pack_request.get("request_id"):
        return "unavailable", ["request id mismatch"]
    if reply_value.get("outcome") != "success":
        # Preserve the helper's specific, already-redacted cause instead of
        # collapsing every ungraded exchange to one generic transport note
        # (R2/T303 retained causes).
        notes = reply_value.get("notes")
        if isinstance(notes, list) and notes and all(isinstance(n, str) for n in notes):
            return "unavailable", [n for n in notes]
        return "unavailable", ["transport outcome not success"]
    result = reply_value.get("result")
    if not isinstance(result, dict):
        return "unavailable", ["missing result object"]
    if result.get("candidate_sha256") != _sha(candidate):
        return "unavailable", ["candidate digest mismatch"]
    if result.get("checks_sha256") != _sha(checks):
        return "unavailable", ["checks digest mismatch"]
    normalized = pack_request.get("normalized_artifacts") or {}
    # Correlate the complete task and sealed sets: both must be bound by the
    # request and recomputed by the grader. An omitted or altered digest is
    # ungraded, and the first-sealed checks digest alone is not the whole set
    # (R2/R6).
    task_digest = normalized.get("task_sha256")
    if not isinstance(task_digest, str) or result.get("task_sha256") != task_digest:
        return "unavailable", ["task set digest mismatch"]
    sealed_digest = normalized.get("sealed_sha256")
    if not isinstance(sealed_digest, str) or result.get("sealed_sha256") != sealed_digest:
        return "unavailable", ["sealed set digest mismatch"]
    verdicts = result.get("verdicts")
    if not isinstance(verdicts, dict):
        return "unavailable", ["missing verdicts"]
    functional = verdicts.get("functional")
    if functional is True:
        return "success", notes
    if functional is False:
        return "failed", notes
    return "unavailable", ["functional verdict absent"]


def canonical_inventory(members) -> dict:
    """Validate a member list into the one canonical path/size/hash mapping.

    Malformed or duplicate members are a refusal, not silently dropped: the
    production builder and the trusted helper must derive the same complete
    inventory, so an ambiguous or duplicated identity is uncorrelated rather
    than quietly normalized (R2/T303 F01).
    """
    inventory: dict = {}
    for member in members or []:
        if not isinstance(member, dict):
            raise ValueError("inspection member is not an object")
        path = member.get("path")
        size = member.get("size")
        digest = member.get("sha256")
        if not isinstance(path, str) or not path:
            raise ValueError("inspection member path is absent")
        if path in inventory:
            raise ValueError("duplicate inspection member: " + path)
        if type(size) is not int or size < 0:
            raise ValueError("inspection member size is invalid: " + path)
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("inspection member digest is invalid: " + path)
        inventory[path] = {"size": size, "sha256": digest}
    return inventory


def inventory_identity(inventory: dict) -> str:
    """One canonical serialization shared by the builder and the helper (F01).

    Both sides compute the digest from this exact serialization, so the
    measured inventory is bound by value rather than by a descriptive string.
    """
    return _sha(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode())


def build_inspection_request(*, attempt_id: str, session_id, members, task_id=None,
                             profile: str = FILE_INTEGRITY_PROFILE, native_expected=None) -> dict:
    """Bind an inspection request to the exact captured native inventory (R2).

    The production builder always supplies the measured inventory digest, the
    resolved trusted-inspector profile and a structured source binding, so the
    correlated reply is checked against identities the controller actually
    measured rather than an echoed summary (T303 F01). The profile names the
    controller's selected trusted implementation, never the experiment's model
    profile and never a value taken from the returned reply.
    """
    inventory = canonical_inventory(members)
    inventory_sha256 = inventory_identity(inventory)
    request_id = "inspect-" + _sha(
        (str(attempt_id) + "|" + str(session_id) + "|" + json.dumps(inventory, sort_keys=True)).encode()
    )[:24]
    result = {
        "protocol": dict(PROTOCOL),
        "operation": "inspect",
        "request_id": request_id,
        "attempt_id": attempt_id,
        "session_id": session_id,
        "task_id": task_id,
        "profile": profile,
        "inventory": inventory,
        "inventory_sha256": inventory_sha256,
        "source_binding": {
            "category": "trusted-inspector",
            "operation": "inspect",
            "profile": profile,
            "inventory_sha256": inventory_sha256,
            "request_id": request_id,
        },
    }
    if profile in NATIVE_WITNESS_PROFILES:
        if not isinstance(native_expected, dict):
            raise ValueError("native inspection expectation absent")
        result["native_expected"] = json.loads(json.dumps(native_expected))
        result["source_binding"]["native_expected_sha256"] = _sha(
            json.dumps(native_expected, sort_keys=True, separators=(",", ":")).encode())
    return result


def parse_inspection_response(reply_value, *, expected=None) -> tuple[bool | None, list[str]]:
    """Validate an inspection response against the expected request identity.

    Every identity field the admitted request binds (protocol, operation,
    request id, attempt/session/task identity, inventory digest, schema profile
    and source binding) must be echoed exactly; a missing or altered field is
    uncorrelated and returns ``None``. There is no source-string fallback: a
    descriptive ``source`` string is not an authority (R2/B7). A genuine
    inconsistency returns ``False``.
    """
    if not isinstance(reply_value, dict):
        return None, ["inspection response is not an object"]
    if reply_value.get("outcome") != "success":
        return None, ["inspection outcome not success"]
    if expected is not None:
        # A missing *measured* identity in the expected object is a refusal, not
        # an instruction to skip that check: the production request must bind
        # every identity it claims to correlate (R2/T303 F01).
        for field in _MANDATORY_INSPECTION_FIELDS:
            if field not in expected:
                return None, ["inspection expected " + field + " absent"]
        for field in _INSPECTION_IDENTITY_FIELDS:
            if field not in reply_value:
                return None, ["inspection " + field + " absent"]
            if reply_value.get(field) != expected.get(field):
                return None, ["inspection " + field + " mismatch"]
    consistent = reply_value.get("consistent")
    if not isinstance(consistent, bool):
        return None, ["inspection consistency absent"]
    return consistent, []


def _load_json(path: Path):
    return json.loads(Path(path).read_bytes())


_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_MARKER = "\\ No newline at end of file"
_PATCH_METADATA = ("index ", "old mode ", "new mode ", "new file mode ",
                   "deleted file mode ", "similarity index ", "dissimilarity index ",
                   "rename from ", "rename to ", "copy from ", "copy to ")


def _resolve_field(field) -> str | None:
    """Delegate a raw ``---``/``+++`` filename field to the shared helper.

    The admission and application sides must read the same bytes as the same
    target; ``parse_patch`` stores the resolved value so later stages never
    re-lex or re-strip it (a second prefix strip would corrupt ``a/answer.py``)
    (R1/F01/T302). A malformed field raises ``PatchSyntaxError``.
    """
    return patch_syntax.header_target(field)


def _split_body(lines, index, old_count, new_count):
    """Consume exactly one hunk body; returns ``(entries, next_index)``.

    Each entry is ``(kind, text, has_newline)``. A ``\\ No newline at end of
    file`` marker may follow exactly one applicable body line and binds that
    line to the unterminated state; a marker is only valid on the last line of
    its side (the old side for `` ``/``-``, the new side for `` ``/``+``), and at
    most one marker may apply per side. Orphan, duplicate and nonterminal
    markers are grammar errors (R1/C10), so a base line without a trailing
    newline is only matched by a patch that declares the terminal marker.
    """
    entries: list[tuple[str, str, bool]] = []
    marked: list[int] = []
    old_seen = new_seen = 0
    while old_seen < old_count or new_seen < new_count:
        if index >= len(lines):
            return None, index
        raw = lines[index]
        if raw.startswith("\\"):
            if raw.rstrip("\r\n") != _MARKER or not entries:
                return None, index
            marked.append(len(entries) - 1)
            index += 1
            continue
        ch = raw[:1]
        content = raw[1:]
        if ch == " ":
            entries.append((" ", content, content.endswith("\n")))
            old_seen += 1
            new_seen += 1
        elif ch == "-":
            entries.append(("-", content, content.endswith("\n")))
            old_seen += 1
        elif ch == "+":
            entries.append(("+", content, content.endswith("\n")))
            new_seen += 1
        else:
            return None, index
        index += 1
    if old_seen != old_count or new_seen != new_count:
        return None, index
    while index < len(lines) and lines[index].startswith("\\"):
        if lines[index].rstrip("\r\n") != _MARKER or not entries:
            return None, index
        marked.append(len(entries) - 1)
        index += 1
    marked_old = marked_new = False
    for position in marked:
        kind = entries[position][0]
        if kind in (" ", "-"):
            if marked_old or any(entry[0] in (" ", "-") for entry in entries[position + 1:]):
                return None, index
            marked_old = True
        if kind in (" ", "+"):
            if marked_new or any(entry[0] in (" ", "+") for entry in entries[position + 1:]):
                return None, index
            marked_new = True
    for position in marked:
        kind, text, _ = entries[position]
        entries[position] = (kind, text, False)
    return entries, index


def _parse_patch(patch: bytes):
    """Parse a bounded unified diff into ordered file sections (C10).

    Returns a list of ``{"old", "new", "hunks"}`` or ``None`` when the grammar
    is not an exact ordinary-text patch. Empty bytes are the identity patch and
    yield an empty section list, which application treats as a no-op (R1). Each
    hunk carries its declared counts and resolved body entries, so application
    can verify both position and newline semantics rather than trusting line
    text presence.
    """
    if patch == b"":
        return []
    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.splitlines(keepends=True)
    total = len(lines)
    sections = []
    index = 0
    while index < total:
        stripped = lines[index].rstrip("\r\n")
        if stripped.startswith("diff --git ") or stripped in ("",) \
                or stripped.startswith(_PATCH_METADATA):
            index += 1
            continue
        if not stripped.startswith("--- "):
            return None
        try:
            old = _resolve_field(stripped[4:])
        except patch_syntax.PatchSyntaxError:
            return None
        index += 1
        if index >= total or not lines[index].startswith("+++ "):
            return None
        try:
            new = _resolve_field(lines[index].rstrip("\r\n")[4:])
        except patch_syntax.PatchSyntaxError:
            return None
        index += 1
        hunks = []
        while index < total:
            candidate = lines[index].rstrip("\r\n")
            if candidate.startswith("--- ") or candidate.startswith("diff --git "):
                break
            if candidate.startswith("@@ "):
                match = _HUNK_HEADER.match(candidate)
                if not match:
                    return None
                # The header grammar admits any run of digits, but Python's
                # integer-string conversion guard refuses a field longer than
                # its limit. Convert inside the parse boundary and return the
                # ordinary ``None`` rejection instead of letting the guard's
                # ValueError escape (F01/T302).
                try:
                    old_start = int(match.group(1))
                    old_count = int(match.group(2)) if match.group(2) is not None else 1
                    new_start = int(match.group(3))
                    new_count = int(match.group(4)) if match.group(4) is not None else 1
                except ValueError:
                    return None
                index += 1
                entries, index = _split_body(lines, index, old_count, new_count)
                if entries is None:
                    return None
                hunks.append({"old_start": old_start, "old_count": old_count,
                              "new_start": new_start, "new_count": new_count,
                              "entries": entries})
                continue
            if candidate.startswith(_PATCH_METADATA):
                index += 1
                continue
            return None
        if not hunks:
            return None
        sections.append({"old": old, "new": new, "hunks": hunks})
    return sections or None


def _apply_hunks(base_lines, hunks):
    """Apply parsed hunks to ``base_lines``; ``None`` on any mismatch (C10).

    The old and new coordinates are enforced independently. After copying the
    unchanged prefix, the new-file cursor must equal the hunk's declared new
    coordinate (start minus one for a nonzero new count, start for a zero count),
    so a hunk with a foreign new index is not silently accepted (R1).
    """
    out: list[str] = []
    cursor = 0
    for hunk in hunks:
        old_start = hunk["old_start"]
        old_count = hunk["old_count"]
        # The shared interval conversion gives an insertion hunk
        # (old_count == 0) the position after old line ``old_start`` and a
        # replacement hunk the position of old line ``old_start`` itself.
        try:
            start_index = patch_syntax.hunk_index(old_start, old_count)
            expected_new = patch_syntax.hunk_index(hunk["new_start"], hunk["new_count"])
        except patch_syntax.PatchSyntaxError:
            return None
        if start_index < cursor or start_index > len(base_lines):
            return None
        out.extend(base_lines[cursor:start_index])
        if len(out) != expected_new:
            return None
        cursor = start_index
        for kind, text, has_newline in hunk["entries"]:
            if kind in (" ", "-"):
                if cursor >= len(base_lines):
                    return None
                base_line = base_lines[cursor]
                base_has_newline = base_line.endswith("\n")
                base_body = base_line[:-1] if base_has_newline else base_line
                patch_body = text[:-1] if text.endswith("\n") else text
                if base_body != patch_body or base_has_newline != has_newline:
                    return None
                cursor += 1
                if kind == " ":
                    out.append(base_line)
            else:
                if has_newline:
                    out.append(text)
                else:
                    out.append(text[:-1] if text.endswith("\n") else text)
    out.extend(base_lines[cursor:])
    # A no-newline marker (or a physically unterminated final patch line) binds
    # a logical line to the unterminated state; such a line can only be the
    # *final* logical line of its side. The grammar in ``_split_body`` sees only
    # one hunk, so a later hunk, a following emitted body entry, or a copied
    # prefix/suffix can still reintroduce content after an unterminated line.
    # Enforce the whole-file invariant on the assembled result: every non-final
    # output line must end in a newline (R1/F02).
    for line in out[:-1]:
        if not line.endswith("\n"):
            return None
    return out


def apply_unified_diff(base: str, patch: bytes) -> str | None:
    """Apply one single-file unified diff to ``base`` text; ``None`` on mismatch.

    Exact insertion position, declared line counts, base text and no-newline
    semantics are all enforced; a patch whose removal/context does not match the
    base is not applicable and returns ``None`` rather than silently producing an
    unrelated result. Empty bytes are the identity patch and return ``base``
    unchanged. It never executes workload code; it is the trusted helper's
    patch-application step (C2/C10). A multi-file patch is ambiguous for this
    single-file entrypoint and is rejected.
    """
    sections = _parse_patch(patch)
    if sections is None:
        return None
    if not sections:
        return base
    if len(sections) != 1:
        return None
    section = sections[0]
    result = _apply_hunks(base.splitlines(keepends=True), section["hunks"])
    if result is None:
        return None
    if section["new"] is None and "".join(result) != "":
        # A deletion section must match the complete existing file and emit no
        # lines; a partial deletion is not an applicable patch (R1).
        return None
    return "".join(result)


def apply_patch_files(files: dict, patch: bytes):
    """Apply a complete (possibly multi-file) patch to a workspace mapping (C10).

    ``files`` maps normalized relative paths to text; the returned mapping holds
    the complete post-patch state (additions created, deletions removed) or
    ``None`` when any declared section does not apply exactly. Empty bytes are
    the identity patch and return an unmodified copy. A multi-file application is
    one all-or-nothing in-memory decision: the input mapping is never mutated and
    nothing is published unless every section validates.

    Additions require an absent admitted target, modifications an existing one,
    and deletions must match the complete existing file and emit zero lines.
    Duplicate or renamed/copied targets are rejected. The caller grades this
    complete result through the pack oracle rather than a substring search.
    """
    sections = _parse_patch(patch)
    if sections is None:
        return None
    result = dict(files)
    seen: set = set()
    for section in sections:
        old = section["old"]
        new = section["new"]
        if old is None and new is None:
            return None
        if old is not None and new is not None and old != new:
            # A section whose old and new targets differ is a rename/copy, which
            # this ordinary-text grammar does not admit (R1).
            return None
        target = new if new is not None else old
        if target is None or target in seen:
            return None
        seen.add(target)
        if new is None:
            # Deletion: the base must currently hold the target and the section
            # must remove every remaining line.
            if target not in result:
                return None
            applied = _apply_hunks(result[target].splitlines(keepends=True), section["hunks"])
            if applied is None or "".join(applied) != "":
                return None
            del result[target]
            continue
        if old is None:
            # Addition: the admitted target must not already exist.
            if target in result:
                return None
            base = ""
        else:
            # Modification: the target must already exist.
            if target not in result:
                return None
            base = result[target]
        applied = _apply_hunks(base.splitlines(keepends=True), section["hunks"])
        if applied is None:
            return None
        result[target] = "".join(applied)
    return result


def _patch_targets(patch: bytes) -> list[str]:
    """Return the normalized target paths declared by a unified diff (C2)."""
    sections = _parse_patch(patch)
    if not sections:
        return []
    targets: list[str] = []
    for section in sections:
        target = section["new"] or section["old"]
        if target is not None and target not in targets:
            targets.append(target)
    return targets


def _harness_fd_digest(fd: int, limit: int):
    """Stream one open regular file into SHA-256 without holding it in memory."""
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("binary exceeds the observation bound")
        digest.update(chunk)
    return digest.hexdigest(), total


def _open_harness_binary(raw: str) -> int:
    """Open the admitted binary once, refusing links at every component.

    The returned descriptor is the file that is hashed and executed; a later
    path swap cannot change either the recorded digest or the bytes run. Every
    component below the harness root is opened with ``O_NOFOLLOW``.
    """
    root = Path(HARNESS_BINARY_ROOT)
    path = Path(raw)
    relative = path.relative_to(root)
    if (not relative.parts
            or any(part in ("", ".", "..") for part in relative.parts)):
        raise ValueError("binary path is not normalized")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_fd = open_dir_nofollow(root)
    try:
        for part in relative.parts[:-1]:
            try:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | nofollow | cloexec,
                                  dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError("binary path crosses a link or non-directory") from exc
                raise
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            return os.open(relative.parts[-1], os.O_RDONLY | nofollow | cloexec,
                           dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("binary path is a symlink") from exc
            raise
    finally:
        os.close(dir_fd)


def _helper_harness_identity(request, environ=None) -> dict:
    """Hash and version the admitted harness binary inside the sandbox.

    The helper observes only what it can read at the admitted path. It refuses a
    path outside the image's harness directory, a link at any component, a
    non-regular file and an oversized read. The same descriptor provides both the
    digest and the executed bytes, so a path swap cannot pair one file's hash
    with another file's version. A hash that succeeded is returned even when the
    version probe did not, so the envelope can record the known half and mark the
    comparison ``unknown`` rather than throwing the observation away.
    """
    import subprocess

    raw = request.get("binary_path") if isinstance(request, dict) else None
    result = {"observed": False,
              "binary_path": raw if isinstance(raw, str) else None,
              "source": "in-sandbox-observation"}
    if not (isinstance(raw, str) and raw.startswith(HARNESS_BINARY_ROOT + "/")):
        result["reason"] = "binary path is not under the admitted harness directory"
        return result
    relative = raw[len(HARNESS_BINARY_ROOT) + 1:]
    parts = relative.split("/") if relative else []
    if not parts or any(part in ("", ".", "..") for part in parts):
        result["reason"] = "binary path is not normalized"
        return result
    try:
        fd = _open_harness_binary(raw)
    except ValueError as exc:
        result["reason"] = str(exc)
        return result
    except OSError as exc:
        result["reason"] = "binary is unreadable: " + type(exc).__name__
        return result
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            result["reason"] = "binary is absent or not a regular file"
            return result
        try:
            digest, total = _harness_fd_digest(fd, MAX_HARNESS_BINARY_BYTES)
        except ValueError as exc:
            result["reason"] = str(exc)
            return result
        except OSError as exc:
            result["reason"] = "binary is unreadable: " + type(exc).__name__
            return result
        result.update({"sha256": digest, "bytes": total})
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            completed = subprocess.run(
                ["/proc/self/fd/%d" % fd, "--version"],
                # The probe gets no helper request, credential or ambient state.
                env={"PATH": "/usr/local/bin:/usr/bin:/bin"},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=HARNESS_VERSION_TIMEOUT_SECONDS, check=False, pass_fds=(fd,))
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["reason"] = "version command failed: " + type(exc).__name__
            return result
    finally:
        os.close(fd)
    raw_output = (completed.stdout or b"")[:4096]
    text = raw_output.decode("utf-8", "replace")
    output = " ".join(text.split())[:512]
    if output:
        result["version_output"] = output
    if completed.returncode != 0:
        result["reason"] = "version command exited nonzero"
        return result
    match = _HARNESS_VERSION.search(text)
    if match is None:
        result["reason"] = "version output has no version"
        return result
    result.update({"observed": True, "version": match.group(1)})
    return result


def run_helper(environ=None, *, stdout=None) -> int:
    """Trusted helper entrypoint consuming ``CE29_HELPER_REQUEST`` (C2).

    The request travels as bounded environment (the retained process route has
    no separate stdin field). This helper runs inside the isolated sandbox, never
    on the host, and inspects uploaded artifacts / applies the submitted patch
    by bounded local file reads.
    """
    environ = environ if environ is not None else os.environ
    raw = environ.get(HELPER_ENV)
    if not raw:
        sys.stderr.write("no " + HELPER_ENV + "\n")
        return 2
    try:
        envelope = json.loads(raw)
    except ValueError:
        sys.stderr.write("malformed helper request\n")
        return 2
    role = envelope.get("role")
    request = envelope.get("request") or {}
    if role == "inspection":
        response = _helper_inspection(request, environ)
    elif role == "verifier":
        response = _helper_verify(request, environ)
    elif role in ("supervision", "writer-exclusion", "retention"):
        response = _helper_observation(role, request, environ)
    elif role == "harness-identity":
        response = _helper_harness_identity(request, environ)
    elif role == "native-discovery":
        from context_eval.contained.opencode_state import capture_native
        layout = {}
        if request.get("harness") == "codex":
            from context_eval.contained.opencode_state import CODEX_LAYOUT
            layout = {"layout": CODEX_LAYOUT}
        roots = request.get("roots")
        if (request.get("writer_exited") is not True or not isinstance(roots, dict)
                or not isinstance(request.get("admitted_roots"), list)
                or set(roots.values()) != set(request["admitted_roots"])):
            sys.stderr.write("native capture lacks owned exit/admitted roots\n")
            return 2
        try:
            response = capture_native(roots, request["capture_root"], request["graph"],
                                      entry_limit=request["entry_limit"], byte_limit=request["byte_limit"],
                                      **layout)
        except (ValueError, OSError, TypeError, KeyError):
            sys.stderr.write("native capture incomplete\n")
            return 2
    else:
        sys.stderr.write("unknown helper role: " + str(role) + "\n")
        return 2
    (stdout or sys.stdout).write(json.dumps(response) + "\n")
    return 0


def _helper_observation(role, request, environ) -> dict:
    """Trusted local observation for supervision/writer-exclusion/retention (C2).

    These are the maintained helper roles the runtime recipe declares. Each
    performs a bounded local check and reports only what it can actually observe;
    a control it cannot observe (hosted enforcement) is reported as unenforced
    rather than fabricated as success.
    """
    if role == "supervision":
        # A plain in-sandbox helper has no observable cgroup/quota primitive
        # here, so it refuses to claim enforcement. Hosted enforcement remains a
        # T205 observation.
        return {"enforced": False, "reason": "no-observable-enforcement",
                "source": "trusted-helper"}
    if role == "writer-exclusion":
        # A sandbox open result is not host writer exclusion: an absent target is
        # ENOENT, not a denial, and a present target is sandbox state, not the
        # controller's sealed copy. This role can only report that it cannot
        # establish host exclusion (R4/T305).
        return {"path": str(request.get("path") or ""), "attempted": True,
                "denied": False, "supported": False,
                "source": "helper-cannot-establish-host-exclusion"}
    # retention: a sandbox rehash of sandbox files is not a host acknowledgment of
    # the controller's durable retained bytes. This role refuses to acknowledge
    # (R4/T305).
    return {"acknowledged": False, "supported": False,
            "manifest_sha256": request.get("manifest_sha256"),
            "attempt_id": request.get("attempt_id"),
            "source": "helper-cannot-acknowledge-host-retention"}


def read_bounded_bytes(path, max_bytes) -> bytes:
    from context_eval.contained.safety import read_bounded

    return read_bounded(path, max_bytes)


def _invoke_bounded_inspector(command, encoded: bytes, deadline: float):
    """Run the pinned inspector under one bounded stdout/stderr exchange.

    Stdout and stderr share the inspector byte budget, input delivery is
    nonblocking under the same deadline, and the owned process group is
    terminated and reaped on overflow or timeout (T308/R2). The child's stdout
    is returned only when the exchange completed, the group is gone, the exit
    status is zero and stderr stayed empty. No byte beyond the budget is read;
    at the cap, kernel pipe state distinguishes queued overflow from a drained
    writer (F02).
    """
    import os
    import selectors
    import subprocess
    import time

    try:
        proc = subprocess.Popen(list(command), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return None

    stdout = bytearray()
    delivered = 0
    overflow = False
    timed_out = False
    unobserved = False
    stderr_seen = False
    group_confirmed = True
    pgid = proc.pid
    try:
        if not _deliver_request(proc, encoded, deadline):
            timed_out = True
        try:
            proc.stdin.close()
        except OSError:
            pass
        selector_engine = selectors.DefaultSelector()
        names = {}
        try:
            for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                if stream is None:
                    continue
                fd = stream.fileno()
                names[fd] = name
                selector_engine.register(fd, selectors.EVENT_READ)
            while selector_engine.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector_engine.select(timeout=min(remaining, 0.05))
                for key, _ in events:
                    fd = key.fd
                    room = _INSPECTOR_OUTPUT_BYTES - delivered
                    if room <= 0:
                        queued = _pipe_queued_bytes(fd)
                        if queued is None:
                            unobserved = True
                            break
                        if queued > 0:
                            overflow = True
                            break
                        if _pipe_hung_up(fd):
                            selector_engine.unregister(fd)
                        continue
                    chunk = os.read(fd, min(room, 65536))
                    if not chunk:
                        selector_engine.unregister(fd)
                        continue
                    delivered += len(chunk)
                    if names[fd] == "stdout":
                        stdout.extend(chunk)
                    else:
                        # A valid inspector writes nothing to stderr; do not
                        # retain an error stream while waiting for it to grow.
                        stderr_seen = True
                        break
                if stderr_seen or overflow or unobserved:
                    break
        finally:
            selector_engine.close()
        if (not timed_out and not overflow and not unobserved and not stderr_seen
                and proc.poll() is None):
            remaining = deadline - time.monotonic()
            if remaining > 0:
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        group_confirmed = _terminate_process_group(proc, pgid)
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    if (timed_out or overflow or unobserved or stderr_seen
            or not group_confirmed or proc.returncode != 0):
        return None
    return bytes(stdout)


def _run_pinned_graph_inspection(request, root, inspector):
    """Execute the declared pinned synthetic inspector as one bounded exchange.

    The synthetic closed-graph profile is serviceable only through this pinned
    external witness: the product never fabricates a session-graph result
    (T308). The declaration is hash-bound to the exact helper bytes, the child
    runs in its own bounded process group, and its reply is accepted only when
    it echoes the request's correlated identity fields and the inspector's own
    marker proves this request was actually observed. Returns the inspector's
    reply dict, or None when the pinned witness cannot be executed or
    correlated.
    """
    import time

    if inspector.get("kind") != SYNTHETIC_GRAPH_INSPECTOR_KIND:
        return None
    command = inspector.get("command")
    if (not isinstance(command, list) or len(command) != 2
            or any(not isinstance(part, str) for part in command)):
        return None
    digest = inspector.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        return None
    script = Path(command[1])
    try:
        if script.is_symlink() or not script.is_file():
            return None
        if _sha(script.read_bytes()) != digest:
            return None
        # The pinned witness is invoked in isolation with the request on stdin
        # and its own marker file as invocation proof (README/T308).
        submitted = dict(request)
        submitted["fixture_root"] = str(root)
        encoded = json.dumps(submitted, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > DEFAULT_PACK_INPUT_BYTES:
            return None
        marker = root / "graph-observed.json"
        if marker.exists():
            marker.unlink()
    except OSError:
        return None
    deadline = time.monotonic() + _INSPECTOR_DEADLINE_SECONDS
    stdout = _invoke_bounded_inspector(command, encoded, deadline)
    if stdout is None:
        return None
    try:
        if time.monotonic() > deadline:
            return None
        reply = json.loads(stdout)
    except (OSError, ValueError):
        return None
    if not isinstance(reply, dict):
        return None
    for field in _INSPECTION_IDENTITY_FIELDS:
        if field not in reply or reply.get(field) != request.get(field):
            return None
    try:
        witness = json.loads(read_bounded_bytes(marker, 65536))
    except (OSError, ValueError):
        return None
    if (not isinstance(witness, dict)
            or witness.get("request_id") != request.get("request_id")
            or witness.get("consistent") is not reply.get("consistent")):
        return None
    return reply


def _helper_inspection(request, environ) -> dict:
    """Inspect captured identities, plus the explicitly selected native schema.

    The helper emits the profile it actually supports and constructs the
    structured source binding from the inventory it processed, rather than
    echoing a caller-supplied binding. A request for an unsupported profile is
    refused, never silently accepted. The native profile additionally consumes
    the expected graph and prompts in the fresh verifier. File-integrity checks
    alone never masquerade as a native session-graph or SQLite result.
    """
    request_id = request.get("request_id")
    profile = request.get("profile")
    root = Path(environ.get("CE29_INSPECTION_ROOT", "/inspection"))
    inventory = request.get("inventory") or {}
    # The synthetic closed-graph profile is serviceable only through a declared
    # pinned external inspector; anything else stays refused, never echoed (R2).
    inspector_decl = request.get("inspector")
    synthetic = (isinstance(inspector_decl, dict)
                 and inspector_decl.get("kind") == SYNTHETIC_GRAPH_INSPECTOR_KIND)
    if profile not in SUPPORTED_INSPECTION_PROFILES and not synthetic:
        # Refuse a requested unsupported profile instead of echoing it.
        return {
            "protocol": dict(PROTOCOL),
            "operation": "inspect",
            "request_id": request_id,
            "attempt_id": request.get("attempt_id"),
            "session_id": request.get("session_id"),
            "task_id": request.get("task_id"),
            "profile": None,
            "inventory_sha256": None,
            "source_binding": None,
            "outcome": "error",
            "consistent": False,
            "source": "trusted-inspection",
            "notes": ["inspection-profile-unsupported"],
        }
    consistent = True
    for rel, identity in inventory.items():
        safe_parts = str(rel).split("/")
        if any(part in ("", ".", "..") for part in safe_parts):
            consistent = False
            break
        target = root.joinpath(*safe_parts)
        try:
            if target.is_symlink() or not target.is_file():
                consistent = False
                break
            data = target.read_bytes()
        except OSError:
            consistent = False
            break
        if isinstance(identity, dict) and (
                identity.get("size") != len(data)
                or identity.get("sha256") != _sha(data)):
            consistent = False
            break
    inventory_sha256 = inventory_identity(inventory)
    witness = None
    if consistent and profile in NATIVE_WITNESS_PROFILES:
        if profile == CODEX_ROLLOUT_PROFILE:
            from context_eval.contained.opencode_state import inspect_rollout as inspect_native
        else:
            from context_eval.contained.opencode_state import inspect_database as inspect_native
        try:
            witness = inspect_native(root, request.get("native_expected") or {})
        except ValueError:
            consistent = False
    if synthetic:
        if not consistent:
            # Corrupt declared bytes deliberately refuse before inspection;
            # the file-integrity refusal is never masked as a graph result.
            result = {
                "protocol": dict(PROTOCOL),
                "operation": "inspect",
                "request_id": request_id,
                "attempt_id": request.get("attempt_id"),
                "session_id": request.get("session_id"),
                "task_id": request.get("task_id"),
                "profile": profile,
                "inventory_sha256": inventory_sha256,
                "source_binding": None,
                "outcome": "success",
                "consistent": False,
                "source": "trusted-inspection",
            }
            return result
        wired = _run_pinned_graph_inspection(request, root, inspector_decl)
        if wired is None:
            # A declared pinned witness that cannot be executed or correlated
            # is a refusal, never a silently file-integrity-only success.
            return {
                "protocol": dict(PROTOCOL),
                "operation": "inspect",
                "request_id": request_id,
                "attempt_id": request.get("attempt_id"),
                "session_id": request.get("session_id"),
                "task_id": request.get("task_id"),
                "profile": profile,
                "inventory_sha256": inventory_sha256,
                "source_binding": None,
                "outcome": "error",
                "consistent": False,
                "source": "trusted-inspection",
                "notes": ["pinned-graph-inspector-unavailable"],
            }
        return wired
    result = {
        "protocol": dict(PROTOCOL),
        "operation": "inspect",
        "request_id": request_id,
        "attempt_id": request.get("attempt_id"),
        "session_id": request.get("session_id"),
        "task_id": request.get("task_id"),
        "profile": profile,
        "inventory_sha256": inventory_sha256,
        "source_binding": {
            "category": "trusted-inspector",
            "operation": "inspect",
            "profile": profile,
            "inventory_sha256": inventory_sha256,
            "request_id": request_id,
        },
        "outcome": "success",
        "consistent": consistent,
        "source": "trusted-inspection",
    }
    if profile in NATIVE_WITNESS_PROFILES:
        native_expected = request.get("native_expected")
        result["source_binding"]["native_expected_sha256"] = _sha(
            json.dumps(native_expected, sort_keys=True, separators=(",", ":")).encode())
        result["native_witness"] = witness
    return result


def _tree_digest(root: Path) -> str:
    """Recompute the complete relative-path -> content-digest set of ``root`` (C2).

    The helper measures the actual uploaded files rather than echoing a
    caller-supplied identity, so a fabricated task/sealed digest cannot be
    accepted by the workflow's correlation check.
    """
    hashes: dict[str, str] = {}
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                rel = path.relative_to(root).as_posix()
                hashes[rel] = _sha(path.read_bytes())
    return _sha(json.dumps(hashes, sort_keys=True).encode())


def _workspace_text(root: Path) -> dict:
    files: dict = {}
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                rel = path.relative_to(root).as_posix()
                try:
                    files[rel] = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return {}
    return files


def _resolve_check_path(request, verifier_root: Path) -> Path:
    selector = str(request.get("sealed_selector") or "/verifier/checks/expected.txt")
    if selector.startswith("/verifier/"):
        return verifier_root / selector[len("/verifier/"):]
    return Path(selector)


def _pack_command(request, environ, verifier_root: Path):
    """Resolve the provisioned pack-owned verifier command, or ``None`` (C2)."""
    command = request.get("pack_command") or environ.get("CE29_PACK_COMMAND")
    if isinstance(command, str) and command:
        import shlex as _shlex
        return _shlex.split(command)
    if isinstance(command, (list, tuple)) and command:
        return [str(part) for part in command]
    manifest = request.get("pack_manifest_path") or environ.get("CE29_PACK_MANIFEST")
    candidates = []
    if manifest:
        candidates.append(Path(manifest))
    candidates.append(verifier_root / "context-eval.pack.yaml")
    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
            from context_eval.pack_contract import PackManifest
            from context_eval.pack_manifest import validate_manifest

            result = validate_manifest(candidate.parent, candidate.name)
            if isinstance(result, PackManifest) and result.command:
                return list(result.command)
        except Exception:
            continue
    return None


def _group_reasons(primary: str, group_confirmed: bool) -> list[str]:
    """Keep the specific unavailability cause, adding honest group uncertainty."""
    reasons = [primary]
    if not group_confirmed:
        reasons.append("pack-verifier-group-unconfirmed")
    return reasons


def _pipe_queued_bytes(fd) -> int | None:
    """Bytes immediately readable on a pipe, or ``None`` when unobservable.

    Used only at the shared cap to distinguish queued output (a limit failure)
    from a drained, closed writer without issuing a cap+1 read (R2/T303 F02).
    """
    import array
    import fcntl
    import termios

    buf = array.array("i", [0])
    try:
        fcntl.ioctl(fd, termios.FIONREAD, buf, True)
    except (OSError, ValueError):
        return None
    return int(buf[0])


def _pipe_hung_up(fd) -> bool:
    """True when the pipe writer has closed (HUP/ERR) with no queued data.

    EOF makes a read end *readable*; readability alone must never be read as
    overflow. Poll HUP/ERR state distinguishes a drained closed writer from a
    quiet, still-open one (R2/T303 F02).
    """
    import select

    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    try:
        events = poller.poll(0)
    except OSError:
        return False
    for _fd, mask in events:
        if mask & (select.POLLHUP | select.POLLERR):
            return True
    return False


def _terminate_process_group(proc, pgid: int | None = None) -> bool:
    """Kill and confirm the pack child's whole process group (R2/R5).

    ``pgid`` is captured at spawn time (``start_new_session=True`` makes the
    child its own group leader), so the group can still be terminated after the
    leader has exited. ``proc.poll()`` being set proves only that the leader is
    gone, never that a descendant did not survive it. Returns ``True`` when the
    owned group is observed empty and ``False`` when that could not be
    confirmed, so the caller can report uncertainty honestly instead of
    claiming a group stop it did not observe.
    """
    import os
    import signal
    import time

    if pgid is None:
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        try:
            proc.wait(timeout=0.05)
        except Exception:
            pass
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            # Cannot observe the group state at all: report uncertainty.
            return False
    return False


def _deliver_request(proc, data: bytes, deadline: float) -> bool:
    """Write the pack request within the shared deadline, bounded and nonblocking.

    A child that never reads its stdin must not let the writer block past the
    deadline; delivery stops at the deadline and reports incompleteness.
    """
    import fcntl
    import os
    import select
    import time

    fd = proc.stdin.fileno()
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    offset = 0
    try:
        while offset < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            _, writable, _ = select.select([], [fd], [], min(remaining, 0.05))
            if not writable:
                continue
            try:
                offset += os.write(fd, data[offset:offset + 65536])
            except BlockingIOError:
                continue
            except OSError:
                return False
        return True
    finally:
        fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def _invoke_pack(command, request, *, verifier_root: Path, applied_root: Path,
                 candidate: bytes, checks: bytes, pack_root: Path | None = None):
    """Run the pack-owned ``verify`` operation under one bounded binary exchange.

    The neutral JSON process boundary is preserved: one request on stdin, one
    JSON response on stdout, correlated by protocol/operation/request id before
    its verdict is accepted. Stdout and stderr share a single byte budget and a
    single monotonic deadline, input delivery is bounded too, and the product
    terminates and reaps its own process group on timeout or budget overflow so
    a child cannot evade the deadline. Returns ``(verdict, reasons)`` where
    ``verdict`` is ``True``/``False`` only for a genuine correlated verdict and
    ``None`` means ungraded/unavailable (R2).
    """
    import os
    import selectors
    import subprocess
    import time

    request_id = request.get("request_id") or ("verify-" + _sha(candidate + checks)[:24])
    selector = _resolve_check_path(request, verifier_root)
    payload = {
        "protocol": request.get("protocol") or dict(PROTOCOL),
        "request_id": request_id,
        "operation": "verify",
        "run_id": request.get("run_id"),
        "resolved_pack": request.get("resolved_pack") or {},
        "fixture": request.get("fixture") or {},
        "task": request.get("task") or {},
        "workspace": {"kind": "verifier", "root": str(applied_root),
                      "applied_root": str(applied_root)},
        "normalized_artifacts": request.get("normalized_artifacts") or {
            "candidate_sha256": _sha(candidate), "checks_sha256": _sha(checks)},
        "execution_result": request.get("execution_result") or {"status": "captured"},
        "transcript_links": list(request.get("transcript_links") or []),
        "captured_patch": str(verifier_root / "candidate.patch"),
        "sealed_selector": str(selector),
    }
    encoded = json.dumps(payload).encode("utf-8")
    try:
        timeout = float(request.get("pack_timeout_seconds") or 30)
    except (TypeError, ValueError):
        return None, ["pack-verifier-unavailable"]
    if not timeout > 0:
        return None, ["pack-verifier-unavailable"]
    output_cap = request.get("pack_output_bytes")
    if type(output_cap) is not int or output_cap <= 0:
        output_cap = DEFAULT_PACK_OUTPUT_BYTES
    input_cap = request.get("pack_input_bytes")
    if type(input_cap) is not int or input_cap <= 0:
        input_cap = DEFAULT_PACK_INPUT_BYTES
    if len(encoded) > input_cap:
        return None, ["pack-input-limit"]
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(list(command), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                cwd=str(pack_root or verifier_root), start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return None, ["pack-verifier-unavailable"]

    stdout = bytearray()
    delivered = 0
    overflow = False
    timed_out = False
    unobserved = False
    group_confirmed = True
    # ``start_new_session=True`` makes the child its own group leader, so its
    # pid is the owned group id even after the leader itself has exited.
    pgid = proc.pid
    try:
        if not _deliver_request(proc, encoded, deadline):
            timed_out = True
        try:
            proc.stdin.close()
        except OSError:
            pass
        selector_engine = selectors.DefaultSelector()
        names = {}
        try:
            for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                if stream is None:
                    continue
                fd = stream.fileno()
                names[fd] = name
                selector_engine.register(fd, selectors.EVENT_READ)
            while selector_engine.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector_engine.select(timeout=min(remaining, 0.05))
                for key, _ in events:
                    fd = key.fd
                    room = output_cap - delivered
                    if room <= 0:
                        # At the shared cap, distinguish queued bytes from a
                        # drained closed writer using kernel pipe state; an
                        # exhausted cap is a valid EOF, not an automatic
                        # overflow, and no byte past the cap is read (F02).
                        queued = _pipe_queued_bytes(fd)
                        if queued is None:
                            unobserved = True
                            break
                        if queued > 0:
                            overflow = True
                            break
                        if _pipe_hung_up(fd):
                            selector_engine.unregister(fd)
                        # Zero queued without HUP stays pending under the same
                        # deadline; readability here is EOF, not extra data.
                        continue
                    chunk = os.read(fd, min(room, 65536))
                    if not chunk:
                        # A positive-length read returning no bytes is a real
                        # EOF; a zero-length read is never issued.
                        selector_engine.unregister(fd)
                        continue
                    delivered += len(chunk)
                    if names[fd] == "stdout":
                        stdout.extend(chunk)
                if overflow or unobserved:
                    break
        finally:
            selector_engine.close()
        if not timed_out and not overflow and not unobserved and proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        # Always terminate the owned group: a set leader poll() only proves the
        # leader is gone, never that a descendant did not survive it.
        group_confirmed = _terminate_process_group(proc, pgid)
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    if unobserved:
        return None, ["pack-verifier-output-unknown"]
    if timed_out:
        return None, _group_reasons("pack-verifier-timeout", group_confirmed)
    if overflow:
        return None, _group_reasons("pack-verifier-output-limit", group_confirmed)
    if not group_confirmed:
        return None, ["pack-verifier-group-unconfirmed"]
    if proc.returncode != 0:
        return None, ["pack-verifier-failed"]
    lines = [line for line in stdout.decode("utf-8", errors="replace").splitlines()
             if line.strip()]
    if len(lines) != 1:
        return None, ["pack-verifier-malformed"]
    try:
        reply = json.loads(lines[0])
    except ValueError:
        return None, ["pack-verifier-malformed"]
    if not isinstance(reply, dict):
        return None, ["pack-verifier-malformed"]
    if reply.get("protocol") != payload["protocol"]:
        return None, ["pack-verifier-uncorrelated"]
    if reply.get("operation") != "verify" or reply.get("request_id") != request_id:
        return None, ["pack-verifier-uncorrelated"]
    if reply.get("outcome") != "success":
        return None, ["pack-verifier-failed"]
    result = reply.get("result")
    if not isinstance(result, dict):
        return None, ["pack-verifier-malformed"]
    verdicts = result.get("verdicts")
    if not isinstance(verdicts, dict):
        return None, ["pack-verifier-no-verdict"]
    functional = verdicts.get("functional")
    if type(functional) is not bool:
        return None, ["pack-verifier-no-verdict"]
    return functional, []


def network_isolation_observation(environ) -> dict:
    """What the in-namespace probe reported, or an explicit unobserved result.

    The grading helper runs inside ``bwrap --unshare-net``; the wrapper writes
    one literal-IP connection attempt to ``CE29_NETNS_OBSERVATION`` before the
    helper starts. The helper echoes it so the controller can record what was
    observed rather than trusting the request. An absent, malformed or
    unrecognized observation stays ``unobserved`` and cannot qualify an attempt.
    """
    unobserved = {"target": _NETNS_TARGET, "result": "unobserved",
                  "enforced_by": "bwrap --unshare-net", "source": "in-namespace-probe",
                  "reason": "no in-namespace observation"}
    raw = environ.get(NETNS_OBSERVATION_ENV)
    if not isinstance(raw, str) or not raw.strip():
        return unobserved
    try:
        value = json.loads(raw)
    except ValueError:
        return {**unobserved, "reason": "malformed in-namespace observation"}
    if not isinstance(value, dict) or value.get("result") not in ("blocked", "reachable"):
        return {**unobserved, "reason": "invalid in-namespace observation"}
    observed = {"target": value.get("target") or _NETNS_TARGET,
                "result": value["result"],
                "enforced_by": value.get("enforced_by") or "bwrap --unshare-net",
                "source": "in-namespace-probe"}
    error = value.get("error")
    if isinstance(error, str) and error:
        observed["error"] = error
    return observed


def _helper_verify(request, environ) -> dict:
    verifier_root = Path(environ.get("CE29_VERIFIER_ROOT", "/verifier"))
    candidate = (verifier_root / "candidate.patch").read_bytes()
    check_path = _resolve_check_path(request, verifier_root)
    checks = check_path.read_bytes()
    task_root = verifier_root / "task"
    # Apply the *complete* declared patch to the task tree with exact base/file/
    # newline effects, then grade the complete result through the pack-owned
    # verification operation. Text presence is never a verdict (C2/C10).
    files = _workspace_text(task_root)
    applied = apply_patch_files(files, candidate)
    functional = None
    ungraded = False
    notes: list[str] = []
    pack_sha = None
    if applied is None:
        # An inapplicable/unsafe patch is rejected as an invalid submission and
        # can never be reported as an ordinary wrong answer (R2).
        notes.append("patch-not-applicable")
        ungraded = True
    else:
        from context_eval.contained.safety import assert_no_link_ancestors, safe_write_bytes

        applied_root = verifier_root / "worktree"
        assert_no_link_ancestors(verifier_root)
        # A fresh verifier owns exactly one application; never overwrite prior work.
        applied_root.mkdir()
        for rel, text in applied.items():
            safe_write_bytes(applied_root, rel, text.encode("utf-8"))
        pack_root = None
        if "pack_assets" in request:
            from context_eval.contained.pack_assets import measure_pack

            pack_root = verifier_root / "pack"
            try:
                pack_files, manifest = measure_pack(request["pack_assets"], pack_root, exact=True,
                                                    **request["pack_limits"])
                pack_sha = _sha(json.dumps({rel: {"size": len(data), "sha256": _sha(data)}
                                          for rel, data in pack_files.items()}, sort_keys=True).encode())
                command = list(manifest.command)
                request = dict(request)
                if manifest.deadline_seconds is not None:
                    request["pack_timeout_seconds"] = min(
                        request.get("pack_timeout_seconds", 30), manifest.deadline_seconds)
            except (OSError, ValueError, TypeError, KeyError):
                command = None
                notes.append("pack-bundle-invalid")
        else:
            command = _pack_command(request, environ, verifier_root)
        if not command:
            notes.append("pack-verifier-unavailable")
            ungraded = True
        else:
            functional, reasons = _invoke_pack(command, request, verifier_root=verifier_root,
                                              applied_root=applied_root, candidate=candidate,
                                              checks=checks, pack_root=pack_root)
            if functional is None:
                ungraded = True
                notes.extend(reasons)
    # Recomputed identities bind the complete uploaded sets, not the requested
    # values (C2).
    task_sha = _tree_digest(task_root)
    sealed_sha = _tree_digest(verifier_root / "checks")
    result = {
        "candidate_sha256": _sha(candidate),
        "checks_sha256": _sha(checks),
        "task_sha256": task_sha,
        "sealed_sha256": sealed_sha,
    }
    if "pack_assets" in request:
        result["pack_sha256"] = pack_sha
    # Only an actually graded boolean becomes a functional verdict; an
    # unavailable/error exchange carries no verdict at all, so it can never be
    # normalized into a failed answer (R2).
    if not ungraded:
        result["verdicts"] = {"functional": functional}
    return {
        "protocol": dict(PROTOCOL),
        "operation": "verify",
        "request_id": request.get("request_id"),
        "outcome": "error" if ungraded else "success",
        "result": result,
        "notes": notes,
        "network_isolation": network_isolation_observation(environ),
    }


def _load_json(path: Path):
    return json.loads(Path(path).read_bytes())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--request", required=True)
    check.add_argument("--response", required=True)
    check.add_argument("--candidate", required=True)
    check.add_argument("--checks", required=True)
    inspect = sub.add_parser("inspect")
    inspect.add_argument("--response", required=True)
    sub.add_parser("helper")
    args = parser.parse_args(argv)
    if args.command == "helper":
        return run_helper()
    if args.command == "check":
        request = _load_json(args.request)
        reply = _load_json(args.response)
        candidate = Path(args.candidate).read_bytes()
        checks = Path(args.checks).read_bytes()
        verdict, notes = parse_pack_response(request, candidate, checks, reply)
        sys.stdout.write(json.dumps({"verdict": verdict, "notes": notes}) + "\n")
        return 0
    reply = _load_json(args.response)
    consistent, notes = parse_inspection_response(reply)
    sys.stdout.write(json.dumps({"consistent": consistent, "notes": notes}) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
