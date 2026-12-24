"""Pinned OpenCode 2.0.26 database inspection in the fresh verifier sandbox.

The controller never imports a workload database into its own SQLite process.
Only bounded captured copies in the credential-free verifier reach this helper.
The API graph and submitted prompt identities are independent expected inputs;
filename/hash integrity alone cannot establish native-session completeness.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import struct
import time
from pathlib import Path

from context_eval.contained.safety import open_dir_nofollow, safe_relative, safe_write_bytes

PROFILE = "opencode-sqlite-2.0.26-v1"
_COLUMNS = {
    "session_v2": set(
        "id project_id workspace_id parent_id fork_session_id fork_boundary slug directory path title version share_url summary_additions summary_deletions summary_files summary_diffs metadata cost tokens_input tokens_output tokens_reasoning tokens_cache_read tokens_cache_write revert permission agent model time_created time_updated time_idle time_viewed idle_outcome time_compacting time_archived time_suspended resume_attempts".split()
    ),
    "session_message": set("id session_id type seq time_created time_updated data".split()),
    "session_pending": set("id session_id type data delivery admitted_seq time_created".split()),
    "session_inbox": set("id session_id type payload delivery enqueued_seq time_created".split()),
}


def _regular_bytes(path, cap, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > cap:
            raise ValueError("native member type/size invalid")
        parts, total = [], 0
        while True:
            data = os.read(fd, min(65536, cap - total + 1))
            if not data:
                break
            total += len(data)
            if total > cap:
                raise ValueError("native member exceeded byte cap")
            parts.append(data)
        after = os.fstat(fd)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("native member changed during read")
        return b"".join(parts)
    except OSError as exc:
        raise ValueError("native member unavailable") from exc
    finally:
        os.close(fd)


def _wal_checksum(data, byte_order, initial=(0, 0)):
    if len(data) % 8:
        raise ValueError("native WAL checksum alignment invalid")
    first, second = initial
    for left, right in struct.iter_unpack(byte_order + "II", data):
        first = (first + left + second) & 0xFFFFFFFF
        second = (second + right + first) & 0xFFFFFFFF
    return first, second


def _validate_wal(data):
    # SQLite can ignore a damaged WAL and read an older main DB. Explicitly
    # validate its header and every frame, never silently certify that fallback.
    if not data:
        return
    if len(data) < 32:
        raise ValueError("native WAL header truncated")
    magic, version, page_size = struct.unpack(">III", data[:12])
    if magic not in (0x377F0682, 0x377F0683) or version != 3007000:
        raise ValueError("native WAL header invalid")
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        raise ValueError("native WAL page size invalid")
    if (len(data) - 32) % (page_size + 24):
        raise ValueError("native WAL frame truncated")
    order = "<" if magic == 0x377F0682 else ">"
    checksum = _wal_checksum(data[:24], order)
    if checksum != struct.unpack(">II", data[24:32]):
        raise ValueError("native WAL header checksum invalid")
    salt = data[16:24]
    for offset in range(32, len(data), page_size + 24):
        header = data[offset : offset + 24]
        if header[8:16] != salt or struct.unpack(">I", header[:4])[0] == 0:
            raise ValueError("native WAL frame identity invalid")
        checksum = _wal_checksum(header[:8], order, checksum)
        checksum = _wal_checksum(data[offset + 24 : offset + 24 + page_size], order, checksum)
        if checksum != struct.unpack(">II", header[16:24]):
            raise ValueError("native WAL frame checksum invalid")


def _expected_graph(expected):
    if not isinstance(expected, dict):
        raise ValueError("native graph expectation absent")
    graph = expected.get("graph")
    root = expected.get("root_session_id")
    if (
        not isinstance(graph, dict)
        or graph.get("version") != 1
        or graph.get("closed") is not True
        or graph.get("root_session_id") != root
        or not isinstance(graph.get("sessions"), list)
        or type(graph.get("session_count")) is not int
        or graph["session_count"] != len(graph["sessions"])
    ):
        raise ValueError("native graph expectation is not closed")
    sessions = graph["sessions"]
    if any(
        not isinstance(row, dict)
        or not isinstance(row.get("id"), str)
        or (row.get("parent_id") is not None and not isinstance(row["parent_id"], str))
        for row in sessions
    ):
        raise ValueError("native graph identity invalid")
    by_id = {row["id"]: row for row in sessions}
    if len(by_id) != len(sessions) or root not in by_id or by_id[root].get("parent_id") is not None:
        raise ValueError("native graph root/identity invalid")
    for identity in by_id:
        seen = set()
        while identity != root:
            if identity in seen or identity not in by_id:
                raise ValueError("native graph cycle or foreign root")
            seen.add(identity)
            identity = by_id[identity].get("parent_id")
    return by_id


def inspect_database(root, expected, *, row_limit=4096, byte_limit=16 << 20, seconds=3.0):
    """Return bounded native evidence, or refuse inconsistent/unknown state.

    Row, SQL work, wall-clock, native byte and cell-length bounds complement
    the verifier's separately enforced process/memory/disk/deadline limits.
    Report native records; never infer model billing or missing usage as zero.
    """
    if (
        type(row_limit) is not int
        or not 0 < row_limit <= 65536
        or type(byte_limit) is not int
        or not 0 < byte_limit <= 64 << 20
        or type(seconds) not in (int, float)
        or not math.isfinite(seconds)
        or seconds <= 0
    ):
        raise ValueError("native inspection bounds invalid")
    root = Path(root)
    path = root / "opencode.db"
    by_id = _expected_graph(expected)
    end, ticks = time.monotonic() + min(float(seconds), 10), [0]
    try:
        main = _regular_bytes(path, byte_limit)
        remaining = byte_limit - len(main)
        wal = Path(str(path) + "-wal")
        if wal.exists() or wal.is_symlink():
            data = _regular_bytes(wal, remaining)
            _validate_wal(data)
            remaining -= len(data)
        shm = Path(str(path) + "-shm")
        if shm.exists() or shm.is_symlink():
            _regular_bytes(shm, remaining)
        if time.monotonic() >= end:
            raise ValueError("native inspection deadline exhausted")
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0) as db:
            db.enable_load_extension(False)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA cache_size=-2048")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(byte_limit, 1 << 20))
            db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)

            def progress():
                ticks[0] += 1
                return int(ticks[0] > 15000 or time.monotonic() >= end)

            db.set_progress_handler(progress, 1000)
            if db.execute("PRAGMA quick_check(1)").fetchall() != [("ok",)]:
                raise ValueError("native SQLite consistency failed")
            for table, columns in _COLUMNS.items():
                entry = db.execute(
                    "SELECT type FROM sqlite_master WHERE name=?", (table,)
                ).fetchall()
                if (
                    entry != [("table",)]
                    or {r[1] for r in db.execute("PRAGMA table_info(" + table + ")")} != columns
                ):
                    raise ValueError("native schema differs from pinned version")
            rows = db.execute(
                "SELECT id,parent_id,directory,version,model,time_suspended,time_idle,idle_outcome FROM session_v2 LIMIT ?",
                (row_limit + 1,),
            ).fetchall()
            if (
                len(rows) > row_limit
                or len(rows) != len(by_id)
                or {r[0] for r in rows} != set(by_id)
            ):
                raise ValueError("native database session graph differs")
            for identity, parent, directory, version, model, running, idle, outcome in rows:
                observed = by_id[identity]
                if (
                    version != "2.0.26"
                    or parent != observed.get("parent_id")
                    or directory != observed.get("directory")
                    or json.loads(model) != observed.get("model")
                    or json.loads(model) != expected.get("model")
                    or directory != expected.get("directory")
                    or running is not None
                    or idle is None
                    or outcome != "succeeded"
                ):
                    raise ValueError("native session identity/settings/termination differs")
            for table in ("session_pending", "session_inbox"):
                if db.execute("SELECT 1 FROM " + table + " LIMIT 1").fetchone() is not None:
                    raise ValueError("native pending input remains")
            messages = db.execute(
                "SELECT id,session_id,type,seq,data FROM session_message ORDER BY session_id,seq LIMIT ?",
                (row_limit + 1,),
            ).fetchall()
            if len(messages) > row_limit:
                raise ValueError("native message row bound exceeded")
            transcript, users, active, assistant, seen, sequences = (
                [],
                [],
                None,
                False,
                set(),
                set(),
            )
            turns = expected.get("turns")
            if not isinstance(turns, list) or not turns:
                raise ValueError("native submitted-turn expectation absent")
            for identity, session, kind, seq, data in messages:
                if (
                    session not in by_id
                    or identity in seen
                    or not isinstance(identity, str)
                    or not identity.startswith("msg_")
                    or type(seq) is not int
                    or seq < 0
                    or (session, seq) in sequences
                ):
                    raise ValueError("native message session/identity differs")
                seen.add(identity)
                sequences.add((session, seq))
                item = json.loads(data)
                if not isinstance(item, dict):
                    raise ValueError("native message data invalid")
                if kind == "assistant" and item.get("model") != expected.get("model"):
                    raise ValueError("native assistant model/settings differs")
                transcript.append(
                    {**item, "id": identity, "session_id": session, "type": kind, "seq": seq}
                )
                if session != expected["root_session_id"]:
                    continue
                if kind == "user":
                    if active is not None or len(users) >= len(turns):
                        raise ValueError("native user/idle turn closure invalid")
                    turn = turns[len(users)]
                    if not isinstance(item.get("text"), str):
                        raise ValueError("native submitted prompt text invalid")
                    if identity != turn.get("message_id") or hashlib.sha256(
                        item.get("text", "").encode()
                    ).hexdigest() != turn.get("text_sha256"):
                        raise ValueError("native submitted prompt differs")
                    users.append(identity)
                    active, assistant = identity, False
                elif kind == "assistant" and active is not None:
                    assistant = True
                elif kind == "idle" and active is not None:
                    if item.get("outcome") != "succeeded" or not assistant:
                        raise ValueError("native turn completion unavailable")
                    active = None
            if active is not None or len(users) != len(turns) or time.monotonic() >= end:
                raise ValueError("native completed turn inventory differs")
            from context_eval.usage import extract_opencode

            return {
                "profile": PROFILE,
                "root_session_id": expected["root_session_id"],
                "session_count": len(rows),
                "message_count": len(messages),
                "transcript": transcript,
                "usage": extract_opencode(path),
            }
    except (sqlite3.Error, OSError, TypeError, KeyError, UnicodeError) as exc:
        raise ValueError("native database inspection failed") from exc


INFRASTRUCTURE_HOME_DIR = ".daytona"
BUN_SCRATCH_PREFIX = ".bun-"
BUN_SCRATCH_DIGEST_LIMIT = 64 << 20
# Harness scratch that is inventoried, never copied (breadth-01 live findings):
# * Codex leaves three helper links to its own binary under CODEX_HOME/tmp/arg0-linux/<dir>/ when its
#   exit cleanup fails on the sandbox filesystem. Only a link to the pinned binary path in exactly that
#   place is excluded; every other link or special file is still refused.
# * OpenCode downloads ripgrep into XDG_CACHE_HOME/opencode/bin on first search (over the per-member
#   transfer bound). Only that one regular file is inventoried by size and digest instead of copied.
CODEX_ARG0_LINK_DIR = ("tmp", "arg0-linux")
CODEX_BINARY_PATH = "/usr/local/bin/codex"
OPENCODE_CACHE_BINARY = ("opencode", "bin", "rg")


def _digest_file(name, *, dir_fd, limit):
    """SHA-256 of one regular file under ``dir_fd``, read in bounded chunks."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    digest, seen = hashlib.sha256(), 0
    try:
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return digest.hexdigest()
            seen += len(chunk)
            if seen > limit:
                raise ValueError("native capture excluded entry exceeds digest bound")
            digest.update(chunk)
    finally:
        os.close(fd)


OPENCODE_LAYOUT = {
    "profile": PROFILE,
    "primary_root": "data",
    "required": "opencode.db",
    "sidecars": ("opencode.db-wal", "opencode.db-shm"),
    "consistency_rule": "owned-server-exit; bounded capture; fresh SQLite witness required",
    "primary_paths": ("opencode.db", "opencode.db-wal", "opencode.db-shm",
                      "opencode/opencode.db", "opencode/opencode.db-wal",
                      "opencode/opencode.db-shm"),
}


def _primary_name(layout, label, rel, graph):
    """Flattened capture name of a primary native member, or ``None`` for any other file."""
    if label != layout["primary_root"]:
        return None
    flatten = layout.get("flatten")
    if flatten is not None:
        return flatten(rel.as_posix(), graph)
    posix = rel.as_posix()
    return rel.name if posix in layout["primary_paths"] else None


def capture_native(roots, capture_root, graph, *, entry_limit, byte_limit, seconds=10,
                   layout=OPENCODE_LAYOUT):
    """Enumerate admitted disjoint native roots and copy a bounded file inventory.

    Called only after owned server exit. This is a received-artifact snapshot,
    not an atomic filesystem-finality claim. The fresh verifier independently
    inspects its captured database against the prior API graph and prompt IDs.
    """
    if (
        not isinstance(roots, dict)
        or not roots
        or layout["primary_root"] not in roots
        or type(entry_limit) is not int
        or not 0 < entry_limit <= 65536
        or type(byte_limit) is not int
        or not 0 < byte_limit <= 64 << 20
        or type(seconds) not in (int, float)
        or not math.isfinite(seconds)
        or seconds <= 0
    ):
        raise ValueError("native capture bounds/roots invalid")
    _expected_graph({"root_session_id": graph.get("root_session_id"), "graph": graph})
    paths = [Path(p) for p in roots.values()]
    capture_root = Path(capture_root)
    if not capture_root.is_absolute() or any(not p.is_absolute() for p in paths):
        raise ValueError("native capture roots must be absolute")
    for index, path in enumerate(paths):
        if path == capture_root or path in capture_root.parents or capture_root in path.parents:
            raise ValueError("native capture destination overlaps a source")
        for other in paths[index + 1 :]:
            if path == other or path in other.parents or other in path.parents:
                raise ValueError("native capture roots overlap")
    if any(safe_relative(label) is None or "/" in label for label in roots):
        raise ValueError("native root label invalid")
    capture_root.mkdir(mode=0o700)
    members, root_members, total, scanned = [], {str(p): [] for p in paths}, [0], [0]
    excluded = []
    end = time.monotonic() + min(seconds, 10)

    def check():
        if time.monotonic() >= end:
            raise ValueError("native capture deadline exhausted")

    def visit(fd, label, relative, owner, depth):
        if depth > 32:
            raise ValueError("native capture directory depth exceeded")
        check()
        before = os.fstat(fd)
        with os.scandir(fd) as entries:
            for entry in entries:
                check()
                scanned[0] += 1
                if scanned[0] > entry_limit:
                    raise ValueError("native capture entry bound exceeded")
                rel = relative / entry.name
                if label == "home" and rel.parts[:1] == (INFRASTRUCTURE_HOME_DIR,):
                    # Sandbox infrastructure (Daytona's session daemon keeps named pipes
                    # here); recorded as a whole-tree exclusion, never as evidence.
                    continue
                if label == "tmp" and len(rel.parts) == 1 and entry.name.startswith(BUN_SCRATCH_PREFIX):
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode):
                        # Bun unpacks native modules here (6-13 MB). The image points
                        # BUN_TMPDIR outside the captured roots, so a file under this
                        # name is unexpected: it is not copied (over the transfer bound)
                        # but it is inventoried by size and digest, never silently hidden.
                        excluded.append("tmp/%s size=%d sha256=%s" % (
                            entry.name, info.st_size,
                            _digest_file(entry.name, dir_fd=fd, limit=BUN_SCRATCH_DIGEST_LIMIT)))
                        continue
                if safe_relative(rel.as_posix()) is None:
                    raise ValueError("native capture path invalid")
                info = entry.stat(follow_symlinks=False)
                if (stat.S_ISLNK(info.st_mode) and label == "codex" and len(rel.parts) == 4
                        and rel.parts[:2] == CODEX_ARG0_LINK_DIR
                        and os.readlink(entry.name, dir_fd=fd) == CODEX_BINARY_PATH):
                    excluded.append("codex/%s -> %s" % (rel.as_posix(), CODEX_BINARY_PATH))
                    continue
                if stat.S_ISREG(info.st_mode) and label == "cache" and rel.parts == OPENCODE_CACHE_BINARY:
                    excluded.append("cache/%s size=%d sha256=%s" % (
                        rel.as_posix(), info.st_size,
                        _digest_file(entry.name, dir_fd=fd, limit=BUN_SCRATCH_DIGEST_LIMIT)))
                    continue
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(
                        entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                    )
                    try:
                        visit(child, label, rel, owner, depth + 1)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode):
                    data = _regular_bytes(entry.name, byte_limit - total[0], dir_fd=fd)
                    name = _primary_name(layout, label, rel, graph) or label + "/" + rel.as_posix()
                    safe_write_bytes(capture_root, name, data)
                    total[0] += len(data)
                    members.append(
                        {
                            "path": name,
                            "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    )
                    root_members[owner].append(name)
                else:
                    raise ValueError("native capture links/special files refused")
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("native directory changed during enumeration")
        check()

    from pathlib import PurePosixPath

    try:
        for label, path in roots.items():
            fd = open_dir_nofollow(path)
            try:
                visit(fd, label, PurePosixPath(), path, 0)
            finally:
                os.close(fd)
    except OSError as exc:
        raise ValueError("native capture source unavailable") from exc
    names = {member["path"] for member in members}
    if layout["required"] not in names:
        raise ValueError("native database missing from capture")
    children = sorted(
        item["id"] for item in graph["sessions"] if item["id"] != graph["root_session_id"]
    )
    from context_eval.contained.verifier import canonical_inventory, inventory_identity
    digest = inventory_identity(canonical_inventory(members))
    identities = {m["path"]: m for m in members}
    sidecars = [{"path": name, "state": "present" if name in names else "absent",
                 "source": "closed-enumeration",
                 **({"sha256": identities[name]["sha256"]} if name in names
                    else {"inventory_sha256": digest})}
                for name in layout["sidecars"]]
    return {
        "schema_version": 1,
        "closed": True,
        "member_count": len(members),
        "source": layout["profile"],
        "consistent": True,
        "consistency_rule": layout["consistency_rule"],
        "roots": list(roots.values()),
        "root_members": root_members,
        "members": members,
        "sessions": [item["id"] for item in graph["sessions"]],
        "children": children,
        "required_sidecars": [item["path"] for item in sidecars if item["state"] == "present"],
        "sidecars": sidecars,
        "exclusions": ["home/" + INFRASTRUCTURE_HOME_DIR] + sorted(excluded),
        "pages": [
            {
                "page": 1,
                "next": None,
                "session": graph["root_session_id"],
                "children": children,
                "roots": list(roots.values()),
                "files": sorted(names),
            }
        ],
    }


# --- Codex rollout profile ----------------------------------------------------------------- #
# Codex keeps one append-only JSONL rollout per thread under $CODEX_HOME/sessions. After the
# owned app-server exits, capture flattens the root thread's rollout to ``rollout.jsonl``; the
# fresh verifier inspects only that bounded copy against independent expectations (the thread
# graph, model settings and submitted prompt hashes). This lives here, not in a module of its
# own, because the deployment's source inventory is a closed set of files.

CODEX_PROFILE = "codex-rollout-v1"
ROLLOUT_MEMBER = "rollout.jsonl"
CODEX_ROOT_LABEL = "codex"

_ROLLOUT_NAME = re.compile(r"^sessions/\d{4}/\d{2}/\d{2}/rollout-[0-9T:\-]+-(?P<id>[0-9a-fA-F\-]{8,64})\.jsonl$")


def _flatten(relative, graph):
    """Capture name of the root thread's rollout; any other file keeps its path."""
    match = _ROLLOUT_NAME.match(relative)
    if match and isinstance(graph, dict) and match.group("id") == graph.get("root_session_id"):
        return ROLLOUT_MEMBER
    return None


CODEX_LAYOUT = {
    "profile": CODEX_PROFILE,
    "primary_root": CODEX_ROOT_LABEL,
    "required": ROLLOUT_MEMBER,
    "sidecars": (),
    "flatten": _flatten,
    "consistency_rule": "owned-server-exit; bounded capture; fresh rollout witness required",
}


def _texts(parts):
    out = []
    for part in parts if isinstance(parts, list) else []:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            out.append(part["text"])
    return out


def inspect_rollout(root, expected, *, line_limit=65536, byte_limit=16 << 20, seconds=3.0):
    """Return bounded native evidence, or refuse an inconsistent or unknown rollout."""
    if (type(line_limit) is not int or not 0 < line_limit <= 1 << 20
            or type(byte_limit) is not int or not 0 < byte_limit <= 64 << 20
            or type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0):
        raise ValueError("native inspection bounds invalid")
    by_id = _expected_graph(expected)
    root_id = expected["root_session_id"]
    if len(by_id) != 1:
        raise ValueError("native graph has foreign threads")
    model = expected.get("model")
    turns = expected.get("turns")
    if not isinstance(model, dict) or not isinstance(turns, list) or not turns:
        raise ValueError("native settings/submitted-turn expectation absent")
    end = time.monotonic() + min(float(seconds), 10)
    data = _regular_bytes(Path(root) / ROLLOUT_MEMBER, byte_limit)
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("native rollout is not text") from exc
    if not lines or len(lines) > line_limit:
        raise ValueError("native rollout line bound invalid")

    records = []
    for line in lines:
        if time.monotonic() >= end:
            raise ValueError("native inspection deadline exhausted")
        try:
            item = json.loads(line)
        except ValueError as exc:
            raise ValueError("native rollout line malformed") from exc
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            raise ValueError("native rollout record invalid")
        records.append(item)

    meta = records[0]
    payload = meta.get("payload")
    if (meta["type"] != "session_meta" or not isinstance(payload, dict)
            or payload.get("id") != root_id
            or payload.get("cwd") != expected.get("directory")
            or payload.get("model_provider") != model.get("providerID")):
        raise ValueError("native rollout identity/settings differ")
    if sum(1 for r in records if r["type"] == "session_meta") != 1:
        raise ValueError("native rollout names more than one thread")

    windows, current = [], None
    for item in records[1:]:
        body = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        kind = body.get("type")
        if item["type"] == "event_msg" and kind == "task_started":
            if current is not None:
                raise ValueError("native turn started before the previous one closed")
            current = {"turn_id": body.get("turn_id"), "texts": [], "assistant": [],
                       "model": None, "effort": None, "closed": False, "failed": False}
            if not isinstance(current["turn_id"], str) or not current["turn_id"]:
                raise ValueError("native turn identity invalid")
            continue
        if current is None:
            continue
        if item["type"] == "turn_context":
            current["model"], current["effort"] = body.get("model"), body.get("effort")
            if body.get("turn_id") not in (None, current["turn_id"]):
                raise ValueError("native turn context identity differs")
        elif item["type"] == "response_item" and kind == "message":
            texts = _texts(body.get("content"))
            if body.get("role") == "user":
                current["texts"].extend(texts)
            elif body.get("role") == "assistant":
                current["assistant"].extend(texts)
        elif item["type"] == "event_msg" and kind in ("turn_aborted", "error"):
            current["failed"] = True
        elif item["type"] == "event_msg" and kind == "task_complete":
            if body.get("turn_id") != current["turn_id"]:
                raise ValueError("native turn completion identity differs")
            current["closed"] = True
            windows.append(current)
            current = None
    if current is not None or len(windows) != len(turns):
        raise ValueError("native completed turn inventory differs")

    transcript = []
    for window, turn in zip(windows, turns):
        if window["failed"]:
            raise ValueError("native turn did not complete")
        if window["model"] != model.get("id"):
            raise ValueError("native turn model differs")
        if model.get("variant") is not None and window["effort"] != model.get("variant"):
            raise ValueError("native turn effort differs")
        wanted = turn.get("text_sha256")
        if not any(hashlib.sha256(text.encode()).hexdigest() == wanted for text in window["texts"]):
            raise ValueError("native submitted prompt differs")
        if not window["assistant"]:
            raise ValueError("native turn completion unavailable")
        transcript.append({"turn_id": window["turn_id"], "user": window["texts"],
                           "assistant": window["assistant"]})
    from context_eval.usage import extract_codex

    return {
        "profile": CODEX_PROFILE,
        "root_session_id": root_id,
        "session_count": 1,
        "message_count": sum(len(t["user"]) + len(t["assistant"]) for t in transcript),
        "transcript": transcript,
        "usage": extract_codex(Path(root) / ROLLOUT_MEMBER),
    }
