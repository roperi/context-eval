"""Durable attempt journal with atomic replace and directory fsync.

The journal is the authoritative durable controller state for one attempt. A
revision is persisted by exclusive same-directory temporary creation, write,
fsync, atomic replace and a parent-directory fsync, so an interrupted write
leaves either the previous canonical revision or the new one — never a mixed
file. ``journal.json`` is the only public durable record name.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import stat
import time
import uuid
from pathlib import Path

from context_eval.contained.safety import open_dir_nofollow, open_in_dir

JOURNAL_SCHEMA_VERSION = 2
JOURNAL_NAME = "journal.json"
# Bound the descriptor-relative cleanup refresh like the load path, so a
# tampered/oversized revision fails closed before it is read whole (C6).
_DURABLE_READ_BOUND = 8 << 20

# Closed set of durable phases. A fabricated/unknown phase is incoherent state,
# not a recoverable revision (B8).
JOURNAL_PHASES = (
    "admitted", "allocated", "ready", "turn active", "finishing",
    "capture incomplete", "verified", "retention acknowledged",
    "cleanup confirmed",
)
_OPERATION_COUNTER = {
    "provider": "api_operations",
    "native-input": "native_input_calls",
    "native-read": "stream_frames",
}
_OPERATION_KINDS = ("provider", "native-input", "native-read", "raw")
_OPERATION_STATES = ("reserved", "completed", "uncertain")
# Closed method language per primitive kind. A fabricated method/target is
# incoherent state, not ownership created by this attempt (C8).
_OPERATION_METHODS = {
    "provider": ("POST", "GET", "DELETE"),
    "native-input": ("write",),
    "native-read": ("read",),
    "raw": ("GET",),
}


def canonical_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _write_all(fd: int, payload: bytes, *, before_write=None) -> None:
    view = memoryview(payload)
    while view:
        if before_write is not None:
            before_write()
        written = os.write(fd, view)
        view = view[written:]


def _is_hex64(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        c in "0123456789abcdef" for c in value.lower())


class JournalError(Exception):
    """The durable journal is missing, invalid or tampered."""


class JournalMissing(JournalError):  # noqa: N818
    """No journal file exists at the attempt path (nothing was tampered with)."""


class JournalAuthorityLost(JournalError):  # noqa: N818
    """A guarded cleanup lost the committed authority it entered with.

    Raised when the durable journal differs from the exact bytes observed at
    cleanup entry (or becomes unreadable), so no later send or save may be
    judged against, or written over, the unexpected revision. It is a
    ``JournalError`` so an uncaught escape still fails closed as incomplete
    rather than silently proceeding.
    """


class Journal:
    """One attempt's durable operation/turn/candidate/retention state."""

    def __init__(self, path: Path, *, validate_directory=None):
        self.path = Path(path)
        self._validate_directory = validate_directory
        self.data: dict = {}
        # A trusted directory descriptor for the journal's parent, opened from
        # the filesystem root with O_NOFOLLOW and held for the object's life.
        # Creation, temporary writes, replacement, fsync and locking all use it,
        # so an ancestor swapped for a link after the open cannot redirect them
        # (C6).
        self._dir_fd: int | None = None
        # Guarded-cleanup state: when non-None, every :meth:`_save` first
        # re-reads the durable bytes and refuses to overwrite an unexpected
        # revision, then advances the expectation to the bytes it wrote. The
        # guard is armed only for the finite cleanup interval (F01/F01c).
        self._guard: dict | None = None

    # -- descriptor anchoring --------------------------------------------- #
    def _parent_fd(self, *, create: bool = False) -> int:
        if self._dir_fd is None:
            parent = self.path.parent
            if create and self._validate_directory is None:
                parent.mkdir(parents=True, exist_ok=True)
            self._dir_fd = open_dir_nofollow(parent)
        if self._validate_directory is not None:
            self._validate_directory(self._dir_fd)
        return self._dir_fd

    def close(self) -> None:
        if self._dir_fd is not None:
            try:
                os.close(self._dir_fd)
            except OSError:
                pass
            self._dir_fd = None

    def borrow_dir_fd(self) -> int:
        """Borrow the journal-owned attempt directory as an owned descriptor.

        Returns a duplicate the caller owns and closes, so a storage traversal
        can read through the exact directory the journal opened for its lifetime
        (the trusted attempt root) instead of reopening the absolute pathname as
        authority. The journal keeps its own descriptor open.
        """
        return os.dup(self._parent_fd(create=True))

    # -- guarded cleanup interval ----------------------------------------- #
    def _read_durable_bytes(self) -> bytes | None:
        """Read the exact current durable journal bytes through the owned dir fd.

        A descriptor-relative, bounded, no-follow read of ``journal.json``
        (refusing a link, special file or hardlinked leaf), so a durable change
        made outside the controller's own save is observable as different bytes.
        A missing/unreadable revision returns ``None`` rather than raising, so
        callers can decide whether that is a stop or a snapshot.
        """
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        try:
            dir_fd = self._parent_fd(create=True)
        except OSError:
            return None
        try:
            fd = os.open(self.path.name, os.O_RDONLY | nofollow | nonblock,
                         dir_fd=dir_fd)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return None
            if info.st_size > _DURABLE_READ_BOUND:
                return None
            remaining = info.st_size
            chunks: list[bytes] = []
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) != info.st_size:
                return None
            return data
        finally:
            os.close(fd)

    def begin_guard(self) -> None:
        """Arm guarded persistence for the cleanup interval.

        Snapshots the exact bounded durable bytes read through the owned root
        descriptor as the authority this invocation entered with. A missing or
        unreadable revision cannot be a starting authority and fails closed
        before any deletion or replacement (F01a).
        """
        raw = self._read_durable_bytes()
        if raw is None:
            raise JournalError("durable journal unreadable at cleanup entry")
        self._guard = {"expected": raw, "lost": False}

    def end_guard(self) -> None:
        self._guard = None

    def lose_authority(self) -> None:
        """Latch authority loss so no later save can overwrite the revision."""
        if self._guard is not None:
            self._guard["lost"] = True

    def current_durable_state(self) -> dict:
        """Replace the in-memory state with the current durable revision.

        The cleanup path must judge every deletion against the committed bytes
        actually on disk, never a cached snapshot or a caller's ``record``. A
        missing, malformed or schema-mismatched revision raises ``JournalError``
        rather than being silently reconstructed from memory (F01a/F01c).
        """
        raw = self._read_durable_bytes()
        if raw is None:
            raise JournalError("durable journal unreadable")
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise JournalError("durable journal unparseable") from exc
        if not isinstance(data, dict) or data.get("schema_version") != JOURNAL_SCHEMA_VERSION:
            raise JournalError("durable journal schema mismatch")
        self.data = data
        return data

    # -- construction ------------------------------------------------------ #
    @classmethod
    def create(cls, path: Path, *, attempt_id: str, request_sha256: str, parent_fd=None, validate_directory=None) -> "Journal":
        path = Path(path)
        # Exclusive ownership: the first revision is created with a real
        # ``O_CREAT | O_EXCL`` open (not a check-then-replace), so a concurrent
        # or interrupted owner keeps its durable state instead of losing
        # allocated identities to a lost race (R8).
        if path.is_symlink():
            raise JournalError("journal path is a link: " + str(path))
        inst = cls(path, validate_directory=validate_directory)
        if parent_fd is not None:
            inst._dir_fd = os.dup(parent_fd)
        inst.data = {
            "schema_version": JOURNAL_SCHEMA_VERSION,
            "revision": 1,
            "attempt_id": attempt_id,
            "request_sha256": request_sha256,
            "phase": "admitted",
            "native_session": None,
            "intended_roles": ["workload", "verifier"],
            "allocated_ids": [],
            "released_ids": [],
            "turns": [],
            "operations": [],
            "candidate": None,
            "retention": None,
            "cleanup": {"confirmed": False, "observations": []},
            "budget": {},
        }
        payload = canonical_bytes(inst.data)
        dir_fd = inst._parent_fd(create=True)
        try:
            fd = open_in_dir(dir_fd, path.name,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise JournalError(
                "journal already exists for another owner: " + str(path)) from exc
        try:
            _write_all(fd, payload, before_write=inst._parent_fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(dir_fd)
        return inst

    @classmethod
    def load(cls, path: Path) -> "Journal":
        path = Path(path)
        if not path.is_file() or path.is_symlink():
            raise JournalMissing("journal missing: " + str(path))
        from context_eval.contained.safety import read_bounded

        try:
            # Bound the read: a tampered/oversized journal must fail closed
            # rather than be read whole before its structure is checked (C6).
            data = json.loads(read_bounded(path, 8 << 20))
        except (ValueError, OSError) as exc:
            raise JournalError("journal unreadable: " + str(exc)) from exc
        if not isinstance(data, dict) or data.get("schema_version") != JOURNAL_SCHEMA_VERSION:
            raise JournalError("journal schema mismatch")
        inst = cls(path)
        inst.data = data
        return inst

    def require_identity(self, *, attempt_id: str, request_sha256: str | None = None) -> None:
        if self.data.get("attempt_id") != attempt_id:
            raise JournalError("journal attempt identity mismatch")
        if request_sha256 is not None and self.data.get("request_sha256") != request_sha256:
            raise JournalError("journal request identity mismatch")

    def validate(self) -> None:
        """Check that the loaded durable state is internally coherent (F9).

        A tampered or half-written journal (released identity that was never
        allocated, malformed candidate/retention/cleanup, non-numeric budget)
        fails closed instead of driving recovery against fabricated state.
        """
        data = self.data
        allocated = data.get("allocated_ids")
        released = data.get("released_ids")
        if not isinstance(allocated, list) or not all(isinstance(x, str) for x in allocated):
            raise JournalError("journal allocated identities malformed")
        if not isinstance(released, list) or not all(isinstance(x, str) for x in released):
            raise JournalError("journal released identities malformed")
        if not set(released) <= set(allocated):
            raise JournalError("journal released identity was never allocated")
        allowance = data.get("observation_allowance")
        if allowance is not None:
            Journal._validate_allowance(allowance, data, allocated)
        roles = data.get("intended_roles")
        if not isinstance(roles, list) or not all(isinstance(x, str) for x in roles):
            raise JournalError("journal intended roles malformed")
        candidate = data.get("candidate")
        if candidate is not None:
            if not isinstance(candidate, dict):
                raise JournalError("journal candidate malformed")
            # A committed candidate is a sealed complete ordinary answer bound to
            # a safe attempt-relative path and a real digest (R8). A fabricated
            # foreign/unsealed candidate must not authorize recovery/cleanup.
            if candidate.get("complete") is not True or candidate.get("sealed") is not True:
                raise JournalError("journal candidate is not a sealed complete answer")
            from context_eval.contained.safety import safe_relative

            if safe_relative(candidate.get("path")) is None:
                raise JournalError("journal candidate path is unsafe")
            if not _is_hex64(candidate.get("sha256")):
                raise JournalError("journal candidate digest malformed")
            if not isinstance(candidate.get("size"), int) or candidate.get("size") < 0:
                raise JournalError("journal candidate size malformed")
        retention = data.get("retention")
        if retention is not None:
            if not isinstance(retention, dict):
                raise JournalError("journal retention malformed")
            if not _is_hex64(retention.get("expected_manifest_sha256")):
                raise JournalError("journal retention manifest digest malformed")
            if retention.get("acknowledged") not in (True, False):
                raise JournalError("journal retention acknowledgment malformed")
            if retention.get("acknowledged") is True:
                # An acknowledged retention must carry its complete mandatory
                # binding: the scan policy, destination and
                # completeness/disposition it covers. A partially bound
                # acknowledgment is not agreement with this attempt's bytes (C8).
                if not _is_hex64(retention.get("scan_policy")):
                    raise JournalError("journal retention scan policy malformed")
                if not isinstance(retention.get("destination"), str) or not retention.get("destination"):
                    raise JournalError("journal retention destination malformed")
                if retention.get("completeness") not in ("complete", "incomplete"):
                    raise JournalError("journal retention completeness malformed")
                if retention.get("disposition") not in ("clean", "unsafe", "error", "not_run"):
                    raise JournalError("journal retention disposition malformed")
                if retention.get("disposition") != "clean" \
                        and retention.get("completeness") == "complete":
                    raise JournalError("journal retention acknowledges an unsafe disposition")
        cleanup = data.get("cleanup")
        if not isinstance(cleanup, dict) or not isinstance(cleanup.get("confirmed"), bool):
            raise JournalError("journal cleanup malformed")
        scan_disposition = data.get("scan_disposition")
        if scan_disposition is not None and scan_disposition not in ("clean", "unsafe", "error", "not_run"):
            raise JournalError("journal scan disposition malformed")
        if scan_disposition is not None and retention is not None \
                and retention.get("disposition") not in (None, scan_disposition):
            raise JournalError("journal retention disposition inconsistent with scan disposition")
        budget = data.get("budget")
        if budget is not None and (not isinstance(budget, dict)
                                   or not all(isinstance(v, int) and v >= 0
                                              for v in budget.values())):
            raise JournalError("journal budget malformed")
        if budget is not None and data.get("operations"):
            # Budget-to-reservation coherence: a journal that records operations
            # must also carry the aggregate counters those operations charge.
            if not budget:
                raise JournalError("journal operations present without budget counters")

        # Closed phase, contiguous turns, operation identity/state and
        # budget-to-operation coherence, plus candidate/retention/cleanup
        # linkage (B8). A fabricated phase, a foreign/skipped turn ordinal or a
        # reset counter that is below the recorded operations fails closed.
        if data.get("phase") not in JOURNAL_PHASES:
            raise JournalError("journal phase is not a closed state")
        # Phase/state coherence: the recorded phase must be at least as advanced
        # as the durable state it claims. A completed/acknowledged/cleaned
        # journal cannot be relabelled to an earlier phase, and pairwise
        # identity membership does not by itself establish a permitted
        # combination (C8).
        order = {phase: index for index, phase in enumerate(JOURNAL_PHASES)}
        required = order["admitted"]
        if allocated:
            required = max(required, order["allocated"])
        if data.get("candidate") is not None:
            required = max(required, order["ready"])
        if data.get("turns"):
            required = max(required, order["turn active"])
        if retention is not None and retention.get("acknowledged") is True:
            required = max(required, order["retention acknowledged"])
        if cleanup is not None and cleanup.get("confirmed") is True:
            required = max(required, order["cleanup confirmed"])
        if order[data.get("phase")] < required:
            raise JournalError("journal phase is behind its recorded state")
        # The converse direction: a *completed* phase must carry the completed
        # state it claims. A newly created journal must not be able to declare
        # ``cleanup confirmed``/``retention acknowledged``/``verified`` with no
        # candidate, retention or confirmed cleanup (C8).
        phase = data.get("phase")
        if phase in ("verified", "retention acknowledged", "cleanup confirmed") \
                and data.get("candidate") is None:
            raise JournalError("journal verified phase without a sealed candidate")
        if phase in ("retention acknowledged", "cleanup confirmed") \
                and not (retention is not None and retention.get("acknowledged") is True):
            raise JournalError("journal retention-acknowledged phase without acknowledged retention")
        if phase == "cleanup confirmed" and not (cleanup is not None
                                                 and cleanup.get("confirmed") is True):
            raise JournalError("journal cleanup-confirmed phase without confirmed cleanup")
        if phase in ("retention acknowledged", "cleanup confirmed") \
                and data.get("native_session") is None:
            # A verified/retained attempt is bound to its own native session; an
            # advanced phase with no persisted session identity is fabricated
            # state, not a recovery of this attempt (C8).
            raise JournalError("journal advanced phase without a native session")
        if len(allocated) > len(roles):
            # An attempt owns at most one resource per intended role; extra
            # allocated identities are foreign/unrelated state, not ownership
            # created by this attempt (C8).
            raise JournalError("journal allocated identities exceed intended roles")
        turns = data.get("turns")
        if not isinstance(turns, list):
            raise JournalError("journal turns malformed")
        native_session = data.get("native_session")
        turn_sessions: set = set()
        for index, turn in enumerate(turns, 1):
            if not isinstance(turn, dict) or turn.get("ordinal") != index:
                raise JournalError("journal turn ordinals are not contiguous")
            session = turn.get("session_id")
            if session is not None and not isinstance(session, str):
                raise JournalError("journal turn session identity malformed")
            if session is not None:
                # Every recorded turn is a continuation of the one attempt's
                # native conversation; when this attempt has persisted its own
                # native session, a turn attributed to a different session is
                # incoherent state, not ownership (C8). A revision written
                # before the session existed (older/interrupted) is not
                # retroactively foreign.
                if isinstance(native_session, str) and session != native_session:
                    raise JournalError("journal turn session identity is foreign")
                turn_sessions.add(session)
        if len(turn_sessions) > 1:
            raise JournalError("journal turn session identities are inconsistent")
        operations = data.get("operations")
        if not isinstance(operations, list):
            raise JournalError("journal operations malformed")
        counter_use: dict[str, int] = {}
        op_ids: set = set()
        provider_targets: set = set()
        for operation in operations:
            if not isinstance(operation, dict):
                raise JournalError("journal operation malformed")
            op_id = operation.get("op_id")
            if not isinstance(op_id, str) or not op_id:
                raise JournalError("journal operation identity malformed")
            if op_id in op_ids:
                # Duplicate operation identities mean a replayed or fabricated
                # reservation, which must fail closed (C8).
                raise JournalError("journal operation identities are not unique")
            op_ids.add(op_id)
            kind = operation.get("kind")
            method = operation.get("method")
            target = operation.get("target")
            if kind not in _OPERATION_KINDS:
                raise JournalError("journal operation kind unknown")
            if operation.get("state") not in _OPERATION_STATES:
                raise JournalError("journal operation state unknown")
            # The reserved method/target must belong to the primitive kind's
            # closed language; a substituted method/target on an existing
            # identity is incoherent (C8).
            if not isinstance(method, str) or method not in _OPERATION_METHODS.get(kind, ()):
                raise JournalError("journal operation method unknown")
            if not isinstance(target, str) or not target:
                raise JournalError("journal operation target malformed")
            if kind == "provider":
                if not target.startswith("/"):
                    raise JournalError("journal provider target is not a path")
                provider_targets.add(target)
            elif target.startswith("/"):
                raise JournalError("journal native target is not a command identity")
            if not isinstance(operation.get("allowance"), int) \
                    or operation.get("allowance") < 1:
                raise JournalError("journal operation allowance malformed")
            if not isinstance(operation.get("deadline"), (int, float)):
                raise JournalError("journal operation deadline malformed")
            counter = _OPERATION_COUNTER.get(kind)
            if counter:
                counter_use[counter] = counter_use.get(counter, 0) + 1
        # Every allocated identity must be correlated with an observed provider
        # operation on that same identity; a substituted/fabricated id has no
        # such correlation and is not owned by this attempt (C8). A revision
        # that has allocated but not yet observed anything (no provider
        # operations) is an interrupted attempt, not incoherent state.
        if provider_targets:
            for index, resource in enumerate(allocated):
                # The controller records a returned id durably before the GET
                # that observes it (ownership first, so a failed observation
                # still leaves the id recoverable). The newest id may therefore
                # be uncorrelated between those two saves (P7); an older one may not.
                if index == len(allocated) - 1 and resource not in released:
                    continue
                observed = any(t == "/sandbox/" + resource
                               or t.startswith("/sandbox/" + resource + "/")
                               or t.endswith("/sandbox/" + resource) for t in provider_targets)
                if not observed:
                    raise JournalError("journal allocated identity is not correlated with an operation")
        for counter, used in counter_use.items():
            if budget is not None and int(budget.get(counter, 0)) < used:
                raise JournalError("journal budget counter below recorded operations")
        # The separate explicit-recovery ledger is checked against its own
        # finite observation allowance, never against the original attempt
        # budget/operations, so recovery cannot retag, refill or exempt the
        # original accounting to appear coherent (R6). Operation identities are
        # globally unique across both lists.
        self._validate_recovery(data, allocated, released, op_ids)
        if retention is not None and retention.get("acknowledged") is True \
                and candidate is None:
            raise JournalError("journal retention acknowledged without a sealed candidate")
        if cleanup is not None and cleanup.get("confirmed") is True \
                and not (retention and retention.get("acknowledged") is True):
            raise JournalError("journal cleanup confirmed without acknowledged retention")

    @staticmethod
    def _int_excluding_bool(value) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)

    @staticmethod
    def _validate_allowance(grant, data, allocated) -> None:
        """Validate the installed explicit-recovery allowance binding."""
        if not isinstance(grant, dict):
            raise JournalError("journal recovery allowance malformed")
        grant_id = grant.get("id")
        if not isinstance(grant_id, str) or not grant_id:
            raise JournalError("journal recovery allowance identity malformed")
        if grant.get("attempt_id") != data.get("attempt_id"):
            raise JournalError("journal recovery allowance attempt identity mismatch")
        if grant.get("request_sha256") != data.get("request_sha256") \
                or not _is_hex64(grant.get("request_sha256")):
            raise JournalError("journal recovery allowance request identity mismatch")
        owned = grant.get("owned_ids")
        if (not isinstance(owned, list) or not owned
                or not all(isinstance(x, str) and x for x in owned)
                or len(set(owned)) != len(owned)
                or not set(owned) <= set(allocated)):
            raise JournalError("journal recovery allowance owned identities malformed")
        if not isinstance(grant.get("boot_id"), str) or not grant.get("boot_id"):
            raise JournalError("journal recovery allowance boot identity malformed")
        for key in ("prepared_at_monotonic", "deadline"):
            value = grant.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise JournalError("journal recovery allowance " + key + " malformed")
            if isinstance(value, int) and value.bit_length() > 53:
                raise JournalError("journal recovery allowance " + key + " malformed")
            if isinstance(value, float) and not math.isfinite(value):
                raise JournalError("journal recovery allowance " + key + " malformed")
        for key in ("api_operations", "stream_bytes"):
            value = grant.get(key)
            if not Journal._int_excluding_bool(value) or value <= 0:
                raise JournalError("journal recovery allowance " + key + " malformed")
        for key in ("used_operations", "used_bytes", "terminal_reserve"):
            value = grant.get(key)
            if not Journal._int_excluding_bool(value) or value < 0:
                raise JournalError("journal recovery allowance " + key + " malformed")
        if grant["terminal_reserve"] > grant["api_operations"]:
            raise JournalError("journal recovery allowance terminal reserve malformed")
        if grant["used_operations"] > grant["api_operations"] \
                or grant["used_bytes"] > grant["stream_bytes"]:
            raise JournalError("journal recovery allowance counters exceed limits")
        if not Journal._int_excluding_bool(grant.get("installed_revision")) \
                or grant["installed_revision"] < 0:
            raise JournalError("journal recovery allowance installed revision malformed")
        if not _is_hex64(grant.get("installed_journal_sha256")):
            raise JournalError("journal recovery allowance installed digest malformed")

    @staticmethod
    def _validate_recovery(data, allocated, released, op_ids) -> None:
        """Validate the separate explicit-recovery ledger against its allowance.

        Recovery records live in their own ``recovery_operations`` list and are
        checked against the finite ``observation_allowance``, not the original
        attempt ``operations``/``budget`` (R6). A recovery record without an
        allowance, a foreign grant/attempt/request/target, an unknown
        method/state, a duplicate identity across either list, a malformed or
        nonfinite counter and a reservation that exceeds the consumed grant
        counters or limits all fail closed. Completed records carry their
        measured bytes; unresolved records retain their reserved ceiling.
        """
        records = data.get("recovery_operations")
        if records is None:
            return
        if not isinstance(records, list):
            raise JournalError("journal recovery operations malformed")
        if not records:
            return
        grant = data.get("observation_allowance")
        if not isinstance(grant, dict):
            raise JournalError("journal recovery operations without an allowance")
        grant_id = grant.get("id")
        if not isinstance(grant_id, str) or not grant_id:
            raise JournalError("journal recovery grant identity malformed")
        if grant.get("attempt_id") != data.get("attempt_id"):
            raise JournalError("journal recovery grant attempt identity mismatch")
        if grant.get("request_sha256") != data.get("request_sha256"):
            raise JournalError("journal recovery grant request identity mismatch")
        api_operations = grant.get("api_operations")
        stream_bytes = grant.get("stream_bytes")
        used_operations = grant.get("used_operations")
        used_bytes = grant.get("used_bytes")
        terminal_reserve = grant.get("terminal_reserve")
        for value in (api_operations, stream_bytes, used_operations, used_bytes, terminal_reserve):
            if not Journal._int_excluding_bool(value) or value < 0:
                raise JournalError("journal recovery grant counter malformed")
        owned = set(allocated)
        owned_targets = {"/sandbox/" + r for r in owned}
        reserved_operations = 0
        charged_bytes = 0
        for record in records:
            if not isinstance(record, dict):
                raise JournalError("journal recovery operation malformed")
            op_id = record.get("op_id")
            if not isinstance(op_id, str) or not op_id:
                raise JournalError("journal recovery operation identity malformed")
            if op_id in op_ids:
                raise JournalError("journal operation identities are not unique")
            op_ids.add(op_id)
            if record.get("grant_id") != grant_id:
                raise JournalError("journal recovery operation grant identity mismatch")
            if record.get("method") not in ("GET", "DELETE"):
                raise JournalError("journal recovery operation method unknown")
            target = record.get("target")
            if not isinstance(target, str) or target not in owned_targets:
                raise JournalError("journal recovery operation target is not owned")
            state = record.get("state")
            if state not in _OPERATION_STATES:
                raise JournalError("journal recovery operation state unknown")
            reserved = record.get("reserved_operations")
            ceiling = record.get("reserved_bytes")
            if not Journal._int_excluding_bool(reserved) or reserved < 1:
                raise JournalError("journal recovery reservation count malformed")
            if not Journal._int_excluding_bool(ceiling) or ceiling < 0:
                raise JournalError("journal recovery reservation bytes malformed")
            deadline = record.get("deadline")
            if isinstance(deadline, bool) or not isinstance(deadline, (int, float)) \
                    or not math.isfinite(float(deadline)):
                raise JournalError("journal recovery operation deadline malformed")
            reserved_operations += reserved
            if state == "completed":
                observed = record.get("observed_bytes")
                if not Journal._int_excluding_bool(observed) or observed < 0 or observed > ceiling:
                    raise JournalError("journal recovery observation bytes malformed")
                charged_bytes += observed
            else:
                # An unresolved reservation keeps its ceiling charged.
                charged_bytes += ceiling
        if reserved_operations > used_operations:
            raise JournalError("journal recovery reservations exceed the grant counter")
        if used_operations > api_operations:
            raise JournalError("journal recovery grant operation limit exceeded")
        if charged_bytes > used_bytes:
            raise JournalError("journal recovery reservations exceed the grant bytes")
        if used_bytes > stream_bytes:
            raise JournalError("journal recovery grant byte limit exceeded")
        if terminal_reserve > api_operations:
            raise JournalError("journal recovery terminal reserve exceeds the grant")

    # -- persistence ------------------------------------------------------- #
    def _bump(self) -> None:
        self.data["revision"] = int(self.data.get("revision", 0)) + 1

    def _save(self) -> None:
        guard = self._guard
        if guard is not None:
            # A guarded cleanup may only replace the exact revision it last
            # observed; an unexpected durable change (or an unreadable revision)
            # latches authority loss and refuses the write, so a stale in-memory
            # snapshot can never overwrite a changed/missing journal (F01/F01c).
            if guard["lost"]:
                raise JournalAuthorityLost("cleanup authority already lost")
            current = self._read_durable_bytes()
            if current is None or current != guard["expected"]:
                guard["lost"] = True
                raise JournalAuthorityLost("durable journal changed during cleanup")
        payload = canonical_bytes(self.data)
        dir_fd = self._parent_fd(create=True)
        tmp_name = self.path.name + ".tmp." + uuid.uuid4().hex
        # Exclusively create, write, fsync and atomically replace the temporary
        # revision *relative to the trusted parent descriptor*, so an ancestor
        # swapped for a link between the ancestry check and the write cannot
        # redirect the journal (C6).
        fd = open_in_dir(dir_fd, tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            _write_all(fd, payload, before_write=self._parent_fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._parent_fd()
        os.replace(tmp_name, self.path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
        if guard is not None:
            # Advance the expectation only after the durable write completed.
            guard["expected"] = payload

    @contextlib.contextmanager
    def mutation_lock(self, *, exclusive: bool = True):
        """Hold an exclusive/shared advisory lock across a recovery mutation.

        Reconcile/cleanup mutate durable state; without mutual exclusion two
        recovery processes can race journal revisions (R8). The lock is released
        on exit, so it serialises concurrent callers without persisting an
        ownership file in the attempt. Acquisition is anchored to the trusted
        parent descriptor (C6).
        """
        dir_fd = self._parent_fd(create=True)
        fd = open_in_dir(dir_fd, self.path.name + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @classmethod
    def acquire_lock(cls, path: Path, *, parent_fd=None, validate_directory=None) -> int:
        """Exclusively claim one attempt with an ``O_CREAT|O_EXCL`` lock file.

        A pre-existing lock or journal means another owner holds the attempt, so
        the caller must not allocate. Returns the open lock descriptor; the
        caller keeps it until the attempt terminates. The lock file is created
        relative to a trusted parent descriptor (C6).
        """
        path = Path(path)
        parent = path.parent
        if parent_fd is None and validate_directory is None:
            parent.mkdir(parents=True, exist_ok=True)
        dir_fd = open_dir_nofollow(parent) if parent_fd is None else os.dup(parent_fd)
        try:
            if validate_directory is not None:
                validate_directory(dir_fd)
            return open_in_dir(dir_fd, path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise JournalError("attempt already owned: " + str(path)) from exc
        finally:
            os.close(dir_fd)

    @staticmethod
    def acquire_mutation_fd(path: Path, *, timeout: float = 5.0, parent_fd=None, validate_directory=None) -> int:
        """Acquire the shared journal mutation lock with a bounded deadline (B8).

        Execution and recovery take the *same* owned lock before load or
        mutation, so an active execution excludes recovery and vice versa. The
        acquisition is bounded; a held lock fails closed instead of blocking
        forever. The lock file is opened relative to a trusted parent descriptor
        (C6).
        """
        path = Path(path)
        parent = path.parent
        if parent_fd is None and validate_directory is None:
            parent.mkdir(parents=True, exist_ok=True)
        dir_fd = open_dir_nofollow(parent) if parent_fd is None else os.dup(parent_fd)
        try:
            if validate_directory is not None:
                validate_directory(dir_fd)
            fd = open_in_dir(dir_fd, path.name + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        finally:
            os.close(dir_fd)
        deadline = time.monotonic() + float(timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError:
                if time.monotonic() > deadline:
                    os.close(fd)
                    raise JournalError("mutation lock acquisition deadline exceeded")
                time.sleep(0.05)

    @staticmethod
    def release_mutation_fd(fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    # -- lifecycle --------------------------------------------------------- #
    def set_phase(self, phase: str) -> None:
        self.data["phase"] = phase
        self._bump()
        self._save()

    def set_native_session(self, session_id: str) -> None:
        """Persist the authoritative native session identity (C8).

        Turn/session correlation in :meth:`validate` needs the attempt's own
        native session, not only whatever the transient workflow held in memory.
        """
        self.data["native_session"] = session_id
        self._bump()
        self._save()

    def set_scan_policy(self, digest: str) -> None:
        """Persist the scan-policy binding the retained diagnostics were scanned
        under, so recovery can name the exact policy (C5)."""
        self.data["scan_policy"] = digest
        self._bump()
        self._save()

    def set_root_identity(self, identity: dict) -> None:
        """Persist the trusted attempt root's device/inode identity (F04).

        A recovery or deletion revalidates that the named root still identifies
        the directory this attempt originally opened instead of a replacement
        created at the same pathname.
        """
        self.data["root_identity"] = {"dev": identity["dev"], "ino": identity["ino"]}
        self._bump()
        self._save()

    def set_capture_identity(self, binding: dict) -> None:
        """Persist one admitted native leaf's capture-time identity (F03).

        The identity (path/size/sha256/dev/ino/nlink) is observed at capture,
        before verification or retention. Retention compares the admitted bytes
        against this recorded authority instead of rebaselining whatever file
        currently sits at the pathname. Keyed by the retained relative path
        (``evidence/<member>``).
        """
        store = self.data.setdefault("capture_identities", {})
        store[binding["path"]] = {
            "path": binding["path"], "size": binding["size"],
            "sha256": binding["sha256"], "dev": binding["dev"],
            "ino": binding["ino"], "nlink": binding["nlink"],
        }
        self._bump()
        self._save()

    def set_scan_disposition(self, status: str) -> None:
        """Persist the durable post-scan disposition (C5/C9).

        Recovery and cleanup must reason about the *post-scan* disposition, not
        only the pre-scan value echoed by a boundary, so an attempt whose
        received snapshot is detected unsafe cannot later be clean-acknowledged.
        """
        self.data["scan_disposition"] = status
        self._bump()
        self._save()

    def allocate(self, resource_id: str) -> None:
        if resource_id not in self.data["allocated_ids"]:
            self.data["allocated_ids"].append(resource_id)
            self._bump()
            self._save()

    def release(self, resource_id: str) -> None:
        if resource_id not in self.data["released_ids"]:
            self.data["released_ids"].append(resource_id)
            self._bump()
            self._save()

    def install_recovery_allowance(self, allowance: dict) -> None:
        """Persist one explicit recovery allowance exactly once, atomically."""
        if self.data.get("observation_allowance") is not None:
            raise JournalError("recovery allowance already installed")
        self.data["observation_allowance"] = dict(allowance)
        self._bump()
        self._save()

    def record_turn(self, turn: dict) -> None:
        self.data["turns"].append(turn)
        self._bump()
        self._save()

    def update_turn(self, ordinal: int, **fields) -> None:
        for turn in self.data["turns"]:
            if turn.get("ordinal") == ordinal:
                turn.update(fields)
                break
        self._bump()
        self._save()

    def set_candidate(self, candidate) -> None:
        self.data["candidate"] = candidate
        self._bump()
        self._save()

    def set_retention(self, retention) -> None:
        self.data["retention"] = retention
        # The acknowledgment and the phase it requires are one durable fact:
        # saving them apart leaves a revision that recovery refuses (P8).
        if isinstance(retention, dict) and retention.get("acknowledged") is True \
                and JOURNAL_PHASES.index(self.data.get("phase", "admitted")) \
                < JOURNAL_PHASES.index("retention acknowledged"):
            self.data["phase"] = "retention acknowledged"
        self._bump()
        self._save()

    def set_cleanup(self, confirmed: bool, observations: list) -> None:
        self.data["cleanup"] = {"confirmed": confirmed, "observations": observations}
        self._bump()
        self._save()

    # -- operations -------------------------------------------------------- #
    def charge(self, kind: str, amount: int = 1, limit: int | None = None) -> bool:
        """Durably increment one aggregate budget counter.

        Returns ``False`` (without mutating) when ``limit`` would be exceeded,
        so the caller can fail closed before the charged send happens (F2).
        """
        budget = self.data.setdefault("budget", {})
        used = int(budget.get(kind, 0))
        if limit is not None and used + int(amount) > int(limit):
            return False
        budget[kind] = used + int(amount)
        self._bump()
        self._save()
        return True

    def reserve_operation(self, *, kind: str, method: str, target: str,
                          allowance: int = 1, deadline: float) -> str:
        op = {
            "op_id": kind + "-" + uuid.uuid4().hex,
            "kind": kind,
            "method": method,
            "target": target,
            "state": "reserved",
            "allowance": int(allowance),
            "deadline": float(deadline),
        }
        self.data["operations"].append(op)
        self._bump()
        self._save()
        return op["op_id"]

    def complete_operation(self, op_id: str, **outcome) -> None:
        for op in self.data["operations"]:
            if op["op_id"] == op_id:
                op["state"] = "completed"
                op.update(outcome)
                break
        self._bump()
        self._save()

    def mark_operation(self, op_id: str, state: str, **outcome) -> None:
        for op in self.data["operations"]:
            if op["op_id"] == op_id:
                op["state"] = state
                op.update(outcome)
                break
        self._bump()
        self._save()

    # -- explicit recovery ledger ----------------------------------------- #
    def _recovery_op(self, op_id: str) -> dict:
        for record in self.data.get("recovery_operations") or []:
            if record.get("op_id") == op_id:
                return record
        raise JournalError("recovery operation identity not found")

    def recovery_reserve(self, *, op_id: str, grant_id: str, method: str, target: str,
                         ceiling: int, deadline: float) -> None:
        """Durably reserve one explicit-recovery request before its send.

        Appends a unique ``recovery_operations`` record, charges the granted
        operation counter and conservatively charges the full reserved byte
        ceiling. The original attempt ``operations``/``budget`` are untouched.
        """
        grant = self.data.get("observation_allowance")
        if not isinstance(grant, dict):
            raise JournalError("recovery allowance missing")
        record = {"op_id": op_id, "grant_id": grant_id, "method": method,
                  "target": target, "state": "reserved",
                  "reserved_operations": 1, "reserved_bytes": int(ceiling),
                  "charged_bytes": int(ceiling), "observed_bytes": None,
                  "deadline": float(deadline)}
        self.data.setdefault("recovery_operations", []).append(record)
        grant["used_operations"] = int(grant.get("used_operations", 0)) + 1
        grant["used_bytes"] = int(grant.get("used_bytes", 0)) + int(ceiling)
        self._bump()
        self._save()

    def recovery_settle(self, op_id: str, observed: int) -> None:
        """Settle a completed recovery request from its measured body bytes.

        Only unused reserved capacity is released; previously consumed bytes are
        never refilled.
        """
        record = self._recovery_op(op_id)
        ceiling = int(record["reserved_bytes"])
        observed = int(observed)
        grant = self.data.get("observation_allowance")
        if not isinstance(grant, dict):
            raise JournalError("recovery allowance missing")
        record.update({"state": "completed", "observed_bytes": observed,
                       "charged_bytes": observed})
        grant["used_bytes"] = int(grant.get("used_bytes", 0)) - (ceiling - observed)
        self._bump()
        self._save()

    def recovery_uncertain(self, op_id: str) -> None:
        """Retain an unresolved reservation's full ceiling as charged."""
        record = self._recovery_op(op_id)
        record["state"] = "uncertain"
        self._bump()
        self._save()

