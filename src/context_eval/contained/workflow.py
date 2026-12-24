"""One contained attempt: admit, drive, capture, verify, retain, clean up.

The workflow is transport-neutral: it uses only the primitive seam supplied by
:class:`context_eval.contained.transport.Transport`. It performs real local
filesystem work (journal revisions, sealed candidate, native evidence,
retained manifest, staging survivors) and drives the selected native codec
through the persistent command channel. Synthetic supervision observations
never authorize hosted execution.

Repairs F3-F12 are implemented here: correlated native identities, a strict
raw receiver, fail-closed scanning, contained receivers, correlated pack
verification and bounded normalized boundary-failure receipts.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.codec import FrameError
from context_eval.contained.daytona import UnresolvedRuntimeError
from context_eval.contained.errors import (
    MAX_MESSAGE,
    BoundaryError,
    BudgetExceededError,
    IncompleteError,
    RejectedError,
    error,
)
from context_eval.contained.journal import (
    Journal,
    JournalAuthorityLost,
    JournalError,
    canonical_bytes,
)
from context_eval.contained.opencode_bridge import BridgeProtocolError, materialize_native_protocol
from context_eval.contained.pack_assets import measure_pack
from context_eval.contained.safety import (
    assert_no_link_ancestors,
    contained_path,
    open_dir_nofollow,
    read_bounded,
    safe_relative,
    validate_patch,
)
from context_eval.contained.transport import Transport
from context_eval.contained.verifier import (
    FILE_INTEGRITY_PROFILE,
    NATIVE_WITNESS_PROFILES,
    build_inspection_request,
    build_pack_request,
    parse_inspection_response,
    parse_pack_response,
)

WORKSPACE = "/task"
TIMING_MEASUREMENT = "admission-through-cleanup"
_USAGE_STATUSES = ("available", "absent", "unavailable")
_USAGE_TOKENS = ("input_tokens", "output_tokens", "cache_read_tokens",
                 "cache_write_tokens", "reasoning_tokens")
_USAGE_COVERAGE = ("complete-session", "response-only", "incomplete", "unavailable")
_USAGE_NATIVE_TOKENS = ("native_input", "native_output", "cache_read", "cache_write",
                        "reasoning", "input_total", "output_total")
# Shape validation for the two helper fields the controller retains. A boundary
# only supplies these values; accepted text therefore has to fit the machine
# form, so arbitrary echoed strings never become part of the durable record.
_HARNESS_OBSERVED_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HARNESS_OBSERVED_VERSION = re.compile(
    r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?\Z")
_MAX_HARNESS_VERSION_CHARS = 128


def unavailable_usage(source="none-observed"):
    return {"status": "unavailable", "input_tokens": None, "output_tokens": None,
            "source": source}




def _normalize_native_usage(value, status, source):
    """Validate the #49 native usage record without collapsing its partitions.

    OpenCode's native input excludes cache and its output excludes reasoning, so
    the legacy inclusive-partition rule does not apply to it. The convention
    names which rule applies. Missing counts stay ``None``.
    """
    coverage = value.get("coverage")
    if coverage not in _USAGE_COVERAGE:
        return None, "usage-coverage-invalid"
    usage = {"status": status, "source": source, "coverage": coverage}
    convention = value.get("convention")
    if convention is not None and (not isinstance(convention, str) or not convention):
        return None, "usage-convention-invalid"
    usage["convention"] = convention
    for key in _USAGE_NATIVE_TOKENS:
        count = value.get(key)
        if count is not None and (type(count) is not int or count < 0):
            return None, "usage-count-invalid"
        usage[key] = count
    turns = value.get("turns")
    if turns is not None:
        if not isinstance(turns, list):
            return None, "usage-turns-invalid"
        cleaned = []
        for turn in turns:
            if not isinstance(turn, dict) or type(turn.get("ordinal")) is not int:
                return None, "usage-turns-invalid"
            item = {"ordinal": turn["ordinal"]}
            for key in _USAGE_NATIVE_TOKENS + ("coverage",):
                count = turn.get(key)
                if key == "coverage":
                    if count not in _USAGE_COVERAGE:
                        return None, "usage-coverage-invalid"
                elif count is not None and (type(count) is not int or count < 0):
                    return None, "usage-count-invalid"
                item[key] = count
            cleaned.append(item)
        usage["turns"] = cleaned
    if convention == "codex-token-count-inclusive":
        if usage["native_input"] is not None and (
                (usage["cache_read"] or 0) + (usage["cache_write"] or 0)
                > usage["native_input"]):
            return None, "usage-partition-contradictory"
        if usage["native_output"] is not None and (
                (usage["reasoning"] or 0) > usage["native_output"]):
            return None, "usage-partition-contradictory"
        for turn in usage.get("turns") or []:
            if type(turn.get("ordinal")) is not int:
                return None, "usage-turns-invalid"
            if turn.get("native_input") is not None and (
                    (turn.get("cache_read") or 0) + (turn.get("cache_write") or 0)
                    > turn["native_input"]):
                return None, "usage-partition-contradictory"
            if turn.get("native_output") is not None and (
                    (turn.get("reasoning") or 0) > turn["native_output"]):
                return None, "usage-partition-contradictory"
    for field in ("model", "provider", "gap"):
        field_value = value.get(field)
        if field_value is not None and not isinstance(field_value, str):
            return None, "usage-field-invalid"
        usage[field] = field_value
    return usage, None

def normalize_usage(value):
    """Return ``(usage, None)`` for well-formed native usage, else ``(None, reason)``.

    Counts are plain non-negative integers (a string, float or bool is refused);
    the cache partition cannot exceed the input count nor reasoning the output
    count. Absent counts stay ``None``; nothing is inferred as zero.
    """
    if not isinstance(value, dict):
        return None, "usage-not-an-object"
    status, source = value.get("status"), value.get("source")
    if status not in _USAGE_STATUSES:
        return None, "usage-status-invalid"
    if not isinstance(source, str) or not source:
        return None, "usage-source-missing"
    if any(key in value for key in (
            "coverage", "convention", "turns", "native_input", "native_output",
            "cache_read", "cache_write", "reasoning", "input_total", "output_total")):
        # Any native-shaped key selects the native validator. A payload that
        # omits ``coverage``/``convention`` is then refused with a named reason
        # instead of silently degrading to the legacy unavailable shape.
        return _normalize_native_usage(value, status, source)
    usage = {"status": status, "source": source}
    for key in _USAGE_TOKENS:
        count = value.get(key)
        if count is not None and (type(count) is not int or count < 0):
            return None, "usage-count-invalid"
        if count is not None or key in ("input_tokens", "output_tokens"):
            usage[key] = count
    if usage["input_tokens"] is not None and (
            (usage.get("cache_read_tokens") or 0) + (usage.get("cache_write_tokens") or 0)
            > usage["input_tokens"]):
        return None, "usage-partition-contradictory"
    if usage["output_tokens"] is not None and (
            (usage.get("reasoning_tokens") or 0) > usage["output_tokens"]):
        return None, "usage-partition-contradictory"
    return usage, None
# What the scanner covers and cannot cover; carried on every scan that ran.
SCAN_LIMITATION = {
    "exact_opaque_key_detection": "unavailable",
    "limitation": "An unrecognized opaque key could be retained.",
    "covered_roles": ["candidate", "native", "metadata", "stdout", "stderr", "error"],
}
NATIVE_CAPABILITY_GAPS = (
    {"id": "native-tool-set-and-system-instruction-unobserved",
     "detail": "The native tool set and system instruction actually in force are not observed; "
               "a substituted tool set or changed system instruction would not be detected."},
    {"id": "native-credential-mode-unobserved",
     "detail": "The credential mode the native process used is not observed; "
               "a fallback to a personal login or a raw key would not be detected."},
)
SURVIVOR_DIR = "staging"
CANDIDATE_DIR = "candidate"
CANDIDATE_NAME = "candidate.patch"
EVIDENCE_DIR = "evidence"
RETAINED_MANIFEST = "retained-manifest.json"
RETENTION_RECEIPT = controller_storage.RETENTION_RECEIPT
LOCAL_RETENTION_SOURCE = "controller-local-receipt"
PARTICIPANT_TIMEOUT = 10.0
PROVIDER_TIMEOUT = 30.0
NATIVE_TIMEOUT = 900.0

# Versioned detector/scanner identity. The scan-policy binding must name the
# detector configuration (not only its patterns and a boolean "a secret is
# configured") without retaining raw credentials, so two different nonempty
# known secrets do not share one policy identity (C9).
#
# v3 (2026-11-06, issue #68): the Codex encrypted-reasoning exemption changed what the
# scan accepts, so new records bind v3. Records written before the bump bind v2 and are
# still accepted as v2 (never rewritten); a digest made under any other version is refused.
# v4 (2026-11-07, issue #24): the same exemption for OpenCode's encrypted reasoning inside
# opencode.db changed what the scan accepts again; v2 and v3 records stay accepted.
SCAN_POLICY_VERSION = "ce29-scan-policy-v4"
ACCEPTED_SCAN_POLICY_VERSIONS = ("ce29-scan-policy-v2", "ce29-scan-policy-v3",
                                 SCAN_POLICY_VERSION)

# The one opaque field the key-shaped pattern scan skips (issue #68, slice 4 fixes).
# A Codex transcript line {"type": "response_item", "payload": {"type": "reasoning",
# "encrypted_content": "<ciphertext>"}} carries base64url ciphertext, and a long run of
# that alphabet can contain "sk-" followed by enough characters to look like a key
# (seen: "sk-" plus 4,456 characters in runs/enum-from-zero-2/codex-1). Only the value of
# payload.encrypted_content of a reasoning response_item is skipped, and only for the
# pattern scan; the configured known-secret check still reads the whole record, and every
# other field of that record (and every other record) is scanned as before.
_OPAQUE_REASONING_FIELD = "encrypted_content"

_CLEAN = frozenset({"clean"})


# The only scanned members an exemption may touch: the native Codex rollout transcript and
# OpenCode's main database file (not its -wal/-shm sidecars, which are scanned whole).
_CODEX_ROLLOUT_MEMBER = "rollout.jsonl"
_OPENCODE_DATABASE_MEMBER = "opencode.db"
_OPENCODE_INSPECTION_PROFILE = "opencode-sqlite-2.0.26-v1"
# OpenCode keeps provider-encrypted reasoning in session_message.data (JSON) at
# content[i].state.reasoningEncryptedContent for parts of type "reasoning" (issue #24 fixes:
# "sk-" plus 20 URL-safe characters occurs there by chance, about 1 OpenCode attempt in 20).
_OPENCODE_OPAQUE_FIELD = "reasoningEncryptedContent"


class _RepeatedKeyError(ValueError):
    pass


def _no_repeated_keys(pairs):
    keys = [key for key, _value in pairs]
    if len(set(keys)) != len(keys):
        raise _RepeatedKeyError("repeated key")
    return dict(pairs)


def _without_opaque_reasoning(data: bytes) -> bytes:
    """Blank the encrypted-reasoning value of Codex reasoning records; nothing else.

    Fails closed: a line that is not exactly one clean JSON object of the expected shape
    (unparseable, a repeated key anywhere in it, a lone surrogate, another shape) is left
    untouched, so it is scanned whole. Where the shape holds no key is repeated, so the
    re-written line drops only the one value.
    """
    marker = _OPAQUE_REASONING_FIELD.encode()
    if marker not in data:
        return data
    lines = data.split(b"\n")
    for index, line in enumerate(lines):
        if marker not in line or b"reasoning" not in line:
            continue
        try:
            record = json.loads(line, object_pairs_hook=_no_repeated_keys)
            payload = record.get("payload") if isinstance(record, dict) else None
            if not (isinstance(payload, dict) and record.get("type") == "response_item"
                    and payload.get("type") == "reasoning"
                    and isinstance(payload.get(_OPAQUE_REASONING_FIELD), str)):
                continue
            payload[_OPAQUE_REASONING_FIELD] = ""
            lines[index] = json.dumps(record, ensure_ascii=False).encode()
        except (ValueError, RecursionError):
            continue
    return b"\n".join(lines)


def _opencode_opaque_values(data: bytes) -> list[bytes]:
    """The encrypted-reasoning values found in the received OpenCode database bytes.

    The bytes are opened as a read-only in-memory SQLite database and every
    session_message row is parsed strictly. Fails closed: anything that is not a clean
    database of the expected shape (not a database, no such table, a row that is not one
    JSON object, a repeated key anywhere in a row) returns no values, so nothing is excused.
    Only the value of content[i].state.reasoningEncryptedContent of a part whose type is
    "reasoning" is returned; the same text anywhere else is not.
    """
    values: list[bytes] = []
    try:
        # OpenCode's file is in WAL mode (header bytes 18-19 are 2). An in-memory copy cannot
        # open a WAL-mode image, so read it as a plain one: the main file's own pages only.
        # A row that lives only in a -wal file is then not found, so a match in it stays
        # unexplained and unsafe, and the -wal member is scanned whole anyway.
        image = data[:18] + b"\x01\x01" + data[20:] if data[18:20] == b"\x02\x02" else data
        db = sqlite3.connect(":memory:")
        try:
            db.deserialize(image)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            rows = db.execute("SELECT data FROM session_message").fetchall()
        finally:
            db.close()
        for (raw,) in rows:
            record = json.loads(raw, object_pairs_hook=_no_repeated_keys)
            if not isinstance(record, dict):
                return []
            parts = record.get("content")
            for part in parts if isinstance(parts, list) else []:
                if not (isinstance(part, dict) and part.get("type") == "reasoning"):
                    continue
                state = part.get("state")
                value = state.get(_OPENCODE_OPAQUE_FIELD) if isinstance(state, dict) else None
                if isinstance(value, str) and value:
                    values.append(value.encode("utf-8", "surrogatepass"))
    except (sqlite3.Error, ValueError, TypeError, RecursionError, UnicodeError, OverflowError):
        return []
    return values


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _member_metadata(member) -> bytes:
    """Serialize a complete received native member object for scanning (B5)."""
    try:
        return canonical_bytes(member)
    except (TypeError, ValueError):
        return repr(member).encode("utf-8", "replace")


# Controller-side native member shape and helper stderr bounds (P4, product-fixes-03).
NATIVE_NAME_BYTES_MAX = 128
NATIVE_PATH_DEPTH_MAX = 8
HELPER_STDERR_BYTES_MAX = 1024


class ExecuteWorkflow:
    def __init__(self, request, dependencies, admission, codec, *, controller=None):
        self.request = request
        self.deps = dependencies
        self.admission = admission
        self.codec = codec
        # The observed local controller context (supervisor) resolved by dispatch
        # before any allocation, carried through so storage admission routes
        # through the same observed object rather than being discarded (R3/F4).
        self.controller = controller
        self._attempt_fd = None
        self.limits = request["limits"]
        self.attempt_id = request["attempt_id"]
        self.request_sha256 = admission["request_sha256"]
        self.root = Path(request["retained_state"]["root"]) / self.attempt_id
        # A1/V111 opt-in: a case-study request keeps the native artifact and full
        # diff for a rejected or unqualified attempt. The default stays the #29
        # behavior (stop before sealing/capture).
        self.retain_rejected = bool(
            (request.get("settings") or {}).get("retain_rejected_evidence"))
        self.journal: Journal | None = None
        self.transport: Transport | None = None
        self.workload_id: str | None = None
        self.command_id: str | None = None
        self.session_id: str | None = None
        self.native_graph = None
        self.observed_profile = None
        self.verifier_id: str | None = None
        self.scan_status = "not_run"
        self.staged_bytes = 0
        self.transfer_channels: list[dict] = []
        self.lock_fd: int | None = None
        self.mutation_fd: int | None = None
        self.root_identity: dict | None = None
        self._start_time: float | None = None
        self.native_failures: list[dict] = []
        self.native_gap: str | None = None
        self.errors: list[dict] = []
        self.record = {
            "phase": "admitted",
            "request_sha256": self.request_sha256,
            "candidate": None,
            "native": {"complete": False, "session_id": None, "inventory": [],
                       "exclusions": list(self._cache_exclusions()), "consistency": None},
            "turns": [],
            "timing": {"lifetime_seconds": 0.0, "measurement": TIMING_MEASUREMENT},
            "usage": {"status": "unavailable", "input_tokens": None, "output_tokens": None,
                      "source": "none-observed"},
            "scan": {"status": "not_run", **copy.deepcopy(SCAN_LIMITATION)},
            "retention": {"acknowledged": False, "manifest_sha256": None},
            "cleanup": {"confirmed": False, "observations": []},
            "functional_verdict": None,
            "network_isolation": {"target": "1.1.1.1:443", "result": "unobserved",
                                  "source": "in-namespace-probe",
                                  "reason": "grading step not reached"},
            "qualified": False,
            "operations": [],
            "allocations": {},
            "provenance": {
                "backend": self.request.get("backend"),
                "harness": self.admission.get("harness"),
                "native_protocol": self.admission.get("native_protocol"),
                "snapshot_id": self.request.get("runtime", {}).get("snapshot_id"),
                "runtime": self.request.get("runtime"),
                # The controller uploads task files and starts one fixed native
                # command; bytes captured as a startup script are never booted.
                "captured_startup_booted": False,
                # What this controller cannot observe about the native process, stated
                # rather than implied (P9, P10): settings are compared for provider,
                # model, effort, endpoint and output tokens only.
                "capability_gaps": [dict(gap) for gap in NATIVE_CAPABILITY_GAPS],
            },
        }

    # -- helpers ----------------------------------------------------------- #
    def _local_controller_duties(self) -> bool:
        """Whether the boundary is a real remote adapter that owns no host duty.

        The controller always performs local seal/retention work. A real remote
        boundary (``DaytonaBoundary``) advertises ``local_controller_duties`` and
        must never receive a host-duty observation; injected offline boundary
        doubles lack that capability and may still supply the observation seam as
        a veto/diagnostic. This is selected by the boundary's declared internal
        capability, never by a name/label string or a permissive fallback.
        """
        # Resolve the capability on the boundary's type so an injected double
        # whose instance ``__getattr__`` rejects unknown names is never invoked.
        # The routing follows the boundary the transport will actually call, so
        # an injected diagnostic that replaces only ``transport.deps`` stays
        # reachable while a real adapter still never receives a host duty.
        deps = self.transport.deps if self.transport is not None else self.deps
        return bool(getattr(type(deps), "local_controller_duties", False))

    def _storage_keywords(self):
        if self.controller is None:
            return {}
        return {'validate_directory': self.controller._validate_storage_directory}

    def _participant_timeout(self) -> float:
        remaining = self._remaining()
        if remaining is None:
            return PARTICIPANT_TIMEOUT
        if remaining <= 0:
            raise IncompleteError('lifetime-exceeded', 'no remaining participant allowance')
        return min(PARTICIPANT_TIMEOUT, float(remaining))

    def _cache_exclusions(self):
        rules = self.request.get("retained_state", {}).get("native_discovery", {}).get("cache_rules")
        return [rule.get("path") for rule in rules or [] if isinstance(rule, dict)]

    def _redact(self, text) -> str:
        """Remove controller-known secrets/patterns from any retained string.

        Metadata, discovery fields, verifier output and error strings must not
        bypass the all-bytes/metadata scan policy by leaking a detected value
        into an ordinary receipt (R4).
        """
        value = str(text)
        state = self.request.get("retained_state", {}) or {}
        secret = state.get("known_secret")
        if isinstance(secret, str) and secret:
            value = value.replace(secret, "[redacted]")
        for pattern in state.get("patterns") or []:
            try:
                value = re.sub(pattern, "[redacted]", value)
            except re.error:
                value = "[redacted-metadata]"
        return value

    def _note(self, code, message, phase="execute"):
        self.errors.append(error(code, phase, self._redact(message)))

    def _accepted_scan_policies(self) -> tuple:
        """Digests a stored acknowledgment may carry: v2 (before the bump) or v3."""
        return tuple(self._scan_policy_digest(v) for v in ACCEPTED_SCAN_POLICY_VERSIONS)

    def _scan_policy_digest(self, version: str | None = None) -> str:
        """Bind the actual detector configuration as a non-secret identity (C9).

        The identity names the versioned detector/scanner and a digest of the
        known secret when one is configured, plus the declared patterns, without
        retaining the raw credential. Changing one nonempty configured secret to
        another therefore changes the policy identity.
        """
        state = self.request.get("retained_state", {}) or {}
        secret = state.get("known_secret")
        secret_digest = sha256_bytes(secret.encode()) if isinstance(secret, str) and secret else None
        policy = {
            "version": version or SCAN_POLICY_VERSION,
            "patterns": list(state.get("patterns") or []),
            "known_secret_sha256": secret_digest,
        }
        return sha256_bytes(canonical_bytes(policy))

    def _set_phase(self, phase):
        self.record["phase"] = phase
        if self.journal is not None:
            self.journal.set_phase(phase)

    # -- admission / journal ---------------------------------------------- #
    def _create_attempt_root(self):
        """Create the attempt root under the held quota root when available (F4).

        A controller that holds the project-quota descriptor creates the attempt
        directory relative to that descriptor with no-follow components, so the
        attempt tree is anchored to the observed object rather than reopened by
        pathname. A root outside the admitted quota root (or no controller) keeps
        the standalone creation path.
        """
        controller = self.controller
        storage_root = controller.storage_root() if controller is not None else None
        if controller is None:
            self.root.mkdir(parents=True, exist_ok=True)
            return
        if not isinstance(storage_root, str) or not storage_root:
            raise RejectedError('controller-storage-demand', 'no admitted quota root')
        rel = os.path.relpath(str(self.root), storage_root)
        if rel == "." or rel.startswith("..") or os.path.isabs(rel):
            raise RejectedError('controller-storage-demand', 'attempt outside admitted quota root')
        self._attempt_fd = controller.create_under_root(rel)

    def _create_attempt(self):
        self._create_attempt_root()
        if self.root.is_symlink() or not self.root.is_dir():
            raise RejectedError("unsafe-attempt-root", "attempt root is not ordinary")
        if self._attempt_fd is not None:
            held = os.fstat(self._attempt_fd)
            named = os.stat(self.root, follow_symlinks=False)
            if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
                raise RejectedError('unsafe-attempt-root', 'attempt directory replaced before journal')
        self.lock_fd = Journal.acquire_lock(self.root / "attempt.lock", parent_fd=self._attempt_fd,
                                            **self._storage_keywords())
        # Acquire the shared journal mutation lock *before* the first durable
        # mutation (creating directories and the journal), so an active
        # execution and a recovery observation cannot race revisions (B8/C6).
        allowance = 5.0 if self.controller is None else max(0, self.controller.remaining())
        self.mutation_fd = Journal.acquire_mutation_fd(self.root / "journal.json", timeout=allowance,
                                                       parent_fd=self._attempt_fd, **self._storage_keywords())
        for name in (SURVIVOR_DIR, CANDIDATE_DIR, EVIDENCE_DIR):
            if self._attempt_fd is None:
                (self.root / name).mkdir(parents=True, exist_ok=True)
            else:
                chain = controller_storage._open_chain_in_dir(self._attempt_fd, (name,), create=True,
                                                              **self._storage_keywords())
                for fd in chain:
                    os.close(fd)
        self.journal = Journal.create(self.root / "journal.json",
                                      attempt_id=self.attempt_id,
                                      request_sha256=self.request_sha256, parent_fd=self._attempt_fd,
                                      **self._storage_keywords())
        if self._attempt_fd is not None:
            self._verify_named_root(self._attempt_fd)
        # Bind the trusted attempt root's directory identity before any untrusted
        # work: later seal/retention/recovery/deletion requires the named root to
        # still identify this directory, not a replacement created at the same
        # pathname (F04).
        self.root_identity = controller_storage.root_identity(self.root)
        if self.root_identity is None:
            raise RejectedError("unsafe-attempt-root", "attempt root identity unavailable")
        self.record["attempt_root"] = dict(self.root_identity)
        self.journal.set_root_identity(self.root_identity)
        # Persist the detector/scanner identity the attempt will scan under
        # before any untrusted data is received, so a later recovery can name it
        # rather than re-deriving it from transient state (C5/C9).
        self.journal.set_scan_policy(self._scan_policy_digest())
        # Reserve capacity for the owned terminal observations (one delete and
        # one absence GET per owned resource) so ordinary API calls cannot
        # starve cleanup (R2).
        roles = self.journal.data.get("intended_roles") or ["workload", "verifier"]
        reserve = 2 * len(roles)
        self.transport = Transport(self.deps, self.journal, self.limits,
                                   terminal_reserve=reserve, controller=self.controller)
        self._start_time = self.transport.now()

    # -- provider wrappers ------------------------------------------------- #
    def _provider(self, method, path, *, json=None, body=None, timeout=PROVIDER_TIMEOUT):
        return self.transport.provider(method, path, json=json, body=body, timeout=timeout)

    def _allocation_payload(self, role):
        """Admitted runtime/resource/network/auth/model/native-home settings.

        The allocation request must carry the effective controls, not only a
        role label, so the created sandbox is configured from the admitted
        request rather than a default (R1).
        """
        settings = self.request.get("settings", {}) or {}
        profile = self.request.get("profile", {}) or {}
        runtime = self.request.get("runtime", {}) or {}
        secret = self.request.get("provider_secret", {}) or {}
        resources = {
            "cpu": self.limits.get("workload_cpu" if role == "workload" else "verifier_cpu"),
            "memory_bytes": self.limits.get(
                "workload_memory_bytes" if role == "workload" else "verifier_memory_bytes"),
            "disk_bytes": self.limits.get(
                "workload_disk_bytes" if role == "workload" else "verifier_disk_bytes"),
        }
        lifetime = float(self.limits.get("lifetime_seconds") or 0)
        ttl_minutes = max(1, int(math.ceil(lifetime / 60.0)))
        return {
            "role": role,
            "snapshot_id": runtime.get("snapshot_id"),
            "region": runtime.get("region"),
            "resources": resources,
            "ttl_minutes": ttl_minutes,
            "environment": settings.get("environment"),
            "egress_hosts": [] if role == "verifier" else settings.get("egress_hosts"),
            "network": "deny-all" if role == "verifier" else "restricted",
            # Carry the *admitted* managed-secret reference and the env var it
            # populates, so the allocation can be bound to the real secret rather
            # than a literal placeholder (C2).
            "auth": None if role == "verifier" else {
                "reference": secret.get("reference"), "env_var": secret.get("env_var")},
            "model": None if role == "verifier" else {
                "provider": profile.get("provider"), "model": profile.get("model"),
                "effort": profile.get("effort")},
            "native_home": None if role == "verifier" else settings.get("environment", {}).get("HOME"),
            "instructions": profile.get("system_instructions"),
            "permissions": profile.get("permissions"),
        }

    def _allocate(self, role):
        reply = self._provider("POST", "/sandbox", json=self._allocation_payload(role))
        resource_id = reply.get("id")
        if not isinstance(resource_id, str) or not resource_id:
            raise IncompleteError("allocation-ambiguous", "sandbox create returned no identity")
        # Ownership is durable before the observation: a failed/mismatched GET
        # must still leave the created identity recoverable for bounded cleanup.
        self.journal.allocate(resource_id)
        try:
            observation = self._provider("GET", "/sandbox/" + resource_id)
        except (BoundaryError, OSError):
            # The owned identity is already durable; record the refused
            # observation without a second create or hidden retry.
            self.record.setdefault("allocations", {})[role] = {
                "role": role, "id": resource_id[:128], "target": None,
                "cpu": None, "memory_gib": None, "disk_gib": None,
                "outcome": "refused", "reason": "allocation-observation-unavailable",
            }
            raise
        self._require_effective_allocation(role, resource_id, observation)
        # What the create actually enforces (egress open or blocked, resources from the
        # snapshot) can differ from what the request named; record it, not the request.
        controls = reply.get("effective_controls")
        self.record["allocations"][role]["controls"] = (
            controls if isinstance(controls, dict) else {"egress": {"effective": "unreported"}})
        return resource_id

    def _require_effective_allocation(self, role, resource_id, reply):
        """Fail closed unless the provider observation fits the admitted bounds.

        The provider-reported ``cpu`` (cores), ``memory``/``disk`` (GiB) and
        ``target`` (region) are compared with the admitted role limits and the
        resolved region before any upload or command reaches this allocation.
        This records the provider's reported effective allocation at that point;
        it is not a claim of independent kernel enforcement or lasting capacity.
        """
        runtime = self.request.get("runtime") or {}
        region = runtime.get("region")
        suffix = "workload" if role == "workload" else "verifier"
        limits = {
            "cpu": self.limits.get(suffix + "_cpu"),
            "memory": self.limits.get(suffix + "_memory_bytes"),
            "disk": self.limits.get(suffix + "_disk_bytes"),
        }
        observed = {
            "role": role, "id": resource_id, "target": None, "cpu": None,
            "memory_gib": None, "disk_gib": None, "outcome": "refused", "reason": None,
        }
        self.record.setdefault("allocations", {})[role] = observed

        def refuse(code, message):
            observed["reason"] = code
            raise BoundaryError(code, message)

        def positive_number(value):
            """Positive finite JSON number, without coercing integers to float."""
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return False
            if isinstance(value, int):
                return value > 0
            return math.isfinite(value) and value > 0

        def bounded_value(value):
            """Bounded copy for the record; None when an int is too large to store."""
            if isinstance(value, int):
                return value if value.bit_length() <= 64 else None
            return float(value)

        if not isinstance(region, str) or not region or region.startswith("unresolved"):
            refuse("allocation-region-unresolved",
                   "admitted runtime region is unresolved; refusing provider default")
        if not isinstance(reply, dict):
            refuse("allocation-observation-malformed",
                   "sandbox observation is not an object")
        # The provider's own answer outranks identity: a throttled, failed, expired
        # or refused poll is reported as that status, not as a mismatched sandbox.
        status = reply.get("status")
        if isinstance(status, int) and not isinstance(status, bool) and not 200 <= status < 300:
            refuse("provider-status-error", "unexpected provider status %d" % status)
        seen_id = reply.get("id")
        if seen_id != resource_id:
            refuse("allocation-identity-mismatch",
                   "sandbox observation does not match the created identity")
        # The runtime the provider says it started must be the runtime admitted:
        # a foreign snapshot or a different harness lock digest is refused (P3).
        # A field the poll does not report is recorded as unreported, not assumed.
        # The real Daytona poll echoes the snapshot by NAME although the create call carries its id
        # (B2 live finding), so the admitted id or the admitted optional ``snapshot_name`` is accepted;
        # any other value is a foreign snapshot. The real poll does not report ``harness_lock_sha256``
        # at all; that stays recorded as unreported.
        for field, wanted, code in (
                ("snapshot", {runtime.get("snapshot_id"), runtime.get("snapshot_name")} - {None},
                 "runtime_observed_snapshot_mismatch"),
                ("harness_lock_sha256", {runtime.get("harness_lock_sha256")},
                 "runtime_observed_harness_lock_mismatch")):
            if field not in reply:
                observed[field] = "unreported"
            elif reply.get(field) not in wanted:
                observed["reason"] = code
                raise RejectedError(code, "observed " + field + " does not equal the admitted runtime")
        target = reply.get("target")
        if isinstance(target, str) and target and not target.startswith("unresolved"):
            observed["target"] = target[:64]
        if target != region:
            refuse("allocation-target-mismatch",
                   "observed target does not equal the admitted region")
        unavailable = []
        for field, key, scale in (("cpu", "cpu", 1),
                                  ("memory", "memory_gib", 1024 ** 3),
                                  ("disk", "disk_gib", 1024 ** 3)):
            value = reply.get(field)
            if not positive_number(value):
                refuse("allocation-observation-malformed",
                       field + " is not a positive finite number")
            limit = limits[field]
            if not positive_number(limit):
                refuse("allocation-limit-unavailable",
                       field + " admitted limit is unavailable")
            # Capture the bounded provider value before comparing it with the cap,
            # so an ordinary oversized refusal retains what was reported. An
            # arbitrarily large but valid integer is refused as oversized while
            # its non-representable magnitude stays explicitly unavailable.
            observed[key] = bounded_value(value)
            if observed[key] is None:
                unavailable.append(field)
            if value * scale > limit:
                if unavailable:
                    observed["unavailable"] = sorted(unavailable)
                refuse("allocation-resource-exceeded",
                       field + " exceeds the admitted role limit")
        if unavailable:
            observed["unavailable"] = sorted(unavailable)
        observed["outcome"] = "accepted"

    # -- run --------------------------------------------------------------- #
    def run(self):
        # Storage admission through the observed local controller before any
        # durable mutation: the anchored project quota is the hard aggregate
        # backstop, and an uncalled reserve_storage helper cannot establish
        # routing (R3/F4). An absent controller keeps the existing standalone
        # path (injected doubles/tests) unchanged.
        if self.controller is not None:
            try:
                self.controller.require_enforceable()
                if getattr(self.controller, '_destination_reservation', None) is None:
                    rel = self.controller.relative_destination(self.root)
                    self.controller.reserve_storage([{'path':rel,
                        'bytes':int(self.limits.get('staging_retention_bytes') or 0), 'copies':2}])
            except Exception as exc:
                self._note("storage-admission", type(exc).__name__, "admission")
                self.record["phase"] = "admission"
                return self._terminate("rejected", 1)
        try:
            self._create_attempt()
        except IncompleteError as exc:
            self._note(exc.code, exc.message, "admission")
            return self._terminate("rejected", 1)
        except JournalError as exc:
            self._note("attempt-ownership", str(exc), "admission")
            self.record["phase"] = "admission"
            return self._terminate("rejected", 1)
        except (OSError, ValueError) as exc:
            self._note("attempt-init-failed", type(exc).__name__, "admission")
            return self._terminate("rejected", 1)
        self._set_phase("allocated")
        try:
            return self._drive()
        except JournalError as exc:
            self._note("journal-tampered", str(exc), "recovery")
            return self._terminate("incomplete", 1)
        except RejectedError as exc:
            self._note(exc.code, exc.message, "rejected")
            return self._terminate("rejected", 1)
        except BoundaryError as exc:
            self._note(exc.code, exc.message, "boundary")
            return self._terminate("incomplete", 1)
        except IncompleteError as exc:
            self._note(exc.code, exc.message, "incomplete")
            return self._terminate("incomplete", 1)
        except (TimeoutError, OSError) as exc:
            # Normalized fail-closed receipt; reservation/uncertainty survive,
            # no replay is attempted (F12).
            self._note("boundary-unavailable", type(exc).__name__, "boundary")
            return self._terminate("incomplete", 1)
        except (ValueError, KeyError, TypeError) as exc:
            self._note("boundary-malformed", type(exc).__name__, "boundary")
            return self._terminate("incomplete", 1)

    def _drive(self):
        protocol_bytes = None
        native_lock = self.request.get("runtime", {}).get("native_lock")
        if native_lock is not None:
            try:
                protocol_bytes = canonical_bytes(materialize_native_protocol(native_lock, self.limits))
            except BridgeProtocolError as exc:
                raise RejectedError("invalid-native-protocol", str(exc)) from exc
        # Allocate the workload and upload only admitted task bytes.
        self.workload_id = self._allocate("workload")
        # Observe the admitted harness binary before any workload instruction is
        # submitted. The declaration is optional so legacy requests keep their
        # old record shape.
        self._observe_harness_identity(self.workload_id)
        self._upload_task_files(self.workload_id, "/task")
        if protocol_bytes is not None:
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/run/ce29/bridge-protocol.json"
                           % self.workload_id, body=protocol_bytes)
            self.record["provenance"]["bridge_protocol_sha256"] = sha256_bytes(protocol_bytes)
        self._set_phase("ready")

        # Effective controller bounds must be observed, not merely declared: an
        # absent/failed supervision observation leaves the attempt unqualified
        # rather than silently assuming enforcement (C3/N202). Host supervision
        # is a controller duty, so a real remote adapter is never asked for it;
        # the local supervisor refuses before allocation when the host cannot
        # enforce the admitted bounds.
        if self._local_controller_duties():
            if self.controller is not None:
                # The observed controller contract was validated at admission;
                # re-affirm it rather than inventing a fresh unobserved one, so
                # the composed launch route actually reaches the workflow (R2/F4).
                self.controller.require_enforceable()
            else:
                from context_eval.contained.supervisor import Supervisor
                Supervisor(self.limits).require_enforceable()
        else:
            supervision = self.transport.observe("supervision", {})
            if not (isinstance(supervision, dict) and supervision.get("enforced") is True):
                raise IncompleteError("supervision-unenforced",
                                      "effective controller bounds not observed")

        start = self.transport.now()
        # Start the selected native harness session once.
        reply = self._provider("POST", "/toolbox/%s/process/execute-session" % self.workload_id,
                               json={"role": "native"})
        self.command_id = reply.get("command_id")
        if not self.command_id:
            raise IncompleteError("native-start-ambiguous", "no command id from native start")
        self._initialize_native()
        self._set_phase("turn active")

        mismatch = self._run_turns()
        if mismatch is not None:
            return self._finish_interrupted()

        # Stop the native writer before capture and observe the correlated exit.
        self.transport.native_write(self.command_id, self.codec.stop_message(),
                                    timeout=NATIVE_TIMEOUT)
        exit_frame = self._frame(self.transport.native_read(self.command_id,
                                                            max_bytes=self._frame_max(),
                                                            timeout=NATIVE_TIMEOUT))
        exit_error = self.codec.exit_error(exit_frame)
        if exit_error is not None:
            self._note("native-exit-unconfirmed", exit_error)
            return self._finish_interrupted()
        native_lock = self.request.get("runtime", {}).get("native_lock") or {}
        if self.codec.graph_required(native_lock):
            graph = exit_frame.get("native_graph")
            if (not isinstance(graph, dict) or graph.get("version") != 1
                    or graph.get("closed") is not True
                    or graph.get("root_session_id") != self.session_id):
                self._note("native-graph-unconfirmed", "closed owned native graph not observed")
                return self._finish_interrupted()
            self.native_graph = graph
        self._set_phase("finishing")

        # Validate the local receiver destination before opening any raw
        # stream. Stray/linked destinations reject without retrieval.
        self._validate_destination()

        # Receive the declared answer. A native harness writes none: the controller
        # derives it from the final workspace tree against its own pristine copy.
        # Otherwise the declared file is received through a raw single-file GET.
        try:
            if getattr(self.codec, "derives_answer", False):
                candidate = self._derive_answer()
            else:
                candidate = self._read_raw(self.workload_id, self.request["submission"]["source"],
                                           int(self.limits["patch_bytes"]))
        except _AnswerUnrepresentable as exc:
            self._note(exc.code, exc.message)
            return self._terminate("rejected", 1)
        except _LengthMismatchError as exc:
            self._retain_survivor(exc.data)
            self._note("truncated-transfer", "declared/delivered length mismatch")
            self.record["timing"]["lifetime_seconds"] = max(0.0, self.transport.now() - start)
            return self._terminate("incomplete", 1)
        except _SizeExceededError:
            self._note("oversize-transfer", "response exceeds admitted patch bound")
            return self._terminate("rejected", 1)

        # Scan before grading or normal retention; a scan error fails closed.
        disposition = self._scan(candidate, label="candidate")
        if disposition not in _CLEAN:
            self._dispose_unsafe(candidate)
            self.record["scan"] = {"status": disposition, "unsafe_disposed": True}
            self.journal.set_scan_disposition(disposition)
            self._note("unsafe-content", "received candidate matched a credential/pattern")
            return self._terminate("rejected", 1)
        self.record["scan"] = {"status": "clean"}

        # Reject an inadmissible submitted patch before any primary verification.
        ok, reason = validate_patch(candidate,
                                    allowed_paths=self.request["submission"].get("allowed_paths"),
                                    protected_paths=self.request["submission"].get("protected_paths"))
        protected_rejection = bool(
            not ok and isinstance(reason, str)
            and reason.startswith("protected patch target"))
        if not ok:
            self._note("patch-inadmissible", reason)
            if not self.retain_rejected:
                # The existing #29 contract: an inadmissible patch stops before
                # candidate sealing or native capture. Case-study requests opt in
                # to A1 retention below.
                return self._terminate("rejected", 1)

        # Seal the full diff and prove writer exclusion before any admission
        # verdict: an attempt that reached the model retains its diff even when
        # the patch is rejected (A1/V111).
        self._seal_candidate(candidate)
        self._observe_writer_exclusion()

        # Native evidence is discovered and captured separately. Unknown or
        # missing required native state cannot become a complete capture. This
        # runs for rejected attempts too, so their transcript and usage survive.
        discovery = self.transport.observe("native-discovery", self._capture_context())
        # Scan the complete received discovery metadata (source, exclusions,
        # consistency, roots, sessions, pages) before it can influence
        # disposition, diagnostics or retention. A detected value here is an
        # unsafe snapshot, not merely a redacted diagnostic (C5).
        if not isinstance(discovery, dict):
            raise IncompleteError("native-discovery-malformed", "discovery is not an object")
        members = discovery.get("members")
        if not isinstance(members, list):
            raise IncompleteError("native-discovery-malformed", "members are not a list")
        if self._scan(_member_metadata(discovery), label="native-discovery") not in _CLEAN:
            self._note("native-discovery-unsafe", "native discovery metadata rejected")
        stored, failures, inventory = self._capture_native(discovery, members)
        self._observe_attempt_usage(discovery)
        self.native_failures = failures
        if self.scan_status in ("unsafe", "error"):
            # Unsafe native members were never written; record the exclusion
            # rather than claiming an unobserved disposal (C5).
            self.record["scan"] = {"status": self.scan_status, "unsafe_excluded": True,
                                   "scope": "native"}
        else:
            self.record["scan"] = {"status": "clean", "scope": "candidate+native"}
        self.journal.set_scan_disposition(self.scan_status)
        self.record["native"] = {
            "complete": self._native_complete(discovery, members, stored, failures),
            "session_id": self.session_id,
            "inventory": inventory,
            "exclusions": [self._redact(x) for x in
                           (discovery.get("exclusions") or self._cache_exclusions())],
            "consistency": {"rule": self._redact(discovery.get("consistency_rule")),
                            "source": self._redact(discovery.get("source")),
                            "consistent": discovery.get("consistent")},
            "failures": [dict(f) for f in failures],
        }

        if not self.record["native"]["complete"]:
            detail = self.native_gap or "inspection-inconsistent"
            if failures:
                detail += " (" + ", ".join(sorted({str(f.get("reason")) for f in failures})) + ")"
            self._note("native-evidence-incomplete", detail)

        if not ok:
            # The primary verdict stays rejected. Before stopping, retain the
            # native artifact, the full diff and the observed usage. A protected
            # path rejection also records the pre-registered secondary sealed
            # check on the non-protected part of the diff; it is never a pass.
            if protected_rejection:
                self._run_secondary(candidate)
            self._retain_and_cleanup(members, rejected=True)
            self.record["timing"]["lifetime_seconds"] = max(0.0, self.transport.now() - start)
            return self._terminate("rejected", 1)

        self._run_verifier(members, stored)
        self._set_phase("verified")
        self._retain_and_cleanup(members)

        self.record["timing"]["lifetime_seconds"] = max(0.0, self.transport.now() - start)
        self._finalise_qualification()
        return self._terminate("completed", 0)

    def _retain_and_cleanup(self, members, *, rejected=False):
        """Retain admitted evidence, then clean up only when the binding allows.

        A rejected attempt keeps its diff/native evidence even when the
        retention acknowledgment is withheld by a non-clean scan; the cleanup is
        deferred rather than claimed. A retention failure is recorded and does
        not turn a rejected primary verdict into a different one.
        """
        try:
            # Retention acknowledgment is bound to the exact retained manifest
            # and precedes any identity-scoped cleanup.
            self._retain(members)
        except IncompleteError as exc:
            if not rejected:
                # A normal attempt whose retention cannot be acknowledged is
                # incomplete, not completed (the #29 contract).
                raise
            self._note(exc.code, exc.message, "retention")
            self.record["cleanup"] = {"confirmed": False, "observations": [],
                                      "deferred": True}
            if self.journal is not None:
                self.journal.set_cleanup(False, [])
            return
        if self.record["retention"].get("acknowledged"):
            self._set_phase("retention acknowledged")
        if self.record["native"].get("complete") and self.record["retention"].get("acknowledged"):
            self._cleanup()
            if self.record["cleanup"].get("confirmed"):
                self._set_phase("cleanup confirmed")
        else:
            self.record["cleanup"] = {"confirmed": False, "observations": [], "deferred": True}
            self.journal.set_cleanup(False, [])

    # -- admitted uploads -------------------------------------------------- #
    def _manifest_bytes(self, root_key, manifest_key):
        """Read the admitted manifest bytes, re-verifying identity at read time.

        Admission records the exact size/digest; upload and verification must
        consume those same bytes. Re-checking here (not only at admission)
        rejects a source changed after admission instead of uploading it (R9).
        """
        root = Path(self.request[root_key])
        assert_no_link_ancestors(root)
        files = []
        for member in self.request.get(manifest_key) or []:
            rel = member.get("path")
            safe = safe_relative(rel)
            if safe is None:
                raise RejectedError("unsafe-manifest-path", "unsafe admitted path")
            target = root / safe.as_posix()
            if target.is_symlink() or not target.is_file():
                raise RejectedError("admitted-bytes-changed", "admitted member is not an ordinary file")
            try:
                # Read through a no-follow descriptor bounded by the admitted
                # size; an oversized/tampered member is never fully read (C6).
                data = read_bounded(target, member.get("size"))
            except (ValueError, OSError) as exc:
                raise RejectedError("admitted-bytes-changed",
                                    "admitted member unreadable/oversized: " + safe.as_posix()) from exc
            if member.get("size") != len(data) or member.get("sha256") != sha256_bytes(data):
                raise RejectedError("admitted-bytes-changed",
                                    "admitted member changed after admission: " + safe.as_posix())
            if "nlink" in member and target.stat().st_nlink != member.get("nlink"):
                raise RejectedError("admitted-bytes-changed", "admitted member link count changed")
            files.append((safe.as_posix(), data))
        return files

    def _derive_answer(self):
        """Build the submitted patch controller-side from the final workspace tree.

        The admitted bytes the controller uploaded are the pristine side. The final
        side is fetched with listing and single-file GETs on the same accounted
        transport; nothing runs inside the sandbox. Bounds are the admitted ones:
        ``native_entries`` for entries listed, ``native_bytes`` for bytes fetched and
        ``patch_bytes`` for the derived patch.
        """
        from context_eval.contained import patch_syntax

        base = self._start_files()
        final = self._fetch_workspace()
        try:
            patch = patch_syntax.derive_patch(base, final)
        except patch_syntax.AnswerDerivationError as exc:
            raise _AnswerUnrepresentable(exc.code, exc.message) from exc
        if len(patch) > int(self.limits["patch_bytes"]):
            raise _SizeExceededError()
        changed = sorted(p for p in set(base) | set(final)
                         if not patch_syntax.is_excluded(p) and base.get(p) != final.get(p))
        self.record["provenance"]["answer"] = {
            "source": "controller-workspace-diff", "pristine_files": len(base),
            "final_files": len(final), "changed_paths": changed[:32],
            "exclusion_rules": patch_syntax.exclusion_rules(),
            # Paths the rules dropped from the comparison, so an omission is visible.
            "excluded_seen_count": len(self._excluded_seen),
            "excluded_seen": sorted(self._excluded_seen)[:32]}
        return patch

    def _fetch_workspace(self):
        """Fetch the final workspace as ``{relative path: bytes}`` (files only)."""
        from urllib.parse import quote

        from context_eval.contained import patch_syntax

        root = (self.request.get("settings") or {}).get("workspace", WORKSPACE).rstrip("/")
        entry_limit = int(self.limits["native_entries"])
        byte_limit = int(self.limits["native_bytes"])
        files, listed, fetched = {}, 0, 0
        self._excluded_seen = []
        pending = [""]
        while pending:
            rel_dir = pending.pop()
            absolute = root + ("/" + rel_dir if rel_dir else "")
            reply = self._provider("GET", "/toolbox/%s/files?path=%s"
                                   % (self.workload_id, quote(absolute, safe="/")))
            entries = reply.get("entries") if isinstance(reply, dict) else None
            if not isinstance(entries, list):
                raise IncompleteError("workspace-listing-malformed", "directory listing not understood")
            for entry in sorted(entries, key=lambda e: e["name"]):
                listed += 1
                if listed > entry_limit:
                    raise IncompleteError("workspace-too-large", "workspace has more entries than admitted")
                rel = (rel_dir + "/" if rel_dir else "") + entry["name"]
                if safe_relative(rel) is None:
                    raise _AnswerUnrepresentable("answer-path-invalid", "workspace path not representable")
                if entry.get("special"):
                    if patch_syntax.is_excluded(rel) or patch_syntax.is_excluded_directory(rel):
                        self._excluded_seen.append(rel)
                        continue
                    raise _AnswerUnrepresentable("answer-link-or-special",
                                                 "a link or special file cannot be carried: " + rel)
                if entry.get("is_dir"):
                    if patch_syntax.is_excluded_directory(rel):
                        self._excluded_seen.append(rel + "/")
                    else:
                        pending.append(rel)
                    continue
                if patch_syntax.is_excluded(rel):
                    self._excluded_seen.append(rel)
                    continue
                try:
                    data = self._read_raw(self.workload_id, root + "/" + rel, byte_limit - fetched)
                except _LengthMismatchError as exc:
                    raise IncompleteError("workspace-transfer-truncated",
                                          "a workspace file was delivered short: " + rel) from exc
                except _SizeExceededError as exc:
                    raise IncompleteError("workspace-too-large",
                                          "workspace bytes exceed the admitted bound") from exc
                fetched += len(data)
                files[rel] = bytes(data)
        return files

    def _context_files(self):
        """The admitted context package bytes (empty when the request has none)."""
        if not self.request.get("context_manifest"):
            return []
        return self._manifest_bytes("context_root", "context_manifest")

    def _start_files(self):
        """What the agent starts from: the task files, with any context placed over them.

        A context path that is also a task path is admitted only when it says it replaces
        that file, so the later bytes win here by declaration, never by accident.
        """
        files = dict(self._manifest_bytes("task_root", "task_manifest"))
        files.update(dict(self._context_files()))
        return files

    def _upload_task_files(self, resource_id, remote_root):
        for rel, data in self._start_files().items():
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=%s/%s"
                           % (resource_id, remote_root, rel), body=data)
        placed = [{"path": rel, "sha256": sha256_bytes(data)} for rel, data in self._context_files()]
        if placed:
            self.record["provenance"]["context"] = placed

    # -- native ------------------------------------------------------------ #
    def _frame_max(self):
        return min(int(self.limits["frame_bytes"]), 1024)

    def _initialize_native(self):
        self.transport.native_write(self.command_id, self.codec.initialize_message(),
                                    timeout=NATIVE_TIMEOUT)
        frame = self._frame(self.transport.native_read(self.command_id,
                                                       max_bytes=self._frame_max(),
                                                       timeout=NATIVE_TIMEOUT))
        init_error = self.codec.init_identity(frame)
        if init_error is not None:
            raise IncompleteError("native-init-incomplete", init_error)
        self.session_id = frame["session_id"]
        self.journal.set_native_session(self.session_id)
        policy = getattr(self.codec, "permission_policy", None)
        if callable(policy) and hasattr(self, "record"):
            self.record["provenance"]["permission_policy"] = policy()
        constraints = (self.request.get("runtime", {}).get("native_lock") or {}).get("model_constraints")
        if constraints is not None:
            observed = frame.get("observed_profile")
            profile = self.request.get("profile") or {}
            expected = {"provider": profile.get("provider"), "model": profile.get("model"),
                        "variant": profile.get("effort"), "endpoint": constraints.get("base_url"),
                        "output_tokens": constraints.get("output_tokens")}
            if (not isinstance(observed, dict)
                    or any(observed.get(key) != value for key, value in expected.items())):
                raise IncompleteError("native-settings-unobserved", "requested native settings not observed")
            self.observed_profile = {key: observed[key] for key in expected}

    def _run_turns(self):
        """Drive the admitted turns. Returns a mismatch reason or ``None``."""
        for index, turn in enumerate(self.request["turns"], 1):
            if not self.journal.charge("submitted_turns", 1, int(self.limits["submitted_turns"])):
                raise BudgetExceededError("budget-exceeded", "limit exhausted: submitted_turns")
            text = turn["text"]
            input_sha = sha256_bytes(text.encode())
            self.journal.record_turn({"ordinal": index, "session_id": self.session_id,
                                      "directory": WORKSPACE, "input_sha256": input_sha,
                                      "delivery": "pending", "terminal": None})
            message = self.codec.turn_message(attempt_id=self.attempt_id,
                                              session_id=self.session_id,
                                              directory=WORKSPACE, ordinal=index, text=text)
            turn_began = self.transport.now()
            try:
                self.transport.native_write(self.command_id, message, timeout=NATIVE_TIMEOUT)
            except TimeoutError:
                self.journal.update_turn(index, delivery="uncertain", input_sha256=input_sha)
                self._note("native-input-uncertain", "lost input acknowledgment; no resend")
                return "uncertain"
            self.journal.update_turn(index, delivery="delivered")
            data = self.transport.native_read(self.command_id, max_bytes=self._frame_max(),
                                              timeout=NATIVE_TIMEOUT)
            try:
                frame = self._frame(data)
            except IncompleteError as exc:
                # A reply holding a second frame is refused, but a first frame that
                # already carries the wrong identity is reported as that mismatch.
                first = getattr(exc.__cause__, "frame", None)
                if first is None or self.codec.terminal_error(
                        first, attempt_id=self.attempt_id, session_id=self.session_id,
                        ordinal=index, directory=WORKSPACE) is None:
                    raise
                frame = first
            mismatch = self.codec.terminal_error(frame, attempt_id=self.attempt_id,
                                                 session_id=self.session_id,
                                                 ordinal=index, directory=WORKSPACE)
            if mismatch is not None:
                self.journal.update_turn(index, delivery="delivered", terminal=None)
                self._note("native-identity-mismatch", mismatch)
                return mismatch
            self.journal.update_turn(index, terminal="completed")
            turn_usage = unavailable_usage()
            if isinstance(frame, dict) and "usage" in frame:
                turn_usage, reason = normalize_usage(frame["usage"])
                if turn_usage is None:
                    turn_usage = unavailable_usage("native-usage-invalid:" + reason)
            self.record["turns"].append({"ordinal": index, "session_id": self.session_id,
                                         "directory": WORKSPACE, "input_sha256": input_sha,
                                         "terminal": "completed",
                                         "elapsed_seconds": max(0.0, self.transport.now() - turn_began),
                                         "usage": turn_usage})
        return None

    def _frame(self, data: bytes) -> dict:
        try:
            return self.codec.parse_frame(data)
        except FrameError as exc:
            raise IncompleteError("native-frame-malformed", str(exc)) from exc

    def _finish_interrupted(self):
        self.record["native"]["session_id"] = self.session_id
        return self._terminate("interrupted", 1)

    # -- raw receive ------------------------------------------------------- #
    def _remaining(self):
        if self._start_time is None:
            return None
        limit = self.limits.get("lifetime_seconds")
        if limit is None:
            return None
        value = float(limit) - (self.transport.now() - self._start_time)
        if self.controller is not None:
            value = min(value, self.controller.remaining())
        return value

    def _read_raw(self, resource_id, source_path, limit):
        remaining = self._remaining()
        transfer = float(self.limits["transfer_seconds"])
        if remaining is not None:
            # A fixed transfer deadline cannot outlive the whole-lifetime bound
            # (R2): the receiver is bounded by the smaller of the two.
            transfer = min(transfer, max(remaining, 0.0))
            if transfer <= 0:
                raise BudgetExceededError("lifetime-exceeded", "no lifetime left for transfer")
        raw = self.transport.open_raw(resource_id, source_path,
                                      timeout=transfer,
                                      max_header_bytes=int(self.limits["header_bytes"]),
                                      max_error_bytes=int(self.limits["error_body_bytes"]))
        deadline = self.transport.now() + transfer
        try:
            self._validate_raw_head(raw)
            declared = self._declared_length(raw)
            if declared > limit:
                raise _SizeExceededError()
            buffer = bytearray()
            for chunk in raw.iter_raw(int(self.limits["chunk_bytes"])):
                buffer += chunk
                if len(buffer) > limit:
                    raise _SizeExceededError()
                if self.transport.now() > deadline:
                    raise BoundaryError("transfer-deadline", "whole-transfer deadline exceeded")
            data = bytes(buffer)
            if len(data) != declared:
                raise _LengthMismatchError(data)
            return data
        finally:
            raw.close()
            # Record the actual local transfer-channel closure so sealing binds a
            # nonempty, measured inventory instead of asserting closure (F06).
            self.transfer_channels.append({
                "kind": "in-process", "role": "raw-transfer",
                "channel": "raw-http", "closed": True,
                "source": "controller-local-transfer"})

    @staticmethod
    def _raw_status(raw):
        for attr in ("status_code", "status"):
            value = getattr(raw, attr, None)
            if isinstance(value, int):
                return value
        return None

    def _validate_raw_head(self, raw):
        status = self._raw_status(raw)
        if status is None:
            raise BoundaryError("raw-status-missing", "response has no status")
        if status != 200:
            raise BoundaryError("raw-status-error", "unexpected HTTP status %s" % status)
        headers = getattr(raw, "headers", None) or []
        encodings = []
        lengths = []
        total_header_bytes = 0
        for header in headers:
            if not header:
                continue
            name = str(header[0])
            value = str(header[1])
            total_header_bytes += len(name) + len(value) + 4
            lowered = name.lower()
            if lowered == "content-encoding":
                encodings.append(value.lower())
            elif lowered == "content-length":
                lengths.append(value)
        # R10: a duplicate/conflicting Content-Encoding must not be silently
        # resolved to the last value, and header bytes are bounded, not counted.
        if len(encodings) > 1:
            raise BoundaryError("raw-encoding-ambiguous", "multiple content-encoding headers")
        if encodings and encodings[0] not in ("", "identity"):
            raise BoundaryError("raw-encoding-unexpected", "unexpected encoding: " + encodings[0])
        if len(lengths) != 1:
            raise BoundaryError("raw-length-ambiguous",
                                "expected exactly one content-length, found %d" % len(lengths))
        max_header = int(self.limits.get("header_bytes") or 0)
        if max_header and total_header_bytes > max_header:
            raise BoundaryError("raw-headers-oversize",
                                "response header bytes exceed the admitted bound")

    @staticmethod
    def _declared_length(raw):
        for header in getattr(raw, "headers", []) or []:
            if header and str(header[0]).lower() == "content-length":
                raw_value = str(header[1])
                # Exact ASCII HTTP decimal grammar: no sign, whitespace, unicode
                # digits or empty value (B10).
                if not re.fullmatch("[0-9]+", raw_value):
                    raise BoundaryError("raw-length-malformed",
                                        "content-length is not a decimal integer")
                return int(raw_value)
        raise IncompleteError("missing-length", "response has no content-length")

    def _stage_bytes(self, data: bytes, *, label: str):
        budget = int(self.limits["staging_retention_bytes"])
        if self.staged_bytes + len(data) > budget:
            raise BudgetExceededError("budget-exceeded", "limit exhausted: staging_retention_bytes")
        self.staged_bytes += len(data)

    def _retain_survivor(self, data: bytes):
        disposition = self._scan(data, label="partial-answer")
        self.record["scan"] = {"status": disposition}
        if disposition not in _CLEAN:
            self.record["scan"] = {"status": disposition, "unsafe_disposed": True}
            self._note("unsafe-partial", "partial survivor matched a credential/pattern")
            return
        self._stage_bytes(data, label="survivor")
        with self._owned_root() as root_fd:
            controller_storage.create_in_dir(
                root_fd, SURVIVOR_DIR + "/partial-answer.patch", data, **self._storage_keywords())
        self.record["scan"] = {"status": "clean", "survivor": True}

    def _validate_destination(self):
        candidate_dir = self.root / CANDIDATE_DIR
        if candidate_dir.is_symlink() or not candidate_dir.is_dir():
            raise RejectedError("unsafe-destination", "candidate directory is not ordinary")
        target = candidate_dir / CANDIDATE_NAME
        if target.is_symlink() or target.exists():
            raise RejectedError("unsafe-destination", "candidate destination already exists")
        if str(contained_path(candidate_dir, CANDIDATE_NAME)) != str(target):
            raise RejectedError("unsafe-destination", "candidate destination escapes")

    def seal_received(self, data: bytes, participant_command=None):
        """Seal received bytes as the read-only candidate with durable closure.

        This is the protected callable seam. When ``participant_command`` is
        supplied the controller owns the pinned harmless writer end-to-end:
        it closes the write channel, triggers the single write, reads the
        bounded result and reaps the child before returning. The candidate is
        written with ``O_CREAT|O_EXCL|O_NOFOLLOW`` and fsynced through the
        created descriptor (file and directory). Ownership is never inferred
        from a remote observation.

        A measured transfer/channel inventory is always recorded: the real
        in-process controller transfer channels (raw receive and the durable
        seal write) and, when a pinned child is owned, the OS child's own
        close/reap evidence. An empty inventory is never accepted as closure
        (F06).
        """
        writer_closed = True
        writer_reaped = True
        participant = None
        if participant_command is not None:
            participant, writer_closed, writer_reaped = \
                controller_storage.run_writer_participant(
                    participant_command, timeout=self._participant_timeout())
        channels = [dict(channel) for channel in self.transfer_channels]
        if participant_command is not None:
            seal_channel = {"kind": "os-child", "role": "writer-participant",
                            "channel": "stdout", "closed": bool(writer_closed),
                            "reaped": bool(writer_reaped),
                            "source": "controller-owned-child"}
        else:
            seal_channel = {"kind": "in-process", "role": "controller-transfer",
                            "channel": "controller-owned-write", "closed": True,
                            "reaped": None, "source": "controller-local-seal"}
        channels.append(seal_channel)
        self._stage_bytes(data, label="candidate")
        # Seal through the journal-owned attempt-root descriptor instead of
        # reopening the absolute pathname: the named root is checked against that
        # descriptor BEFORE the mutation (so a root replaced before sealing
        # rejects without writing into the foreign tree) and again AFTER it (so a
        # replacement around the write is never reported as success). Without a
        # journal there is no owned descriptor yet, so the standalone controller
        # seal establishes the root as before (F04).
        if self.journal is not None:
            root_fd = self._borrow_root_fd()
            try:
                self._verify_named_root(root_fd)
                try:
                    sealed = controller_storage.seal_candidate_in_dir(root_fd, data, **self._storage_keywords())
                except ValueError as exc:
                    raise RejectedError("unsafe-destination",
                                        "candidate destination is not usable") from exc
                self._verify_named_root(root_fd)
            finally:
                os.close(root_fd)
        else:
            try:
                sealed = controller_storage.seal_candidate(self.root, data)
            except ValueError as exc:
                raise RejectedError("unsafe-destination",
                                    "candidate destination is not usable") from exc
            self._require_owned_root()
        identity = {"complete": True, "sealed": True,
                    "path": sealed["path"], "size": sealed["size"],
                    "sha256": sealed["sha256"], "dev": sealed["dev"],
                    "ino": sealed["ino"], "nlink": sealed["nlink"],
                    "writer_closed": bool(writer_closed),
                    "writer_reaped": bool(writer_reaped),
                    "channels": channels, "participants": [dict(seal_channel)]}
        if participant is not None:
            identity["participant"] = participant
        self.record["candidate"] = identity
        if self.journal is not None:
            self.journal.set_candidate(identity)
        return {"candidate": identity, "participant": participant,
                "writer_closed": bool(writer_closed),
                "writer_reaped": bool(writer_reaped),
                "path": identity["path"], "size": identity["size"],
                "sha256": identity["sha256"]}

    def _seal_candidate(self, data: bytes):
        return self.seal_received(data)

    def _observe_writer_exclusion(self):
        if self._local_controller_duties():
            # Consume locally measured seal/closure evidence: the sealed
            # candidate was created read-only by the controller and a real,
            # nonempty channel inventory recorded closure/reap. A remote sandbox
            # observation cannot establish host candidate isolation (R4/F06).
            candidate = self.record.get("candidate") or {}
            channels = candidate.get("channels") or []
            if not (candidate.get("sealed") and candidate.get("writer_closed")
                    and candidate.get("writer_reaped") and channels
                    and all(channel.get("closed") for channel in channels)):
                raise RejectedError("writer-exclusion-unproven",
                                    "local seal/closure inventory absent")
            return
        value = self.transport.observe("writer-exclusion",
                                       {"path": CANDIDATE_DIR + "/" + CANDIDATE_NAME})
        if not (value.get("attempted") and value.get("denied")):
            raise RejectedError("writer-exclusion-unproven", "writers not excluded from candidate")

    # -- native capture ---------------------------------------------------- #
    def _native_expectation(self):
        if not self.codec.native_capture:
            return None
        if self.native_graph is None or self.observed_profile is None:
            raise IncompleteError("native-context-unobserved", "owned graph/settings absent")
        profile = self.observed_profile
        return {"root_session_id": self.session_id, "graph": self.native_graph,
                "directory": WORKSPACE,
                "model": {"providerID": profile["provider"], "id": profile["model"],
                          "variant": profile["variant"]},
                "turns": [{"message_id": self.codec.turn_id(t["ordinal"], attempt_id=self.attempt_id),
                           "text_sha256": t["input_sha256"]} for t in self.record["turns"]]}

    def _capture_context(self):
        if not self.codec.native_capture:
            return {}
        expected = self._native_expectation()
        env = self.request["settings"]["environment"]
        labels = [("home", "HOME"), ("data", "XDG_DATA_HOME"), ("cache", "XDG_CACHE_HOME"),
                  ("config", "XDG_CONFIG_HOME"), ("state", "XDG_STATE_HOME"), ("tmp", "TMPDIR")]
        if self.codec.harness == "codex":
            labels.append(("codex", "CODEX_HOME"))
        roots = {label: env[key] for label, key in labels}
        if set(roots.values()) != set(self._admitted_roots()):
            raise IncompleteError("native-roots-unbound", "capture roots differ from admission")
        return {"writer_exited": True, "harness": self.codec.harness,
                "roots": roots, "admitted_roots": self._admitted_roots(),
                "capture_root": "/task/native", "graph": expected["graph"],
                "entry_limit": int(self.limits["native_entries"]),
                "byte_limit": int(self.limits["native_bytes"])}

    def _admitted_roots(self):
        state = self.request.get("retained_state", {}) or {}
        discovery = state.get("native_discovery") or {}
        return [r for r in (discovery.get("roots") or []) if isinstance(r, str)]

    @staticmethod
    def _root_covered(discovered_root, admitted_root):
        # Coverage is exact: a discovered descendant does *not* cover its parent
        # admitted root, and a discovered parent does not stand in for a declared
        # child. Only the same authoritative root counts (C4).
        if not isinstance(discovered_root, str) or not isinstance(admitted_root, str):
            return False
        return discovered_root.rstrip("/") == admitted_root.rstrip("/")

    def _observe_attempt_usage(self, discovery):
        """Record attempt usage only where the native evidence shows it.

        Absent evidence stays ``unavailable / none-observed``. Usage or a
        settings observation that is present but malformed is a malformed
        observation: it is refused with its cause, never dropped or read as zero.
        """
        if "usage" in discovery:
            usage, reason = normalize_usage(discovery["usage"])
            if usage is None:
                raise IncompleteError("native-usage-invalid", reason)
            usage["source"] = self._redact(usage["source"])
            self.record["usage"] = usage
        if "settings_observation" in discovery and not isinstance(
                discovery["settings_observation"], dict):
            raise IncompleteError("native-settings-observation-invalid",
                                  "settings observation is not an object")

    def _native_complete(self, discovery, members, stored, failures) -> bool:
        self.native_gap = self._native_gap(discovery, members, stored, failures)
        return self.native_gap is None

    def _native_gap(self, discovery, members, stored, failures):
        """The first reason the native capture is not complete, or ``None`` when it is."""
        # Completeness is bound to the authoritative capture: a closed versioned
        # member inventory (every member mapped to an authoritative root through
        # a terminating pagination chain, with an exact total count), every
        # declared member captured with matching bytes, complete admitted-root
        # coverage and the attempt's own session must all be present (C4).
        if discovery.get("consistent") is not True:
            return "discovery-inconsistent"
        if self.scan_status not in _CLEAN:
            return "scan-not-clean"
        if failures:
            return "member-capture-failed"
        required = set(self.codec.required_members)
        captured = set(stored)
        if not required <= captured:
            return "required-member-missing"
        # Every declared member must carry a complete identity and have been
        # captured; an inventory that omits size/hash cannot qualify (B4).
        member_paths: list[str] = []
        for member in members:
            if not isinstance(member, dict):
                return "member-malformed"
            path = member.get("path")
            if path not in stored:
                return "member-not-captured"
            if not isinstance(member.get("size"), int) or member.get("size") < 0:
                return "member-size-invalid"
            digest = member.get("sha256")
            if not isinstance(digest, str) or len(digest) != 64:
                return "member-digest-invalid"
            member_paths.append(path)
        sessions = discovery.get("sessions") or []
        if self.session_id and self.session_id not in sessions:
            return "own-session-not-listed"
        # Authoritative child/session evidence must be captured, not merely
        # advertised: every session other than this attempt's own must be listed
        # as a child and be covered by a captured page, and the top-level child
        # set must name exactly those extra sessions (C4).
        if not self._children_covered(discovery):
            return "child-sessions-not-covered"
        # Declared sessions must be rows of the captured database bytes, not
        # merely labels repeated by the discovery structure (C4/RC31).
        if not self._sessions_evidenced(discovery, stored):
            return "sessions-not-in-captured-database"
        # All admitted authoritative roots must be covered by the discovered
        # inventory; verifying only that reported roots are a subset of the
        # admitted set is insufficient (B4).
        admitted_roots = self._admitted_roots()
        discovered_roots = [r for r in (discovery.get("roots") or []) if isinstance(r, str)]
        for admitted in admitted_roots:
            if not any(self._root_covered(dr, admitted) for dr in discovered_roots):
                return "admitted-root-not-covered"
        # A closed inventory/coverage contract is required: the discovery must
        # declare a closed, terminating member/root enumeration whose file set
        # exactly equals the reported member set and whose roots/session/count
        # bind the authoritative inventory (C4). Exact names establish only the
        # reported root set, not that every authoritative member was captured,
        # so an unlinked/unversioned member list is incomplete.
        if not self._closed_inventory_ok(discovery, member_paths):
            return "inventory-not-closed"
        if not self._sidecars_complete(discovery, members, stored):
            return "sidecars-incomplete"
        for sidecar in discovery.get("required_sidecars") or []:
            if sidecar not in captured:
                return "required-sidecar-not-captured"
        return None

    def _children_covered(self, discovery) -> bool:
        """Prove advertised child sessions are captured, not just declared (C4).

        A session/child is complete evidence only when it is named by captured
        page coverage; a self-declared extra session with no page that captures
        it is not a complete native capture.
        """
        sessions = [s for s in (discovery.get("sessions") or []) if isinstance(s, str)]
        children = [c for c in (discovery.get("children") or []) if isinstance(c, str)]
        if len(set(sessions)) != len(sessions) or len(set(children)) != len(children):
            return False
        extra_sessions = set(sessions) - ({self.session_id} if self.session_id else set())
        if set(children) != extra_sessions:
            return False
        covered: set = set()
        for page in discovery.get("pages") or []:
            if not isinstance(page, dict):
                continue
            session = page.get("session")
            if isinstance(session, str):
                covered.add(session)
            for child in page.get("children") or []:
                if isinstance(child, str):
                    covered.add(child)
        if self.session_id and self.session_id not in covered:
            return False
        return extra_sessions <= covered

    def _sessions_evidenced(self, discovery, stored) -> bool:
        """Bind declared sessions to captured database rows (C4/RC31).

        Page/child/session labels inside the discovery structure are claims;
        the captured native database is the evidence. When the captured
        database is a JSON graph document, every declared session must be a
        captured row and vice versa, so an invented child with no database row
        cannot complete a native capture. When the captured bytes are opaque
        to this process (a real native database), row-level identity stays
        with the fresh verifier's pinned-schema inspection and this check
        certifies capture presence only.
        """
        database = self.codec.database
        data = stored.get(database)
        if not isinstance(data, bytes):
            return False
        if self.codec.opaque_database:
            # Row-level identity of an opaque native log stays with the fresh verifier's
            # pinned inspection; this check certifies capture presence only.
            return True
        try:
            graph = json.loads(data)
        except (ValueError, UnicodeError):
            return True
        if not isinstance(graph, dict) or graph.get("schema_version") != 1:
            return False
        rows = graph.get("sessions")
        if not isinstance(rows, list):
            return False
        captured: set = set()
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                return False
            captured.add(row["id"])
        if len(captured) != len(rows):
            return False
        declared_raw = discovery.get("sessions") or []
        declared = [s for s in declared_raw if isinstance(s, str)]
        if len(declared) != len(declared_raw):
            return False
        return set(declared) == captured

    def _closed_inventory_ok(self, discovery, member_paths) -> bool:
        """Require the versioned root mapping AND closed page chain (R7)."""
        if (type(discovery.get("schema_version")) is not int
                or discovery["schema_version"] != 1
                or not (discovery.get("closed") is True or discovery.get("state") == "closed")
                or type(discovery.get("member_count")) is not int
                or discovery["member_count"] != len(member_paths)
                or len(set(member_paths)) != len(member_paths)):
            return False
        admitted = set(self._admitted_roots())
        roots = discovery.get("roots")
        mapping = discovery.get("root_members")
        pages = discovery.get("pages")
        page_limit = self.request["retained_state"]["native_discovery"].get("page_limit")
        if (not admitted or not isinstance(roots, list) or len(roots) != len(admitted)
                or any(not isinstance(r, str) for r in roots) or set(roots) != admitted
                or not isinstance(mapping, dict) or set(mapping) != admitted
                or not isinstance(pages, list) or not pages
                or type(page_limit) is not int or len(pages) > page_limit):
            return False
        # Repeated references within one root/page do not create another member.
        # The canonical member inventory is unique and cross-root ownership disjoint.
        mapped = []
        for paths in mapping.values():
            if not isinstance(paths, list) or any(not isinstance(p, str) for p in paths):
                return False
            mapped.extend(set(paths))
        if len(mapped) != len(set(mapped)) or set(mapped) != set(member_paths):
            return False
        files, covered_roots = [], set()
        for index, page in enumerate(pages, 1):
            if (not isinstance(page, dict) or type(page.get("page")) is not int
                    or page["page"] != index or "next" not in page
                    or page["next"] != (index + 1 if index < len(pages) else None)
                    or page.get("session") != self.session_id
                    or not isinstance(page.get("files"), list)
                    or any(not isinstance(p, str) for p in page["files"])
                    or not isinstance(page.get("roots"), list)
                    or any(not isinstance(r, str) for r in page["roots"])
                    or not isinstance(page.get("children"), list)):
                return False
            if not set(page["roots"]) <= admitted:
                return False
            covered_roots.update(page["roots"])
            files.extend(page["files"])
        return (covered_roots == admitted and set(files) == set(member_paths))

    def _sidecars_complete(self, discovery, members, stored):
        from context_eval.contained.verifier import canonical_inventory, inventory_identity
        expected = set(self.codec.conditional_sidecars)
        sidecars = discovery.get("sidecars")
        if not isinstance(sidecars, list) or len(sidecars) != len(expected):
            return False
        by_path = {}
        for item in sidecars:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                return False
            if item["path"] in by_path or item.get("source") != "closed-enumeration":
                return False
            by_path[item["path"]] = item
        if set(by_path) != expected:
            return False
        try:
            digest = inventory_identity(canonical_inventory(members))
        except ValueError:
            return False
        present = set()
        member_names = {m["path"] for m in members}
        for path, item in by_path.items():
            if path in member_names:
                if (path not in stored or item.get("state") != "present"
                        or item.get("sha256") != sha256_bytes(stored[path])):
                    return False
                present.add(path)
            elif item.get("state") != "absent" or item.get("inventory_sha256") != digest:
                return False
        required = discovery.get("required_sidecars")
        return (isinstance(required, list) and len(required) == len(present)
                and all(isinstance(p, str) for p in required) and set(required) == present)

    @staticmethod
    def _require_native_shape(path):
        """Refuse a native member whose name or depth exceeds the controller bound."""
        if not isinstance(path, str):
            return  # malformed paths are classed by the capture loop itself
        parts = [part for part in path.split("/") if part]
        for part in parts:
            if len(part.encode("utf-8", "surrogatepass")) > NATIVE_NAME_BYTES_MAX:
                raise IncompleteError("native-bound-exceeded", "bound_name_length_cap+1: a native member name exceeds %d bytes" % NATIVE_NAME_BYTES_MAX)
        # The native root is level 1, so a member needs len(parts) + 1 levels.
        if len(parts) + 1 > NATIVE_PATH_DEPTH_MAX:
            raise IncompleteError("native-bound-exceeded", "bound_depth_cap+1: a native member path is deeper than %d levels" % NATIVE_PATH_DEPTH_MAX)

    def _capture_native(self, discovery, members):
        entries_limit = int(self.limits["native_entries"])
        byte_limit = int(self.limits["native_bytes"])
        if len(members) > entries_limit:
            raise BudgetExceededError("budget-exceeded", "limit exhausted: native_entries")
        # Controller-side shape bounds on a native member name and depth, enforced
        # before any member is fetched (P4). They are fixed controller constants;
        # the admitted limit keys do not carry them.
        for member in members:
            self._require_native_shape(member.get("path") if isinstance(member, dict) else None)
        stored: dict = {}
        failures: list[dict] = []
        inventory: list[dict] = []
        actual_total = 0
        for member in members:
            path = member.get("path")
            # Scan the complete received metadata object (all declared fields),
            # not only the path string; a detected value must be redacted before
            # it can reach any failure or ordinary receipt (B5).
            if self._scan(_member_metadata(member), label="native-metadata") not in _CLEAN:
                failures.append({"reason": "unsafe-metadata"})
                self._note("native-metadata-unsafe", "native member metadata rejected")
                continue
            safe = safe_relative(path)
            if safe is None:
                failures.append({"reason": "unsafe-path"})
                self._note("native-path-unsafe", "unsafe native member path")
                continue
            metadata = safe.as_posix()
            declared_size = member.get("size")
            declared_sha = member.get("sha256")
            if not isinstance(declared_size, int) or not isinstance(declared_sha, str) \
                    or len(declared_sha) != 64:
                failures.append({"path": self._redact(metadata), "reason": "missing-identity"})
                self._note("native-identity-missing", "native member lacks size/digest")
                continue
            remaining_allowance = byte_limit - actual_total
            if remaining_allowance <= 0:
                raise BudgetExceededError("budget-exceeded", "limit exhausted: native_bytes")
            try:
                data = self._read_raw(self.workload_id, "native/" + metadata,
                                      min(byte_limit, remaining_allowance))
            except (_LengthMismatchError, _SizeExceededError):
                failures.append({"path": self._redact(metadata), "reason": "transfer-incomplete"})
                self._note("native-transfer-incomplete", "native member incomplete: " + metadata)
                continue
            except BoundaryError as exc:
                failures.append({"path": self._redact(metadata), "reason": "transfer-incomplete"})
                self._note("native-transfer-incomplete", exc.message)
                continue
            # Charge the actual received bytes against the aggregate allowance
            # before any size/hash acceptance, so rejected/mismatched bytes
            # cannot evade the aggregate charge (B3).
            actual_total += len(data)
            if actual_total > byte_limit:
                raise BudgetExceededError("budget-exceeded", "limit exhausted: native_bytes")
            # Scan the actual received bytes first: unsafe content must be
            # detected. A transcript member is still retained privately under
            # A1/V111 so the attempt keeps a real native artifact and usage; it
            # never becomes complete or qualified, and the public bundle redacts
            # it. Other unsafe members stay excluded.
            profile = getattr(self.codec, "inspection_profile", None)
            excusable = profile in ("codex-rollout-v1", _OPENCODE_INSPECTION_PROFILE)
            if self._scan(data, label="native-member",
                          member=metadata if excusable else None) not in _CLEAN:
                if not (self.retain_rejected and metadata in self.codec.required_members):
                    failures.append({"path": self._redact(metadata),
                                     "reason": "unsafe-content"})
                    self._note("native-unsafe", "native member matched a credential/pattern")
                    continue
                self._note("native-unsafe-retained",
                           "transcript retained privately; redacted for publication")
            if declared_size != len(data):
                failures.append({"path": self._redact(metadata), "reason": "size-mismatch"})
                self._note("native-size-mismatch", "native member size mismatch: " + metadata)
                continue
            if declared_sha and declared_sha != sha256_bytes(data):
                failures.append({"path": self._redact(metadata), "reason": "digest-mismatch"})
                self._note("native-digest-mismatch", "native member digest mismatch: " + metadata)
                continue
            self._stage_bytes(data, label="native")
            # Capture the admitted leaf's identity (device/inode/link) from the
            # anchored write descriptor immediately, before verification or
            # retention, so later retention compares the admitted bytes against
            # capture-time authority rather than rebaselining the pathname (F03).
            with self._owned_root() as root_fd:
                _path, identity = controller_storage.capture_leaf_in_dir(
                    root_fd, EVIDENCE_DIR + "/" + metadata, data, **self._storage_keywords())
            if self.journal is not None:
                self.journal.set_capture_identity(
                    {**identity, "path": EVIDENCE_DIR + "/" + metadata})
            stored[path] = data
            inventory.append({"path": metadata, "size": len(data), "sha256": sha256_bytes(data)})
        return stored, failures, inventory

    # -- scanning ---------------------------------------------------------- #
    def _scan(self, data: bytes, *, label="artifact", member=None) -> str:
        state = self.request.get("retained_state", {}) or {}
        secret = state.get("known_secret")
        result = "clean"
        if isinstance(secret, str) and secret and secret.encode() in data:
            result = "unsafe"
        else:
            # Only the native Codex rollout member may have its encrypted reasoning skipped;
            # every other scanned thing (candidate, answer, metadata, retention, other
            # members) is scanned whole.
            patterned = (_without_opaque_reasoning(data)
                         if label == "native-member" and member == _CODEX_ROLLOUT_MEMBER
                         else data)
            # OpenCode's database: a match is excused only when it lies inside one parsed
            # encrypted-reasoning value; every other byte is matched as before.
            opaque = (_opencode_opaque_values(data)
                      if label == "native-member" and member == _OPENCODE_DATABASE_MEMBER
                      else [])
            for pattern in state.get("patterns") or []:
                try:
                    compiled = re.compile(pattern.encode())
                except (re.error, TypeError):
                    # A configured detector that cannot be compiled means
                    # coverage cannot be established: fail closed (F5).
                    result = "error"
                    self._note("scan-pattern-invalid", "uncompilable scan pattern")
                    break
                if any(not any(hit.group(0) in value for value in opaque)
                       for hit in compiled.finditer(patterned)):
                    result = "unsafe"
                    break
        severity = {"clean": 0, "unsafe": 1, "error": 2}
        if severity[result] > severity.get(self.scan_status, -1):
            self.scan_status = result
        return result

    def _dispose_unsafe(self, data: bytes):
        # Never retain a copy of detected unsafe material in ordinary or
        # restricted artifacts.
        for parent in (self.root / SURVIVOR_DIR, self.root / CANDIDATE_DIR,
                       self.root / EVIDENCE_DIR):
            if not parent.exists():
                continue
            for path in parent.rglob("*"):
                if path.is_file() and not path.is_symlink() and path.read_bytes() == data:
                    path.unlink()

    # -- verification ------------------------------------------------------ #
    def _borrow_root_fd(self) -> int:
        """Return an owned attempt-root descriptor borrowed from the journal.

        The journal holds the attempt directory descriptor for its lifetime;
        storage operations read through that exact directory instead of
        reopening the absolute pathname as authority (F04). A fresh anchored
        open is used only when no journal exists yet.
        """
        if self.journal is not None:
            return self.journal.borrow_dir_fd()
        return open_dir_nofollow(self.root)

    def _verify_named_root(self, root_fd: int) -> None:
        """Reject when the named attempt root no longer identifies ``root_fd``.

        Compares the borrowed descriptor's own ``fstat`` against the current
        pathname (no-follow) and the identity bound at attempt creation, so a
        root renamed/replaced after the descriptor was opened is refused while
        the owned original inode is left untouched (F04).
        """
        try:
            info = os.fstat(root_fd)
        except OSError as exc:
            raise IncompleteError("candidate-root-changed",
                                  "attempt root descriptor unavailable") from exc
        try:
            named = os.stat(self.root, follow_symlinks=False)
        except OSError as exc:
            raise IncompleteError("candidate-root-changed",
                                  "attempt root name is gone") from exc
        if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
            raise IncompleteError("candidate-root-changed",
                                  "attempt root was replaced")
        bound = self.root_identity
        if bound is not None \
                and (info.st_dev, info.st_ino) != (bound["dev"], bound["ino"]):
            raise IncompleteError("candidate-root-changed",
                                  "owned root is not the bound attempt root")

    @contextmanager
    def _owned_root(self):
        """Borrow, verify and hold the owned attempt-root descriptor (F04).

        Yields the borrowed descriptor to a storage sequence, checking the named
        root against it before the first mutation and again before success, then
        always releasing the descriptor. The absolute attempt-root pathname is
        never reopened for work, so a root replaced at the pathname after the
        descriptor was opened cannot receive a write and a replacement around the
        sequence is never reported as success.
        """
        root_fd = self._borrow_root_fd()
        try:
            self._verify_named_root(root_fd)
            yield root_fd
            self._verify_named_root(root_fd)
        finally:
            os.close(root_fd)

    def _require_owned_root(self) -> None:
        """Borrow, verify and release the owned attempt-root descriptor."""
        root_fd = self._borrow_root_fd()
        try:
            self._verify_named_root(root_fd)
        finally:
            os.close(root_fd)

    def _sealed_candidate_bytes(self) -> bytes:
        """Read the sealed candidate and re-verify its recorded identity (R4).

        A missing, linked, hardlinked or changed candidate is an incomplete
        attempt, never a graded answer. The leaf is read relative to the
        journal-owned attempt root descriptor with ``O_NOFOLLOW`` and its
        device/inode/link identity is compared with the seal-time identity, so a
        replacement (including an identical-byte hardlink) is refused rather
        than graded. The named root is checked before and after the read, so a
        root replaced during the read also rejects (F04).
        """
        identity = self.record.get("candidate") or {}
        size = identity.get("size")
        if not identity.get("sealed") or not isinstance(size, int):
            raise IncompleteError("candidate-identity-missing",
                                  "no sealed candidate identity bound")
        root_fd = self._borrow_root_fd()
        try:
            self._verify_named_root(root_fd)
            try:
                data, info = controller_storage.read_leaf_in_dir(
                    root_fd, (CANDIDATE_DIR, CANDIDATE_NAME), size,
                    require_single_link=True)
            except (ValueError, OSError) as exc:
                raise IncompleteError("candidate-identity-changed",
                                      "sealed candidate unreadable") from exc
            self._verify_named_root(root_fd)
        finally:
            os.close(root_fd)
        if identity.get("ino") is not None and info.st_ino != identity.get("ino"):
            raise IncompleteError("candidate-identity-changed",
                                  "sealed candidate was replaced")
        if identity.get("dev") is not None and info.st_dev != identity.get("dev"):
            raise IncompleteError("candidate-identity-changed",
                                  "sealed candidate moved filesystem")
        if identity.get("sha256") != sha256_bytes(data):
            raise IncompleteError("candidate-identity-changed",
                                  "sealed candidate bytes changed")
        return data

    def _run_verifier(self, members, stored):
        self.verifier_id = self._allocate("verifier")
        # The allocation exists from here on. Record the current observation on
        # it immediately, so an early abort before grading still shows the
        # control and the observation side by side.
        self._sync_verifier_network_isolation()
        for member in members:
            path = member.get("path")
            safe = safe_relative(path)
            data = stored.get(path)
            if safe is None or data is None:
                continue
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/inspection/%s"
                           % (self.verifier_id, safe.as_posix()), body=data)
        try:
            inspection_request = build_inspection_request(
                attempt_id=self.attempt_id, session_id=self.session_id,
                members=members, task_id=self.request.get("task_id"),
                profile=self.codec.inspection_profile or FILE_INTEGRITY_PROFILE,
                native_expected=self._native_expectation())
        except ValueError as exc:
            # A malformed or duplicated member is a refusal, not a silently
            # normalized request (R2/T303 F01).
            raise IncompleteError("inspection-request-invalid", self._redact(str(exc))) from exc
        inspection = self._provider("POST", "/toolbox/%s/process/execute-session" % self.verifier_id,
                                    json={"role": "inspection",
                                          "inspection_request": inspection_request})
        self._parse_inspection(inspection, inspection_request)

        task_files = self._manifest_bytes("task_root", "task_manifest")
        sealed_files = self._manifest_bytes("sealed_verifier_root", "sealed_verifier_manifest")
        # Anchor the uploaded bytes to the sealed identity immediately before the
        # upload, then re-check after it and before any grading process call, so
        # a candidate changed in the upload window is rejected rather than graded
        # (R4). Tampered bytes are never re-sealed.
        candidate = self._sealed_candidate_bytes()
        checks = None
        for rel, data in task_files:
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/task/%s"
                           % (self.verifier_id, rel), body=data)
        for rel, data in sealed_files:
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/checks/%s"
                           % (self.verifier_id, rel), body=data)
            if checks is None:
                checks = data
        self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/candidate.patch"
                       % self.verifier_id, body=candidate)
        # Re-check the exact sealed identity before the verifier process call.
        self._sealed_candidate_bytes()

        if checks is None:
            raise IncompleteError("verifier-checks-missing", "no sealed check file admitted")
        pack = self.request.get("pack") or {}
        if "bundle" in pack:
            try:
                pack_files, _ = measure_pack(pack, pack["root"],
                                            max_bytes=self.limits["verifier_disk_bytes"],
                                            max_entries=self.limits["api_operations"])
            except (OSError, ValueError, TypeError) as exc:
                raise RejectedError("admitted-pack-changed", str(exc)) from exc
            for rel, data in pack_files.items():
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/pack/%s"
                               % (self.verifier_id, rel), body=data)
        pack_request = build_pack_request(
            request=self.request, candidate=candidate, checks=checks,
            task_bytes_by_path=dict(task_files), attempt_id=self.attempt_id,
            turns=len(self.record["turns"]),
            sealed_paths=[rel for rel, _ in sealed_files],
            sealed_bytes_by_path=dict(sealed_files))
        if "pack_assets" in pack_request:
            remaining = self._remaining()
            if remaining is None or remaining <= 0:
                raise IncompleteError("lifetime-exhausted", "no time remains for pack verification")
            pack_request["pack_timeout_seconds"] = min(
                pack_request["pack_timeout_seconds"], remaining, PROVIDER_TIMEOUT)
        verification_started = self.transport.now()
        try:
            reply = self._provider("POST", "/toolbox/%s/process/execute-session" % self.verifier_id,
                                   json={"role": "verifier", "network": "deny-all", "auth": None,
                                         "pack_request": pack_request})
            self._parse_verdict(reply, pack_request, candidate, checks)
        finally:
            # Verification time is observed separately from agent turn time and
            # from the whole-attempt wall time; none is derived from the others.
            # Record it even when the verifier call or verdict parsing fails.
            self.record["timing"]["verification_seconds"] = max(
                0.0, self.transport.now() - verification_started)

    @staticmethod
    def _response_ok(reply):
        if not isinstance(reply, dict):
            return False
        status = reply.get("status")
        # A missing transport status is not an implicit success.
        if status is None:
            return False
        try:
            if not (200 <= int(status) < 300):
                return False
        except (TypeError, ValueError):
            return False
        # A helper/process call must be observed to have actually exited with an
        # integer zero. A missing exit code is unknown, a boolean is not an
        # integer, and two contradictory exit fields are not a success (R2/B7).
        codes = [reply[key] for key in ("exitCode", "exit_code") if key in reply]
        if not codes:
            return False
        for value in codes:
            if type(value) is not int or value != 0:
                return False
        return True

    @staticmethod
    def _require_helper_stderr_bound(reply):
        """A helper that wrote more stderr than the controller bound is not trusted (P4)."""
        stderr = reply.get("stderr") if isinstance(reply, dict) else None
        if isinstance(stderr, str):
            stderr = stderr.encode("utf-8", "surrogatepass")
        if isinstance(stderr, (bytes, bytearray)) and len(stderr) > HELPER_STDERR_BYTES_MAX:
            raise IncompleteError("helper-stderr-bound", "bound_stderr_cap+1: helper stderr exceeds %d bytes" % HELPER_STDERR_BYTES_MAX)

    def _parse_inspection(self, reply, expected):
        self._require_helper_stderr_bound(reply)
        if not self._response_ok(reply):
            raise IncompleteError("inspection-process-failed", "inspection call not successful")
        raw = reply.get("stdout") or ""
        try:
            value = json.loads(raw)
        except ValueError as exc:
            raise IncompleteError("inspection-unparseable", str(exc)) from exc
        consistent, notes = parse_inspection_response(value, expected=expected)
        if consistent is None:
            raise IncompleteError("inspection-uncorrelated", "; ".join(notes) or "no consistency")
        if not consistent:
            self.record["native"]["complete"] = False
            # The verifier's own inspection found the native evidence
            # inconsistent; the attempt must say so, not end complete-looking (P1).
            if not self.native_gap:
                self.native_gap = "inspection-inconsistent"
            self._note("native-evidence-incomplete", self.native_gap + " (fresh inspection)")
        elif expected["profile"] in NATIVE_WITNESS_PROFILES:
            witness = value.get("native_witness")
            if not isinstance(witness, dict) or witness.get("profile") != expected["profile"]:
                raise IncompleteError("native-witness-absent", "inspector omitted native witness")
            if self._scan(_member_metadata(witness), label="native-witness") not in _CLEAN:
                raise IncompleteError("native-witness-unsafe", "native inspector metadata rejected")
            self.record["native"]["witness"] = witness
            self._adopt_witness_usage(witness)

    def _adopt_witness_usage(self, witness):
        """Take attempt usage from the native inspection when discovery gave none.

        The inspector states what the native store shows; an inspector that
        claims no accounting leaves usage ``unavailable``, with that source.
        """
        if self.record["usage"].get("source") != "none-observed":
            return  # the discovery observation already reported usage
        claimed = witness.get("usage")
        if not isinstance(claimed, dict):
            return
        if claimed.get("status") == "available":
            usage, _reason = normalize_usage(dict(claimed, source="native-inspection"))
            if usage is not None:
                self.record["usage"] = usage
                return
        self.record["usage"] = unavailable_usage("native-inspection")

    def _observe_harness_identity(self, workload_id):
        """Record what the workload sandbox says about the admitted harness binary.

        The request's optional pin is the expectation; the helper's answer is the
        observation. A declared pin that cannot be observed, or that differs,
        leaves the attempt unqualified. A request without a pin records nothing,
        so old envelopes keep their shape. An unresolved or unbound observation
        route aborts the attempt as incomplete; an ordinary observation failure
        is recorded without aborting. Only the fields the controller compares are
        retained from the helper reply, so its echoed strings cannot bypass the
        record's redaction and bound policy.
        """
        pin = (self.request.get("runtime") or {}).get("harness_identity")
        if not isinstance(pin, dict):
            return
        declared = {
            "version": self._bounded_pin_text(pin.get("pinned_version")),
            "sha256": pin.get("pinned_sha256"),
            "lock_path": self._bounded_pin_text(pin.get("lock_path")),
            "lock_sha256": pin.get("lock_sha256"),
        }
        identity = {
            "binary_path": pin.get("binary_path"),
            "pinned": declared,
            "observed": None,
            "match": "unknown",
            "mismatched": [],
            "reason": "harness identity was not observed",
        }
        self.record.setdefault("provenance", {})["harness_identity"] = identity
        try:
            observed = self.transport.observe(
                "harness-identity",
                {"binary_path": pin.get("binary_path"), "sandbox": workload_id})
        except UnresolvedRuntimeError:
            # A declared pin with no observation route cannot be checked. Fail
            # closed so the receipt is incomplete rather than a completed run
            # that only looks unqualified.
            raise
        except (BoundaryError, OSError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            identity["reason"] = self._redact(
                "harness identity observation failed: " + type(exc).__name__)[:MAX_MESSAGE]
            self._note("harness-identity-unobserved", identity["reason"])
            return
        if not isinstance(observed, dict):
            identity["reason"] = "harness identity observation was not an object"
            self._note("harness-identity-unobserved", identity["reason"])
            return
        identity["observed"] = self._harness_observation_projection(observed)
        compared = {key: value for key, value in identity["observed"].items()
                    if key in ("sha256", "version")}
        mismatched = sorted(key for key, value in compared.items()
                            if value != declared[key])
        identity["mismatched"] = mismatched
        if mismatched:
            identity["match"] = "no"
            identity["reason"] = "observed harness differs from the pin"
            self._note("harness-identity-mismatch",
                       identity["reason"] + ": " + ", ".join(mismatched))
        elif observed.get("observed") is True and len(compared) == 2:
            identity["match"] = "yes"
            identity["reason"] = None
        else:
            reason = observed.get("reason")
            identity["reason"] = self._redact(
                str(reason) if reason else "harness identity was not fully observed"
            )[:MAX_MESSAGE]
            self._note("harness-identity-unobserved", identity["reason"])

    def _bounded_pin_text(self, value):
        """Redact and bound a request-supplied pin string before retaining it."""
        if not isinstance(value, str):
            return value
        return self._redact(value)[:MAX_MESSAGE]

    def _harness_observation_projection(self, observed):
        """Keep only the compared helper fields, validated to their machine form."""
        projection = {"observed": observed.get("observed") is True}
        digest = observed.get("sha256")
        if (isinstance(digest, str)
                and _HARNESS_OBSERVED_SHA256.fullmatch(digest)):
            projection["sha256"] = digest
        version = observed.get("version")
        if (isinstance(version, str)
                and len(version) <= _MAX_HARNESS_VERSION_CHARS
                and _HARNESS_OBSERVED_VERSION.fullmatch(version)):
            projection["version"] = version
        return projection

    def _harness_identity_ok(self):
        """Whether a declared harness pin was observed to match (or none was declared)."""
        if not isinstance((self.request.get("runtime") or {}).get("harness_identity"), dict):
            return True
        identity = (self.record.get("provenance") or {}).get("harness_identity")
        return isinstance(identity, dict) and identity.get("match") == "yes"

    def _sync_verifier_network_isolation(self):
        """Copy the observed network state onto an allocated verifier.

        The provider's ``controls`` stay untouched. This runs when the verifier
        is allocated so an abort before grading still pairs the allocation with
        the current (usually ``unobserved``) observation.
        """
        allocation = self.record.get("allocations", {}).get("verifier")
        if isinstance(allocation, dict):
            allocation["network_isolation"] = copy.deepcopy(
                self.record.get("network_isolation"))

    def _record_network_isolation(self, value):
        """Record the in-namespace probe the grading helper echoed.

        Only ``blocked`` or ``reachable`` is a real observation; anything else
        stays explicitly ``unobserved`` so qualification fails closed instead
        of inheriting a request-derived claim (R-10).
        """
        observed = value.get("network_isolation") if isinstance(value, dict) else None
        if (isinstance(observed, dict)
                and observed.get("result") in ("blocked", "reachable")):
            self.record["network_isolation"] = observed
        else:
            reason = "helper did not report an in-namespace observation"
            if isinstance(observed, dict) and observed.get("reason"):
                reason = self._redact(str(observed["reason"]))
            self.record["network_isolation"] = {
                "target": "1.1.1.1:443", "result": "unobserved",
                "enforced_by": "bwrap --unshare-net", "source": "in-namespace-probe",
                "reason": reason}
        # The provider's create label (``controls``) and the grading process's
        # observation are different claims. Keep the observation beside the
        # control on the verifier allocation without rewriting the control.
        self._sync_verifier_network_isolation()

    def _parse_verdict(self, reply, pack_request, candidate, checks):
        try:
            self._require_helper_stderr_bound(reply)
        except IncompleteError as exc:
            self.record["functional_verdict"] = "unavailable"
            self._record_network_isolation(None)
            self._note(exc.code, exc.message)
            return
        if not self._response_ok(reply):
            self.record["functional_verdict"] = "unavailable"
            self._record_network_isolation(None)
            self._note("verifier-process-failed", "verifier call not successful")
            return
        raw = reply.get("stdout") or ""
        try:
            value = json.loads(raw)
        except ValueError as exc:
            # An unparseable helper result is unavailable, never a wrong answer
            # or a fabricated verdict (R2).
            self.record["functional_verdict"] = "unavailable"
            self._record_network_isolation(None)
            self._note("verifier-unparseable", self._redact(str(exc)))
            return
        self._record_network_isolation(value)
        verdict, notes = parse_pack_response(pack_request, candidate, checks, value)
        for note in notes:
            self._note("verifier-unavailable", self._redact(note))
        self.record["functional_verdict"] = verdict

    def _run_secondary(self, candidate):
        """Grade the non-protected part of a rejected diff, as a secondary only (A1).

        This is the pre-registered diagnostic for a protected-path rejection: it
        answers whether the source change alone would pass the sealed check. It is
        recorded under ``record.secondary`` and never flows into
        ``functional_verdict``, ``qualified``, pass counts or totals.
        """
        from context_eval.contained import patch_syntax

        protected = list(self.request["submission"].get("protected_paths") or [])
        entry = {
            "diagnostic": "protected-path-restricted-sealed-check",
            "primary": "rejected",
            "label": "secondary",
            "counted_as_pass": False,
            "protected_paths": [self._redact(str(p)) for p in protected],
        }
        try:
            restricted, dropped = patch_syntax.restrict_patch(candidate, protected)
        except Exception as exc:  # noqa: BLE001 - a diagnostic cannot fail the attempt
            entry["functional_verdict"] = "unavailable"
            entry["reason"] = self._redact(type(exc).__name__ + ": " + str(exc))[:MAX_MESSAGE]
            self.record["secondary"] = entry
            self._note("secondary-unavailable", entry["reason"])
            return
        entry["dropped_paths"] = [self._redact(p) for p in dropped]
        entry["restricted_candidate_sha256"] = sha256_bytes(restricted)
        if not restricted:
            entry["functional_verdict"] = None
            entry["reason"] = "no non-protected change remains"
            self.record["secondary"] = entry
            return
        try:
            task_files = self._manifest_bytes("task_root", "task_manifest")
            sealed_files = self._manifest_bytes("sealed_verifier_root",
                                                "sealed_verifier_manifest")
            checks = next((data for _rel, data in sealed_files), None)
            if checks is None:
                raise RejectedError("verifier-checks-missing", "no sealed check file admitted")
            verifier_id = self._allocate("verifier")
            self._sync_verifier_network_isolation()
            for rel, data in task_files:
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/task/%s"
                               % (verifier_id, rel), body=data)
            for rel, data in sealed_files:
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/checks/%s"
                               % (verifier_id, rel), body=data)
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/candidate.patch"
                           % verifier_id, body=restricted)
            pack = self.request.get("pack") or {}
            if "bundle" in pack:
                pack_files, _ = measure_pack(
                    pack, pack["root"], max_bytes=self.limits["verifier_disk_bytes"],
                    max_entries=self.limits["api_operations"])
                for rel, data in pack_files.items():
                    self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/pack/%s"
                                   % (verifier_id, rel), body=data)
            pack_request = build_pack_request(
                request=self.request, candidate=restricted, checks=checks,
                task_bytes_by_path=dict(task_files), attempt_id=self.attempt_id,
                turns=len(self.record["turns"]),
                sealed_paths=[rel for rel, _ in sealed_files],
                sealed_bytes_by_path=dict(sealed_files))
            if "pack_assets" in pack_request:
                remaining = self._remaining()
                if remaining is None or remaining <= 0:
                    raise IncompleteError("lifetime-exhausted",
                                          "no time remains for the secondary check")
                pack_request["pack_timeout_seconds"] = min(
                    pack_request["pack_timeout_seconds"], remaining, PROVIDER_TIMEOUT)
            reply = self._provider(
                "POST", "/toolbox/%s/process/execute-session" % verifier_id,
                json={"role": "verifier", "network": "deny-all", "auth": None,
                      "pack_request": pack_request})
            self._require_helper_stderr_bound(reply)
            if not self._response_ok(reply):
                raise IncompleteError("secondary-process-failed",
                                      "secondary verifier call not successful")
            value = json.loads(reply.get("stdout") or "")
            verdict, notes = parse_pack_response(pack_request, restricted, checks, value)
            entry["functional_verdict"] = verdict
            entry["notes"] = [self._redact(note) for note in notes]
        except Exception as exc:  # noqa: BLE001 - a diagnostic cannot fail the attempt
            entry["functional_verdict"] = "unavailable"
            entry["reason"] = self._redact(
                type(exc).__name__ + ": " + str(exc))[:MAX_MESSAGE]
            self._note("secondary-unavailable", entry["reason"])
        self.record["secondary"] = entry

    # -- retention --------------------------------------------------------- #
    def _retained_manifest(self, members):
        """Build the retained inventory from the sealed identity and capture.

        The sealed candidate identity is authority, not a fresh hash of
        whatever bytes now sit at the destination: a candidate changed after
        sealing rejects. The capture-time inventory, not the caller's later
        member list, defines what was admitted (F03): a captured member omitted
        from the argument or missing/changed on disk rejects even while the
        aggregate capture is incomplete; present bytes that were never captured
        must not be adopted merely because a file exists; and a declared member
        that genuinely failed capture stays explicitly incomplete when the
        capture is incomplete and the member is absent on disk.
        """
        with self._owned_root() as root_fd:
            return self._retained_manifest_in(members, root_fd)

    def _retained_manifest_in(self, members, root_fd):
        """Build the retained inventory reading evidence below ``root_fd`` (F04)."""
        candidate_data = self._sealed_candidate_bytes()
        entries = [{"path": CANDIDATE_DIR + "/" + CANDIDATE_NAME,
                    "size": len(candidate_data),
                    "sha256": sha256_bytes(candidate_data)}]
        inventory = {}
        for entry in self.record["native"].get("inventory") or []:
            if isinstance(entry, dict):
                safe = safe_relative(entry.get("path"))
                if safe is not None:
                    inventory[safe.as_posix()] = entry
        presented = {}
        for member in members or []:
            safe = safe_relative((member or {}).get("path"))
            if safe is None:
                raise IncompleteError("retention-member-unsafe",
                                      "unsafe admitted member path")
            presented[safe.as_posix()] = member
        # A member the capture recorded must be presented by the caller; a
        # later member list cannot silently drop captured evidence.
        omitted = sorted(set(inventory) - set(presented))
        if omitted:
            raise IncompleteError("retention-member-omitted",
                                  "captured member omitted: " + omitted[0])
        complete = self.record["native"].get("complete") is True
        native_cap = int(self.limits.get("native_bytes", 1 << 20))
        for norm in sorted(set(presented) - set(inventory)):
            present = safe_relative(norm)
            info = None
            if present is not None:
                info = controller_storage.stat_leaf_in_dir(
                    root_fd, (EVIDENCE_DIR, *present.parts))
            if info is not None and stat.S_ISREG(info.st_mode):
                # Bytes that exist but were never captured/scanned have no
                # capture-time identity and must not be adopted as admitted
                # evidence (F03).
                raise IncompleteError("retention-member-unadmitted",
                                      "present bytes lack capture identity: " + norm)
            if complete:
                # A capture that declared completeness cannot silently omit a
                # member it claims to have captured (F03).
                raise IncompleteError("retention-member-missing",
                                      "declared complete capture missing " + norm)
            # Otherwise the member genuinely failed capture and is absent: the
            # capture stays honestly incomplete rather than asserting bytes.
        capture = {}
        if self.journal is not None:
            capture = self.journal.data.get("capture_identities") or {}
        for norm in sorted(inventory):
            recorded = inventory[norm]
            key = EVIDENCE_DIR + "/" + norm
            binding = capture.get(key)
            # The capture-time identity of the admitted leaf is mandatory
            # authority. A missing/malformed/legacy entry is never synthesized
            # from the current disk bytes; the member stays explicitly
            # unverified and cannot be acknowledged as admitted evidence (F03).
            if not controller_storage.valid_capture_identity(binding):
                raise IncompleteError("retention-member-unverified",
                                      "captured member has no capture-time identity: " + norm)
            safe_norm = safe_relative(norm)
            if safe_norm is None:
                raise IncompleteError("retention-member-unsafe",
                                      "unsafe admitted member path")
            bound = recorded.get("size") if isinstance(recorded.get("size"), int) \
                else native_cap
            if isinstance(binding.get("size"), int) and isinstance(bound, int):
                bound = min(bound, binding["size"])
            try:
                data, info = controller_storage.read_leaf_in_dir(
                    root_fd, (EVIDENCE_DIR, *safe_norm.parts), bound,
                    require_single_link=True)
            except (ValueError, OSError) as exc:
                raise IncompleteError("retention-member-unreadable", norm) from exc
            digest = sha256_bytes(data)
            if recorded.get("size") != len(data) or recorded.get("sha256") != digest:
                raise IncompleteError("retention-member-changed",
                                      "captured member changed: " + norm)
            if (info.st_dev, info.st_ino, info.st_nlink) \
                    != (binding["dev"], binding["ino"], binding["nlink"]):
                raise IncompleteError("retention-member-identity-changed",
                                      "captured member identity changed: " + norm)
            if binding["size"] != len(data) or binding["sha256"] != digest:
                raise IncompleteError("retention-member-changed",
                                      "captured member bytes changed: " + norm)
            entries.append({"path": key, "size": len(data), "sha256": digest})
        return entries

    def _authority_identities(self, manifest):
        """Return the capture-time admitted identity map for ``manifest`` (F03).

        Built from the seal-time candidate identity and the captured native
        identities, in manifest order and shape. It is authority: a later
        measurement compares against it and can never replace it, so a
        same-byte/new-inode replacement is refused rather than adopted. Returns
        ``None`` when any mandatory capture-time identity is absent/malformed.
        """
        candidate = self.record.get("candidate") or {}
        capture = {}
        if self.journal is not None:
            capture = self.journal.data.get("capture_identities") or {}
        out = []
        for entry in manifest:
            if not isinstance(entry, dict):
                return None
            norm = entry.get("path")
            source = candidate if norm == CANDIDATE_DIR + "/" + CANDIDATE_NAME \
                else capture.get(norm)
            if not isinstance(source, dict):
                return None
            binding = {"path": norm, "dev": source.get("dev"),
                       "ino": source.get("ino"), "nlink": source.get("nlink")}
            if not all(type(binding[key]) is int for key in ("dev", "ino", "nlink")):
                return None
            out.append(binding)
        return out or None

    def _retain(self, members):
        # The whole retention commit sequence borrows the journal-owned attempt
        # root descriptor, so a root replaced at the pathname cannot receive the
        # manifest/receipt writes or redirect the admission reads; the named root
        # is checked before the first mutation and again before success (F04).
        with self._owned_root() as root_fd:
            return self._retain_in(members, root_fd)

    def _retain_in(self, members, root_fd):
        manifest = self._retained_manifest(members)
        # Fsync every admitted artifact through its trusted descriptor BEFORE the
        # manifest/receipt so their durability also establishes byte durability
        # (F02). A failed artifact fsync leaves the result unacknowledged and
        # preserves survivors.
        for entry in manifest:
            controller_storage.fsync_relative_in_dir(root_fd, entry["path"])
        payload = canonical_bytes(manifest)
        # Durable manifest FIRST, then reopen/rehash the exact inventory from the
        # saved bytes so the receipt binds measured content, not an in-memory
        # list (R4). A linked/special/foreign/changed/missing entry fails closed
        # before any acknowledgment.
        controller_storage.durable_write_bytes(self.root, RETAINED_MANIFEST, payload,
                                               root_fd=root_fd, **self._storage_keywords())
        expected = controller_storage.reopen_inventory_in_dir(root_fd, manifest)
        if expected is None:
            raise IncompleteError("retention-inventory-unverified",
                                  "retained inventory missing, linked or changed")
        # The capture-time authority map (seal-time candidate identity plus the
        # captured native identities) governs acceptance; a fresh measurement of
        # whatever now sits at the paths can only confirm it, never replace it. A
        # same-byte leaf replaced during the manifest write has a new inode, so
        # re-measuring would silently adopt the replacement (F03).
        identities = self._authority_identities(manifest)
        if identities is None:
            raise IncompleteError("retention-identity-unverified",
                                  "capture-time artifact identity missing")
        if controller_storage.admitted_identities_in_dir(root_fd, manifest) != identities:
            raise IncompleteError("retention-identity-changed",
                                  "admitted artifact identity changed after manifest")
        state = self.request.get("retained_state", {}) or {}
        policy_digest = self._scan_policy_digest()
        # The binding the retained bytes must be acknowledged against; an omitted
        # field is never treated as agreement with a wrong value (B9/C9).
        bound = {
            "attempt_id": self.attempt_id,
            "manifest_sha256": expected,
            "scan_policy": policy_digest,
            "destination": state.get("destination"),
            "completeness": "complete" if self.record["native"].get("complete")
            else "incomplete",
            "disposition": self.record["scan"].get("status"),
        }
        # An injected offline boundary double may still supply the retention
        # observation as a veto/diagnostic; a real remote adapter never receives
        # it. The injected result can only veto local success: it cannot create a
        # receipt, bypass the durable manifest or grant cleanup (R4). A detected
        # value in the diagnostics fails closed rather than being echoed into the
        # durable record (C5); no disposal is claimed for the separately-clean
        # candidate/native survivors.
        retention_scan = "clean"
        acknowledged = False
        source = LOCAL_RETENTION_SOURCE
        if not self._local_controller_duties():
            value = self.transport.observe("retention", dict(bound))
            retention_scan = self._scan(_member_metadata(value), label="retention")
            if retention_scan not in _CLEAN:
                self._note("retention-unsafe",
                           "retention diagnostics matched a credential/pattern")
                self.record["scan"] = {"status": self.scan_status, "scope": "retention"}
            gap = self._acknowledgment_gap(
                value, bound, accepted_policies=self._accepted_scan_policies())
            acknowledged = retention_scan in _CLEAN and gap is None
            if gap is not None:
                self._note("retention-unacknowledged", gap)
            if acknowledged:
                source = str(value.get("source") or "injected-observation")
        else:
            acknowledged = self.record["scan"].get("status") in _CLEAN
            if not acknowledged:
                self._note("retention-unacknowledged",
                           "scan disposition %s is not clean" % self.record["scan"].get("status"))
        # The durable post-scan disposition is the *worst* observed scan status,
        # not the pre-scan value echoed by the boundary; recovery and cleanup
        # compare against this persisted binding (C5/C9).
        disposition = self.scan_status if retention_scan not in _CLEAN else bound["disposition"]
        # Persist the scan-policy binding and the durable post-scan disposition
        # BEFORE the acceptance marker, so recovery can name the exact policy.
        self.journal.set_scan_policy(policy_digest)
        self.journal.set_scan_disposition(disposition)
        # The bounded local receipt is committed LAST (fsynced file + directory)
        # before the durable acceptance marker. A failure here leaves both the
        # in-memory and durable state unacknowledged and preserves survivors.
        receipt = {"operation": "retain", "attempt_id": self.attempt_id,
                   "manifest_sha256": expected, "scan_policy": policy_digest,
                   "destination": bound["destination"],
                   "completeness": bound["completeness"],
                   "disposition": disposition, "acknowledged": acknowledged,
                   "source": source}
        controller_storage.durable_write_bytes(self.root, RETENTION_RECEIPT,
                                               canonical_bytes(receipt), root_fd=root_fd, **self._storage_keywords())
        # Acceptance is not the in-memory flag: reopen the durable receipt through
        # the trusted root and require it to bind the independently recomputed
        # inventory and every mandatory field (F01).
        if acknowledged:
            blocker = controller_storage.receipt_blocker_in_dir(root_fd, {
                "attempt_id": self.attempt_id,
                "acknowledged": True,
                "manifest_sha256": expected,
                "scan_policy": policy_digest,
                "destination": bound["destination"],
                "completeness": bound["completeness"],
                "disposition": disposition,
                "source": source,
                "identities": identities,
                "root_identity": self.root_identity})
            if blocker is not None:
                raise IncompleteError("retention-receipt-unverified", blocker)
        # The receipt is durable; confirm the named artifacts still identify the
        # capture-time authority before any acknowledgment is published (F03).
        if controller_storage.admitted_identities_in_dir(root_fd, manifest) != identities:
            raise IncompleteError("retention-identity-changed",
                                  "admitted artifact identity changed after receipt")
        retention = {"acknowledged": acknowledged,
                     # The native profile and conversation the retained bytes belong to.
                     "profile": self.codec.inspection_profile or self.admission.get("harness"),
                     "session": self.session_id,
                     "manifest_sha256": expected if acknowledged else None,
                     "expected_manifest_sha256": expected,
                     "scan_policy": policy_digest,
                     "destination": bound["destination"],
                     "completeness": bound["completeness"],
                     "disposition": disposition,
                     "source": source,
                     "identities": identities,
                     "root_identity": self.root_identity}
        # The named root must still identify the owned descriptor before any
        # acknowledgment is published: a root replaced at the pathname during the
        # manifest/receipt sequence rejects here, after the authorized writes to
        # the owned original (permitted residual) but before success is reported.
        self._verify_named_root(root_fd)
        self.journal.set_retention(retention)
        self.record["retention"] = retention
        self.record["scan"] = dict(self.record.get("scan") or {})
        self.record["scan"]["policy_sha256"] = policy_digest

    @staticmethod
    def _acknowledged(value, bound) -> bool:
        return ExecuteWorkflow._acknowledgment_gap(value, bound) is None

    @staticmethod
    def _acknowledgment_gap(value, bound, accepted_policies=None):
        """Why a retention acknowledgment does not match the local binding (C9), else ``None``.

        Every identity field the binding covers is mandatory: a value that omits
        policy, destination, completeness or disposition is not an acknowledgment
        of this attempt's bytes and must not authorize deletion.
        """
        if not isinstance(value, dict) or value.get("acknowledged") is not True:
            return "acknowledgment absent, withheld or expired"
        if value.get("attempt_id") != bound["attempt_id"]:
            return "acknowledgment names a different attempt"
        if value.get("manifest_sha256") != bound["manifest_sha256"]:
            return "acknowledgment does not match the retained manifest"
        # The provenance of the acknowledgment must be present and nonempty; an
        # anonymous or empty-source acknowledgment is not operational acceptance.
        if not (isinstance(value.get("source"), str) and value.get("source")):
            return "acknowledgment has no source"
        for field in ("scan_policy", "destination", "completeness", "disposition"):
            if field not in value:
                return "acknowledgment omits " + field
            if field == "scan_policy" and accepted_policies:
                if value.get(field) not in accepted_policies:
                    return "acknowledgment %s does not match" % field
                continue
            if value.get(field) != bound[field]:
                return "acknowledgment %s does not match" % field
        return None

    def _retained_digest(self):
        """Recompute the retained-manifest digest from the saved bytes (B9/F01)."""
        manifest_path = self.root / RETAINED_MANIFEST
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return None
        try:
            manifest = json.loads(read_bounded(manifest_path, 1 << 20))
        except (ValueError, OSError):
            return None
        if not isinstance(manifest, list):
            return None
        return controller_storage.reopen_inventory(self.root, manifest)

    # -- cleanup ----------------------------------------------------------- #
    def _current_retention_binding(self):
        """Build the strict binding from the current *durable* retention state.

        The committed authority is the journal's present durable bytes, read
        through its owned attempt-root descriptor — never ``self.record``, the
        result record, a freshly measured replacement or a creation-time root
        (F01a/F01b). Every mandatory accepted field is required: an
        absent/null/malformed acknowledgment, accepted manifest digest, scan
        policy, destination, completeness, disposition, source, admitted
        identities or attempt-root identity rejects rather than being
        reconstructed from stale authority.
        """
        if self.journal is None:
            raise IncompleteError("retention-authority-missing", "no durable journal")
        data = self.journal.current_durable_state()
        retention = data.get("retention")
        if not isinstance(retention, dict):
            raise IncompleteError("retention-authority-missing", "no current durable retention binding")

        def required(key):
            value = retention.get(key)
            if value is None:
                raise IncompleteError("retention-authority-missing", key)
            return value

        def hex64(value) -> bool:
            return (isinstance(value, str) and len(value) == 64
                    and all(c in "0123456789abcdef" for c in value.lower()))

        manifest_sha256 = required("manifest_sha256")
        if not hex64(manifest_sha256):
            raise IncompleteError("retention-authority-missing", "manifest_sha256")
        if retention.get("acknowledged") is not True:
            raise IncompleteError("retention-authority-missing", "acknowledged")
        scan_policy = data.get("scan_policy") or retention.get("scan_policy")
        if not hex64(scan_policy):
            raise IncompleteError("retention-authority-missing", "scan_policy")
        destination = required("destination")
        if not (isinstance(destination, str) and destination):
            raise IncompleteError("retention-authority-missing", "destination")
        completeness = required("completeness")
        if completeness not in ("complete", "incomplete"):
            raise IncompleteError("retention-authority-missing", "completeness")
        disposition = data.get("scan_disposition") or retention.get("disposition")
        if disposition not in ("clean", "unsafe", "error", "not_run"):
            raise IncompleteError("retention-authority-missing", "disposition")
        source = required("source")
        if not (isinstance(source, str) and source):
            raise IncompleteError("retention-authority-missing", "source")
        identities = required("identities")
        if not controller_storage.valid_admitted_identities(identities):
            raise IncompleteError("retention-authority-missing", "identities")
        root_identity = required("root_identity")
        if not controller_storage.valid_root_identity(root_identity):
            raise IncompleteError("retention-authority-missing", "root_identity")
        return {
            "attempt_id": self.attempt_id,
            "acknowledged": True,
            "manifest_sha256": manifest_sha256,
            "scan_policy": scan_policy,
            "destination": destination,
            "completeness": completeness,
            "disposition": disposition,
            "source": source,
            "identities": identities,
            "root_identity": root_identity,
        }

    def _cleanup(self):
        """Delete owned resources only while the committed authority holds.

        Under the journal's guarded interval the binding is rebuilt from the
        current durable bytes immediately before *each* deletion and the
        durable receipt/manifest are revalidated, so a prior boundary call can
        never leave a later deletion judged on stale authority. Any lost
        authority (an unexpected durable change, an unreadable revision or an
        invalid current binding) latches a stop: no later send or save runs and
        the changed/missing journal is preserved rather than overwritten by a
        stale snapshot (F01a/F01b/F01c).
        """
        observations = []
        confirmed = True
        lost = False
        owned = [self.workload_id]
        if self.verifier_id:
            owned.append(self.verifier_id)
        try:
            self.journal.begin_guard()
        except JournalError:
            # No current durable authority exists at entry: delete nothing and
            # rewrite nothing, preserving the injected missing/damaged revision.
            self.record["cleanup"] = {"confirmed": False,
                                      "observations": [{"error": "current-authority-unavailable"}]}
            return
        try:
            for resource in owned:
                if not resource:
                    continue
                try:
                    bound = self._current_retention_binding()
                except (JournalError, IncompleteError) as exc:
                    self.journal.lose_authority()
                    lost = True
                    confirmed = False
                    observations.append({"id": resource,
                                         "error": getattr(exc, "code", "current-authority-unavailable")})
                    break
                expected = bound.get("manifest_sha256")
                blocker = controller_storage.receipt_blocker(self.root, bound)
                if blocker is not None or not expected or self._retained_digest() != expected:
                    self.journal.lose_authority()
                    lost = True
                    confirmed = False
                    observations.append({"id": resource,
                                         "error": blocker or "retention-unconfirmed"})
                    break
                try:
                    self.transport.charge("terminal", limit_key="terminal_operations")
                    self._provider("DELETE", "/sandbox/" + resource)
                    reply = self._provider("GET", "/sandbox/" + resource)
                except JournalAuthorityLost:
                    lost = True
                    confirmed = False
                    observations.append({"id": resource, "error": "authority-lost"})
                    break
                absent = (reply.get("absent") is True and reply.get("id") == resource)
                observations.append({"id": resource, "state": reply.get("state"),
                                     "absent": absent, "source": reply.get("source")})
                if not absent:
                    confirmed = False
                    continue
                try:
                    self.journal.release(resource)
                except JournalAuthorityLost:
                    lost = True
                    confirmed = False
                    break
            self.record["cleanup"] = {"confirmed": confirmed, "observations": observations}
            if not lost:
                try:
                    self.journal.set_cleanup(confirmed, observations)
                except JournalAuthorityLost:
                    confirmed = False
                    self.record["cleanup"] = {"confirmed": False,
                                              "observations": observations}
        finally:
            self.journal.end_guard()

    # -- finish ------------------------------------------------------------ #
    def _finalise_qualification(self):
        candidate = self.record["candidate"]
        native = self.record["native"]
        remaining = self._remaining()
        within_lifetime = remaining is None or remaining >= 0
        if not within_lifetime:
            self._note("lifetime-exceeded", "whole-lifetime bound exceeded", "timing")
        qualified = (
            bool(candidate and candidate.get("complete") and candidate.get("sealed"))
            and bool(native.get("complete"))
            and self.record["functional_verdict"] in ("success", "failed")
            and self.record["scan"].get("status") == "clean"
            and bool(self.record["retention"].get("acknowledged"))
            and bool(self.record["cleanup"].get("confirmed"))
            and self.record.get("network_isolation", {}).get("result") == "blocked"
            and self._harness_identity_ok()
            and within_lifetime
        )
        self.record["qualified"] = qualified

    def _terminate(self, status, rc):
        if self.transport is not None and self._start_time is not None:
            self.record["timing"]["lifetime_seconds"] = max(
                0.0, self.transport.now() - self._start_time)
        # Any verifier allocation recorded so far, including a refused
        # allocation observed before an early abort, carries the current
        # observation beside its provider control.
        self._sync_verifier_network_isolation()
        self.record["scan"].update(copy.deepcopy(SCAN_LIMITATION))
        if self.journal is not None:
            self.record["operations"] = list(self.journal.data.get("operations", []))
            self.record["phase"] = self.journal.data.get("phase", self.record["phase"])
        if self.lock_fd is not None:
            try:
                os.close(self.lock_fd)
            except OSError:
                pass
            self.lock_fd = None
        if self.mutation_fd is not None:
            try:
                Journal.release_mutation_fd(self.mutation_fd)
            except OSError:
                pass
            self.mutation_fd = None
        if self._attempt_fd is not None:
            os.close(self._attempt_fd)
            self._attempt_fd = None
        if self.journal is not None:
            self.journal.close()
        return self.record, status, rc


class _LengthMismatchError(Exception):
    def __init__(self, data: bytes):
        super().__init__("declared/delivered length mismatch")
        self.data = data


class _SizeExceededError(Exception):
    pass


class _AnswerUnrepresentable(Exception):  # noqa: N818
    """The final workspace holds a change the text-patch format cannot carry."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message
