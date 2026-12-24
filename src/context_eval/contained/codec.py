"""Declared codec for the synthetic ``fixture-sse-v2`` native protocol.

This is a small explicit codec for a *declared test protocol*. It is gated to
an explicitly injected boundary and is rejected in ordinary execution, so a
synthetic namespace can never become a deployable harness profile. Real wire
and native-database support must derive from inspected sources, not from this
codec.
"""
from __future__ import annotations

import hashlib
import json

NAMESPACE = "synthetic-v2"
PROTOCOL_ID = "fixture-sse-v2"
HARNESS_ID = "synthetic-opencode-shaped"
WORKSPACE = "/task"

# The codec declares which native artifacts are authoritative for the profile.
# Completeness is judged against this declared set, so a missing transcript or
# database is reported incomplete rather than silently accepted.
REQUIRED_MEMBERS: tuple[str, ...] = ("transcript.jsonl", "db.bin")


class FrameError(ValueError):
    """A native stream frame was malformed or not a correlated terminal."""


def canonical_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class ExtraFrameError(FrameError):
    """Content followed the first frame; ``frame`` is that first, parsed frame."""

    def __init__(self, message, frame):
        super().__init__(message)
        self.frame = frame


def _require_single_frame(rest, frame) -> None:
    """One native read answers one request: more content after the first frame is refused.

    A second terminal (repeated, conflicting or replayed after a reconnect) must
    not be dropped silently in favour of the first one.
    """
    if any(rest):
        raise ExtraFrameError("more than one native frame in a single reply", frame)


class SyntheticCodec:
    """Encode/decode the declared synthetic native message shapes."""

    protocol = PROTOCOL_ID
    harness = HARNESS_ID
    workspace = WORKSPACE
    required_members = REQUIRED_MEMBERS
    requires_injection = True
    native_capture = False
    database = "db.bin"
    conditional_sidecars: tuple[str, ...] = ("db.bin-wal", "db.bin-shm")
    inspection_profile = None
    opaque_database = False

    @staticmethod
    def graph_required(native_lock) -> bool:
        return "session_list" in (((native_lock or {}).get("bridge") or {}).get("operations") or {})

    def initialize_message(self) -> bytes:
        return b'{"namespace":"synthetic-v2","method":"initialize"}\n'

    def stop_message(self) -> bytes:
        return b'{"namespace":"synthetic-v2","method":"stop"}\n'

    def turn_message(self, *, attempt_id: str, session_id: str,
                     directory: str, ordinal: int, text: str) -> bytes:
        return canonical_bytes({
            "namespace": NAMESPACE,
            "attempt_id": attempt_id,
            "session_id": session_id,
            "directory": directory,
            "ordinal": ordinal,
            "turn_id": self.turn_id(ordinal),
            "parent_id": self.parent_id(ordinal),
            "text": text,
        }) + b"\n"

    # -- correlated identities (F3) --------------------------------------- #
    @staticmethod
    def turn_id(ordinal: int) -> str:
        return "turn-%d" % ordinal

    @staticmethod
    def parent_id(ordinal: int) -> str:
        return "user-%d" % ordinal

    @staticmethod
    def init_identity(frame: dict) -> str | None:
        """Validate an initialize frame is a namespace session object."""
        if frame.get("namespace") != NAMESPACE:
            return "initialize frame namespace mismatch"
        if not frame.get("session_id"):
            return "initialize frame has no session identity"
        return None

    @staticmethod
    def terminal_error(frame: dict, *, attempt_id: str, session_id: str,
                       ordinal: int, directory: str) -> str | None:
        """Return a mismatch reason for a terminal frame, or ``None``."""
        if frame.get("namespace") != NAMESPACE:
            return "terminal namespace mismatch"
        if frame.get("attempt_id") != attempt_id:
            return "terminal attempt identity mismatch"
        if frame.get("session_id") != session_id:
            return "terminal session identity mismatch"
        if frame.get("directory") != directory:
            return "terminal directory mismatch"
        if frame.get("ordinal") != ordinal:
            return "terminal ordinal mismatch"
        if frame.get("turn_id") != SyntheticCodec.turn_id(ordinal):
            return "terminal turn identity mismatch"
        if frame.get("parent_id") != SyntheticCodec.parent_id(ordinal):
            return "terminal parent identity mismatch"
        if frame.get("type") != "terminal" or frame.get("status") != "completed":
            return "terminal not a correlated completion"
        return None

    @staticmethod
    def exit_error(frame: dict) -> str | None:
        if frame.get("namespace") != NAMESPACE:
            return "exit namespace mismatch"
        if frame.get("exited") is not True:
            return "exit not observed"
        return None

    @staticmethod
    def parse_frame(data: bytes) -> dict:
        """Parse one SSE ``data:`` frame carrying a synthetic JSON object."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FrameError("non-utf8 native frame") from exc
        lines = text.splitlines()
        for index, line in enumerate(lines):
            if line.startswith("data: "):
                try:
                    value = json.loads(line[len("data: "):])
                except ValueError as exc:
                    raise FrameError("malformed native frame json") from exc
                if not isinstance(value, dict):
                    raise FrameError("native frame is not an object")
                _require_single_frame((line.strip() for line in lines[index + 1:]), value)
                return value
        raise FrameError("no data frame in native chunk")


OC_NAMESPACE = "opencode-server-v1"
OC_HARNESS_ID = "opencode"
OC_PROTOCOL_ID = "opencode-server-v1"

# The request names its approval policy by label; the native server accepts only a
# ``Permission.Ruleset`` array or null (live 400). A label is translated into the
# rules that enforce it natively, or the profile is refused: it is never dropped.
#
# OpenCode evaluates a rule list last-match-wins and treats an unmatched action as
# "ask". Its default session policy allows every action except reading ``.env`` and
# ``.env.*`` files, which ask (``.env.example`` is allowed). A headless run has no
# approver, so "deny what needs approval" is exactly: turn those asks into denies and
# leave every allowed action (bash, edit, network tools) as the native default.
# Source of the default and of the rule shape: the OpenCode 2.1.2 client binary
# (``Permission.Rule = {action, resource, effect}``); the pinned 2.0.26 server was not
# available offline, so a wrong shape would surface as an immediate 400 on session
# create, before any model call.
OC_PERMISSION_POLICIES = {
    "deny-unsupported-approval": (
        {"action": "read", "resource": "*.env", "effect": "deny"},
        {"action": "read", "resource": "*.env.*", "effect": "deny"},
        {"action": "read", "resource": "*.env.example", "effect": "allow"},
    ),
}
# The primary authoritative native member for the OpenCode profile is the
# SQLite database. WAL/SHM sidecars are *conditional*: after clean quiescence a
# consistent capture includes those present, so they are required only when the
# discovery declares them present (plan §3), not unconditionally (B4).
OC_REQUIRED_MEMBERS: tuple[str, ...] = ("opencode.db",)
OC_CONDITIONAL_SIDECARS: tuple[str, ...] = ("opencode.db-wal", "opencode.db-shm")


class OpenCodeCodec:
    """Encode/decode the pinned OpenCode loopback-server turn protocol (R1).

    The controller emits length-prefixed bridge operations; a bridge inside the
    sandbox translates them to OpenCode HTTP/SSE. Turn completion is asserted by
    the correlated ``Session.Message.Idle`` outcome, never by transport idle/EOF.
    """

    protocol = OC_PROTOCOL_ID
    harness = OC_HARNESS_ID
    workspace = WORKSPACE
    required_members = OC_REQUIRED_MEMBERS
    requires_injection = False
    # OpenCode edits the workspace in place and writes no ``answer.patch``: the
    # controller derives the submitted patch from the final tree.
    derives_answer = True
    native_capture = True
    database = "opencode.db"
    conditional_sidecars = OC_CONDITIONAL_SIDECARS
    inspection_profile = "opencode-sqlite-2.0.26-v1"
    opaque_database = False

    @staticmethod
    def graph_required(native_lock) -> bool:
        return "session_list" in (((native_lock or {}).get("bridge") or {}).get("operations") or {})

    def __init__(self, request=None):
        self.request = request

    def bind(self, request) -> None:
        self.request = request

    def permission_ruleset(self):
        """The native ``Permission.Ruleset`` that enforces the requested policy.

        A ready ruleset array passes through, an absent policy is ``None`` (native
        default), and a known label is translated. An unknown label cannot be
        enforced, so it is refused rather than silently dropped.
        """
        requested = ((self.request or {}).get("profile", {}) or {}).get("permissions")
        if requested is None or isinstance(requested, list):
            return requested
        if isinstance(requested, str) and requested in OC_PERMISSION_POLICIES:
            return [dict(rule) for rule in OC_PERMISSION_POLICIES[requested]]
        raise ValueError("permission policy cannot be enforced natively")

    def permission_policy(self) -> dict:
        """What the run records about the approval policy (never a bare label)."""
        requested = ((self.request or {}).get("profile", {}) or {}).get("permissions")
        ruleset = self.permission_ruleset()
        digest = hashlib.sha256(canonical_bytes(ruleset)).hexdigest() if ruleset is not None else None
        return {"requested": requested if isinstance(requested, str) else ("ruleset" if ruleset else None),
                # What is known: the rules were sent and the server accepted them. The
                # breadth-01 live run then observed the OpenCode ``.env`` read denied by
                # this ruleset; the label stays "ruleset-sent" because this controller
                # did not independently observe the enforcement on the wire.
                "enforcement": "ruleset-sent" if ruleset is not None else "native-default",
                "rules": len(ruleset) if ruleset is not None else 0, "ruleset_sha256": digest}

    def _profile(self) -> dict:
        request = self.request or {}
        profile = request.get("profile", {}) or {}
        settings = request.get("settings", {}) or {}
        result = {
            "provider": profile.get("provider"),
            "model": profile.get("model"),
            "effort": profile.get("effort"),
            "agent": profile.get("agent"),
            "permissions": self.permission_ruleset(),
            "directory": settings.get("workspace", WORKSPACE),
        }
        constraints = (request.get("runtime", {}).get("native_lock") or {}).get("model_constraints")
        if constraints is not None:
            result["model_constraints"] = constraints
        return result

    def initialize_message(self) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({"op": "session.create", "namespace": OC_NAMESPACE,
                       "profile": self._profile()})

    def stop_message(self) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({"op": "session.interrupt", "namespace": OC_NAMESPACE})

    def turn_message(self, *, attempt_id: str, session_id: str,
                     directory: str, ordinal: int, text: str) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({
            "op": "session.prompt",
            "namespace": OC_NAMESPACE,
            "attempt_id": attempt_id,
            "session_id": session_id,
            "directory": directory,
            "ordinal": ordinal,
            "message_id": self.turn_id(ordinal, attempt_id=attempt_id),
            "text": text,
        })

    @staticmethod
    def turn_id(ordinal: int, *, attempt_id: str = "") -> str:
        # The pinned server requires Session.Message.ID to start with msg_.
        # Include the attempt identity so independent conversations cannot reuse
        # a database primary key merely because their turn ordinals match.
        scope = hashlib.sha256(attempt_id.encode()).hexdigest()[:24]
        return "msg_ce29_%s_%d" % (scope, ordinal)

    @staticmethod
    def parse_frame(data: bytes) -> dict:
        from context_eval.contained.bridge_framing import FrameError as FramingError
        from context_eval.contained.bridge_framing import decode

        # Accept both the length-prefixed bridge framing and an SSE wrapper.
        text = data.lstrip()
        if text.startswith(b"data:"):
            lines = text.splitlines()
            for index, line in enumerate(lines):
                if line.startswith(b"data: "):
                    try:
                        value = json.loads(line[len(b"data: "):])
                    except ValueError as exc:
                        raise FrameError("malformed native frame json") from exc
                    if isinstance(value, dict):
                        _require_single_frame((line.strip() for line in lines[index + 1:]), value)
                        return value
        try:
            frames, remainder = decode(data, max_frames=1)
        except FramingError as exc:
            raise FrameError(str(exc)) from exc
        if not frames:
            raise FrameError("no complete frame in buffer")
        _require_single_frame([remainder.strip()], frames[0])
        return frames[0]

    @staticmethod
    def init_identity(frame: dict) -> str | None:
        if frame.get("namespace") != OC_NAMESPACE:
            return "initialize reply namespace mismatch"
        if frame.get("op") != "session.created":
            return "initialize reply is not a session creation"
        if not frame.get("session_id"):
            return "initialize reply has no session identity"
        return None

    @staticmethod
    def terminal_error(frame: dict, *, attempt_id: str, session_id: str,
                       ordinal: int, directory: str) -> str | None:
        if frame.get("namespace") != OC_NAMESPACE:
            return "terminal namespace mismatch"
        if frame.get("op") != "session.idle":
            return "terminal frame is not session.idle"
        if frame.get("session_id") != session_id:
            return "terminal session identity mismatch"
        if frame.get("ordinal") != ordinal:
            return "terminal ordinal mismatch"
        if frame.get("message_id") != OpenCodeCodec.turn_id(ordinal, attempt_id=attempt_id):
            return "terminal message identity mismatch"
        if frame.get("outcome") != "succeeded":
            return "session turn did not succeed: " + str(frame.get("outcome"))
        return None

    @staticmethod
    def exit_error(frame: dict) -> str | None:
        if frame.get("namespace") != OC_NAMESPACE:
            return "exit namespace mismatch"
        if frame.get("op") != "session.closed" or frame.get("exited") is not True:
            return "exit not observed"
        return None


CX_NAMESPACE = "codex-app-server-v1"
CX_HARNESS_ID = "codex"
CX_PROTOCOL_ID = "codex-app-server-v1"

# The request names its approval policy by label. Codex takes an ``approvalPolicy`` and a
# ``sandbox`` mode on thread start. "Deny what needs approval" is exactly
# ``approvalPolicy: never``: a gated action fails instead of waiting for a human who is not
# there. A label is translated or the profile is refused; it is never dropped.
CX_PERMISSION_POLICIES = {
    "deny-unsupported-approval": {"approvalPolicy": "never"},
}
CX_SANDBOX_MODES = ("read-only", "workspace-write", "danger-full-access")
# A named permission profile that the recipe's launch command defines with ``-c`` (workspace
# writable, ``**/*.env`` unreadable, enforced by Codex's bubblewrap sandbox). Selecting it sends no
# ``sandbox`` mode, so the profile is not overridden by a thread-level mode.
CX_PERMISSION_PROFILE_MODE = "permission-profile"
CX_PERMISSION_PROFILE = "ce29_deny_env"
# The root thread's rollout is the primary authoritative native member. It has no
# sidecars: the app-server writes it append-only.
CX_REQUIRED_MEMBERS: tuple[str, ...] = ("rollout.jsonl",)


class CodexCodec:
    """Encode/decode the pinned Codex ``app-server`` stdio turn protocol.

    Same controller operations and terminal contract as :class:`OpenCodeCodec`; the sandbox
    side bridge (the Codex family in ``opencode_bridge``) translates them to the app-server's JSON-RPC
    ``thread/start``, ``turn/start`` and ``turn/interrupt``. Turn completion is asserted by
    the correlated ``turn/completed`` notification, never by transport idle or EOF.
    """

    protocol = CX_PROTOCOL_ID
    harness = CX_HARNESS_ID
    workspace = WORKSPACE
    required_members = CX_REQUIRED_MEMBERS
    requires_injection = False
    derives_answer = True
    native_capture = True
    database = "rollout.jsonl"
    conditional_sidecars: tuple[str, ...] = ()
    inspection_profile = "codex-rollout-v1"
    # The captured rollout is JSONL, opaque to the controller; the fresh verifier inspects it.
    opaque_database = True

    @staticmethod
    def graph_required(native_lock) -> bool:
        return True

    def __init__(self, request=None):
        self.request = request

    def bind(self, request) -> None:
        self.request = request

    def _requested(self):
        return ((self.request or {}).get("profile", {}) or {}).get("permissions")

    def permission_ruleset(self):
        """The native thread settings that enforce the requested policy, or ``None``."""
        requested = self._requested()
        profile = (self.request or {}).get("profile", {}) or {}
        sandbox = profile.get("sandbox", "workspace-write")
        if requested is None:
            return None
        if isinstance(requested, str) and requested in CX_PERMISSION_POLICIES:
            if sandbox == CX_PERMISSION_PROFILE_MODE:
                return {**CX_PERMISSION_POLICIES[requested], "sandbox": None,
                        "permission_profile": CX_PERMISSION_PROFILE}
            if sandbox not in CX_SANDBOX_MODES:
                raise ValueError("sandbox mode cannot be enforced natively")
            return {**CX_PERMISSION_POLICIES[requested], "sandbox": sandbox}
        raise ValueError("permission policy cannot be enforced natively")

    def permission_policy(self) -> dict:
        """What the run records about the approval policy (never a bare label)."""
        requested = self._requested()
        settings = self.permission_ruleset()
        digest = hashlib.sha256(canonical_bytes(settings)).hexdigest() if settings is not None else None
        return {"requested": requested,
                "enforcement": "thread-settings-sent" if settings is not None else "native-default",
                "settings": settings, "settings_sha256": digest,
                # Plain sandbox modes have no rule for refusing reads of ``.env`` files; that is
                # recorded as not enforced rather than implied by the approval policy. The named
                # permission profile denies ``**/*.env`` reads in Codex's own sandbox.
                "env_file_read": ("enforced-by-permission-profile"
                                  if settings is not None and settings.get("permission_profile")
                                  else "not-enforced")}

    def _profile(self) -> dict:
        request = self.request or {}
        profile = request.get("profile", {}) or {}
        settings = request.get("settings", {}) or {}
        result = {"provider": profile.get("provider"), "model": profile.get("model"),
                  "effort": profile.get("effort"), "permissions": self.permission_ruleset(),
                  "directory": settings.get("workspace", WORKSPACE)}
        constraints = (request.get("runtime", {}).get("native_lock") or {}).get("model_constraints")
        if constraints is not None:
            result["model_constraints"] = constraints
        return result

    def initialize_message(self) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({"op": "session.create", "namespace": CX_NAMESPACE,
                       "profile": self._profile()})

    def stop_message(self) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({"op": "session.interrupt", "namespace": CX_NAMESPACE})

    def turn_message(self, *, attempt_id: str, session_id: str,
                     directory: str, ordinal: int, text: str) -> bytes:
        from context_eval.contained.bridge_framing import encode

        return encode({"op": "session.prompt", "namespace": CX_NAMESPACE,
                       "attempt_id": attempt_id, "session_id": session_id,
                       "directory": directory, "ordinal": ordinal,
                       "message_id": self.turn_id(ordinal, attempt_id=attempt_id), "text": text})

    @staticmethod
    def turn_id(ordinal: int, *, attempt_id: str = "") -> str:
        # Sent as ``clientUserMessageId``; the native turn id is server generated.
        scope = hashlib.sha256(attempt_id.encode()).hexdigest()[:24]
        return "ce29-%s-%d" % (scope, ordinal)

    parse_frame = staticmethod(OpenCodeCodec.parse_frame)

    @staticmethod
    def init_identity(frame: dict) -> str | None:
        if frame.get("namespace") != CX_NAMESPACE:
            return "initialize reply namespace mismatch"
        if frame.get("op") != "session.created":
            return "initialize reply is not a session creation"
        if not frame.get("session_id"):
            return "initialize reply has no session identity"
        return None

    @staticmethod
    def terminal_error(frame: dict, *, attempt_id: str, session_id: str,
                       ordinal: int, directory: str) -> str | None:
        if frame.get("namespace") != CX_NAMESPACE:
            return "terminal namespace mismatch"
        if frame.get("op") != "session.idle":
            return "terminal frame is not session.idle"
        if frame.get("session_id") != session_id:
            return "terminal session identity mismatch"
        if frame.get("ordinal") != ordinal:
            return "terminal ordinal mismatch"
        if frame.get("message_id") != CodexCodec.turn_id(ordinal, attempt_id=attempt_id):
            return "terminal message identity mismatch"
        if frame.get("outcome") != "succeeded":
            return "session turn did not succeed: " + str(frame.get("outcome"))
        return None

    @staticmethod
    def exit_error(frame: dict) -> str | None:
        if frame.get("namespace") != CX_NAMESPACE:
            return "exit namespace mismatch"
        if frame.get("op") != "session.closed" or frame.get("exited") is not True:
            return "exit not observed"
        return None


def codec_for(harness: str, protocol: str, request=None):
    """Return the declared codec, or ``None`` when the profile is unsupported."""
    if harness == HARNESS_ID and protocol == PROTOCOL_ID:
        return SyntheticCodec()
    if harness == OC_HARNESS_ID and protocol == OC_PROTOCOL_ID:
        codec = OpenCodeCodec(request)
        try:
            codec.permission_ruleset()
        except ValueError:
            return None  # an approval policy that cannot be enforced is an unsupported profile
        return codec
    if harness == CX_HARNESS_ID and protocol == CX_PROTOCOL_ID:
        codec = CodexCodec(request)
        try:
            codec.permission_ruleset()
        except ValueError:
            return None
        return codec
    return None
