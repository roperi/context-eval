"""Bounded OpenCode loopback HTTP/SSE bridge behind the Daytona process channel.

The bridge is *transport, not an agent loop*: it launches/holds one OpenCode
server, authenticates to its loopback HTTP/SSE surface, and translates the
controller's length-prefixed bridge operations into pinned OpenCode routes
(source: evidence/daytona-native-protocol-inputs-01/protocol-map.json). It holds
no Daytona credential, never chooses model/tool/permission policy, and redacts
the server password from its own errors.

Unit checks use injected HTTP/SSE and finite pipe/file I/O. Separately recorded
network-isolated compatibility probes start the pinned real server without any
prompt, provider credential or model call; those probes do not qualify hosting.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import queue
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

from context_eval.contained.bridge_framing import FrameError, decode, encode_line

# The ``_default_http`` signature uses ``json=`` as the JSON-body keyword, which
# shadows the stdlib module inside that function. Keep a private alias so the
# default client can still serialize/parse JSON (C1).
_json = json

# Loopback bodies are bounded; the bridge's own event/byte limits are enforced by
# the caller, but the default client must never read an unbounded body (C1).
_DEFAULT_MAX_BODY_BYTES = 1 << 20


class BridgeProtocolError(Exception):
    pass


# The operation set the bridge must be able to reach. ``sse_event`` is the
# event-stream route identifier within ``operations``.
REQUIRED_OPERATIONS = ("info", "session_create", "session_prompt",
                       "session_messages", "session_interrupt", "event")
OPTIONAL_OPERATIONS = ("session_list", "model_list")


class BridgeProtocol:
    """Resolved HTTP/SSE routes and lifecycle for one pinned OpenCode version."""

    @staticmethod
    def materialize(native_lock: dict, limits: dict) -> dict:
        """Resolve a declared source lock into the finite bridge input artifact.

        This does not establish binary/image availability or launch a process.
        The controller uploads the canonical result before starting the bridge.
        """
        if not isinstance(native_lock, dict) or native_lock.get("status") != "resolved":
            raise BridgeProtocolError("native protocol lock is unresolved")
        bridge = native_lock.get("bridge")
        if not isinstance(bridge, dict) or bridge.get("status") != "resolved":
            raise BridgeProtocolError("bridge lock is unresolved")
        bridge_command = bridge.get("command")
        if not isinstance(bridge_command, list) or not bridge_command or any(
                not isinstance(arg, str) or not arg or "\0" in arg for arg in bridge_command):
            raise BridgeProtocolError("bridge entrypoint is unresolved")
        launch = native_lock.get("launch")
        command = launch.get("command") if isinstance(launch, dict) else None
        if isinstance(command, str):
            try:
                command = shlex.split(command)
            except ValueError as exc:
                raise BridgeProtocolError("invalid launch command") from exc
        if not isinstance(command, list) or not command or any(
                not isinstance(arg, str) or not arg or "\0" in arg for arg in command):
            raise BridgeProtocolError("native launch is unresolved")
        operations = bridge.get("operations")
        if (not isinstance(operations, dict)
                or not set(REQUIRED_OPERATIONS) <= set(operations)
                or not set(operations) <= set(REQUIRED_OPERATIONS + OPTIONAL_OPERATIONS)):
            raise BridgeProtocolError("bridge operation set is incomplete")
        for name, route in operations.items():
            if (not isinstance(route, dict) or route.get("method") not in ("GET", "POST")
                    or not isinstance(route.get("path"), str)
                    or not route["path"].startswith("/api/")
                    or any(c in route["path"] for c in ("\0", "\r", "\n", "?", "#"))):
                raise BridgeProtocolError("invalid bridge route: " + name)
            try:
                route["path"].format(session_id="owned-session")
            except (KeyError, ValueError, IndexError, AttributeError) as exc:
                raise BridgeProtocolError("invalid bridge route fields") from exc
        sse = bridge.get("sse")
        if (not isinstance(sse, dict) or not isinstance(sse.get("idle_type"), str)
                or not sse["idle_type"] or type(sse.get("capacity")) is not int
                or sse["capacity"] <= 0):
            raise BridgeProtocolError("bridge SSE mapping is unresolved")
        frame = limits.get("frame_bytes")
        timeout = limits.get("lifetime_seconds")
        if (type(frame) is not int or frame <= 0 or type(timeout) not in (int, float)
                or not math.isfinite(timeout) or timeout <= 0):
            raise BridgeProtocolError("bridge limits must be finite and positive")
        # Copy nested values: caller mutation cannot change an already resolved artifact.
        result = {"status": "resolved", "launch": {"command": command},
                  "operations": operations, "sse": sse,
                  "frame_limit": frame, "timeout_seconds": timeout}
        if "completion" in bridge:
            if bridge["completion"] != "durable-message-idle-v2":
                raise BridgeProtocolError("unsupported native completion mapping")
            result["completion"] = bridge["completion"]
        return json.loads(json.dumps(result))

    def __init__(self, spec: dict):
        if not isinstance(spec, dict) or spec.get("status") not in ("resolved", "locked"):
            raise BridgeProtocolError("bridge protocol is unresolved")
        operations = spec.get("operations")
        if not isinstance(operations, dict):
            raise BridgeProtocolError("bridge protocol missing operations")
        missing = [key for key in REQUIRED_OPERATIONS if not operations.get(key)]
        if missing:
            raise BridgeProtocolError("bridge protocol missing: " + ", ".join(missing))
        launch = spec.get("launch")
        if not isinstance(launch, dict) or not launch.get("command"):
            raise BridgeProtocolError("bridge protocol missing launch command")
        self.spec = spec
        self.operations = operations
        self.frame_limit = int(spec.get("frame_limit", 65536))
        self.timeout = float(spec.get("timeout_seconds", 30.0))
        self.idle_type = str((spec.get("sse") or {}).get("idle_type",
                                                         "session.message.idle"))

    def url(self, name: str, base: str, **fields) -> str:
        template = self.operations.get(name)
        if not isinstance(template, dict) or "method" not in template or "path" not in template:
            raise BridgeProtocolError("malformed operation template: " + name)
        return template["method"], base.rstrip("/") + template["path"].format(**fields)

    def method(self, name: str) -> str:
        return self.operations[name]["method"]


# Waiting for a model turn (completion polling).
# - Poll interval: a turn runs for seconds to minutes; 0.5 s keeps observation
#   latency small without flooding the loopback server.
# - Event bound: at most WAIT_PAGES_PER_POLL message pages per poll over the whole
#   protocol deadline, plus slack. The deadline stays the binding limit; this
#   only guarantees the loop count is finite for any admitted deadline.
# - Byte bound: every poll re-reads the owned history (tens of KiB for a
#   three-message conversation); 128 MiB covers an hour of polling with a
#   history several times that size and still stops a runaway reply stream.
WAIT_POLL_SECONDS = 0.5
WAIT_PAGES_PER_POLL = 4
WAIT_EVENT_SLACK = 64
WAIT_MAX_BYTES = 128 << 20


def wait_event_bound(timeout_seconds):
    return int(math.ceil(float(timeout_seconds) / WAIT_POLL_SECONDS)) * WAIT_PAGES_PER_POLL + WAIT_EVENT_SLACK


class OpenCodeClient:
    """Bounded client over an injected loopback HTTP/SSE surface."""

    def __init__(self, protocol: BridgeProtocol, base_url: str, password: str, *,
                 http=None, sse=None):
        self.protocol = protocol
        self.base_url = base_url
        self.password = password
        self._http = http or _default_http
        self._sse = sse or _default_sse
        self._auth = "Basic " + base64.b64encode(
            ("opencode:" + password).encode()).decode()

    def _call(self, name, *, json_body=None, query=None, stream=False, timeout=None, **fields):
        method, url = self.protocol.url(name, self.base_url, **fields)
        if query:
            from urllib.parse import urlencode

            url += ("&" if "?" in url else "?") + urlencode(query)
        reply = self._http(method, url, json=json_body, headers={"Authorization": self._auth},
                           timeout=self.protocol.timeout if timeout is None else timeout, stream=stream)
        return self._require_success(reply)

    @staticmethod
    def _require_success(reply):
        """Reject a non-success transport reply before consuming it (C1).

        A transport status is authoritative: a loopback 500 with a session-shaped
        body must fail rather than be unwrapped into a fabricated session id or
        acknowledgment. A reply with no transport status is left to the server
        payload unwrapping (injected offline doubles).
        """
        if isinstance(reply, dict):
            status = reply.get("status")
            if isinstance(status, int) and not (200 <= status < 300):
                raise BridgeProtocolError("loopback request failed with status %d" % status)
        return reply

    @staticmethod
    def _server_payload(reply):
        """Return the server's own JSON body from a transport reply (C1).

        The default HTTP client returns ``{status, headers, data}`` where
        ``data`` is the decoded body; the pinned server wraps its own payload in
        a ``data`` field. Both envelopes must be unwrapped so a source-shaped
        ``{data: Session.Info}`` reply is consumed at the correct level.
        """
        body = reply
        if isinstance(reply, dict) and "status" in reply and "data" in reply:
            body = reply["data"]
        if isinstance(body, dict) and isinstance(body.get("data"), (dict, list)):
            body = body["data"]
        return body

    def info(self):
        return self._call("info")

    def session_graph(self, root_session_id, *, max_entries=128):
        """Close the pinned SessionsResponse pagination before stopping its writer.

        Preserve the server cursor envelope: ordinary payload unwrapping would
        discard it. A fresh attempt may contain only its root and descendants.
        This observation is compared with captured SQLite in the fresh verifier;
        it is not itself a database-consistency or filesystem-completeness proof.
        """
        if type(max_entries) is not int or not 0 < max_entries <= 4096:
            raise BridgeProtocolError("invalid native graph entry bound")
        end = time.monotonic() + self.protocol.timeout
        sessions, cursors, identities = [], set(), set()
        cursor = None
        for _ in range(max_entries):
            query = {"limit": min(100, max_entries - len(sessions))}
            if cursor is not None:
                query["cursor"] = cursor
            else:
                query["order"] = "asc"
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise BridgeProtocolError("native graph deadline exhausted")
            reply = self._call("session_list", query=query, timeout=remaining)
            body = reply["data"] if isinstance(reply, dict) and "status" in reply else reply
            if (not isinstance(body, dict) or not isinstance(body.get("data"), list)
                    or not isinstance(body.get("cursor"), dict)
                    or "next" not in body["cursor"]):
                raise BridgeProtocolError("native graph page/cursor missing")
            if len(sessions) + len(body["data"]) > max_entries:
                raise BridgeProtocolError("native graph entry bound exceeded")
            for item in body["data"]:
                if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                        or not item["id"].startswith("ses_") or item["id"] in identities):
                    raise BridgeProtocolError("native graph duplicate/invalid identity")
                identities.add(item["id"])
                sessions.append({"id": item["id"], "parent_id": item.get("parentID"),
                                 "directory": (item.get("location") or {}).get("directory"),
                                 "model": item.get("model")})
            cursor = body["cursor"]["next"]
            if time.monotonic() >= end:
                raise BridgeProtocolError("native graph reply exceeded its deadline")
            if cursor is None:
                break
            if (not isinstance(cursor, str) or not cursor or cursor in cursors
                    or not body["data"] or len(sessions) >= max_entries):
                raise BridgeProtocolError("native graph cursor/entry bound invalid")
            cursors.add(cursor)
        else:
            raise BridgeProtocolError("native graph page bound exhausted")
        parents = {item["id"]: item["parent_id"] for item in sessions}
        if root_session_id not in parents or parents[root_session_id] is not None:
            raise BridgeProtocolError("native graph root absent or foreign")
        for identity in parents:
            seen = set()
            while identity != root_session_id:
                if identity in seen or identity not in parents:
                    raise BridgeProtocolError("native graph cycle or foreign session")
                seen.add(identity)
                identity = parents[identity]
        return {"version": 1, "closed": True, "root_session_id": root_session_id,
                "session_count": len(sessions), "sessions": sessions}

    def create_session(self, profile=None):
        body = {}
        profile = profile or {}
        if "model_list" in self.protocol.operations:
            self.observed_profile = self.observe_profile(profile)
        if profile.get("agent"):
            body["agent"] = profile["agent"]
        if profile.get("model"):
            body["model"] = {"providerID": profile.get("provider"), "id": profile.get("model")}
            if profile.get("effort"):
                body["model"]["variant"] = profile["effort"]
        if profile.get("directory"):
            body["location"] = {"directory": profile["directory"]}
        if profile.get("permissions"):
            body["permissions"] = profile["permissions"]
        reply = self._call("session_create", json_body=body)
        data = self._server_payload(reply)
        session_id = (data.get("id") or data.get("session_id")) if isinstance(data, dict) else None
        if not session_id:
            raise BridgeProtocolError("session create returned no session id")
        return session_id

    def observe_profile(self, profile, *, max_polls=64):
        """Wait for the native model/config snapshot, returning no credential fields.

        The pinned model route explicitly allows a snapshot before plugin
        settlement. A persisted Model.Ref alone proves no model availability.
        This observes local configuration, not provider access or inference.
        """
        end = time.monotonic() + self.protocol.timeout
        constraints = profile.get("model_constraints") or {}
        for poll in range(max_polls):
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            reply = self._call("model_list", query={"location[directory]": profile.get("directory")},
                               timeout=remaining)
            models = self._server_payload(reply)
            if not isinstance(models, list):
                raise BridgeProtocolError("native model snapshot malformed")
            selected = [item for item in models if isinstance(item, dict)
                        and item.get("id") == profile.get("model")
                        and item.get("providerID") == profile.get("provider")]
            if len(selected) > 1:
                raise BridgeProtocolError("native model identity duplicated")
            if selected:
                item = selected[0]
                variant = profile.get("effort")
                settings = item.get("settings") or {}
                output = (item.get("limit") or {}).get("output")
                if (item.get("enabled") is True
                        and (not variant or variant in [v.get("id") for v in item.get("variants", [])])
                        and ("base_url" not in constraints or settings.get("baseURL") == constraints["base_url"])
                        and ("output_tokens" not in constraints or output == constraints["output_tokens"])
                        and time.monotonic() < end):
                    return {"provider": item["providerID"], "model": item["id"],
                            "variant": variant, "endpoint": settings.get("baseURL"),
                            "output_tokens": output, "package": item.get("package")}
            if poll + 1 < max_polls:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(.05, remaining))
        raise BridgeProtocolError("requested native model/settings not observed within bound")

    def prompt(self, session_id, *, message_id, text, directory=None, delivery="steer"):
        body = {"id": message_id, "text": text, "delivery": delivery}
        if directory:
            body["metadata"] = {"directory": directory}
        return self._call("session_prompt", session_id=session_id, json_body=body)

    def messages(self, session_id):
        reply = self._call("session_messages", session_id=session_id)
        data = self._server_payload(reply)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            return data["data"]
        return data if isinstance(data, list) else []

    def interrupt(self, session_id, resume=False):
        return self._call("session_interrupt", session_id=session_id,
                          query={"resume": "true" if resume else "false"})

    def process_exited(self) -> bool:
        """Observe the launched server process, when this client owns one.

        The bridge asserts process exit only from an observed process state; an
        injected offline client with no bound process has no observed exit and
        therefore cannot fabricate one (B2/C1).
        """
        process = getattr(self, "process", None)
        if process is None:
            return False
        try:
            return process.poll() is not None
        except AttributeError:
            return False

    def close_lifetime_stdin(self) -> None:
        """Close the launched server's stdin, its lifetime signal (C1).

        The pinned stdio server stops when its stdin is closed, so exit must be
        requested *before* it is observed; otherwise the bridge would report a
        still-running server as our own stop.
        """
        process = getattr(self, "process", None)
        stdin = getattr(process, "stdin", None)
        if stdin is not None:
            try:
                stdin.close()
            except (OSError, ValueError):
                pass

    def wait_process_exited(self, timeout: float | None = None) -> bool:
        """Boundedly wait for an observed server exit after the stop request (C1).

        A single immediate ``poll`` after closing stdin can report a server that
        is still shutting down as stopped. Wait up to the bound for the process
        to actually exit; a timeout or an unbound/injected client is not an
        observed exit.
        """
        process = getattr(self, "process", None)
        if process is None:
            return False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return False
        except (AttributeError, OSError, ValueError):
            return False
        try:
            return process.poll() is not None
        except (AttributeError, OSError):
            return False

    def wait_idle(self, session_id, *, message_id, ordinal, max_events=None, max_bytes=WAIT_MAX_BYTES):
        """Await the correlated idle outcome, reconciling gaps via messages.

        SSE is volatile by contract; a gap is reconciled against the
        authoritative message list rather than replayed.

        A model turn takes seconds to minutes, so the original 64 events / 1 MiB
        bound ended the wait after about four seconds. The bounds are finite and
        derived from the protocol deadline instead: one observation per poll
        interval with a few message pages each (``max_events=None``), and a byte
        ceiling for the whole wait (see ``WAIT_MAX_BYTES``).
        """
        if max_events is None:
            max_events = wait_event_bound(self.protocol.timeout)
        if self.protocol.spec.get("completion") == "durable-message-idle-v2":
            return self._wait_durable_idle(session_id, message_id, ordinal,
                                          max_events=max_events, max_bytes=max_bytes)
        seen = 0
        consumed = 0
        for event in self._sse(self.protocol.url("event", self.base_url)[1],
                               headers={"Authorization": self._auth},
                               timeout=self.protocol.timeout):
            seen += 1
            consumed += len(json.dumps(event))
            if seen > max_events or consumed > max_bytes:
                raise BridgeProtocolError("event stream exceeded bound")
            result = _idle_outcome(event, session_id, message_id, ordinal, self.protocol.idle_type)
            if result is not None:
                return result
        # Stream ended without the terminal event: reconcile from the transcript.
        return self._reconcile_idle(session_id, message_id, ordinal)

    def _wait_durable_idle(self, session_id, message_id, ordinal, *, max_events, max_bytes):
        """Correlate native chronological User → Idle records under one deadline.

        The pinned server has no public ``session.message.idle`` SSE event and
        its durable Idle has its own ID. Use the owned session's authoritative
        paginated message history; do not invent a user-message ID on an idle.
        """
        end = time.monotonic() + self.protocol.timeout
        calls, consumed = 0, 0
        while calls < max_events and time.monotonic() < end:
            rows, identities, cursors = [], set(), set()
            cursor = None
            while True:
                remaining = end - time.monotonic()
                if calls >= max_events or remaining <= 0:
                    raise BridgeProtocolError("native message observation bound exhausted")
                query = {"limit": 100}
                query.update({"cursor": cursor} if cursor is not None else {"order": "asc"})
                calls += 1
                reply = self._call("session_messages", session_id=session_id,
                                   query=query, timeout=remaining)
                body = reply["data"] if isinstance(reply, dict) and "status" in reply else reply
                consumed += len(json.dumps(body).encode())
                if (consumed > max_bytes or not isinstance(body, dict)
                        or not isinstance(body.get("data"), list)
                        or not isinstance(body.get("cursor"), dict)
                        or "next" not in body["cursor"]):
                    raise BridgeProtocolError("native message page/cursor bound invalid")
                for item in body["data"]:
                    if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                            or not item["id"].startswith("msg_") or item["id"] in identities):
                        raise BridgeProtocolError("native message identity duplicated or invalid")
                    identities.add(item["id"])
                    rows.append(item)
                cursor = body["cursor"]["next"]
                if time.monotonic() >= end:
                    raise BridgeProtocolError("native message reply exceeded deadline")
                if cursor is None:
                    break
                if not isinstance(cursor, str) or not cursor or cursor in cursors or not body["data"]:
                    raise BridgeProtocolError("native message cursor invalid")
                cursors.add(cursor)
            active = False
            for item in rows:
                if item["id"] == message_id:
                    if item.get("type") != "user":
                        raise BridgeProtocolError("native prompt identity is not a user message")
                    active = True
                elif active and item.get("type") == "user":
                    raise BridgeProtocolError("another user message preceded our idle")
                elif active and item.get("type") == "idle":
                    if item.get("outcome") not in ("succeeded", "failed", "interrupted"):
                        raise BridgeProtocolError("native idle outcome absent or invalid")
                    return {"outcome": item["outcome"], "session_id": session_id,
                            "message_id": message_id, "ordinal": ordinal}
            if calls < max_events:
                remaining = end - time.monotonic()
                if remaining > 0:
                    time.sleep(min(WAIT_POLL_SECONDS, remaining))
        raise BridgeProtocolError("no correlated durable idle observed within bound")

    def _reconcile_idle(self, session_id, message_id, ordinal):
        for message in self.messages(session_id):
            result = _idle_outcome(message, session_id, message_id, ordinal,
                                   self.protocol.idle_type)
            if result is not None:
                return result
        raise BridgeProtocolError("no correlated idle outcome observed")


def _idle_outcome(event, session_id, message_id, ordinal, idle_type):
    if not isinstance(event, dict):
        return None
    kind = str(event.get("type") or event.get("event") or "").lower().replace("_", ".")
    if idle_type not in kind and kind not in ("idle", "session.message.idle"):
        return None
    event_session = event.get("sessionID", event.get("session_id"))
    event_message = event.get("messageID", event.get("message_id"))
    # A correlated terminal must carry both owned identities and they must match
    # exactly. A missing or foreign identity is not our turn completion, and a
    # missing outcome must never default to success (B2).
    if event_session is None or event_message is None:
        return None
    if event_session != session_id or event_message != message_id:
        return None
    outcome = event.get("outcome")
    if outcome not in ("succeeded", "failed", "interrupted"):
        return None
    return {
        "outcome": outcome,
        "session_id": event_session,
        "message_id": event_message,
        "ordinal": ordinal,
    }


class Bridge:
    def __init__(self, protocol: BridgeProtocol, client: OpenCodeClient):
        self.protocol = protocol
        self.client = client
        self.session_id = None

    def handle(self, message: dict) -> dict:
        op = message.get("op")
        namespace = message.get("namespace", "opencode-server-v1")
        if op == "session.create":
            self.session_id = self.client.create_session(message.get("profile"))
            return {"namespace": namespace, "op": "session.created",
                    "session_id": self.session_id,
                    "observed_profile": getattr(self.client, "observed_profile", None)}
        if op == "session.prompt":
            session_id = message.get("session_id") or self.session_id
            ordinal = int(message.get("ordinal", 0))
            message_id = message.get("message_id")
            reply = self.client.prompt(session_id, message_id=message_id,
                                       text=message.get("text", ""),
                                       directory=message.get("directory"))
            ack = OpenCodeClient._server_payload(reply)
            admitted_id = ack.get("id") if isinstance(ack, dict) else None
            # The native prompt acknowledgment must name our own admitted
            # message; a foreign acknowledgment is rejected rather than echoed
            # back as owned (B2).
            if admitted_id is not None and message_id is not None and admitted_id != message_id:
                return {"namespace": namespace, "op": "error", "error": "foreign-prompt-acknowledgment"}
            outcome = self.client.wait_idle(session_id, message_id=message_id,
                                            ordinal=ordinal)
            if outcome.get("session_id") != session_id or outcome.get("message_id") != message_id:
                return {"namespace": namespace, "op": "error", "error": "foreign-idle-identity"}
            return {"namespace": namespace, "op": "session.idle",
                    "session_id": session_id, "ordinal": ordinal,
                    "message_id": message_id, "admitted_id": admitted_id or message_id,
                    "outcome": outcome.get("outcome")}
        if op == "session.interrupt":
            if not self.session_id:
                return {"namespace": namespace, "op": "session.closed", "exited": False}
            try:
                self.client.interrupt(self.session_id)
            except BridgeProtocolError:
                # A failed interrupt must not be reported as an observed exit;
                # process termination is asserted only from observed state (B2).
                return {"namespace": namespace, "op": "session.closed",
                        "exited": False, "error": "interrupt-unconfirmed"}
            # Request exit (close the server's lifetime stdin) *before*
            # observing it, so a still-running server is never reported as our
            # own stop (C1), and wait boundedly for the actual process exit.
            graph, graph_error = None, None
            try:
                if "session_list" in self.protocol.operations:
                    graph = self.client.session_graph(self.session_id)
            except BridgeProtocolError:
                graph_error = "native-graph-unconfirmed"
            finally:
                self.client.close_lifetime_stdin()
            reply = {"namespace": namespace, "op": "session.closed",
                     "exited": bool(self.client.wait_process_exited(timeout=self.protocol.timeout))}
            if graph is not None:
                reply["native_graph"] = graph
            if graph_error is not None:
                reply["error"] = graph_error
            return reply
        return {"namespace": namespace, "op": "error", "error": "unsupported-operation"}


def _read_line_bounded(pipe, timeout: float) -> bytes:
    """Read one newline-terminated line from ``pipe`` within a deadline (C1).

    ``readline`` blocks without a bound, so a server that never prints its URL
    would hang the bridge before any framed limit applies. Wait for readability
    with a bounded deadline and reject a line that exceeds the body bound.
    """
    import select

    deadline = time.monotonic() + float(timeout)
    buffer = b""
    while b"\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BridgeProtocolError("server did not print a url before the deadline")
        try:
            ready, _, _ = select.select([pipe], [], [], remaining)
        except (OSError, ValueError) as exc:
            raise BridgeProtocolError("server readiness pipe unavailable") from exc
        if not ready:
            raise BridgeProtocolError("server did not print a url before the deadline")
        chunk = _read_chunk(pipe, 4096)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > _DEFAULT_MAX_BODY_BYTES:
            raise BridgeProtocolError("server url line exceeds bound")
    return buffer


def _reap_owned_process(proc, *, timeout: float = 1.0) -> None:
    """Stop and boundedly reap an owned child after a readiness failure (C1).

    A malformed/absent readiness line must not leak the launched server: close
    its lifetime stdin, request a kill and wait boundedly so the owned process is
    actually reaped rather than abandoned. Every step is best-effort because an
    injected process double may not implement all of them.
    """
    stdin = getattr(proc, "stdin", None)
    if stdin is not None:
        try:
            stdin.close()
        except (OSError, ValueError):
            pass
    kill = getattr(proc, "kill", None)
    if callable(kill):
        try:
            kill()
        except (OSError, ValueError):
            pass
    wait = getattr(proc, "wait", None)
    if callable(wait):
        try:
            wait(timeout=max(float(timeout), 0.1))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass


def launch_server(protocol: BridgeProtocol, *, password: str, popen=subprocess.Popen):
    """Launch the OpenCode server in the pinned stdio mode and read its URL.

    Returns ``(process, url)``. The caller closes ``process.stdin`` to stop the
    server. No Daytona credential is passed here. A string launch command is
    split into argv with shell quoting rules rather than iterated character by
    character, and readiness is read under a bounded deadline. Every readiness
    failure (including malformed JSON) reaps the owned server before raising
    (C1).
    """
    import os

    env = dict(os.environ)
    env["OPENCODE_PASSWORD"] = password
    env["OPENCODE_SERVER_PASSWORD"] = password
    command = protocol.spec["launch"]["command"]
    if isinstance(command, str):
        command = shlex.split(command)
    else:
        command = list(command)
    proc = popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                 stderr=subprocess.PIPE, env=env)
    try:
        line = _read_line_bounded(proc.stdout, protocol.timeout)
        value = json.loads(line.decode("utf-8"))
        url = value["url"]
    except BridgeProtocolError:
        _reap_owned_process(proc, timeout=protocol.timeout)
        raise
    except (ValueError, KeyError, AttributeError, UnicodeDecodeError) as exc:
        _reap_owned_process(proc, timeout=protocol.timeout)
        raise BridgeProtocolError("server did not print a url") from exc
    return proc, url


def run_bridge(protocol: BridgeProtocol, stream_in, stream_out, *,
               client: OpenCodeClient) -> int:
    bridge = Bridge(protocol, client)
    buffer = b""
    while True:
        chunk = _read_chunk(stream_in, 4096)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > protocol.frame_limit:
            raise BridgeProtocolError("bridge input exceeded frame limit")
        try:
            messages, buffer = decode(buffer)
        except FrameError as exc:
            raise BridgeProtocolError(str(exc)) from exc
        for message in messages:
            reply = bridge.handle(message)
            stream_out.write(encode_line(reply))
            stream_out.flush()
    return 0


def _read_chunk(stream, size):
    """Read one bounded chunk without waiting to fill an interactive buffer (C1).

    ``BufferedReader.read`` blocks until ``size`` bytes or EOF, which stalls a
    frame/line-delimited stream until it is artificially full. ``read1`` returns
    whatever is currently available.
    """
    read1 = getattr(stream, "read1", None)
    if callable(read1):
        return read1(size)
    return stream.read(size)


def _bridge_opener():
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    return urllib.request.build_opener(_NoRedirect)


def _default_http(method, url, *, json=None, headers=None, timeout=None, stream=False):
    """Bounded stdlib loopback HTTP client for the maintained bridge (C1).

    No redirects and no retries; the server password travels only in the
    caller-supplied ``Authorization`` header. The response body is read up to a
    fixed bound and decoded as JSON when present, returning a
    ``{status, headers, data}`` object. A malformed/absent body is a normal
    empty JSON object; an oversized body fails closed.
    """
    import urllib.error
    import urllib.request

    payload = None
    request_headers = dict(headers or {})
    if json is not None:
        payload = _json.dumps(json).encode()
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=payload, method=method,
                                     headers=request_headers)
    opener = _bridge_opener()
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(_DEFAULT_MAX_BODY_BYTES + 1)
            if len(body) > _DEFAULT_MAX_BODY_BYTES:
                raise BridgeProtocolError("loopback body exceeds bound")
            status = getattr(response, "status", 200)
            response_headers = list(response.getheaders())
    except urllib.error.HTTPError as exc:
        error_limit = min(_DEFAULT_MAX_BODY_BYTES, 65536)
        body = exc.read(error_limit + 1) if exc.fp is not None else b""
        if len(body) > error_limit:
            raise BridgeProtocolError("loopback error body exceeds bound") from exc
        status = exc.code
        response_headers = list(exc.headers.items()) if exc.headers else []
    data = {}
    if body:
        try:
            data = _json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            data = {}
    return {"status": status, "headers": response_headers, "data": data}


def _default_sse(url, *, headers=None, timeout=None):
    """Bounded stdlib Server-Sent Events reader for the maintained bridge (B1).

    Yields decoded JSON objects from ``data:`` lines. The reader is bounded by
    the caller's event/byte limits in :meth:`OpenCodeClient.wait_idle`; no
    redirect or retry is performed.
    """
    import urllib.request

    request = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
    with _bridge_opener().open(request, timeout=timeout) as response:
        buffer = b""
        while True:
            chunk = _read_chunk(response, 4096)
            if not chunk:
                break
            buffer += chunk
            # Bound the accumulation before a newline/event reaches the caller's
            # own event/byte limits: a server that never emits a newline must
            # not let the reader grow without limit (C1).
            if len(buffer) > _DEFAULT_MAX_BODY_BYTES:
                raise BridgeProtocolError("event stream buffered line exceeds bound")
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                line = line.rstrip(b"\r")
                if not line.startswith(b"data:"):
                    continue
                payload = line[len(b"data:"):].strip()
                if not payload:
                    continue
                try:
                    value = json.loads(payload)
                except ValueError:
                    continue
                if isinstance(value, dict):
                    yield value


STDERR_LOG_ENV = "CE29_BRIDGE_STDERR"
STDERR_LOG_DEFAULT = "/run/ce29/bridge.stderr"


def divert_stderr(path=None):
    """Send this process's diagnostics to a file, keeping the framed channel clean.

    The controller reads one combined session log; any diagnostic byte ahead of
    the first frame header stalls the decoder. File descriptor 2 is redirected, so
    the bridge's own error JSON and the OpenCode child (which inherits it) write
    to the file. Best effort: if the file cannot be opened the process keeps its
    stderr and the decoder's own error reporting applies.
    """
    import os

    target = path or os.environ.get(STDERR_LOG_ENV) or STDERR_LOG_DEFAULT
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    except OSError:
        return False
    try:
        os.dup2(fd, 2)
    finally:
        os.close(fd)
    return True


def main(argv=None, *, http=None, sse=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", required=True)
    parser.add_argument("--input")
    parser.add_argument("--url")
    parser.add_argument("--password", default="")
    parser.add_argument("--no-launch", action="store_true",
                        help="use --url as given instead of launching the server")
    args = parser.parse_args(argv)
    if not args.no_launch and http is None and sse is None:
        divert_stderr()
    spec = json.loads(Path(args.protocol).read_bytes())
    if isinstance(spec, dict) and spec.get("kind") == KIND:
        return codex_main(spec, args.input)
    try:
        protocol = BridgeProtocol(spec)
    except BridgeProtocolError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 2
    password = args.password
    process = None
    url = args.url
    if url is None and not args.no_launch:
        import os as _os

        password = password or _os.urandom(24).hex()
        process, url = launch_server(protocol, password=password)
    if url is None:
        url = "http://127.0.0.1:4096"
    client = OpenCodeClient(protocol, url, password, http=http, sse=sse)
    if process is not None:
        client.process = process
    stream_in = open(args.input, "rb") if args.input else sys.stdin.buffer
    try:
        return run_bridge(protocol, stream_in, sys.stdout.buffer, client=client)
    except BridgeProtocolError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 3
    finally:
        if process is not None and process.poll() is None:
            try:
                process.stdin.close()
            except (OSError, ValueError):
                pass


# --- Codex app-server stdio family --------------------------------------------------------- #
# Folded into this module because the deployment's source inventory is a closed set of files.

NAMESPACE = "codex-app-server-v1"
KIND = "stdio-jsonrpc"
COMPLETION = "turn-completed-v1"
REQUIRED_METHODS = ("initialize", "thread_start", "turn_start", "turn_interrupt",
                    "thread_loaded_list", "thread_read")
_MAX_LINE_BYTES = 1 << 20
_MAX_PENDING_NOTIFICATIONS = 4096
_OUTCOMES = {"completed": "succeeded", "interrupted": "interrupted", "failed": "failed"}


def _argv(value) -> list | None:
    if isinstance(value, str):
        try:
            value = shlex.split(value)
        except ValueError:
            return None
    if (not isinstance(value, list) or not value
            or any(not isinstance(a, str) or not a or "\0" in a for a in value)):
        return None
    return list(value)


class CodexProtocol:
    """Resolved stdio launch and JSON-RPC method names for one pinned Codex version."""

    @staticmethod
    def materialize(native_lock: dict, limits: dict) -> dict:
        """Resolve a declared source lock into the finite bridge input artifact."""
        if not isinstance(native_lock, dict) or native_lock.get("status") != "resolved":
            raise BridgeProtocolError("native protocol lock is unresolved")
        bridge = native_lock.get("bridge")
        if not isinstance(bridge, dict) or bridge.get("status") != "resolved" \
                or bridge.get("kind") != KIND:
            raise BridgeProtocolError("bridge lock is unresolved")
        if _argv(bridge.get("command")) is None:
            raise BridgeProtocolError("bridge entrypoint is unresolved")
        launch = native_lock.get("launch")
        command = _argv(launch.get("command")) if isinstance(launch, dict) else None
        if command is None:
            raise BridgeProtocolError("native launch is unresolved")
        methods = bridge.get("methods")
        if not isinstance(methods, dict) or set(methods) != set(REQUIRED_METHODS):
            raise BridgeProtocolError("bridge method set is incomplete")
        for name, wire in methods.items():
            if (not isinstance(wire, str) or not wire
                    or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/_" for c in wire)):
                raise BridgeProtocolError("invalid bridge method: " + name)
        provider = bridge.get("provider")
        if (not isinstance(provider, dict) or not isinstance(provider.get("id"), str)
                or not provider["id"] or not isinstance(provider.get("base_url"), str)
                or not provider["base_url"].startswith("https://")):
            raise BridgeProtocolError("bridge provider pin is unresolved")
        if bridge.get("completion") != COMPLETION:
            raise BridgeProtocolError("unsupported native completion mapping")
        frame = limits.get("frame_bytes")
        timeout = limits.get("lifetime_seconds")
        if (type(frame) is not int or frame <= 0 or type(timeout) not in (int, float)
                or not math.isfinite(timeout) or timeout <= 0):
            raise BridgeProtocolError("bridge limits must be finite and positive")
        return json.loads(json.dumps({
            "status": "resolved", "kind": KIND, "launch": {"command": command},
            "methods": methods, "provider": {"id": provider["id"], "base_url": provider["base_url"]},
            "completion": COMPLETION, "frame_limit": frame, "timeout_seconds": timeout}))

    def __init__(self, spec: dict):
        if (not isinstance(spec, dict) or spec.get("status") != "resolved"
                or spec.get("kind") != KIND):
            raise BridgeProtocolError("bridge protocol is unresolved")
        methods = spec.get("methods")
        if not isinstance(methods, dict) or set(methods) != set(REQUIRED_METHODS):
            raise BridgeProtocolError("bridge protocol missing methods")
        command = spec.get("launch", {}).get("command") if isinstance(spec.get("launch"), dict) else None
        if _argv(command) is None:
            raise BridgeProtocolError("bridge protocol missing launch command")
        self.spec = spec
        self.methods = methods
        self.launch = _argv(command)
        self.provider = spec["provider"]
        self.frame_limit = int(spec.get("frame_limit", 65536))
        self.timeout = float(spec.get("timeout_seconds", 30.0))


def materialize_native_protocol(native_lock: dict, limits: dict) -> dict:
    """Resolve the bridge artifact for whichever native protocol family the lock declares."""
    bridge = native_lock.get("bridge") if isinstance(native_lock, dict) else None
    if isinstance(bridge, dict) and bridge.get("kind") == KIND:
        return CodexProtocol.materialize(native_lock, limits)
    return BridgeProtocol.materialize(native_lock, limits)


class CodexClient:
    """One owned ``codex app-server`` child and its JSON-RPC conversation."""

    def __init__(self, protocol: CodexProtocol, *, popen=subprocess.Popen, env=None):
        self.protocol = protocol
        self._popen = popen
        self._env = env
        self.process = None
        self._lines: queue.Queue = queue.Queue()
        self._pending: list = []
        self._next_id = 1
        self.thread_id = None
        self.active_turn = None
        self.cwd = None
        self.observed = None

    # -- process ------------------------------------------------------------ #
    def start(self) -> None:
        self.process = self._popen(self.protocol.launch, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env=self._env)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        stream = self.process.stdout
        while True:
            line = stream.readline(_MAX_LINE_BYTES + 1)
            if not line:
                self._lines.put(None)
                return
            self._lines.put(line)

    def process_exited(self) -> bool:
        return self.process is not None and self.process.poll() is not None

    def close_stdin(self) -> None:
        try:
            self.process.stdin.close()
        except (OSError, ValueError, AttributeError):
            pass

    def wait_exited(self, timeout: float) -> bool:
        try:
            self.process.wait(timeout=max(float(timeout), 0.1))
        except subprocess.TimeoutExpired:
            return False
        return self.process.poll() is not None

    def kill(self) -> None:
        try:
            self.process.kill()
            self.process.wait(timeout=1.0)
        except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired):
            pass

    # -- json-rpc ----------------------------------------------------------- #
    def _send(self, message: dict) -> None:
        data = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        try:
            self.process.stdin.write(data)
            self.process.stdin.flush()
        except (OSError, ValueError) as exc:
            raise BridgeProtocolError("app-server input closed") from exc

    def _read(self, deadline: float) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BridgeProtocolError("app-server reply deadline exhausted")
        try:
            line = self._lines.get(timeout=remaining)
        except queue.Empty as exc:
            raise BridgeProtocolError("app-server reply deadline exhausted") from exc
        if line is None:
            self._lines.put(None)
            raise BridgeProtocolError("app-server exited before the reply")
        if len(line) > _MAX_LINE_BYTES:
            raise BridgeProtocolError("app-server line exceeds bound")
        try:
            message = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BridgeProtocolError("app-server line malformed") from exc
        if not isinstance(message, dict):
            raise BridgeProtocolError("app-server message is not an object")
        return message

    def _refuse_server_request(self, message: dict) -> None:
        # A headless run has no approver; an unanswered request would hang the turn.
        self._send({"id": message["id"], "error": {"code": -32601,
                                                    "message": "not supported by the bridge"}})

    def _route(self, message: dict) -> None:
        if "method" in message and "id" in message:
            self._refuse_server_request(message)
        elif "method" in message:
            if len(self._pending) >= _MAX_PENDING_NOTIFICATIONS:
                raise BridgeProtocolError("app-server notification bound exceeded")
            self._pending.append(message)

    def call(self, name: str, params: dict, timeout: float | None = None):
        request_id = self._next_id
        self._next_id += 1
        deadline = time.monotonic() + float(timeout or self.protocol.timeout)
        self._send({"id": request_id, "method": self.protocol.methods[name], "params": params})
        while True:
            message = self._read(deadline)
            if message.get("id") == request_id and "method" not in message:
                if "error" in message:
                    code = (message["error"] or {}).get("code") if isinstance(message["error"], dict) else None
                    raise BridgeProtocolError("app-server refused %s (%s)" % (name, code))
                result = message.get("result")
                if not isinstance(result, dict):
                    raise BridgeProtocolError("app-server result is not an object")
                return result
            self._route(message)

    def notify(self, method: str, params: dict | None = None) -> None:
        message = {"method": method}
        if params is not None:
            message["params"] = params
        self._send(message)

    def _wait_completed(self, thread_id: str, turn_id: str, deadline: float) -> dict:
        while True:
            for index, note in enumerate(self._pending):
                if note.get("method") != "turn/completed":
                    continue
                params = note.get("params") or {}
                turn = params.get("turn") or {}
                if params.get("threadId") != thread_id:
                    raise BridgeProtocolError("foreign thread completion")
                if turn.get("id") != turn_id:
                    raise BridgeProtocolError("foreign turn completion")
                del self._pending[index]
                return turn
            self._route(self._read(deadline))

    # -- operations --------------------------------------------------------- #
    def create_thread(self, profile: dict) -> str:
        self.call("initialize", {"clientInfo": {"name": "context-eval-ce29", "version": "1"}})
        self.notify("initialized")
        permissions = profile.get("permissions") or {}
        params = {"cwd": profile.get("directory"), "model": profile.get("model"),
                  "modelProvider": profile.get("provider"), "ephemeral": False}
        if permissions.get("approvalPolicy") is not None:
            params["approvalPolicy"] = permissions["approvalPolicy"]
        if permissions.get("sandbox") is not None:
            params["sandbox"] = permissions["sandbox"]
        if profile.get("effort") is not None:
            params["config"] = {"model_reasoning_effort": profile["effort"]}
        result = self.call("thread_start", params)
        thread = result.get("thread")
        if not isinstance(thread, dict) or not isinstance(thread.get("id"), str) or not thread["id"]:
            raise BridgeProtocolError("thread/start returned no thread identity")
        self.thread_id = thread["id"]
        self.cwd = result.get("cwd") or profile.get("directory")
        endpoint = (self.protocol.provider["base_url"]
                    if result.get("modelProvider") == self.protocol.provider["id"] else None)
        self.observed = {"provider": result.get("modelProvider"), "model": result.get("model"),
                         "variant": result.get("reasoningEffort"), "endpoint": endpoint,
                         "output_tokens": None, "endpoint_source": "pinned-provider-config",
                         "approval_policy": result.get("approvalPolicy"),
                         "sandbox": result.get("sandbox")}
        return self.thread_id

    def prompt(self, thread_id: str, *, message_id: str, text: str, directory=None, effort=None) -> dict:
        params = {"threadId": thread_id, "clientUserMessageId": message_id,
                  "input": [{"type": "text", "text": text, "text_elements": []}]}
        if directory:
            params["cwd"] = directory
        if effort:
            params["effort"] = effort
        deadline = time.monotonic() + self.protocol.timeout
        result = self.call("turn_start", params)
        turn = result.get("turn")
        if not isinstance(turn, dict) or not isinstance(turn.get("id"), str) or not turn["id"]:
            raise BridgeProtocolError("turn/start returned no turn identity")
        self.active_turn = turn["id"]
        completed = self._wait_completed(thread_id, turn["id"], deadline)
        self.active_turn = None
        return completed

    def interrupt(self) -> None:
        if self.active_turn is not None:
            self.call("turn_interrupt", {"threadId": self.thread_id, "turnId": self.active_turn})

    def thread_graph(self, root_id: str) -> dict:
        """Close the owned thread graph: the app-server must hold only the root thread."""
        loaded = self.call("thread_loaded_list", {})
        data = loaded.get("data")
        if not isinstance(data, list) or any(not isinstance(i, str) for i in data):
            raise BridgeProtocolError("native graph listing invalid")
        if loaded.get("nextCursor") is not None:
            raise BridgeProtocolError("native graph listing not closed")
        if set(data) - {root_id} or len(set(data)) != len(data):
            raise BridgeProtocolError("native graph foreign thread")
        thread = self.call("thread_read", {"threadId": root_id, "includeTurns": False}).get("thread")
        if not isinstance(thread, dict) or thread.get("id") != root_id:
            raise BridgeProtocolError("native graph root absent")
        model = {"providerID": (self.observed or {}).get("provider"),
                 "id": (self.observed or {}).get("model"),
                 "variant": (self.observed or {}).get("variant")}
        return {"version": 1, "closed": True, "root_session_id": root_id, "session_count": 1,
                "sessions": [{"id": root_id, "parent_id": None, "directory": self.cwd,
                              "model": model}]}


class CodexBridge:
    def __init__(self, protocol: CodexProtocol, client: CodexClient):
        self.protocol = protocol
        self.client = client
        self.session_id = None
        self.effort = None

    def handle(self, message: dict) -> dict:
        op = message.get("op")
        if op == "session.create":
            profile = message.get("profile") or {}
            self.client.start()
            self.session_id = self.client.create_thread(profile)
            self.effort = profile.get("effort")
            return {"namespace": NAMESPACE, "op": "session.created",
                    "session_id": self.session_id, "observed_profile": self.client.observed}
        if op == "session.prompt":
            session_id = message.get("session_id") or self.session_id
            message_id = message.get("message_id")
            if session_id != self.session_id:
                return {"namespace": NAMESPACE, "op": "error", "error": "foreign-session"}
            try:
                turn = self.client.prompt(session_id, message_id=message_id,
                                          text=message.get("text", ""),
                                          directory=message.get("directory"), effort=self.effort)
            except BridgeProtocolError as exc:
                if "foreign" in str(exc):
                    return {"namespace": NAMESPACE, "op": "error", "error": "foreign-idle-identity"}
                raise
            return {"namespace": NAMESPACE, "op": "session.idle", "session_id": session_id,
                    "ordinal": int(message.get("ordinal", 0)), "message_id": message_id,
                    "admitted_id": turn.get("id"),
                    "outcome": _OUTCOMES.get(turn.get("status"), str(turn.get("status")))}
        if op == "session.interrupt":
            if not self.session_id:
                return {"namespace": NAMESPACE, "op": "session.closed", "exited": False}
            graph, error = None, None
            try:
                self.client.interrupt()
                graph = self.client.thread_graph(self.session_id)
            except BridgeProtocolError:
                # A failed interrupt or unclosed graph is never reported as an observed stop.
                error = "native-graph-unconfirmed"
            finally:
                self.client.close_stdin()
            reply = {"namespace": NAMESPACE, "op": "session.closed",
                     "exited": bool(self.client.wait_exited(self.protocol.timeout))}
            if graph is not None:
                reply["native_graph"] = graph
            if error is not None:
                reply["error"] = error
            return reply
        return {"namespace": NAMESPACE, "op": "error", "error": "unsupported-operation"}


def run_codex_bridge(protocol: CodexProtocol, stream_in, stream_out, *, client: CodexClient) -> int:
    bridge = CodexBridge(protocol, client)
    buffer = b""
    while True:
        chunk = _read_chunk(stream_in, 4096)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > protocol.frame_limit:
            raise BridgeProtocolError("bridge input exceeded frame limit")
        try:
            messages, buffer = decode(buffer)
        except FrameError as exc:
            raise BridgeProtocolError(str(exc)) from exc
        for message in messages:
            stream_out.write(encode_line(bridge.handle(message)))
            stream_out.flush()
    return 0


def codex_main(spec: dict, input_path=None, *, popen=subprocess.Popen) -> int:
    try:
        protocol = CodexProtocol(spec)
    except BridgeProtocolError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 2
    client = CodexClient(protocol, popen=popen)
    stream_in = open(input_path, "rb") if input_path else sys.stdin.buffer
    try:
        return run_codex_bridge(protocol, stream_in, sys.stdout.buffer, client=client)
    except BridgeProtocolError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 3
    finally:
        if client.process is not None and client.process.poll() is None:
            client.close_stdin()
            if not client.wait_exited(2.0):
                client.kill()


if __name__ == "__main__":
    raise SystemExit(main())
