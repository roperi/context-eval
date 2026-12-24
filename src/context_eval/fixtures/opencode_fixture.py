"""Deterministic OpenCode loopback fixture for offline protocol conformance.

Implements a small local HTTP server that simulates the public OpenCode
loopback REST API: config retrieval, session lifecycle (create, init, chat,
messages, abort, delete), and disposal.

This is a protocol fixture that models the public local-server interaction
of the opencode-ai SDK client. It is not a saved-run replay or an SDW
integration. Each scenario uses fresh state with no real OpenCode CLI/server,
provider, external service, credentials, host database, or host logs.

Supported operations (matching opencode-ai 0.1.0a36+ SDK):
- GET  /config              → server configuration
- POST /session             → create session
- POST /session/{id}/init   → initialize session
- POST /session/{id}/message → send chat message
- GET  /session/{id}/message → list messages
- POST /session/{id}/abort  → abort session
- DELETE /session/{id}      → delete session
"""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List

# ---------------------------------------------------------------------------
# Fixture state
# ---------------------------------------------------------------------------

_fixture_mode: str = "success"
_sessions: Dict[str, Dict[str, Any]] = {}
_sessions_lock: threading.Lock = threading.Lock()
_chat_block_events: Dict[str, threading.Event] = {}
_global_abort_requested: bool = False

# Multi-turn state
_multi_turn_chat_count: Dict[str, int] = {}
_multi_turn_follow_up_content: str = "What additional information do you have?"

# Default test identity constants used across modes
_DEFAULT_MODEL_ID: str = "test-model"
_DEFAULT_PROVIDER_ID: str = "test-provider"


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def _now_ms() -> float:
    return time.time() * 1000.0


def _generate_session_id() -> str:
    return f"oc-session-{uuid.uuid4().hex[:8]}"


def _generate_message_id() -> str:
    return f"msg-{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------
# Response builders
# ---------------------------------------------------------------------------


def _config_response() -> Dict[str, Any]:
    """Return a deterministic configuration response."""
    return {
        "model": "test-model",
        "provider": {"test-provider": {"name": "Test Provider"}},
        "mode": {},
        "username": "test-user",
    }


def _session_response(session_id: str) -> Dict[str, Any]:
    """Return a Session-like response."""
    return {
        "id": session_id,
        "time": {"created": _now_ms(), "completed": _now_ms()},
        "title": f"Session {session_id}",
        "version": "1",
    }


def _assistant_message(
    session_id: str,
    content: str = "Test response",
    model_id: str = "test-model",
    provider_id: str = "test-provider",
) -> Dict[str, Any]:
    """Build an AssistantMessage-like dict."""
    return {
        "id": _generate_message_id(),
        "content": content,
        "cost": 0.001,
        "mode": "Test",
        "api_model_id": model_id,
        "path": {"cwd": "/tmp", "root": "/tmp"},
        "provider_id": provider_id,
        "role": "assistant",
        "session_id": session_id,
        "system": [],
        "time": {"start": _now_iso(), "end": _now_iso()},
        "tokens": {"input": 10, "output": 20, "cache": {"read": 0, "write": 0}},
        "error": None,
        "summary": False,
    }


def _user_message(session_id: str, content: str = "Hello") -> Dict[str, Any]:
    """Build a UserMessage-like dict."""
    return {
        "id": _generate_message_id(),
        "role": "user",
        "session_id": session_id,
        "time": {"created": _now_ms()},
    }


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------


class OpenCodeFixtureHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the OpenCode loopback fixture.

    Silences default logging. Routes requests based on method and path.
    """

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error(
        self, message: str, status: int = HTTPStatus.BAD_REQUEST
    ) -> None:
        self._send_json({"error": message}, status=status)

    def _parse_path(self) -> List[str]:
        path = self.path.strip("/")
        return [p for p in path.split("/") if p]

    # -- Route dispatchers --

    def do_GET(self) -> None:
        parts = self._parse_path()
        if not parts:
            self._send_error("Empty path", status=HTTPStatus.NOT_FOUND)
            return

        if parts[0] == "config" and len(parts) == 1:
            self._handle_get_config()
        elif parts[0] == "session" and len(parts) == 3 and parts[2] == "message":
            self._handle_get_messages(parts[1])
        else:
            self._send_error(
                f"Unknown endpoint: GET {self.path}",
                status=HTTPStatus.NOT_FOUND,
            )

    def do_POST(self) -> None:
        parts = self._parse_path()
        content_length = int(self.headers.get("Content-Length", 0))
        body = (
            self.rfile.read(content_length) if content_length > 0 else b"{}"
        )
        request_data: Dict[str, Any] = (
            json.loads(body.decode("utf-8") or "{}") if body else {}
        )

        if not parts:
            self._send_error("Empty path", status=HTTPStatus.NOT_FOUND)
            return

        if parts[0] == "session" and len(parts) == 1:
            self._handle_create_session(request_data)
        elif parts[0] == "session" and len(parts) == 3 and parts[2] == "init":
            self._handle_init_session(parts[1], request_data)
        elif parts[0] == "session" and len(parts) == 3 and parts[2] == "message":
            self._handle_chat(parts[1], request_data)
        elif parts[0] == "session" and len(parts) == 3 and parts[2] == "abort":
            self._handle_abort(parts[1])
        else:
            self._send_error(
                f"Unknown endpoint: POST {self.path}",
                status=HTTPStatus.NOT_FOUND,
            )

    def do_DELETE(self) -> None:
        parts = self._parse_path()
        if parts and parts[0] == "session" and len(parts) == 2:
            self._handle_delete_session(parts[1])
        else:
            self._send_error(
                f"Unknown endpoint: DELETE {self.path}",
                status=HTTPStatus.NOT_FOUND,
            )

    # -- Mode handlers --

    def _handle_get_config(self) -> None:
        """GET /config → server configuration."""
        if _fixture_mode == "config-unavailable":
            self._send_error(
                "Config unavailable", status=HTTPStatus.SERVICE_UNAVAILABLE
            )
            return
        self._send_json(_config_response())

    def _handle_create_session(
        self, request_data: Dict[str, Any]
    ) -> None:
        """POST /sessions → create a new session."""
        if _fixture_mode == "session-failure":
            self._send_error(
                "Session creation failed",
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return

        if _fixture_mode == "session-unavailable":
            self._send_error(
                "Session service unavailable",
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return

        session_id = _generate_session_id()
        with _sessions_lock:
            _sessions[session_id] = {
                "id": session_id,
                "created_at": _now_iso(),
                "initialized": False,
                "messages": [],
                "model_id": None,
                "provider_id": None,
            }

        self._send_json(_session_response(session_id))

    def _handle_init_session(
        self, session_id: str, request_data: Dict[str, Any]
    ) -> None:
        """POST /sessions/{id}/init → initialize a session."""
        with _sessions_lock:
            if session_id not in _sessions:
                self._send_error(
                    f"Session not found: {session_id}",
                    status=HTTPStatus.NOT_FOUND,
                )
                return

            if _fixture_mode == "init-failure":
                self._send_error(
                    "Session init failed",
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return

            _sessions[session_id]["initialized"] = True
            _sessions[session_id]["model_id"] = request_data.get("model_id")
            _sessions[session_id]["provider_id"] = request_data.get(
                "provider_id"
            )

        self._send_json(True)

    def _handle_chat(
        self, session_id: str, request_data: Dict[str, Any]
    ) -> None:
        """POST /sessions/{id}/chat → send a chat message and get response.

        Modes:
        - success: Normal response with assistant message
        - timeout-chat: Blocks until timeout or cancellation
        - empty-response: Returns response with no content
        - provider-error: Returns provider error
        - malformed-chat: Returns malformed response
        - unavailable-chat: Returns service unavailable
        """
        with _sessions_lock:
            if session_id not in _sessions:
                self._send_error(
                    f"Session not found: {session_id}",
                    status=HTTPStatus.NOT_FOUND,
                )
                return

        if _fixture_mode == "unavailable-chat":
            self._send_error(
                "Chat service unavailable",
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return

        if _fixture_mode == "transport-error":
            # Return non-JSON response to simulate transport failure
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"not json here")
            return

        if _fixture_mode == "provider-error":
            self._send_json(
                {
                    "error": {
                        "name": "ProviderAuthError",
                        "message": "Provider authentication failed",
                    }
                },
                status=HTTPStatus.OK,
            )
            return

        if _fixture_mode == "malformed-chat":
            self._send_json(
                {"status": "completed", "this_is": "not_an_assistant_message"},
                status=HTTPStatus.OK,
            )
            return

        if _fixture_mode == "model-mismatch":
            # Return a different model than requested
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            msg = _assistant_message(
                session_id=session_id,
                content="Mismatched model response",
                model_id="different-model-v2",
                provider_id="test-provider",
            )
            user_msg = _user_message(session_id=session_id, content=user_text)
            with _sessions_lock:
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(msg)
            self._send_json(msg)
            return

        if _fixture_mode == "observed-empty":
            # Return messages with no content/empty parts
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            msg = _assistant_message(
                session_id=session_id,
                content="",
                model_id=request_data.get("model_id", "test-model"),
                provider_id=request_data.get("provider_id", "test-provider"),
            )
            user_msg = _user_message(session_id=session_id, content=user_text)
            with _sessions_lock:
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(msg)
            self._send_json(msg)
            return

        if _fixture_mode == "no-usage":
            # Return response with zero cost/tokens
            import uuid

            msg_id = f"msg-{uuid.uuid4().hex[:8]}"
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            msg = {
                "id": msg_id,
                "model_id": request_data.get("model_id", "test-model"),
                "provider_id": request_data.get("provider_id", "test-provider"),
                "role": "assistant",
                "session_id": session_id,
                "mode": "build",
                "api_model_id": request_data.get("model_id", "test-model"),
                "path": {"cwd": "/tmp", "root": "/tmp"},
                "system": [],
                "time": {"created": _now_ms(), "completed": _now_ms()},
                "error": None,
                "summary": False,
            }
            user_msg = _user_message(session_id=session_id, content=user_text)
            with _sessions_lock:
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(msg)
            self._send_json(msg)
            return

        if _fixture_mode == "needs-followup":
            # Simulate a scenario where the assistant indicates more info is needed.
            # The first chat returns a "partial" response, subsequent ones complete.
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            model_id = request_data.get("model_id", _DEFAULT_MODEL_ID)
            provider_id = request_data.get("provider_id", _DEFAULT_PROVIDER_ID)

            with _sessions_lock:
                chat_count = _multi_turn_chat_count.get(session_id, 0)
                chat_count += 1
                _multi_turn_chat_count[session_id] = chat_count

            # First response indicates follow-up needed; subsequent ones complete
            if chat_count == 1:
                content = f"Task in progress. {_multi_turn_follow_up_content}"
            else:
                content = f"Task completed. Initial query: {user_text}"

            assistant_msg = _assistant_message(
                session_id=session_id,
                content=content,
                model_id=model_id,
                provider_id=provider_id,
            )
            user_msg = _user_message(
                session_id=session_id, content=user_text
            )

            with _sessions_lock:
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(assistant_msg)
                _sessions[session_id]["model_id"] = model_id
                _sessions[session_id]["provider_id"] = provider_id

            self._send_json(assistant_msg)
            return

        if _fixture_mode == "duplicate-message":
            # Return a response but store the same message twice in history
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            model_id = request_data.get("model_id", "test-model")
            provider_id = request_data.get("provider_id", "test-provider")

            assistant_msg = _assistant_message(
                session_id=session_id,
                content=f"Duplicate reply to: {user_text}",
                model_id=model_id,
                provider_id=provider_id,
            )
            user_msg = _user_message(
                session_id=session_id, content=user_text
            )

            with _sessions_lock:
                # Store message twice to simulate duplicate
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(assistant_msg)
                _sessions[session_id]["messages"].append(assistant_msg)
                _sessions[session_id]["model_id"] = model_id
                _sessions[session_id]["provider_id"] = provider_id

            self._send_json(assistant_msg)
            return

        if _fixture_mode == "echo-user-content":
            # Keep one normal vendor assistant record for each submitted
            # message, with content equal to the submitted text.  This is a
            # deterministic reconciliation fixture for repeated, identical
            # follow-up content.
            user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
            model_id = request_data.get("model_id", "test-model")
            provider_id = request_data.get("provider_id", "test-provider")
            assistant_msg = _assistant_message(
                session_id=session_id,
                content=user_text,
                model_id=model_id,
                provider_id=provider_id,
            )
            user_msg = _user_message(session_id=session_id, content=user_text)
            with _sessions_lock:
                _sessions[session_id]["messages"].append(user_msg)
                _sessions[session_id]["messages"].append(assistant_msg)
                _sessions[session_id]["model_id"] = model_id
                _sessions[session_id]["provider_id"] = provider_id
            self._send_json(assistant_msg)
            return

        if _fixture_mode == "timeout-chat":
            # Block until externally signalled
            evt = threading.Event()
            turn_id = f"turn-{uuid.uuid4().hex[:8]}"
            with _sessions_lock:
                _chat_block_events[turn_id] = evt
            evt.wait(timeout=300)  # will be released by abort
            with _sessions_lock:
                _chat_block_events.pop(turn_id, None)
            self._send_json(
                {
                    "status": "cancelled",
                    "message": "Turn cancelled while blocked",
                }
            )
            return

        # Normal success mode
        user_text = request_data.get("parts", [{}])[0].get("text", "Hello")
        model_id = request_data.get("model_id", "test-model")
        provider_id = request_data.get("provider_id", "test-provider")

        assistant_msg = _assistant_message(
            session_id=session_id,
            content=f"Response to: {user_text}",
            model_id=model_id,
            provider_id=provider_id,
        )
        user_msg = _user_message(
            session_id=session_id, content=user_text
        )

        with _sessions_lock:
            _sessions[session_id]["messages"].append(user_msg)
            _sessions[session_id]["messages"].append(assistant_msg)
            _sessions[session_id]["model_id"] = model_id
            _sessions[session_id]["provider_id"] = provider_id

        self._send_json(assistant_msg)

    def _handle_get_messages(self, session_id: str) -> None:
        """GET /sessions/{id}/messages → list messages in a session."""
        with _sessions_lock:
            if session_id not in _sessions:
                self._send_error(
                    f"Session not found: {session_id}",
                    status=HTTPStatus.NOT_FOUND,
                )
                return
            if _fixture_mode == "messages-unavailable":
                self._send_error(
                    "Messages unavailable",
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            if _fixture_mode == "omitted-history":
                # Return only a subset of messages to simulate missing vendor history
                messages = list(_sessions[session_id].get("messages", []))[:1]
                # Wrap and return partial history
                result = []
                for msg in messages:
                    if msg.get("role") == "assistant":
                        result.append({
                            "info": msg,
                            "parts": [{"type": "text", "text": msg.get("content", "")}],
                        })
                    else:
                        result.append({"info": msg, "parts": []})
                self._send_json(result)
                return

            if _fixture_mode == "messages-empty":
                # Return empty list to simulate no message history
                self._send_json([])
                return

            messages = list(_sessions[session_id].get("messages", []))

        # Wrap messages in SessionMessagesResponseItem format
        result = []
        for msg in messages:
            if msg.get("role") == "assistant":
                result.append(
                    {
                        "info": msg,
                        "parts": [
                            {
                                "type": "text",
                                "text": msg.get("content", ""),
                            }
                        ],
                    }
                )
            else:
                result.append(
                    {
                        "info": msg,
                        "parts": [],
                    }
                )
        self._send_json(result)

    def _handle_abort(self, session_id: str) -> None:
        """POST /sessions/{id}/abort → abort a session."""
        if _fixture_mode == "abort-failure":
            self._send_error(
                "Abort refused", status=HTTPStatus.INTERNAL_SERVER_ERROR
            )
            return

        with _sessions_lock:
            _global_abort_requested = True
            events = list(_chat_block_events.values())
        for evt in events:
            evt.set()

        self._send_json(True)

    def _handle_delete_session(self, session_id: str) -> None:
        """DELETE /sessions/{id} → delete a session."""
        if _fixture_mode in ("disposal-failure", "cleanup-failure"):
            self._send_error(
                "Session deletion refused",
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return

        with _sessions_lock:
            if session_id not in _sessions:
                self._send_error(
                    f"Session not found: {session_id}",
                    status=HTTPStatus.NOT_FOUND,
                )
                return
            del _sessions[session_id]
        self._send_json(True)


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------


def start_server(
    host: str = "127.0.0.1", port: int = 0, mode: str = "success"
) -> int:
    """Start the OpenCode loopback fixture server and return the allocated port.

    The server runs in a daemon thread. The returned port is guaranteed
    ready to accept requests.

    Args:
        host: Host to bind to (default: 127.0.0.1, loopback only).
        port: Port to bind to (0 = ephemeral).
        mode: Response mode for deterministic testing.

    Returns:
        The allocated port number.

    Raises:
        RuntimeError: If the server does not become ready within 5 seconds.
    """
    global _fixture_mode, _sessions, _chat_block_events, _global_abort_requested, _multi_turn_chat_count, _multi_turn_follow_up_content

    _fixture_mode = mode
    _sessions.clear()
    _chat_block_events.clear()
    _global_abort_requested = False
    _multi_turn_chat_count.clear()
    _multi_turn_follow_up_content = "What additional information do you have?"

    server = ThreadingHTTPServer((host, port), OpenCodeFixtureHandler)
    allocated_port = server.server_address[1]

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # Verify readiness by connecting
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(
                (host, allocated_port), timeout=0.5
            ):
                return allocated_port, server
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)

    raise RuntimeError(
        f"OpenCode fixture server did not become ready on "
        f"{host}:{allocated_port}"
    )


def stop_server(server: ThreadingHTTPServer) -> None:
    """Stop the OpenCode loopback fixture server."""
    server.shutdown()
