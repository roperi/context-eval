"""Deterministic persistent loopback fixture for contract proof.

Implements a small local HTTP protocol over loopback TCP:

- POST /runs — create a native run/session
- POST /runs/{id}/turn — blocking turn (fixed response)
- GET /runs/{id}/events — native event snapshot
- GET /runs/{id}/workspace — workspace snapshot
- GET /runs/{id}/usage — native usage (or pending)
- POST /runs/{id}/cancel — cancel a blocking turn

Uses only the standard library (http.server). Supports configurable modes
for deterministic testing.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

# ---------------------------------------------------------------------------
# Fixture state
# ---------------------------------------------------------------------------

_fixture_mode: str = "success"
_runs: Dict[str, Dict[str, Any]] = {}
_cancel_requested: Dict[str, bool] = {}
_block_until: Dict[str, float] = {}  # turn_id -> time to unblock
_block_events: Dict[str, threading.Event] = {}  # turn_id -> event for blocking turn
_state_lock: threading.Lock = threading.Lock()


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _generate_run_id() -> str:
    return f"rpc-run-{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class FixtureHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the persistent fixture protocol."""

    # Silence default logging
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error(self, message: str, status: int = HTTPStatus.BAD_REQUEST) -> None:
        self._send_json({"error": message}, status=status)

    def _parse_path(self) -> list[str]:
        path = self.path.strip("/")
        return [p for p in path.split("/") if p]

    def do_POST(self) -> None:
        parts = self._parse_path()
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b"{}"
        request_data: Dict[str, Any] = json.loads(body.decode("utf-8") or "{}") if body else {}

        if not parts:
            self._send_error("Empty path")
            return

        if parts[0] == "runs" and len(parts) == 1:
            self._handle_create_run(request_data)
        elif parts[0] == "runs" and len(parts) == 3 and parts[2] == "turn":
            self._handle_turn(parts[1], request_data)
        elif parts[0] == "runs" and len(parts) == 3 and parts[2] == "cancel":
            self._handle_cancel(parts[1])
        elif parts[0] == "runs" and len(parts) == 3 and parts[2] == "publish-usage":
            self._handle_publish_usage(parts[1], request_data)
        else:
            self._send_error(f"Unknown endpoint: POST {self.path}",
                             status=HTTPStatus.NOT_FOUND)

    def do_GET(self) -> None:
        parts = self._parse_path()

        if not parts:
            self._send_error("Empty path")
            return

        if parts[0] == "runs" and len(parts) == 3 and parts[2] == "events":
            self._handle_get_events(parts[1])
        elif parts[0] == "runs" and len(parts) == 3 and parts[2] == "workspace":
            self._handle_get_workspace(parts[1])
        elif parts[0] == "runs" and len(parts) == 3 and parts[2] == "usage":
            self._handle_get_usage(parts[1])
        else:
            self._send_error(f"Unknown endpoint: GET {self.path}",
                             status=HTTPStatus.NOT_FOUND)

    # -- Handlers --

    def _handle_create_run(self, request_data: Dict[str, Any]) -> None:
        run_id = _generate_run_id()
        mode = request_data.get("mode", _fixture_mode)
        _runs[run_id] = {
            "id": run_id,
            "mode": mode,
            "status": "created",
            "events": [],
            "workspace": [],
            "usage": None,
            "created_at": _now_iso(),
            "turn_count": 0,
        }
        _cancel_requested[run_id] = False
        self._send_json({
            "run_id": run_id,
            "status": "created",
        })

    def _handle_turn(self, run_id: str, request_data: Dict[str, Any]) -> None:
        with _state_lock:
            if run_id not in _runs:
                self._send_error(f"Run not found: {run_id}",
                                 status=HTTPStatus.NOT_FOUND)
                return

            run = _runs[run_id]
            mode = run["mode"]
            turn_id = f"turn-{run['turn_count'] + 1}"
            run["turn_count"] += 1

            # Check for cancellation before blocking
            if mode == "cancel-ignored":
                pass  # continue blocking
            elif _cancel_requested.get(run_id, False):
                self._send_json({
                    "status": "cancelled",
                    "turn_id": turn_id,
                    "message": "Turn cancelled before execution",
                })
                _cancel_requested[run_id] = False
                return

        # Handle blocking simulation
        if mode == "blocking":
            blocking_time = request_data.get("blocking_seconds", 300)
            evt = threading.Event()
            with _state_lock:
                _block_events[turn_id] = evt
            cancelled = not evt.wait(timeout=blocking_time)
            with _state_lock:
                _block_events.pop(turn_id, None)
                if cancelled or _cancel_requested.get(run_id, False):
                    _cancel_requested[run_id] = False
                    self._send_json({
                        "status": "cancelled",
                        "turn_id": turn_id,
                        "message": "Turn cancelled while blocked",
                    })
                    return
                _runs[run_id]["events"].append(
                    {"id": "msg-b-1", "role": "user", "content": request_data.get("user_text", ""), "timestamp": _now_iso()}
                )
                _runs[run_id]["events"].append(
                    {"id": "msg-b-2", "role": "assistant", "content": "Blocked response", "timestamp": _now_iso()}
                )
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })
            return

        # Standard modes
        user_text = request_data.get("user_text", "")
        if mode == "success":
            _runs[run_id]["events"].append(
                {"id": f"msg-{run['turn_count']}-1", "role": "user", "content": user_text, "timestamp": _now_iso()}
            )
            _runs[run_id]["events"].append(
                {"id": f"msg-{run['turn_count']}-2", "role": "assistant", "content": "Response text", "timestamp": _now_iso()}
            )
            _runs[run_id]["workspace"].append({"path": "/tmp/test.txt", "content": "data"})
            _runs[run_id]["usage"] = {"input_tokens": 10, "output_tokens": 20}
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "observed-empty":
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "omitted-native-user":
            # Only assistant event, no user event
            _runs[run_id]["events"].append(
                {"id": "msg-no-1", "role": "assistant", "content": "Response without user message", "timestamp": _now_iso()}
            )
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "delayed-usage":
            _runs[run_id]["events"].append(
                {"id": "msg-d-1", "role": "user", "content": user_text, "timestamp": _now_iso()}
            )
            _runs[run_id]["events"].append(
                {"id": "msg-d-2", "role": "assistant", "content": "Delayed usage", "timestamp": _now_iso()}
            )
            # Usage stays None (pending) until explicitly published
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "no-economics":
            _runs[run_id]["events"].append(
                {"id": "msg-e-1", "role": "user", "content": user_text, "timestamp": _now_iso()}
            )
            _runs[run_id]["status"] = "completed"
            # usage stays None
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "malformed-usage":
            _runs[run_id]["events"].append(
                {"id": "msg-mu-1", "role": "user", "content": user_text, "timestamp": _now_iso()}
            )
            _runs[run_id]["status"] = "completed"
            _runs[run_id]["usage"] = "non-dict-usage"  # malformed
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "malformed-event":
            _runs[run_id]["events"].append(
                {"id": "msg-me-1", "role": "unknown_role", "content": "Bad event"}
            )
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "malformed-workspace":
            _runs[run_id]["events"].append(
                {"id": "msg-mw-1", "role": "user", "content": user_text, "timestamp": _now_iso()}
            )
            _runs[run_id]["workspace"].append({"path": None, "content": None})
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "missing-raw":
            _runs[run_id]["status"] = "completed"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": run_id,
            })

        elif mode == "disconnect":
            # Don't send a response, simulate disconnect
            self._send_json({
                "status": "disconnect_error",
                "turn_id": turn_id,
            }, status=HTTPStatus.INTERNAL_SERVER_ERROR)

        elif mode == "missing-native-id":
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": "",  # empty native ID
            })

        elif mode == "contradictory-native-id":
            _runs[run_id]["id"] = "different-run-id"
            self._send_json({
                "status": "completed",
                "turn_id": turn_id,
                "session_id": "different-run-id",
            })

        else:
            self._send_error(f"Unknown fixture mode: {mode}")

    def _handle_cancel(self, run_id: str) -> None:
        with _state_lock:
            if run_id not in _runs:
                self._send_error(f"Run not found: {run_id}",
                                 status=HTTPStatus.NOT_FOUND)
                return

            mode = _runs[run_id]["mode"]
            _cancel_requested[run_id] = True

            # Signal any blocking turn to unblock
            for turn_id, evt in list(_block_events.items()):
                evt.set()

        if mode == "cancel-refused":
            self._send_json({
                "status": "cancel_refused",
                "message": "Fixture refused cancellation",
            })
        else:
            self._send_json({
                "status": "cancel_acknowledged",
                "message": "Cancellation acknowledged",
            })

    def _handle_publish_usage(self, run_id: str, request_data: Dict[str, Any]) -> None:
        """Publish usage data for a run (delayed usage simulation)."""
        if run_id not in _runs:
            self._send_error(f"Run not found: {run_id}",
                             status=HTTPStatus.NOT_FOUND)
            return
        usage = request_data.get("usage", {"input_tokens": 10, "output_tokens": 20})
        _runs[run_id]["usage"] = usage
        self._send_json({
            "status": "usage_published",
            "usage": usage,
        })

    def _handle_get_events(self, run_id: str) -> None:
        if run_id not in _runs:
            self._send_error(f"Run not found: {run_id}",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._send_json({
            "events": _runs[run_id].get("events", []),
        })

    def _handle_get_workspace(self, run_id: str) -> None:
        if run_id not in _runs:
            self._send_error(f"Run not found: {run_id}",
                             status=HTTPStatus.NOT_FOUND)
            return
        self._send_json({
            "workspace": _runs[run_id].get("workspace", []),
        })

    def _handle_get_usage(self, run_id: str) -> None:
        if run_id not in _runs:
            self._send_error(f"Run not found: {run_id}",
                             status=HTTPStatus.NOT_FOUND)
            return
        usage = _runs[run_id].get("usage")
        if usage is None:
            self._send_json({
                "state": "pending",
                "message": "Usage not yet published",
            })
        else:
            self._send_json({
                "state": "observed",
                "value": usage,
            })


class _ReadinessHandler(BaseHTTPRequestHandler):
    """Handler that returns readiness status (used during startup check)."""

    def do_GET(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "14")
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------

def start_server(host: str = "127.0.0.1", port: int = 0, mode: str = "success") -> int:
    """Start the fixture server and return the allocated port.

    Blocks until the server is ready to accept requests.
    """
    global _fixture_mode
    _fixture_mode = mode

    # Clear state for fresh start
    _runs.clear()
    _cancel_requested.clear()
    _block_until.clear()
    _block_events.clear()

    server = ThreadingHTTPServer((host, port), FixtureHandler)
    allocated_port = server.server_address[1]

    # Start server in a thread
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # Verify readiness by connecting
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, allocated_port), timeout=0.5):
                return allocated_port
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)

    raise RuntimeError(f"Server did not become ready on {host}:{allocated_port}")


def publish_usage(run_id: str, usage: Dict[str, Any]) -> None:
    """Publish usage data for a run (delayed usage simulation)."""
    if run_id in _runs:
        _runs[run_id]["usage"] = usage


# ---------------------------------------------------------------------------
# CLI entrypoint for direct fixture execution (testing)
# ---------------------------------------------------------------------------

def main() -> None:
    """CLI entrypoint: parse mode arg, start server, print port."""
    mode = sys.argv[1] if len(sys.argv) > 1 else "success"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    host = "127.0.0.1"
    actual_port = start_server(host=host, port=port, mode=mode)
    # Print readiness record (except for never-ready mode)
    if mode == "never-ready":
        # Start server but never emit readiness — adapter must timeout
        pass
    else:
        print(json.dumps({
            "status": "ready",
            "endpoint": f"http://{host}:{actual_port}",
            "mode": mode,
        }))
        sys.stdout.flush()
    # Keep running
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
