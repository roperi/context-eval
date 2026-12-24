"""Deterministic subprocess fixture for contract proof.

Accepts exactly one JSON turn request on stdin and emits exactly one final
JSON response on stdout. Supports fixed deterministic modes selected via
the request body.

Required modes:
- success
- observed-empty
- omitted-native-user
- immediate-usage
- no-economics
- malformed-usage
- malformed-event
- malformed-workspace
- missing-raw
- non-zero-exit
- start-failure
- hang
- missing-native-id
- contradictory-native-id
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict


def _response(
    status: str,
    session_id: str,
    model: str,
    turn_id: str,
    transcript_events: list[Dict[str, Any]],
    workspace_changes: list[Dict[str, Any]],
    usage: Any,
    raw_artifacts: list[Dict[str, Any]],
    exit_code: int = 0,
) -> Dict[str, Any]:
    """Build a standard fixture response."""
    return {
        "status": status,
        "session_id": session_id,
        "turn_id": turn_id,
        "model": model,
        "transcript_events": transcript_events,
        "workspace_changes": workspace_changes,
        "usage": usage,
        "raw_artifacts": raw_artifacts,
        "exit_code": exit_code,
    }


def _success_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Normal successful turn with user/assistant events and usage."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-001"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {
                "id": "msg-001",
                "role": "user",
                "content": request.get("user_text", "Hello"),
                "timestamp": "2026-07-24T10:00:00Z",
            },
            {
                "id": "msg-002",
                "role": "assistant",
                "content": "I can help with that.",
                "timestamp": "2026-07-24T10:00:01Z",
            },
        ],
        workspace_changes=[{"path": "/tmp/test.txt", "content": "test data"}],
        usage={"input_tokens": 10, "output_tokens": 20},
        raw_artifacts=[
            {"path": "native_transcript.jsonl", "content": json.dumps(
                [{"role": "user", "content": "Hello"}, {"role": "assistant", "content": "Hi"}]
            )},
        ],
    )


def _observed_empty_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Successful turn with empty transcript and workspace."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-empty"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[],
        workspace_changes=[],
        usage={"input_tokens": 5, "output_tokens": 10},
        raw_artifacts=[],
    )


def _omitted_native_user_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn where native events omit the user message."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-no-user"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {
                "id": "msg-010",
                "role": "assistant",
                "content": "Response without recorded user message.",
                "timestamp": "2026-07-24T10:01:00Z",
            },
        ],
        workspace_changes=[],
        usage={"input_tokens": 8, "output_tokens": 15},
        raw_artifacts=[
            {"path": "native_transcript.jsonl", "content": json.dumps(
                [{"role": "assistant", "content": "Response without recorded user message."}]
            )},
        ],
    )


def _immediate_usage_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn with immediate usage data."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-usage"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {"id": "msg-020", "role": "user", "content": "Usage test", "timestamp": "2026-07-24T10:02:00Z"},
            {"id": "msg-021", "role": "assistant", "content": "Done.", "timestamp": "2026-07-24T10:02:01Z"},
        ],
        workspace_changes=[],
        usage={"input_tokens": 3, "output_tokens": 6},
        raw_artifacts=[
            {"path": "usage.json", "content": json.dumps({"input_tokens": 3, "output_tokens": 6})},
        ],
    )


def _no_economics_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn with no economics capability."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-no-eco"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {"id": "msg-030", "role": "user", "content": "No eco test", "timestamp": "2026-07-24T10:03:00Z"},
        ],
        workspace_changes=[],
        usage=None,  # no usage available
        raw_artifacts=[],
    )


def _malformed_usage_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn with malformed usage data."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-mal-usage"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {"id": "msg-040", "role": "user", "content": "Malformed usage", "timestamp": "2026-07-24T10:04:00Z"},
        ],
        workspace_changes=[],
        usage="malformed-non-dict-usage",  # not a dict
        raw_artifacts=[
            {"path": "usage_malformed.json", "content": "not json"},
        ],
    )


def _malformed_event_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn with malformed transcript event."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-mal-ev"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {"id": "msg-050", "role": "unknown_role", "content": "Bad event"},
        ],
        workspace_changes=[],
        usage={"input_tokens": 2, "output_tokens": 4},
        raw_artifacts=[],
    )


def _malformed_workspace_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn with malformed workspace record."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-mal-ws"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[],
        workspace_changes=[
            {"path": None, "content": None},  # malformed entry
        ],
        usage={"input_tokens": 1, "output_tokens": 2},
        raw_artifacts=[],
    )


def _missing_raw_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn referencing a raw artifact that doesn't exist."""
    return _response(
        status="completed",
        session_id=request.get("session_id", "sess-miss-raw"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[
            {"id": "msg-060", "role": "user", "content": "Missing raw", "timestamp": "2026-07-24T10:05:00Z"},
        ],
        workspace_changes=[],
        usage={"input_tokens": 1, "output_tokens": 2},
        raw_artifacts=[
            {"path": "nonexistent.json", "content": "this file won't be captured"},
        ],
    )


def _non_zero_exit_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn that returns a non-zero exit code."""
    response = _response(
        status="failed",
        session_id=request.get("session_id", "sess-nzexit"),
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[],
        workspace_changes=[],
        usage=None,
        raw_artifacts=[],
        exit_code=1,
    )
    # Print response then exit with error
    print(json.dumps(response))
    sys.exit(1)


def _start_failure_mode(request: Dict[str, Any]) -> None:
    """Simulate a start failure by exiting immediately with error."""
    print(json.dumps({"error": "Fixture failed to start", "exit_code": 2}))
    sys.exit(2)


def _hang_mode(request: Dict[str, Any]) -> None:
    """Simulate a hanging turn by sleeping indefinitely."""
    while True:
        time.sleep(3600)


def _missing_native_id_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn that does not return a native session ID."""
    return _response(
        status="completed",
        session_id="",  # empty session ID
        model="test-model-v1",
        turn_id=request["turn_id"],
        transcript_events=[],
        workspace_changes=[],
        usage={"input_tokens": 0, "output_tokens": 0},
        raw_artifacts=[],
    )


def _contradictory_native_id_mode(request: Dict[str, Any]) -> Dict[str, Any]:
    """Turn returning a different native session ID than expected."""
    return _response(
        status="completed",
        session_id="different-session-id",  # contradicts expected
        model="test-model-v2",
        turn_id=request["turn_id"],
        transcript_events=[],
        workspace_changes=[],
        usage={"input_tokens": 0, "output_tokens": 0},
        raw_artifacts=[],
    )


_MODES = {
    "success": _success_mode,
    "observed-empty": _observed_empty_mode,
    "omitted-native-user": _omitted_native_user_mode,
    "immediate-usage": _immediate_usage_mode,
    "no-economics": _no_economics_mode,
    "malformed-usage": _malformed_usage_mode,
    "malformed-event": _malformed_event_mode,
    "malformed-workspace": _malformed_workspace_mode,
    "missing-raw": _missing_raw_mode,
    "non-zero-exit": _non_zero_exit_mode,
    "start-failure": _start_failure_mode,
    "hang": _hang_mode,
    "missing-native-id": _missing_native_id_mode,
    "contradictory-native-id": _contradictory_native_id_mode,
}


def main() -> None:
    """Entrypoint: read one JSON request from stdin, dispatch to mode handler."""
    raw_input = sys.stdin.buffer.read()
    if not raw_input:
        print(json.dumps({"error": "No input received", "exit_code": 1}))
        sys.exit(1)

    request = json.loads(raw_input.decode("utf-8"))
    mode = request.get("mode", "success")

    handler = _MODES.get(mode)
    if handler is None:
        print(json.dumps({"error": f"Unknown mode: {mode}", "exit_code": 1}))
        sys.exit(1)

    result = handler(request)
    if result is not None:
        print(json.dumps(result))


if __name__ == "__main__":
    main()
