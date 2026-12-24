"""Length-prefixed JSON framing for the controller<->bridge channel (R1).

The Daytona process channel carries a raw byte stream whose chunk boundaries are
not a contract. This module frames each controller/bridge message as an
8-hex-digit byte length, a newline and the canonical JSON payload, so a reader
can demultiplex complete messages and safely resynchronise after a partial read.
The same framing is used in both directions (``input`` frames in, ``logs``
frames out).
"""
from __future__ import annotations

import json

HEADER_BYTES = 8
MAX_FRAME_BYTES = 1 << 20


class FrameError(ValueError):
    """A framed message was malformed or exceeded its bound."""


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def encode(obj) -> bytes:
    payload = _canonical(obj)
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameError("frame exceeds bound")
    return ("%08x\n" % len(payload)).encode() + payload


def encode_line(obj) -> bytes:
    """Encode one frame followed by a line terminator.

    Daytona's session-log route is line based: an unterminated tail line is
    withheld until the process exits, so a reply written without a final newline
    never reaches the controller. The decoder skips the inter-frame newline, so
    the terminator is transport only and the frame bytes are unchanged.
    """
    return encode(obj) + b"\n"


def decode(data: bytes, *, max_frames: int | None = None) -> tuple[list, bytes]:
    """Return ``(frames, remainder)`` decoded from a bounded byte buffer.

    Only complete length-prefixed frames are decoded; an incomplete tail is
    returned as the remainder so the caller can append the next chunk.
    """
    frames: list = []
    index = 0
    length = len(data)
    while index < length:
        # Frames are self-delimiting; an inter-frame separator newline (or a
        # stray ``\r``) is not part of the next header and must be skipped so a
        # sequential stream does not stall on the first separator (B2).
        while index < length and data[index:index + 1] in (b"\n", b"\r"):
            index += 1
        if index >= length:
            break
        newline = data.find(b"\n", index, index + HEADER_BYTES + 1)
        if newline < 0 or newline - index != HEADER_BYTES:
            break
        header = data[index:newline]
        try:
            size = int(header, 16)
        except ValueError as exc:
            raise FrameError("malformed frame length") from exc
        if size < 0 or size > MAX_FRAME_BYTES:
            raise FrameError("frame length out of range")
        start = newline + 1
        if start + size > length:
            break
        payload = data[start:start + size]
        try:
            frames.append(json.loads(payload))
        except ValueError as exc:
            raise FrameError("malformed frame json") from exc
        index = start + size
        if max_frames is not None and len(frames) >= max_frames:
            break
    return frames, data[index:]


def first(data: bytes) -> dict:
    frames, _ = decode(data, max_frames=1)
    if not frames:
        raise FrameError("no complete frame in buffer")
    return frames[0]
