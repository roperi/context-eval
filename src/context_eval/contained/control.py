"""Finite local service channels for the single outer-owned lifecycle.

Frames carry no administrative targets. Peer credentials and procfs start/group
identity are checked before the first frame. All traffic shares one outer budget.
"""

from __future__ import annotations

import json
import os
import selectors
import socket
import struct
import time

from context_eval.contained.launch import LaunchError, process_identity

FRAME_CAP = 32768


class WireBudget:
    def __init__(self, cap):
        if type(cap) is not int or cap <= 0:
            raise ValueError("finite channel cap required")
        self.cap, self.used = cap, 0

    def charge(self, amount):
        self.used += amount
        if self.used > self.cap:
            raise LaunchError("channel-capacity", "cumulative service traffic exhausted")


class Channel:
    def __init__(self, sock, deadline, budget):
        self.sock, self.deadline, self.budget = sock, deadline, budget
        self.sock.setblocking(False)
        self.incoming, self.outgoing = bytearray(), bytearray()
        self.eof = False

    def queue(self, frame):
        payload = json.dumps(frame, separators=(",", ":"), allow_nan=False).encode()
        if len(payload) > FRAME_CAP:
            raise LaunchError("channel-frame", "oversized control frame")
        data = struct.pack("!I", len(payload)) + payload
        self.budget.charge(len(data))
        if len(self.outgoing) + len(data) > FRAME_CAP * 2:
            raise LaunchError("channel-capacity", "blocked service output exhausted")
        self.outgoing.extend(data)

    def step(self, mask):
        if time.monotonic() >= self.deadline:
            raise LaunchError("launch-deadline", "channel deadline")
        frames = []
        if mask & selectors.EVENT_WRITE and self.outgoing:
            try:
                count = self.sock.send(self.outgoing)
                del self.outgoing[:count]
            except BlockingIOError:
                pass
        if mask & selectors.EVENT_READ:
            try:
                data = self.sock.recv(4096)
            except ConnectionResetError:
                # A service that dies with an unread buffer resets the stream.
                # It ended without a terminal frame, exactly like an orderly EOF.
                data = b""
            except BlockingIOError:
                data = None
            if data == b"":
                self.eof = True
                if self.incoming:
                    raise LaunchError("channel-truncated", "partial service frame")
            elif data:
                self.budget.charge(len(data))
                self.incoming.extend(data)
                while len(self.incoming) >= 4:
                    length = struct.unpack("!I", self.incoming[:4])[0]
                    if length > FRAME_CAP:
                        raise LaunchError("channel-frame", "oversized incoming frame")
                    if len(self.incoming) < 4 + length:
                        break
                    payload = bytes(self.incoming[4 : 4 + length])
                    del self.incoming[: 4 + length]
                    value = json.loads(payload)
                    if not isinstance(value, dict):
                        raise LaunchError("channel-frame", "object frame required")
                    frames.append(value)
        return frames

    def exchange(self, frame):
        self.queue(frame)
        selector = selectors.DefaultSelector()
        try:
            while True:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    raise LaunchError("launch-deadline", "service exchange deadline")
                mask = selectors.EVENT_READ | (selectors.EVENT_WRITE if self.outgoing else 0)
                if selector.get_map():
                    selector.modify(self.sock, mask)
                else:
                    selector.register(self.sock, mask)
                for _, ready in selector.select(min(remaining, 0.05)):
                    frames = self.step(ready)
                    if len(frames) > 1:
                        raise LaunchError("channel-order", "unsolicited response")
                    if frames:
                        return frames[0]
                    if self.eof:
                        raise LaunchError("channel-eof", "outer owner disconnected")
        finally:
            selector.close()

    def send_once(self, frame):
        """Send one bounded frame without waiting for a reply.

        Used only for terminal failure reporting after the authenticated channel
        is already established. No reply or extra timeout is requested.
        """
        self.queue(frame)
        selector = selectors.DefaultSelector()
        try:
            while self.outgoing:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    raise LaunchError("launch-deadline", "service failure send deadline")
                if selector.get_map():
                    selector.modify(self.sock, selectors.EVENT_WRITE)
                else:
                    selector.register(self.sock, selectors.EVENT_WRITE)
                for _, ready in selector.select(min(remaining, 0.05)):
                    self.step(ready)
                    if self.eof:
                        raise LaunchError("channel-eof", "outer owner disconnected")
        finally:
            selector.close()

    def close(self):
        self.sock.close()


def authenticate(sock, expected, *, identity=process_identity):
    """The socket's PID/UID must be the anchored service leader, not a claim."""
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    observed = identity(pid)
    if (
        pid != expected["main_pid"]
        or uid != expected["uid"]
        or observed["start_ticks"] != expected["start_ticks"]
        or observed["cgroup"] != expected["cgroup"]
    ):
        raise LaunchError("channel-peer", "foreign service connection")
    return observed


class RemoteQuota:
    """Reuse local ancestry/project checks; only quotactl is delegated to owner."""

    def __init__(self, limits, channel):
        from context_eval.contained.quota import Ext4ProjectQuotaProbe

        self.local = Ext4ProjectQuotaProbe(limits)
        self.channel = channel
        self.storage = self.local.storage

    def validate_directory(self, fd):
        self.local.validate_directory(fd)

    def observe_fd(self, root, fd):
        named, held = os.stat(root, follow_symlinks=False), os.fstat(fd)
        if (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
            raise ValueError("quota root replaced")
        self.local._root_identity = (held.st_dev, held.st_ino)
        self.local.validate_directory(fd)
        row = self.channel.exchange({"verb": "quota"})
        if row.get("verb") != "quota" or row.get("root_identity") != [held.st_dev, held.st_ino]:
            raise ValueError("missing current bound quota observation")
        return row["observation"]

    def observe(self, root):
        from context_eval.contained.safety import open_dir_nofollow

        fd = open_dir_nofollow(root)
        try:
            return self.observe_fd(root, fd)
        finally:
            os.close(fd)


class RemoteResources:
    def __init__(self, channel, limits):
        self.channel, self.limits = channel, limits

    def observe(self, unit, invocation_id):
        reply = self.channel.exchange({"verb": "resources"})
        if reply.get("verb") != "resources":
            raise ValueError("missing current resource observation")
        row = reply["observation"]
        if row.get("unit") != unit or row.get("invocation_id") != invocation_id:
            raise ValueError("resource identity changed")
        return row
