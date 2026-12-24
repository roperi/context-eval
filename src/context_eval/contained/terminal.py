"""External controller completion and deadline-bounded downstream diagnostics.

Durable receipts are unqualified evidence. Only the external completion client
can return a completed envelope, after observing the exact launcher service exit.
A readable rename never certifies a successful durable terminal outcome.
"""
from __future__ import annotations

import io
import json
import os
import selectors
import stat
import time
import uuid
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.launch import LaunchError


def forward_output(streams, deadline):
    """Write only to nonblocking descriptors or bounded in-memory byte buffers."""
    selector = selectors.DefaultSelector()
    changed = []
    try:
        for stream, data in streams:
            if not data:
                continue
            if time.monotonic() >= deadline:
                raise LaunchError('launch-deadline', 'deadline before final output')
            buffer = getattr(stream, 'buffer', None)
            if isinstance(buffer, io.BytesIO):
                # Do not dispatch to arbitrary stream.write/flush implementations.
                io.BytesIO.write(buffer, data)
                continue
            try:
                fd = stream.fileno()
                mode = os.fstat(fd).st_mode
                if not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISCHR(mode)):
                    raise ValueError('sink cannot guarantee nonblocking output')
                blocking = os.get_blocking(fd)
                os.set_blocking(fd, False)
                changed.append((fd, blocking))
                selector.register(fd, selectors.EVENT_WRITE, memoryview(data))
            except (AttributeError, OSError, ValueError) as exc:
                raise LaunchError('controller-output-unavailable', 'nonblocking output sink required') from exc
        while selector.get_map():
            allowance = deadline - time.monotonic()
            if allowance <= 0:
                raise LaunchError('launch-deadline', 'deadline forwarding final output')
            for key, _ in selector.select(timeout=min(allowance, 0.05)):
                if time.monotonic() >= deadline:
                    raise LaunchError('launch-deadline', 'deadline before output write')
                try:
                    written = os.write(key.fd, key.data[:65536])
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise LaunchError('controller-output-unavailable', 'final output failed') from exc
                pending = key.data[written:]
                if pending:
                    selector.modify(key.fd, selectors.EVENT_WRITE, pending)
                else:
                    selector.unregister(key.fd)
        if time.monotonic() >= deadline:
            raise LaunchError('launch-deadline', 'deadline after final output')
    finally:
        selector.close()
        for fd, blocking in changed:
            os.set_blocking(fd, blocking)


class TerminalReceipt:
    """Hold admitted project storage before release; finalize through that object."""

    def __init__(self, request, path, binding, observer, *, quota=None, staged=False):
        from context_eval.contained.quota import Ext4ProjectQuotaProbe
        from context_eval.contained.supervisor import Supervisor

        self.binding = dict(binding)
        self.deadline = binding['deadline']
        self.cap = int(request['limits']['staging_retention_bytes'])
        self.quota = quota or Ext4ProjectQuotaProbe(request['limits'])
        self.storage = Supervisor.from_observers(
            dict(request['limits'], request_sha256=binding['sealed_request_sha256'],
                 controller_service=observer.limits['controller_service']),
            manager=observer, quota=self.quota, deadline=self.deadline)
        self.parent_fd = None
        self.expected = None
        self.name = Path(path).name
        try:
            self.storage.require_enforceable()
            if staged:
                rel = self.storage.relative_destination(path)
                self.storage.reserve_storage([{'path': rel, 'bytes': self.cap, 'copies': 2}], hold=True)
            else:
                self.storage.admit_destinations(request, path)
            rel = self.storage.relative_destination(path)
            chain = controller_storage._open_chain_in_dir(
                self.storage._quota_root_fd, Path(rel).parts[:-1], create=True,
                validate_directory=self.validate)
            try:
                self.parent_fd = os.dup(chain[-1])
            finally:
                for fd in chain:
                    os.close(fd)
            self.rel = rel
        except Exception:
            self.close()
            raise

    def validate(self, fd):
        if time.monotonic() >= self.deadline:
            raise LaunchError('launch-deadline', 'deadline before terminal storage operation')
        self.storage._ensure_quota_root(self.storage.storage_root())
        self.quota.validate_directory(fd)

    def _read(self):
        self.validate(self.parent_fd)
        # Rewalk from the held root, checking that the receipt parent still names
        # the held directory, rather than writing an unlinked/replaced parent.
        chain = controller_storage._open_chain_in_dir(
            self.storage._quota_root_fd, Path(self.rel).parts[:-1],
            validate_directory=self.validate)
        try:
            a, b = os.fstat(chain[-1]), os.fstat(self.parent_fd)
            if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
                raise ValueError('terminal receipt parent replaced')
        finally:
            for fd in chain:
                os.close(fd)
        return controller_storage.read_leaf_in_dir(
            self.parent_fd, (self.name,), self.cap, require_single_link=True)[0]

    def save(self, terminal, stdout, stderr, *, output_complete=False, rc=2, failure=None):
        payload = self._read()
        if self.expected is not None and payload != self.expected:
            raise ValueError('provisional receipt changed')
        envelope = json.loads(payload)
        if not isinstance(envelope, dict) or not isinstance(envelope.get('record'), dict):
            raise ValueError('malformed provisional receipt')
        if (envelope.get('attempt_id') != self.binding['attempt_id'] or
                envelope.get('request_sha256') != self.binding['sealed_request_sha256']):
            raise ValueError('terminal receipt request/attempt mismatch')
        record = envelope['record']
        if record.get('controller_terminal', {}).get('binding') != self.binding:
            raise ValueError('terminal receipt owned binding mismatch')
        workload = record.get('workload_result')
        if (not isinstance(workload, dict) or not isinstance(workload.get('status'), str)
                or type(workload.get('qualified')) is not bool):
            raise ValueError('receipt is not awaiting external finalization')
        record['controller_terminal'] = {**terminal, 'binding': self.binding}
        record['launcher_completion'] = {'confirmed': False, 'source': 'requires outer service observation'}
        record['output_complete'] = output_complete
        # Diagnostics share the admitted receipt cap. Keep exact captured bytes
        # in hex (bounded), with explicit truncation instead of inventing output.
        diagnostic_cap = self.cap // 16
        record['controller_diagnostics'] = {
            'stdout_hex': stdout[:diagnostic_cap].hex(),
            'stderr_hex': stderr[:diagnostic_cap].hex(),
            'truncated': len(stdout) > diagnostic_cap or len(stderr) > diagnostic_cap}
        if failure:
            record['terminal_failure'] = str(failure)[:512]
        record['stage_rc'] = rc
        envelope['status'] = 'incomplete'
        record['qualified'] = False
        data = (json.dumps(envelope) + '\n').encode()
        if len(data) > self.cap:
            raise ValueError('terminal receipt exceeds admitted capacity')
        self.validate(self.parent_fd)
        tmp = self.name + '.terminal.' + uuid.uuid4().hex
        controller_storage.create_in_dir(self.parent_fd, tmp, data, validate_directory=self.validate)
        # Never overwrite a changed provisional receipt. Protected directory
        # ownership is the exclusion boundary, as for the journal writer.
        if self._read() != payload:
            raise ValueError('receipt changed before finalization')
        self.validate(self.parent_fd)
        os.replace(tmp, self.name, src_dir_fd=self.parent_fd, dst_dir_fd=self.parent_fd)
        os.fsync(self.parent_fd)
        self.validate(self.parent_fd)
        self.expected = data

    def close(self):
        if self.parent_fd is not None:
            os.close(self.parent_fd)
            self.parent_fd = None
        fd = self.storage._quota_root_fd
        if fd is not None:
            os.close(fd)
            self.storage._quota_root_fd = None
