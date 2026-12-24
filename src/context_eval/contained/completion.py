"""Read-only full-launch completion after the bounded launcher has exited.

The completed response plus CLI exit zero is authoritative. Durable stage bytes
alone are always incomplete; interrupted/expired reads never promote them.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.dispatch import _request_sha
from context_eval.contained.launch import (
    LaunchError,
    SystemdTransientServiceManager,
    accepted_manager_kwargs,
    beneath,
    process_identity,
)
from context_eval.contained.quota import Ext4ProjectQuotaProbe, SystemdUnitObserver
from context_eval.contained.safety import open_dir_nofollow
from context_eval.contained.supervisor import Supervisor
from context_eval.contained.systemd_bus import (
    BusError,
    released_group_evidence,
    released_slice_evidence,
    retained_terminal_record,
    retained_unit_record,
)


def _check(deadline):
    if type(deadline) not in (int, float) or not math.isfinite(deadline) or time.monotonic() >= deadline:
        raise LaunchError('launch-deadline', 'original completion deadline exhausted')


def _released_launcher_evidence(owner, identity, group, deadline):
    """Retained manager evidence for the released/empty owned launcher group.

    The empty ``ControlGroup`` is the emptiness proof (systemd releases the path
    only when the group was empty); the exact retained invocation, its terminal
    state and its cached CPU counter come from the persistent bus reference, so a
    live same-invocation record or a manager-identity change is refused. The
    launcher must additionally show its normal staged exit (``Result=success``,
    exit code 1/status 3), matching the observed live completion. Final memory/
    pids are recorded unavailable. A missing reference never degrades into an
    assumed empty group, so a lost connection stays incomplete.
    """
    _check(deadline)
    record = retained_terminal_record(owner, identity['unit'], identity['invocation_id'],
                                      deadline)
    if (record.get('Result') != 'success' or record.get('ExecMainCode') != '1'
            or record.get('ExecMainStatus') != '3'):
        raise BusError('released-not-normal-exit',
                       'retained launcher record is not the expected staged exit')
    _check(deadline)
    return released_group_evidence(record, group)


def _released_aggregate_evidence(owner, slice_unit, group, deadline):
    """Retained coverage evidence for a released aggregate slice.

    A vanished aggregate directory is never turned into ``populated=False`` on its
    own: the retained slice record must independently show the observed empty
    ``ControlGroup`` and an inactive state. Without a retained owner or slice unit
    the released aggregate cannot be proven, so completion refuses.
    """
    _check(deadline)
    if not slice_unit:
        raise BusError('released-aggregate-unproven',
                       'slice unit required to prove a released aggregate')
    record = retained_unit_record(owner, slice_unit, ('ControlGroup', 'ActiveState'),
                                  deadline)
    _check(deadline)
    return released_slice_evidence(record, group)


def _final_group(observer, group, identity, deadline):
    """Read all final counters from one held no-follow cgroup directory."""
    _check(deadline)
    fd = observer._open_cgroup_dir(group)
    try:
        info = os.fstat(fd)
        if [info.st_dev, info.st_ino] != identity:
            raise ValueError('final cgroup object replaced')

        def read(name):
            _check(deadline)
            leaf = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                value = os.read(leaf, 4097)
                if len(value) > 4096:
                    raise ValueError('oversized final counter')
                return value.decode().strip()
            finally:
                os.close(leaf)

        def field(name, key):
            rows = [line.split() for line in read(name).splitlines()]
            values = [row[1] for row in rows if len(row) == 2 and row[0] == key]
            if len(values) != 1:
                raise ValueError('missing or duplicate final counter')
            return values[0]

        if field('cgroup.events', 'populated') != '0':
            raise ValueError('final group remains populated')
        values = {'usage_usec': int(field('cpu.stat', 'usage_usec')),
                  'memory_current': int(read('memory.current')),
                  'pids_current': int(read('pids.current'))}
        if any(v < 0 for v in values.values()) or values['pids_current'] != 0:
            raise ValueError('invalid final counters')
        _check(deadline)
        return {**values, 'cgroup': group, 'populated': False, 'observed_at': time.monotonic()}
    finally:
        os.close(fd)


def _group_evidence(observer, identity, group, deadline, owner, launcher_released, *,
                    slice_unit=None):
    """Evidence for one owned group: strict raw read, or retained manager record.

    The launcher group is the one whose exact invocation and empty ``ControlGroup``
    were observed: a reported release uses the persistent-bus retained record, and
    a raw read that races with systemd's pruning (``ENOENT``) falls back to the
    same retained record. Any other error still propagates. The aggregate slice is
    always read independently; only its own retained record -- never merely a
    vanished directory -- records a released slice, and the launcher's cached CPU
    is never relabelled as aggregate evidence.
    """
    _check(deadline)
    is_launcher = group == identity['cgroup']
    if is_launcher and launcher_released:
        return _released_launcher_evidence(owner, identity, group, deadline)
    try:
        return _final_group(observer, group,
                            identity['cgroup_identity'] if is_launcher
                            else identity['aggregate_identity'], deadline)
    except FileNotFoundError:
        if is_launcher:
            return _released_launcher_evidence(owner, identity, group, deadline)
        return _released_aggregate_evidence(owner, slice_unit, group, deadline)


def complete_launch(request, receipt_path, *, owner=None, runtime_binding=None):
    """Qualify one already-staged launch without mutation, replay or fresh D."""
    limits = request['limits']
    cap = limits['staging_retention_bytes']
    if type(cap) is not int or cap <= 0:
        raise ValueError('finite receipt capacity required')
    root = limits['controller_storage']['root']
    relative = Path(receipt_path).relative_to(root)
    if not relative.parts or any(p in ('.', '..') for p in relative.parts):
        raise ValueError('unsafe receipt destination')
    root_fd = open_dir_nofollow(root)
    try:
        quota = Ext4ProjectQuotaProbe(limits)
        storage = Supervisor(limits, quota=quota)
        storage._validate_quota(quota.observe_fd(root, root_fd))
        chain = controller_storage._open_chain_in_dir(
            root_fd, relative.parts[:-1], validate_directory=quota.validate_directory)
        try:
            parent_fd = chain[-1]
            def read():
                quota.validate_directory(parent_fd)
                return controller_storage.read_leaf_in_dir(
                    parent_fd, (relative.name,), cap, require_single_link=True)[0]

            payload = read()
            envelope = json.loads(payload)
            record = envelope['record']
            terminal = record['controller_terminal']
            binding = terminal['binding']
            deadline = binding['deadline']
            _check(deadline)
            if (envelope['attempt_id'] != request['attempt_id']
                    or binding['attempt_id'] != request['attempt_id']
                    or envelope['request_sha256'] != _request_sha(request)
                    or binding['sealed_request_sha256'] != _request_sha(request)
                    or envelope['status'] != 'incomplete' or record['qualified'] is not False
                    or terminal['confirmed'] is not True or record['output_complete'] is not True
                    or record['stage_rc'] != 0 or 'terminal_failure' in record):
                raise ValueError('not a staged owned terminal receipt')
            identity = binding['launcher']
            service = limits['controller_service']
            if (identity['unit'] != (runtime_binding['launcher']['unit'] if runtime_binding else service['launcher_unit'])
                    or binding['slice_cgroup'] != service['slice']
                    or not beneath(identity['cgroup'], binding['slice_cgroup'])
                    or beneath(process_identity(os.getpid())['cgroup'], binding['slice_cgroup'])):
                raise ValueError('external observer or launcher identity mismatch')
            if runtime_binding is not None and binding != runtime_binding:
                raise ValueError('staged binding differs from outer-owned activation')
            manager = SystemdTransientServiceManager(
                **accepted_manager_kwargs(SystemdTransientServiceManager,
                                          scope=str(identity.get('manager_scope') or 'user'), retainer=owner))
            properties = ('InvocationID', 'ControlGroup', 'MainPID', 'ActiveState',
                          'Result', 'ExecMainCode', 'ExecMainStatus')
            state = {'launcher_released': False}

            def observe():
                _check(deadline)
                row = (owner.properties(identity['unit'], properties, deadline) if runtime_binding is not None
                       else manager._show(identity['unit'], properties, deadline))
                # An *observed empty* ControlGroup is the release/emptiness proof:
                # systemd only drops the path after the group is empty. A property
                # missing from the reply is not emptiness (a partial reply must not
                # masquerade as released), and a missing invocation, a foreign
                # still-present group, a non-terminal state or an abnormal exit
                # still refuse.
                released = row.get('ControlGroup') == ''
                if (row.get('InvocationID') != identity['invocation_id']
                        or not identity['invocation_id']
                        or (not released and row.get('ControlGroup') != identity['cgroup'])
                        or row.get('MainPID') != '0' or row.get('ActiveState') != 'inactive'
                        or row.get('Result') != 'success' or row.get('ExecMainCode') != '1'
                        or row.get('ExecMainStatus') != '3'):
                    raise ValueError('launcher completion not confirmed')
                state['launcher_released'] = released
                return row

            observe()
            observer = SystemdUnitObserver(limits, deadline=deadline)
            slice_unit = service.get('slice_unit')
            launcher_final = _group_evidence(observer, identity, identity['cgroup'], deadline,
                                             owner, state['launcher_released'],
                                             slice_unit=slice_unit)
            aggregate = _group_evidence(observer, identity, binding['slice_cgroup'], deadline,
                                        owner, state['launcher_released'],
                                        slice_unit=slice_unit)
            observe()
            # Rewalk ancestors/root and compare exact bytes before committing a
            # response. Trusted service ownership excludes concurrent writers;
            # this is detection at named boundaries, not a race-freedom claim.
            storage._validate_quota(quota.observe_fd(root, root_fd))
            again = controller_storage._open_chain_in_dir(
                root_fd, relative.parts[:-1], validate_directory=quota.validate_directory)
            try:
                a, b = os.fstat(again[-1]), os.fstat(parent_fd)
                if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) or read() != payload:
                    raise ValueError('staged receipt changed during completion')
            finally:
                for fd in again:
                    os.close(fd)
            _check(deadline)
            workload = record['workload_result']
            if workload['status'] != 'completed' or workload['qualified'] is not True:
                raise ValueError('workload did not qualify')
            envelope['status'] = workload['status']
            record['qualified'] = True
            record['launcher_completion'] = {
                'confirmed': True,
                'source': 'external system-manager and retained invocation',
                'retention': 'persistent-bus AddRef'
                              if identity.get('bus_retention') else 'raw-cgroup',
                'group_released': bool(state['launcher_released']),
                'unit': identity['unit'], 'invocation_id': identity['invocation_id'],
                'launcher': launcher_final, 'aggregate': aggregate,
                'receipt_sha256': hashlib.sha256(payload).hexdigest(),
                'observed_at': time.monotonic()}
            _check(deadline)
            return envelope, deadline
        finally:
            for fd in chain:
                os.close(fd)
    finally:
        os.close(root_fd)
