"""Finite persistent system-bus owner for the owned transient units.

The approved controller deployment requires one *persistent* connection to the
system manager's bus in the finite outer command. The outer command creates the
owned transient units and calls ``RefUnit`` so systemd retains the exact unit
*records* (activation identity, terminal state and cached CPU accounting) until
the outer command has finished its final read-only observation. A short-lived
``systemctl``/``busctl`` invocation cannot hold that reference, so the record can
be collected between the launch and the external completion read.

Reference retention keeps the unit record, **not** the raw kernel cgroup: after a
unit becomes inactive systemd v252 still prunes/releases the empty cgroup
(``unit_prune_cgroup``/``unit_release_cgroup``), so ``ControlGroup`` becomes empty
and ``MemoryCurrent``/``TasksCurrent`` become the ``UINT64_MAX`` "unavailable"
sentinel. Completion therefore reads the *retained manager record* and treats an
*observed empty* ``ControlGroup`` as the emptiness proof, keeping the cached
``CPUUsageNSec`` and recording final memory/pids as explicitly unavailable --
never zero and never a pre-exit sample renamed final.

This module speaks the real D-Bus protocol through ``jeepney``: method calls use
``DBusAddress`` + ``new_method_call``, replies are unwrapped with ``unwrap_msg``
(so an error message is a refusal, not a presumed ``reply.error``), typed variants
and the 128-bit ``InvocationID`` byte identity are decoded explicitly, and every
call is bounded by the original remaining time. ``JeepneyBusUnitOwner`` accepts an
injectable connection so ordinary tests can exercise the same codecs, property
interfaces and error paths without a live bus.

Real qualification of this connection is host-gated (a dedicated Linux host with
systemd >= 252, cgroup v2 and an ext4 project-quota root). Nothing in this module
configures a host, installs a package or talks to a live bus by itself.
"""
from __future__ import annotations

import time

from context_eval.contained.errors import IncompleteError

#: systemd's sentinel for an unset/unavailable 64-bit property value.
UINT64_MAX = 2**64 - 1

SYSTEMD_BUS_NAME = "org.freedesktop.systemd1"
SYSTEMD_OBJECT = "/org/freedesktop/systemd1"
SYSTEMD_MANAGER = "org.freedesktop.systemd1.Manager"
SYSTEMD_UNIT = "org.freedesktop.systemd1.Unit"
SYSTEMD_SERVICE = "org.freedesktop.systemd1.Service"
SYSTEMD_SLICE = "org.freedesktop.systemd1.Slice"
SYSTEMD_SCOPE = "org.freedesktop.systemd1.Scope"
SYSTEMD_SOCKET = "org.freedesktop.systemd1.Socket"
PROPERTIES = "org.freedesktop.DBus.Properties"

#: ``GetAll`` is per interface, and each unit type implements a different set.
#: A service implements Unit + Service; a slice implements Unit + Slice (there is
#: no Service interface), so a Unit-only query omits ``MainPID``/``Result``/
#: ``ExecMain*`` and a unit-blind Unit+Service query raises ``UnknownInterface`` on
#: a slice. Select the interfaces from the unit type.
UNIT_TYPE_INTERFACES = {
    ".service": (SYSTEMD_UNIT, SYSTEMD_SERVICE),
    ".slice": (SYSTEMD_UNIT, SYSTEMD_SLICE),
    ".scope": (SYSTEMD_UNIT, SYSTEMD_SCOPE),
    ".socket": (SYSTEMD_UNIT, SYSTEMD_SOCKET),
}

#: Service properties needed by terminal/accounting observations.
SERVICE_PROPERTIES = ("MainPID", "Result", "ExecMainCode", "ExecMainStatus")

#: Properties read from the retained unit record. ``CPUUsageNSec`` survives
#: ``unit_prune_cgroup`` as a cached value; ``MemoryCurrent``/``TasksCurrent``
#: do not (they return the unavailable sentinel once the group is released).
TERMINAL_PROPERTIES = (
    "InvocationID",
    "ActiveState",
    "MainPID",
    "Result",
    "ExecMainCode",
    "ExecMainStatus",
    "ControlGroup",
    "CPUUsageNSec",
)

#: Default bound for a single manager call when no absolute deadline is supplied.
DEFAULT_CALL_TIMEOUT = 5.0


class BusError(IncompleteError):
    """A retained bus reference or its retained record could not be established."""



class CreationRejectedError(BusError):
    """An explicit manager rejection grants no ownership."""


class _InvalidationLatch:
    """Filter sink: constant storage, including during synchronous method waits."""

    def __init__(self, owner):
        self.owner = owner

    def append(self, message):
        owner = self.owner
        fields = message.header.fields
        sender = fields.get(owner._HeaderFields.sender)
        if sender != owner._manager_token or not sender:
            owner._reload_lost = True
        if message.body != (False,):
            owner._reloading = True

    def __len__(self):
        return 0


class _BoundedParser:
    """Reject excessive frames before Jeepney decodes their body."""

    def __init__(self, parser, owner):
        self.parser, self.owner = parser, owner

    def __getattr__(self, name):
        return getattr(self.parser, name)

    def add_data(self, data, fds=()):
        if fds or self.parser.buf.bytes_buffered + len(data) > 131072:
            self.owner._reload_lost = True
            raise BusError('bus-capacity', 'manager receive buffer exhausted')
        self.parser.add_data(data, fds=fds)
        self._size()

    def _size(self):
        from jeepney.low_level import calc_msg_size
        if self.parser.buf.bytes_buffered >= 16:
            if calc_msg_size(self.parser.buf.peek(16)) > 65536:
                self.owner._reload_lost = True
                raise BusError('bus-capacity', 'oversized manager frame')

    def get_next_message(self):
        self._size()
        return self.parser.get_next_message()

def parse_cached_cpu_nsec(value):
    """Return the cached CPU counter in nanoseconds, or ``None`` when unavailable.

    The unavailable/absent sentinel is never reinterpreted as zero: unknown CPU
    accounting stays unknown so it cannot be advertised as an observed total.
    """
    if value in (None, "", "max"):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    if parsed < 0 or parsed >= UINT64_MAX:
        return None
    return parsed


def decode_property(name, value):
    """Decode one D-Bus property value into the ``systemctl show`` text form.

    jeepney returns an ``a{sv}`` entry as an explicit ``(signature, data)`` variant
    tuple. The variant is unwrapped deliberately rather than stringified: a
    128-bit byte-array identity (``InvocationID``) becomes its hex string, a
    boolean becomes ``yes``/``no``, and integers become their decimal text. A
    caller-formed value that is already a plain Python value is normalized the
    same way.
    """
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        _, value = value
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if name in ("ExecStart", "ReadWritePaths") and isinstance(value, (list, tuple)):
        return value
    return str(value)


class BusUnitOwner:
    """Minimal retained-unit protocol shared by the production bus and tests.

    A reference is acquired with :meth:`retain` before the unit is observed and
    held until :meth:`release_all`; ``properties`` and ``stop`` operate on the
    same connection so they target the retained descendant objects rather than a
    replaceable unit name. An implementation that cannot retain a reference must
    raise :class:`BusError`; it never silently degrades to a best-effort read.
    """

    scope = "system"

    def __init__(self, *, scope="system"):
        self.scope = scope
        self._retained = []
        self._released = False
        self._manager_token = None

    def retain(self, unit, deadline=None):  # pragma: no cover - interface
        raise NotImplementedError

    def properties(self, unit, names, deadline=None):  # pragma: no cover - interface
        raise NotImplementedError

    def stop(self, unit, deadline=None):  # pragma: no cover - interface
        raise NotImplementedError

    def manager_identity(self, deadline=None):  # pragma: no cover - interface
        raise NotImplementedError

    def subscribe_reloading(self, deadline=None):  # pragma: no cover - interface
        """Install a bounded Manager ``Reloading`` subscription; ``False`` if unsupported.

        The accepted plan requires manager reexecution to yield incomplete. systemd
        v252 emits ``Reloading(true)`` from ``prepare_reexecute`` *before* it
        serialises state and re-execs (dbus-manager.c), which is the observable a
        pure property query lacks. A production owner installs and acknowledges that
        subscription before creating any owned unit; the base owner does not.
        """
        return False

    def reloading_observed(self, deadline=None):  # pragma: no cover - interface
        """``True`` when a ``Reloading(true)`` invalidation has been observed and latched."""
        return False

    def retained(self):
        return tuple(self._retained)

    def wait_inactive(self, unit, deadline, *, poll=0.2):
        """Block until the owned unit is terminal, bounded by the deadline.

        The record is read through the same retained connection, so a manager
        identity change or transport loss refuses rather than looping. A unit that
        never becomes terminal inside the original D is incomplete, never assumed
        to have exited.
        """
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise BusError("bus-deadline", "owned unit did not exit inside the deadline")
            state = self.properties(unit, ("ActiveState",), deadline).get("ActiveState")
            if state in ("inactive", "failed"):
                return state
            time.sleep(min(poll, max(0.0, (deadline - time.monotonic())) if deadline else poll))

    def release_all(self, deadline=None):
        self._released = True

    def _note_sender(self, sender):
        """Bind one manager identity (its bus unique name) across the lifetime.

        A reply that does not come from the same manager unique name means the
        connection no longer speaks to the originally admitted manager, so the
        retained evidence is refused rather than relabelled.
        """
        if not sender:
            self._reload_lost = True
            raise BusError('manager-identity-missing', 'manager reply sender unavailable')
        if self._manager_token is None:
            self._manager_token = sender
        elif sender != self._manager_token:
            self._reload_lost = True
            raise BusError("manager-identity-changed",
                           "manager bus identity changed across the lifetime")


class JeepneyBusUnitOwner(BusUnitOwner):
    """Production adapter over one persistent system (or session) bus connection.

    ``jeepney`` is a proposed, narrowly scoped optional dependency for the
    controller host (see ``controller-run-v1.yaml``). It is imported lazily so a
    host without it fails closed with :class:`BusError` instead of silently
    running an unbounded or reference-less attempt. An injectable ``connection``
    (used only by ordinary tests) exercises the same message/reply codec and
    property interfaces without opening a bus. This adapter is **not** qualified
    on a real host in the present checkpoint.
    """

    def __init__(self, *, scope="system", connection=None, call_timeout=DEFAULT_CALL_TIMEOUT,
                 deadline=None):
        super().__init__(scope=scope)
        self._call_timeout = float(call_timeout)
        try:
            from jeepney import DBusAddress, __version__, new_method_call
            if __version__ != "0.9.0":
                raise BusError("bus-version", "pinned Jeepney 0.9.0 required")
            from jeepney.wrappers import DBusErrorResponse, HeaderFields, unwrap_msg
        except ImportError as exc:  # pragma: no cover - host-gated import
            raise BusError(
                "bus-unavailable",
                "persistent system-bus owner requires the 'jeepney' dependency",
            ) from exc
        self._DBusAddress = DBusAddress
        self._new_method_call = new_method_call
        self._unwrap_msg = unwrap_msg
        self._DBusErrorResponse = DBusErrorResponse
        self._HeaderFields = HeaderFields
        self._reload_handle = None
        self._reload_subscribed = False
        self._reloading = False
        self._reload_lost = False
        self._wire_bytes = 0
        self._wire_cap = 8388608
        if connection is not None:
            self._connection = connection
            return
        # The connect + authentication must be bounded by the original remaining
        # time: an unbounded connect would let an interrupted manager hold the
        # attempt past D.
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BusError("bus-deadline", "deadline exhausted before bus connect")
            auth_timeout = min(remaining, self._call_timeout)
        else:
            auth_timeout = 1.0
        try:
            from jeepney.io.blocking import open_dbus_connection
            bus = "SYSTEM" if scope == "system" else "SESSION"
            self._connection = open_dbus_connection(bus=bus, auth_timeout=auth_timeout)
            self._connection.parser = _BoundedParser(self._connection.parser, self)
        except OSError as exc:  # pragma: no cover - host-gated connection
            raise BusError("bus-unavailable", "cannot open the manager bus") from exc
        except TimeoutError as exc:  # pragma: no cover - host-gated connection
            raise BusError("bus-deadline", "bus authentication exceeded the deadline") from exc

    # -- bounded transport --------------------------------------------------
    def _timeout(self, deadline):
        if deadline is None:
            return self._call_timeout
        left = deadline - time.monotonic()
        if left <= 0:
            raise BusError("bus-deadline", "deadline exhausted before manager call")
        return left

    def _call(self, path, interface, member, signature=None, body=(),
              deadline=None):
        timeout = self._timeout(deadline)
        address = self._DBusAddress(path, bus_name=SYSTEMD_BUS_NAME,
                                    interface=interface)
        message = self._new_method_call(address, member, signature, body)
        try:
            reply = self._exchange(message, timeout)
        except TimeoutError as exc:
            self._reload_lost = True
            raise BusError("bus-deadline", "manager call timed out: " + member) from exc
        except (OSError, AttributeError) as exc:  # pragma: no cover - host-gated
            raise BusError("bus-observation-failed",
                           "manager transport failed: " + member) from exc
        self._note_sender(reply.header.fields.get(self._HeaderFields.sender))
        try:
            return self._unwrap_msg(reply)
        except self._DBusErrorResponse as exc:  # pragma: no cover - host-gated refusal
            if member == "StartTransientUnit":
                raise CreationRejectedError("creation-rejected", str(exc.name)) from exc
            raise BusError("bus-observation-failed",
                           "manager rejected " + member + ": " + str(exc.name)) from exc

    def _exchange(self, message, timeout):
        # The installed blocking helper does not bound sendall and checks no D
        # while buffered traffic keeps arriving. Own both boundaries here.
        conn = self._connection
        if not hasattr(conn, 'sock'):
            return conn.send_and_get_reply(message, timeout=timeout)  # codec seam
        end = time.monotonic() + timeout
        serial = next(conn.outgoing_serial)
        data = message.serialise(serial=serial)
        if len(data) > 65536:
            raise BusError('bus-capacity', 'oversized manager request')
        previous = conn.sock.gettimeout()
        try:
            conn.sock.settimeout(max(0.000001, end - time.monotonic()))
            conn.sock.sendall(data)
            for _ in range(4096):
                if time.monotonic() >= end:
                    raise TimeoutError('manager exchange deadline')
                msg = conn.receive(timeout=max(0, end-time.monotonic()))
                self._wire_bytes += len(msg.serialise())
                if self._wire_bytes > self._wire_cap:
                    raise BusError('bus-capacity', 'cumulative manager traffic exhausted')
                for item in conn._filters.matches(msg):
                    item.queue.append(msg)
                if msg.header.fields.get(self._HeaderFields.reply_serial) == serial:
                    return msg
            raise BusError('bus-capacity', 'manager receive work exhausted')
        except Exception:
            self._reload_lost = True
            raise
        finally:
            conn.sock.settimeout(previous)

    # -- retained-unit protocol --------------------------------------------
    def retain(self, unit, deadline=None):
        if self._released:
            raise BusError("bus-released", "owner already released")
        if not unit:
            raise BusError("bus-retain-failed", "unit name required for RefUnit")
        self._call(SYSTEMD_OBJECT, SYSTEMD_MANAGER, "RefUnit", "s", (unit,),
                   deadline=deadline)
        if unit not in self._retained:
            self._retained.append(unit)
        return unit

    def _unit_path(self, unit, deadline=None):
        body = self._call(SYSTEMD_OBJECT, SYSTEMD_MANAGER, "GetUnit", "s", (unit,),
                          deadline=deadline)
        if not body or not body[0]:
            raise BusError("unit-unavailable", "no unit object path for " + str(unit))
        return body[0]

    @staticmethod
    def interfaces_for(unit):
        """The D-Bus interfaces a unit of this type actually implements."""
        name = str(unit or "")
        for suffix, interfaces in UNIT_TYPE_INTERFACES.items():
            if name.endswith(suffix):
                return interfaces
        return (SYSTEMD_UNIT,)

    def properties(self, unit, names, deadline=None):
        path = self._unit_path(unit, deadline=deadline)
        merged = {}
        for interface in self.interfaces_for(unit):
            body = self._call(path, PROPERTIES, "GetAll", "s", (interface,),
                              deadline=deadline)
            values = body[0] if body else {}
            if not isinstance(values, dict):
                raise BusError("bus-observation-failed",
                               "unexpected property reply for " + interface)
            for name in names:
                if name not in merged and name in values:
                    merged[name] = decode_property(name, values[name])
        return {name: merged.get(name) for name in names}

    def stop(self, unit, deadline=None):
        self._call(SYSTEMD_OBJECT, SYSTEMD_MANAGER, "StopUnit", "ss",
                   (unit, "replace"), deadline=deadline)

    def start_transient(self, unit, properties, deadline=None, mode="fail"):
        """Create one owned transient unit from explicit D-Bus properties.

        ``properties`` is a list of ``(name, (signature, value))`` pairs; the
        caller owns the unit and its cleanup. The call is synchronous, so the unit
        object exists before this returns -- unlike an asynchronous client that
        would race the later reference.
        """
        reply = self._call(
            SYSTEMD_OBJECT, SYSTEMD_MANAGER, "StartTransientUnit",
            "ssa(sv)a(sa(sv))", (unit, mode, list(properties), []),
            deadline=deadline)
        if not reply:
            raise BusError("unit-unavailable", "StartTransientUnit returned no object path")
        return reply[0]

    def manager_identity(self, deadline=None):
        """Return the manager's coarse identity (version, architecture, bus name)."""
        body = self._call(SYSTEMD_OBJECT, PROPERTIES, "GetAll", "s",
                          (SYSTEMD_MANAGER,), deadline=deadline)
        values = body[0] if body and isinstance(body[0], dict) else {}
        return {
            "version": decode_property("Version", values.get("Version")),
            "architecture": decode_property("Architecture", values.get("Architecture")),
            "bus_name": self._manager_token,
        }

    def subscribe_reloading(self, deadline=None):
        """Arm local latch, acknowledged bus match and owned Manager subscription."""
        from jeepney.bus_messages import MatchRule, message_bus
        try:
            bus_rule = MatchRule(type='signal', sender=SYSTEMD_BUS_NAME,
                                 interface=SYSTEMD_MANAGER, member='Reloading')
            local_rule = MatchRule(type='signal', interface=SYSTEMD_MANAGER,
                                  member='Reloading')
            self._reload_handle = self._connection.filter(local_rule, queue=_InvalidationLatch(self))
            reply = self._exchange(message_bus.AddMatch(bus_rule), self._timeout(deadline))
            self._unwrap_msg(reply)  # daemon reply is not manager identity
            self._call(SYSTEMD_OBJECT, SYSTEMD_MANAGER, 'Subscribe', deadline=deadline)
            self._reload_subscribed = True
            if self._reload_lost or self._reloading:
                raise BusError('bus-subscription-failed', 'invalidation during subscription')
            return True
        except Exception as exc:
            self._reload_lost = True
            raise BusError('bus-subscription-failed', 'cannot arm manager observation') from exc

    def _drain_signals(self, deadline=None):
        if self._reload_handle is None:
            return
        for _ in range(4096):
            if deadline is not None and time.monotonic() >= deadline:
                self._reload_lost = True
                return
            try:
                conn = self._connection
                if hasattr(conn, 'sock'):
                    message = conn.receive(timeout=0)
                    self._wire_bytes += len(message.serialise())
                    if self._wire_bytes > self._wire_cap:
                        self._reload_lost = True
                        return
                    for item in conn._filters.matches(message):
                        item.queue.append(message)
                else:
                    conn.recv_messages(timeout=0)
            except TimeoutError:
                parser = getattr(self._connection, 'parser', None)
                if parser is not None and parser.buf.bytes_buffered:
                    self._reload_lost = True  # partial frame is not an empty barrier
                return
            except Exception:
                self._reload_lost = True
                return
        # A drain limit is lack of observation, never an empty queue.
        self._reload_lost = True

    def reloading_observed(self, deadline=None):
        if not self._reload_subscribed:
            return self._reload_lost
        self._drain_signals(deadline)
        return self._reloading or self._reload_lost

    def final_guard(self, identity, deadline):
        if self.manager_identity(deadline) != identity:
            self._reload_lost = True
        # Last receiving operation. No protocol call is allowed after this guard.
        if self.reloading_observed(deadline) or time.monotonic() >= deadline:
            raise BusError('manager-proof-withdrawn', 'final observation invalid or exhausted')

    def release_all(self, deadline=None):
        # Disconnect releases bus references. No Unref exchanges after the guard.
        self._retained.clear()
        self._released = True
        try:
            self._connection.close()
        except (OSError, AttributeError):
            pass


def _is_terminal(record):
    """A unit record is terminal when it is inactive or failed with no main PID.

    A forced controller stop may end ``failed``/signal, which the plan explicitly
    distinguishes from the launcher's successful staged exit; callers that require a
    *normal* exit check ``Result``/``ExecMain*`` themselves.
    """
    return (record.get("ActiveState") in ("inactive", "failed")
            and record.get("MainPID", "0") == "0")


def retained_terminal_record(owner, unit, invocation_id, deadline, *,
                             properties=TERMINAL_PROPERTIES, require_terminal=True):
    """Read and validate the retained record for exactly one invocation.

    A mismatched or missing activation identity, an unobservable record or (by
    default) a record that is not terminal fails closed: the retained evidence is
    only usable when it names the exact admitted invocation *and* shows the owned
    unit has ended, so a restarted/reused unit -- or a live same-ID record -- cannot
    masquerade as the admitted attempt. Terminal includes both a clean ``inactive``
    exit and a forced ``failed``/signal exit; the caller decides which it accepts.
    """
    if owner is None:
        raise BusError("bus-unavailable", "no retained bus owner for the accepted profile")
    if not invocation_id:
        raise BusError("retained-invocation-missing", "recorded invocation identity required")
    if deadline is not None and time.monotonic() >= deadline:
        raise BusError("bus-deadline", "deadline before retained observation")
    values = owner.properties(unit, tuple(properties), deadline)
    if values.get("InvocationID") != invocation_id:
        raise BusError("retained-invocation-mismatch",
                       "retained record does not name the admitted invocation")
    if require_terminal:
        if not _is_terminal(values):
            raise BusError("retained-not-terminal",
                           "retained record is not terminal for the admitted invocation")
        if values.get("ControlGroup") is None:
            raise BusError("retained-group-unknown",
                           "retained record neither names nor releases its cgroup")
    return values


def retained_unit_record(owner, unit, names, deadline):
    """Read a retained non-service unit record (e.g. the aggregate slice).

    Slices carry no ``InvocationID``; the caller validates the returned
    properties explicitly. A missing owner or deadline still fails closed.
    """
    if owner is None:
        raise BusError("bus-unavailable", "no retained bus owner for the accepted profile")
    if deadline is not None and time.monotonic() >= deadline:
        raise BusError("bus-deadline", "deadline before retained observation")
    return owner.properties(unit, tuple(names), deadline)


def released_group_evidence(record, group, *, observed_at=None):
    """Build the completion evidence for a released/empty owned unit group.

    The record must already have been validated as terminal for the exact
    invocation (`retained_terminal_record`) *and* must itself show the observed
    empty ``ControlGroup`` -- systemd releases the path only when the group was
    empty, and a missing property is not emptiness. The cached CPU counter is
    retained; final memory/pids are recorded ``unavailable`` with provenance.
    """
    if not isinstance(record, dict):
        raise BusError("released-group-unproven", "no retained record for the released group")
    if record.get("ControlGroup") != "":
        raise BusError("released-group-unproven",
                       "retained record does not show an observed empty ControlGroup")
    if not _is_terminal(record) or record.get("MainPID") != "0":
        raise BusError("released-group-unproven",
                       "retained record is not terminal; release not proven")
    cpu_nsec = parse_cached_cpu_nsec(record.get("CPUUsageNSec"))
    return {
        "cgroup": group,
        "group_released": True,
        "populated": False,
        "leader_exited": True,
        # Kept in microseconds for parity with the raw-group parser.
        "usage_usec": None if cpu_nsec is None else cpu_nsec // 1000,
        "cpu_usage_nsec": cpu_nsec,
        "cpu_source": "manager-cached" if cpu_nsec is not None else "unavailable",
        # systemd prunes the group, so these raw counters are gone. Unavailable
        # is explicit and is never substituted by zero or a pre-exit sample.
        "memory_current": None,
        "pids_current": None,
        "memory_source": "unavailable",
        "pids_source": "unavailable",
        "observed_at": time.monotonic() if observed_at is None else observed_at,
    }


def released_slice_evidence(record, group, *, observed_at=None):
    """Retained coverage evidence for a released aggregate slice.

    A released aggregate must be proven from its own retained record (observed
    empty ``ControlGroup`` and inactive state), never inferred from a vanished
    directory. It records no CPU counter because the aggregate is intentionally
    not summed into the attempt total; final memory/pids are explicit unavailable.
    """
    if not isinstance(record, dict) or record.get("ControlGroup") != "":
        raise BusError("released-aggregate-unproven",
                       "retained slice record does not show an observed empty ControlGroup")
    if not _is_terminal(record):
        raise BusError("released-aggregate-unproven",
                       "retained slice record is not terminal")
    return {
        "cgroup": group,
        "group_released": True,
        "scope": "aggregate",
        "populated": False,
        "leader_exited": True,
        "usage_usec": None,
        "cpu_usage_nsec": None,
        "cpu_source": "unavailable",
        "memory_current": None,
        "pids_current": None,
        "memory_source": "unavailable",
        "pids_source": "unavailable",
        "observed_at": time.monotonic() if observed_at is None else observed_at,
    }


def open_owner(scope="system", deadline=None):
    """Open the retained bus owner for the accepted deployment, or fail closed."""
    return JeepneyBusUnitOwner(scope=scope, deadline=deadline)
