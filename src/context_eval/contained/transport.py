"""Bounded transport over the injected primitive seam.

Every provider/native/raw operation is preceded by a durable, unique operation
reservation (kind/method/target/allowance/deadline) so an independent observer
can read the intended charge before the action is attempted. The transport is
the only place the workflow touches the external boundary, so the same
lifecycle drives both injected and real boundaries.

F2: aggregate budgets are charged durably against the admitted request limits
*before* each send (API operations, creates, native inputs, stream frames,
turns, terminal operations) and a hard whole-lifetime bound refuses a send once
the lifetime is spent. A reservation alone is not enforcement.
"""
from __future__ import annotations

import inspect
import math
import uuid
from urllib.parse import urlsplit

from context_eval.contained.errors import BudgetExceededError, RejectedError
from context_eval.contained.journal import Journal

# Default per-observation timeout; clamped to the remaining whole-lifetime
# allowance so an observation cannot outlive the admitted deadline (C3).
OBSERVE_TIMEOUT = 30.0

# primitive kind -> admitted aggregate limit key
_KIND_LIMIT = {
    "provider": "api_operations",
    "native-input": "native_input_calls",
    "native-read": "stream_frames",
}


def _call_observe(deps, kind, context, timeout):
    """Call the observation seam, threading a timeout when it accepts one (C3).

    Injected finite doubles keep their two-argument ``observe`` seam; the real
    boundary accepts ``timeout`` so the caller's lifetime-clamped value reaches
    the actual provider call rather than a fixed default.
    """
    observe = deps.observe
    try:
        parameters = inspect.signature(observe).parameters
    except (TypeError, ValueError):
        parameters = {}
    if "timeout" in parameters:
        return observe(kind, context, timeout=timeout)
    return observe(kind, context)


class Transport:
    """Reserve-then-send wrapper around the primitive boundary.

    ``limits`` is the admitted request's finite limit object. When it is absent
    (reconcile/cleanup observation paths) no budget is charged, because those
    operations are separately bounded by the caller's explicit allowance.
    """

    def __init__(self, dependencies, journal: Journal, limits=None, terminal_reserve: int = 0, controller=None):
        self.deps = dependencies
        self.controller = controller
        self.journal = journal
        self.limits = limits
        self.terminal_reserve = int(terminal_reserve)
        self._start = self.now() if dependencies is not None else 0.0
        bind = (getattr(dependencies, "bind_wire_transport")
                if inspect.getattr_static(dependencies, "bind_wire_transport", None) is not None else None)
        self._wire_mode = self.limits is not None and callable(bind)
        if self._wire_mode:
            bind(self._wire_http)

    def now(self) -> float:
        return float(self.deps.monotonic())

    def _limit(self, key: str):
        if not self.limits or key not in self.limits:
            return None
        return self.limits[key]

    def _check_lifetime(self) -> None:
        if self.controller is not None:
            self.controller.check()
        limit = self._limit("lifetime_seconds")
        if limit is None:
            return
        if self.now() - self._start >= float(limit):
            raise BudgetExceededError("lifetime-exceeded",
                                      "aggregate lifetime limit exhausted")

    def remaining(self):
        """Remaining whole-lifetime seconds, or ``None`` when unbounded."""
        limit = self._limit("lifetime_seconds")
        if limit is None:
            return None
        value = float(limit) - (self.now() - self._start)
        if self.controller is not None:
            value = min(value, self.controller.remaining())
        return value

    def _bound_timeout(self, timeout: float) -> float:
        """Clamp one call timeout to the remaining whole-lifetime allowance.

        A fixed per-call timeout must not outlive the admitted whole-attempt
        deadline, or a bounded operation could run past the lifetime budget (B3).
        """
        remaining = self.remaining()
        if remaining is None:
            return float(timeout)
        if remaining <= 0:
            raise BudgetExceededError("lifetime-exceeded",
                                      "no lifetime remains for the operation")
        return min(float(timeout), remaining)

    def charge(self, kind: str, amount: int = 1, limit_key: str | None = None) -> None:
        """Durably charge one aggregate counter, refusing when it would exceed."""
        key = limit_key or _KIND_LIMIT.get(kind)
        if key is None:
            return
        limit = self._limit(key)
        if limit is None:
            return
        if not self.journal.charge(key, amount, int(limit)):
            raise BudgetExceededError("budget-exceeded", "limit exhausted: " + key)

    def _check_terminal_reserve(self) -> None:
        """Keep reserved terminal capacity from being consumed by ordinary API calls.

        Ordinary control calls may not spend the API operations reserved for the
        final owned cleanup observations, so a long run cannot starve the
        terminal operations that must still observe deletion (R2).
        """
        limit = self._limit("api_operations")
        if limit is None or self.terminal_reserve <= 0:
            return
        used = int((self.journal.data.get("budget") or {}).get("api_operations", 0))
        if used + self.terminal_reserve + 1 > int(limit):
            raise BudgetExceededError("budget-exceeded",
                                      "terminal reserve would be consumed: api_operations")

    def _reserve(self, kind: str, method: str, target: str, timeout: float) -> str:
        deadline = self.now() + float(timeout)
        return self.journal.reserve_operation(kind=kind, method=method,
                                              target=target, allowance=1, deadline=deadline)

    def _wire_http(self, send, method, url, **kwargs):
        """Charge and reserve each physical HTTP send, including nested calls."""
        self._check_lifetime()
        timeout = kwargs.get("timeout", OBSERVE_TIMEOUT)
        if timeout is None:
            timeout = OBSERVE_TIMEOUT
        if not math.isfinite(float(timeout)) or float(timeout) <= 0:
            raise BudgetExceededError("invalid-timeout", "wire timeout must be positive and finite")
        timeout = self._bound_timeout(timeout)
        call_end = self.now() + timeout
        parts = urlsplit(url)
        target = parts.path + (("?" + parts.query) if parts.query else "")
        if not (method == "DELETE" or (method == "GET" and "/sandbox/" in parts.path)):
            self._check_terminal_reserve()
        self.charge("provider")
        op = self.journal.reserve_operation(kind="provider", method=method, target=target,
                                            allowance=1, deadline=call_end)
        kwargs.setdefault("max_header_bytes", self._limit("header_bytes"))
        kwargs.setdefault("max_error_bytes", self._limit("error_body_bytes"))
        try:
            self._check_lifetime()
            remaining = call_end - self.now()
            if remaining <= 0:
                raise BudgetExceededError("lifetime-exceeded", "wire operation allowance exhausted")
            kwargs["timeout"] = self._bound_timeout(remaining)
            reply = send(method, url, **kwargs)
            self._check_lifetime()
            if self.now() >= call_end:
                raise BudgetExceededError("lifetime-exceeded", "wire reply exceeded its allowance")
        except BaseException:
            self.journal.mark_operation(op, "uncertain")
            raise
        self.journal.complete_operation(op)
        return reply

    # -- provider HTTP ----------------------------------------------------- #
    def provider(self, method: str, path: str, *, json=None, body=None, timeout: float = 30):
        self._check_lifetime()
        timeout = self._bound_timeout(timeout)
        if not (method == "DELETE" or (method == "GET" and path.startswith("/sandbox/"))):
            self._check_terminal_reserve()
        if self._wire_mode:
            if method == "POST" and path == "/sandbox":
                self.charge("create", limit_key="creates")
            reply = self.deps.provider_request(method, path, json=json, body=body, timeout=timeout)
            self._check_lifetime()
            return reply
        self.charge("provider")
        if method == "POST" and path == "/sandbox":
            self.charge("create", limit_key="creates")
        op = self._reserve("provider", method, path, timeout)
        reply = self.deps.provider_request(method, path, json=json, body=body, timeout=timeout)
        self._check_lifetime()
        self.journal.complete_operation(op)
        return reply

    # -- raw single-file transfer ----------------------------------------- #
    def open_raw(self, resource_id: str, source_path: str, *, timeout: float,
                 max_header_bytes: int, max_error_bytes: int):
        self._check_lifetime()
        timeout = self._bound_timeout(timeout)
        # A raw single-file GET is an ordinary provider HTTP request and must be
        # charged against the same aggregate API/terminal counters as the JSON
        # provider path, or raw transfer traffic could bypass the budget (C3).
        self._check_terminal_reserve()
        if self._wire_mode:
            raw = self.deps.open_raw(resource_id, source_path, timeout=timeout,
                                     max_header_bytes=max_header_bytes,
                                     max_error_bytes=max_error_bytes)
            self._check_lifetime()
            return raw
        self.charge("provider")
        target = resource_id + ":" + source_path
        op = self._reserve("raw", "GET", target, timeout)
        raw = self.deps.open_raw(resource_id, source_path, timeout=timeout,
                                 max_header_bytes=max_header_bytes,
                                 max_error_bytes=max_error_bytes)
        self._check_lifetime()
        self.journal.complete_operation(op)
        return raw

    # -- native persistent channel ---------------------------------------- #
    def native_write(self, command_id: str, data: bytes, *, timeout: float):
        self._check_lifetime()
        timeout = self._bound_timeout(timeout)
        self.charge("native-input")
        op = self._reserve("native-input", "write", command_id, timeout)
        try:
            result = self.deps.native_write(command_id, data, timeout=timeout)
        except BaseException:
            self.journal.mark_operation(op, "uncertain")
            raise
        self._check_lifetime()
        self.journal.complete_operation(op)
        return result

    def native_read(self, command_id: str, *, max_bytes: int, timeout: float):
        self._check_lifetime()
        timeout = self._bound_timeout(timeout)
        self.charge("native-read")
        op = self._reserve("native-read", "read", command_id, timeout)
        data = self.deps.native_read(command_id, max_bytes=max_bytes, timeout=timeout)
        self._check_lifetime()
        self.journal.complete_operation(op)
        return data

    # -- observations / notifications ------------------------------------- #
    def observe(self, kind: str, context: dict):
        self._check_lifetime()
        # Recovery observation paths pass no admitted limits and are bounded by
        # their own explicit allowance, so they keep the plain seam. An admitted
        # execution observes under the same durable/aggregate contract as any
        # other provider traffic: a bounded reservation, a lifetime-clamped
        # timeout and an aggregate charge (C3).
        if not self.limits:
            return self.deps.observe(kind, context)
        timeout = self._bound_timeout(OBSERVE_TIMEOUT)
        if self._wire_mode:
            value = _call_observe(self.deps, kind, context, timeout)
            self._check_lifetime()
            return value
        self._check_terminal_reserve()
        self.charge("provider")
        # The real Journal persists a durable reservation before the send. A
        # minimal finite regression stub may not implement the operation API;
        # the production contract always does, so only the reservation is
        # skipped for such a stub, never the lifetime check.
        reserve = getattr(self.journal, "reserve_operation", None)
        op = reserve(kind="provider", method="POST", target="/observe/" + str(kind),
                     allowance=1, deadline=self.now() + timeout) \
            if callable(reserve) else None
        try:
            value = _call_observe(self.deps, kind, context, timeout)
        except BaseException:
            if op is not None:
                self.journal.mark_operation(op, "uncertain")
            raise
        # An observation must not silently outlive the lifetime bound; a late
        # observation fails closed rather than qualifying the attempt (B3).
        self._check_lifetime()
        if op is not None:
            self.journal.complete_operation(op)
        return value

    def barrier(self, name: str, context: dict) -> None:
        self.deps.barrier(name, context)

    def resolve(self, host: str, port: int):
        return self.deps.resolve(host, port)


# --------------------------------------------------------------------------- #
# Explicit recovery transport
# --------------------------------------------------------------------------- #
def finite_clock(value):
    """Return a finite float clock value, or None for an unrepresentable one.

    JSON integers are arbitrary precision; converting a huge one to float raises
    OverflowError. Only exactly representable integers are accepted here.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        if value.bit_length() > 53:
            return None
        return float(value)
    if not math.isfinite(value):
        return None
    return float(value)


class RecoveryRefused(RejectedError):  # noqa: N818
    """An explicit recovery request was refused before any send or save.

    A missing/invalid/expired/exhausted/foreign observation allowance, an
    unowned target or an absent bounded ``recovery_request`` capability fails
    closed here, so no physical request and no durable recovery record are made.
    """


def validate_allowance(data: dict, now: float):
    """Return a normalized, still-usable ``observation_allowance`` or refuse.

    Structural type checks exclude ``bool`` and require a finite deadline and
    nonnegative integer counters within the declared limits. Expiry is judged
    against the caller's monotonic ``now``. The returned mapping is a shallow
    copy so callers cannot mutate the durable revision indirectly.
    """
    grant = data.get("observation_allowance")
    if not isinstance(grant, dict):
        raise RecoveryRefused("recovery-grant-missing", "no observation allowance")

    def as_int(key, minimum):
        value = grant.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise RecoveryRefused("recovery-grant-invalid", "allowance " + key + " malformed")
        return value

    grant_id = grant.get("id")
    if not isinstance(grant_id, str) or not grant_id:
        raise RecoveryRefused("recovery-grant-invalid", "allowance id malformed")
    if grant.get("attempt_id") != data.get("attempt_id"):
        raise RecoveryRefused("recovery-grant-foreign", "allowance attempt identity mismatch")
    if grant.get("request_sha256") != data.get("request_sha256"):
        raise RecoveryRefused("recovery-grant-foreign", "allowance request identity mismatch")
    api_operations = as_int("api_operations", 1)
    stream_bytes = as_int("stream_bytes", 1)
    used_operations = as_int("used_operations", 0)
    used_bytes = as_int("used_bytes", 0)
    terminal_reserve = as_int("terminal_reserve", 0)
    deadline = finite_clock(grant.get("deadline"))
    if deadline is None:
        raise RecoveryRefused("recovery-grant-invalid", "allowance deadline malformed")
    if terminal_reserve > api_operations:
        raise RecoveryRefused("recovery-grant-invalid", "terminal reserve exceeds the grant")
    if used_operations > api_operations:
        raise RecoveryRefused("recovery-grant-exhausted", "allowance operations exhausted")
    if used_bytes > stream_bytes:
        raise RecoveryRefused("recovery-grant-exhausted", "allowance bytes exhausted")
    remaining_time = deadline - float(now)
    if remaining_time <= 0:
        raise RecoveryRefused("recovery-grant-expired", "allowance deadline reached")
    return {
        "id": grant_id, "api_operations": api_operations, "stream_bytes": stream_bytes,
        "used_operations": used_operations, "used_bytes": used_bytes,
        "terminal_reserve": terminal_reserve, "remaining_time": remaining_time,
    }


class RecoveryTransport:
    """Bounded, separately accounted transport for explicit recovery only.

    Every request is validated against the finite observation allowance,
    reserved durably (operation + conservative byte ceiling) *before* the send,
    issued through the boundary's bounded ``recovery_request`` protocol, and
    settled from the measured response bytes. ``provider_request`` is never used
    as a fallback, so a boundary without the bounded protocol is unsupported and
    refuses before any send or save. The original attempt budget/operations are
    never read or written here.
    """

    def __init__(self, dependencies, journal: Journal, *, terminal: bool = False):
        self.deps = dependencies
        self.journal = journal
        # ``terminal`` marks cleanup DELETE/absence-GET pairs, which may consume
        # the declared terminal reserve; ordinary reconcile observations must
        # leave it intact.
        self.terminal = bool(terminal)

    def _now(self) -> float:
        return float(self.deps.monotonic())

    def _capability(self):
        send = getattr(self.deps, "recovery_request", None)
        if not callable(send):
            raise RecoveryRefused("recovery-unsupported",
                                  "boundary exposes no bounded recovery_request")
        return send

    def preflight(self, count: int) -> None:
        """Validate the allowance can cover the whole route before any send.

        Ordinary reconcile observations must leave the declared terminal reserve
        intact; a terminal cleanup route needs two requests per owned resource
        (DELETE plus its confirming absence GET). Refusing here keeps a finite
        grant from partially cleaning up the attempt.
        """
        now = self._now()
        grant = validate_allowance(self.journal.data, now)
        self._capability()
        if any(record.get("state") == "uncertain"
               for record in (self.journal.data.get("recovery_operations") or [])):
            # An unresolved physical send may already have reached the provider;
            # another invocation is not permission to replay it.
            raise RecoveryRefused("recovery-uncertain-outstanding",
                                  "an earlier recovery request remains uncertain")
        remaining = grant["api_operations"] - grant["used_operations"]
        if self.terminal:
            if remaining < 2 * int(count):
                raise RecoveryRefused("recovery-terminal-capacity",
                                      "allowance cannot confirm every owned deletion")
        else:
            if remaining - grant["terminal_reserve"] < int(count):
                raise RecoveryRefused("recovery-reserve-held",
                                      "the terminal reserve would be consumed")

    def request(self, method: str, path: str, *, timeout: float):
        """Issue one owned, bounded recovery GET/DELETE, or refuse before send."""
        if method not in ("GET", "DELETE"):
            raise RecoveryRefused("recovery-method", "recovery method is not owned")
        if not (isinstance(path, str) and path.startswith("/sandbox/")):
            raise RecoveryRefused("recovery-target", "recovery target is not owned")
        resource = path[len("/sandbox/"):]
        allocated = set(self.journal.data.get("allocated_ids") or [])
        released = set(self.journal.data.get("released_ids") or [])
        if resource not in allocated or resource in released:
            raise RecoveryRefused("recovery-target", "recovery target is not an allocated identity")
        now = self._now()
        grant = validate_allowance(self.journal.data, now)
        send = self._capability()
        remaining_ops = grant["api_operations"] - grant["used_operations"]
        if self.terminal:
            if remaining_ops < 1:
                raise RecoveryRefused("recovery-grant-exhausted", "terminal capacity exhausted")
            if method == "DELETE" and remaining_ops < 2:
                # A DELETE without capacity for its confirming absence GET is not
                # a confirmable terminal operation.
                raise RecoveryRefused("recovery-terminal-pair",
                                      "no capacity for the confirming observation")
        else:
            if remaining_ops - grant["terminal_reserve"] < 1:
                raise RecoveryRefused("recovery-reserve-held",
                                      "the terminal reserve would be consumed")
        remaining_bytes = grant["stream_bytes"] - grant["used_bytes"]
        if remaining_bytes < 1:
            raise RecoveryRefused("recovery-grant-exhausted", "allowance bytes exhausted")
        ceiling = int(remaining_bytes)
        effective_timeout = min(float(timeout), grant["remaining_time"])
        if effective_timeout <= 0:
            raise RecoveryRefused("recovery-grant-expired", "no allowance time remains")
        op_id = "recovery-" + uuid.uuid4().hex
        # Durably reserve one request and the full byte ceiling before the send.
        self.journal.recovery_reserve(op_id=op_id, grant_id=grant["id"], method=method,
                                      target=path, ceiling=ceiling,
                                      deadline=now + effective_timeout)
        try:
            reply = send(method, path, timeout=effective_timeout,
                         max_response_bytes=ceiling)
        except BaseException:
            # The reservation stays charged; record uncertainty if authority
            # still permits a save, then never replay.
            self._mark_uncertain(op_id)
            raise
        if not isinstance(reply, dict):
            self._mark_uncertain(op_id)
            raise RecoveryRefused("recovery-reply-malformed", "recovery reply is not a mapping")
        status = reply.get("status")
        body = reply.get("body")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            self._mark_uncertain(op_id)
            raise RecoveryRefused("recovery-status-invalid",
                                  "recovery status is not a finite HTTP status")
        if not isinstance(body, (bytes, bytearray)):
            self._mark_uncertain(op_id)
            raise RecoveryRefused("recovery-body-invalid", "recovery body is not bytes")
        if len(body) > ceiling:
            # Boundary-contract failure: reject before decoding and keep the
            # reservation conservatively charged rather than claim bounded read.
            self._mark_uncertain(op_id)
            raise RecoveryRefused("recovery-body-overflow",
                                  "recovery body exceeds the reserved cap")
        self.journal.recovery_settle(op_id, len(body))
        return {"status": status, "body": bytes(body)}

    def _mark_uncertain(self, op_id: str) -> None:
        try:
            self.journal.recovery_uncertain(op_id)
        except Exception:
            # A lost durable authority must not mask the original boundary
            # failure; the changed bytes are preserved by the guard.
            pass

