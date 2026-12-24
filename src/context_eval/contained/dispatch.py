"""Schema-2 dispatch for inspect / execute / reconcile / cleanup.

The maintained command keeps its CLI verbs and produces one versioned response
envelope per operation. Inspection is local only; execution requires an
admitted request and an explicit release; reconciliation observes already-owned
state without allocating or replaying a turn; cleanup deletes only
journal-owned identities after validating a matching artifact-bound
acknowledgment.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import time
from pathlib import Path

from context_eval.contained import controller_storage
from context_eval.contained.codec import codec_for
from context_eval.contained.errors import BoundaryError, IncompleteError, error
from context_eval.contained.journal import (
    Journal,
    JournalAuthorityLost,
    JournalError,
    JournalMissing,
    canonical_bytes,
)
from context_eval.contained.safety import read_bounded, safe_relative
from context_eval.contained.transport import (
    RecoveryRefused,
    RecoveryTransport,
    finite_clock,
    validate_allowance,
)
from context_eval.contained.validation import CAPABILITY_GAPS, admit_request
from context_eval.contained.workflow import ExecuteWorkflow

SCHEMA_VERSION = 2


def _request_sha(request) -> str | None:
    try:
        return hashlib.sha256(canonical_bytes(request)).hexdigest()
    except (TypeError, ValueError):
        return None


def _envelope(operation, status, attempt_id, request_sha, errors, record):
    return {
        "schema_version": SCHEMA_VERSION,
        "operation": operation,
        "status": status,
        "attempt_id": attempt_id,
        "request_sha256": request_sha,
        "errors": list(errors),
        "record": record,
    }


def _attempt_id_of(request):
    if isinstance(request, dict):
        value = request.get("attempt_id")
        if isinstance(value, str):
            return value
    return None


def _reject_constant(token):
    raise ValueError("nonstandard JSON constant: " + token)


def strict_json_loads(raw):
    """Parse a request, refusing NaN/Infinity/-Infinity (AC101)."""
    return json.loads(raw, parse_constant=_reject_constant)


def parse_rejection(operation, raw):
    """Envelope for request bytes that are not strict JSON.

    No attempt identity or request digest is reported: nothing was parsed. When
    a lax parse still shows non-finite limit values, they are named too so the
    refusal states the limit class that failed.
    """
    errors = [error("invalid-request", "parse", "request is not strict JSON")]
    try:
        lax = json.loads(raw)
    except ValueError:
        lax = None
    limits = lax.get("limits") if isinstance(lax, dict) else None
    if isinstance(limits, dict):
        for key in sorted(limits):
            value = limits[key]
            if isinstance(value, float) and not math.isfinite(value):
                errors.append(error("invalid-limit", "admission", "limit not finite: " + str(key)))
    record = ({"admission": None, "capability_gaps": list(CAPABILITY_GAPS),
               "candidate": None, "qualified": False} if operation == "inspect" else None)
    return _envelope(operation, "rejected", None, None, errors, record)


def sealed_admission(request, sealed_digest):
    """Trusted admission barrier: the sealed launch digest must match the request.

    The launcher seals the canonical digest of the *original* frozen request at
    launch and passes it to the controller over a read-only descriptor; the
    controller recomputes the digest from its own request bytes and compares. A
    missing/mismatched/absent sealed digest fails closed before any mutation or
    outbound request (R2/F4). The digest is never read from the request itself.
    """
    expected = _request_sha(request) if isinstance(request, dict) else None
    if not isinstance(sealed_digest, str) or not sealed_digest or not expected \
            or sealed_digest != expected:
        return error("sealed-request-mismatch", "admission",
                     "sealed launch digest does not match the original request")
    return None


def _owned_observation(reply, resource_id, source):
    """Decode one bounded owned recovery reply into a recovery observation.

    An observation is *established* only when the reply proves the requested
    owned resource's state: a successful (2xx) GET must carry a well-formed JSON
    object whose string ``id`` names exactly the requested resource (an explicit
    ``absent`` marker on that matching body is owned absence); an approved
    ``404`` — including an empty body — is owned absence. Every other outcome
    (invalid JSON, a missing/non-string/mismatched identity, or a non-2xx/non-404
    status, e.g. a 5xx or redirect) is a response failure that establishes
    nothing, so ``established`` stays false and the caller fails closed instead
    of inventing a matching identity, a usable state or a deletion. A mismatched
    string identity is additionally flagged ``foreign``.

    The decode is bounded by the admitted response-byte cap, but a small body can
    still nest past the JSON decoder's recursion stack. ``RecursionError`` is the
    parse-failure class for that case and is normalized here to the same "no
    usable value" outcome as invalid JSON, so a bounded malformed/unusable body
    can never escape the recovery envelope as a raw exception through either
    caller (``reconcile_attempt`` or ``cleanup_attempt``); the status/identity
    logic below then fails closed per status.
    """
    status = reply.get("status")
    observation = {"id": resource_id, "state": None, "source": source,
                   "status": status, "established": False}
    try:
        value = json.loads(reply.get("body"))
    except (TypeError, ValueError, RecursionError):
        value = None
    if status == 404:
        # Explicitly approved owned-404 normalization: a 404 establishes owned
        # absence even with an empty body, but a body naming a different
        # identity is still foreign and fails closed.
        observation["established"] = True
        observation["absent"] = True
        if isinstance(value, dict) and isinstance(value.get("id"), str) \
                and value.get("id") != resource_id:
            observation["foreign"] = True
        return observation
    if isinstance(status, int) and not isinstance(status, bool) \
            and 200 <= status < 300:
        if isinstance(value, dict):
            identity = value.get("id")
            if isinstance(identity, str) and identity:
                if identity != resource_id:
                    observation["foreign"] = True
                else:
                    observation["established"] = True
                    observation["id"] = identity
                    if value.get("absent") is True:
                        observation["absent"] = True
                    else:
                        observation["state"] = value.get("state")
        # A malformed successful body leaves ``established`` false.
        return observation
    # A non-2xx/non-404 response (server error or redirect) is never a usable
    # observation and never owned absence.
    return observation


# --------------------------------------------------------------------------- #
# inspect
# --------------------------------------------------------------------------- #
def inspect_request(request, *, dependencies=None):
    """Local admission only: no provider, credential, journal or native call."""
    injected = dependencies is not None
    errors, admission = admit_request(request, injected=injected)
    request_sha = _request_sha(request) if isinstance(request, dict) else None
    if errors:
        record = {"admission": None, "capability_gaps": list(CAPABILITY_GAPS),
                  "candidate": None, "qualified": False}
        return _envelope("inspect", "rejected", _attempt_id_of(request), request_sha, errors, record)
    admission = dict(admission)
    admission["request_sha256"] = request_sha
    record = {"admission": admission, "capability_gaps": list(CAPABILITY_GAPS),
              "candidate": None, "qualified": False}
    return _envelope("inspect", "admitted", admission["attempt_id"], request_sha, [], record)


# --------------------------------------------------------------------------- #
# execute
# --------------------------------------------------------------------------- #
def _default_boundary(request):
    from context_eval.contained.daytona import DaytonaBoundary

    return DaytonaBoundary.from_request(request)


def _local_controller_handles(dependencies):
    """Read the optional local controller observation handles.

    A boundary may fail closed on unexpected attribute access; an absent handle
    means "no local controller observer" rather than an error. Both handles are
    required together.
    """
    try:
        manager = getattr(dependencies, "controller_manager")
        quota = getattr(dependencies, "controller_quota")
    except (AttributeError, AssertionError):
        return None, None
    if manager is None or quota is None:
        return None, None
    return manager, quota


def _resolve_controller_context(request, dependencies):
    """Resolve and validate the LOCAL controller context before any allocation.

    Returns ``(supervisor, error)``. The accepted readiness observation is the
    complete, matched local controller contract: the observed service/cgroup
    identity, effective limits and counters plus the observed project-quota
    identity, enforcement and headroom. A bare or partial ``{enforced: true}``
    claim is *not* an observation (F3). An injected boundary that does not supply
    local ``controller_manager``/``controller_quota`` handles therefore rejects;
    the real supervised path observes the host directly. The resolved supervisor
    is *returned* (not discarded) so the workflow can route storage admission
    through the same observed object, and the check runs before the workflow
    allocates anything so an unenforced/unobserved controller cannot be preceded
    by an outbound request (B3/R5/RC20, R2, F4).
    """
    limits = request.get("limits") if isinstance(request, dict) else None
    from context_eval.contained.supervisor import Supervisor, SupervisorError

    # Bind the canonical SHA-256 of the *original* frozen request as a separate
    # comparison input. The observed launch identity is compared against this
    # digest; the request object is never mutated to carry its own hash and an
    # absent/arbitrary ``request_sha256`` field is never trusted (R2). A request
    # that cannot be canonicalized yields ``None`` and therefore fails closed.
    binding = dict(limits) if isinstance(limits, dict) else {}
    binding["request_sha256"] = _request_sha(request) if isinstance(request, dict) else None

    manager, quota = _local_controller_handles(dependencies)
    if manager is not None and quota is not None:
        try:
            supervisor = Supervisor.from_observers(binding, manager=manager, quota=quota)
            supervisor.require_enforceable()
        except SupervisorError as exc:
            return None, error(exc.code, "admission", exc.message)
        return supervisor, None
    if dependencies is None:
        # Real supervised path: observe the host's local controller contract.
        from context_eval.contained.quota import ResourcePrerequisiteError, build_supervisor
        try:
            supervisor = build_supervisor(binding)
            supervisor.require_enforceable()
        except (SupervisorError, ResourcePrerequisiteError) as exc:
            return None, error(getattr(exc, "code", "supervision-unobserved"), "admission",
                               getattr(exc, "message", str(exc)))
        return supervisor, None
    return None, error("supervision-unobserved", "admission",
                       "local controller service/quota observation unavailable")


def _controller_readiness(request, dependencies):
    """Fail-closed readiness check (see :func:`_resolve_controller_context`)."""
    _supervisor, failure = _resolve_controller_context(request, dependencies)
    return failure


def execute_request(request, receipt_path, *, dependencies=None, controller=None,
                    workflow_class=None):
    injected = dependencies is not None
    storage_admitted = False

    def emit(envelope):
        # A rejected request cannot choose a durable error destination before
        # storage admission. Injected legacy fixture entrypoints retain their
        # explicit test receipt seam; real execution uses bounded diagnostics.
        if storage_admitted:
            payload = (json.dumps(envelope) + '\n').encode()
            complete = True
            cap = int(controller.limits.get('staging_retention_bytes') or 0)
            if len(payload) > cap:
                complete = False
                envelope = _envelope('execute', 'incomplete', _attempt_id_of(request), _request_sha(request),
                                     [error('receipt-output-exceeded', 'receipt', 'full result exceeds admitted receipt capacity')],
                                     {'phase':'receipt', 'qualified':False, 'candidate':None,
                                      'evidence':'admitted attempt journal'})
                payload = (json.dumps(envelope) + '\n').encode()
            try:
                controller.write_receipt(receipt_path, payload)
            except (IncompleteError, OSError, ValueError) as exc:
                import sys
                sys.stderr.write('contained receipt unavailable: '+str(getattr(exc, 'code', 'storage-error'))[:128]+'\n')
                return False
            return complete
        elif injected and controller is None:
            _write_receipt(receipt_path, envelope)
            return True
        else:
            import sys
            sys.stderr.write('contained admission rejected: ' +
                             ','.join(str(e.get('code', 'error')) for e in envelope.get('errors', []))[:1024] + '\n')

    errors, admission = admit_request(request, injected=injected)
    request_sha = _request_sha(request) if isinstance(request, dict) else None
    attempt_id = _attempt_id_of(request)
    if errors:
        record = {"phase": "admission", "candidate": None, "qualified": False,
                  "request_sha256": request_sha}
        envelope = _envelope("execute", "rejected", attempt_id, request_sha, errors, record)
        emit(envelope)
        return 1

    # Execute requires an explicit bounded release before any outbound activity.
    release = request.get("release") or {}
    if release.get("allow_execute") is not True:
        errors = [error("missing-release", "admission", "execute release not authorized")]
        record = {"phase": "admission", "candidate": None, "qualified": False,
                  "request_sha256": request_sha}
        envelope = _envelope("execute", "rejected", attempt_id, request_sha, errors, record)
        emit(envelope)
        return 1

    # Environment variables do not establish service membership or admission.
    if not injected and controller is None:
        envelope = _envelope('execute', 'rejected', attempt_id, request_sha,
                             [error('supervision-required', 'admission', 'launch-bound controller required')],
                             {'phase':'admission', 'candidate':None, 'qualified':False})
        emit(envelope)
        return 1

    codec = codec_for(request["profile"]["harness"], request["profile"]["native_protocol"], request)
    if codec is None:
        errors = [error("unsupported-profile", "admission",
                        "no resolved native codec for this profile")]
        record = {"phase": "admission", "candidate": None, "qualified": False,
                  "request_sha256": request_sha}
        envelope = _envelope("execute", "rejected", attempt_id, request_sha, errors, record)
        emit(envelope)
        return 1

    # Controller group and durable aggregate storage prerequisites must be
    # observed before the workflow allocates anything (RC20/R5) and before any
    # remote adapter is constructed. This is a local controller duty and never
    # delegates a host-role observation to a remote provider adapter (R2): the
    # real path observes the host directly, while an injected local boundary is
    # consumed for its owned handles.
    # A controller admitted by the launcher admission barrier (observed unit
    # identity + sealed request binding) is used directly; otherwise resolve and
    # validate the local controller context now.
    if controller is None:
        controller, readiness = _resolve_controller_context(
            request, dependencies if injected else None)
    else:
        try:
            if controller.limits.get('request_sha256') != request_sha:
                raise ValueError('launch digest does not bind original request')
            controller.require_enforceable()
            readiness = None
        except (IncompleteError, OSError, ValueError, TypeError, AttributeError) as exc:
            readiness = error(getattr(exc, 'code', 'controller-unobserved'), 'admission', str(exc))
    if readiness is not None:
        record = {"phase": "admission", "candidate": None, "qualified": False,
                  "request_sha256": request_sha}
        envelope = _envelope("execute", "rejected", attempt_id, request_sha,
                             [readiness], record)
        emit(envelope)
        return 1

    try:
        controller.admit_destinations(request, receipt_path)
        storage_admitted = True
    except (IncompleteError, OSError, ValueError, TypeError, AttributeError) as exc:
        code = getattr(exc, 'code', 'controller-storage-demand')
        if code == 'controller-quota-headroom':
            # Not enough project-quota headroom for the staging copies: nothing was
            # started, and the terminal reserve is still free, so say so durably (P6).
            envelope = _envelope('execute', 'rejected', attempt_id, request_sha,
                                 [error(code, 'admission', str(exc))],
                                 {'phase':'admission', 'candidate':None, 'qualified':False})
            try:
                controller.write_refusal_receipt(
                    receipt_path, (json.dumps(envelope) + '\n').encode())
            except (IncompleteError, OSError, ValueError, TypeError, AttributeError) as write_exc:
                import sys
                sys.stderr.write('contained refusal receipt unavailable: ' +
                                 str(getattr(write_exc, 'code', 'storage-error'))[:128] + '\n')
            emit(envelope)
            return 1
        envelope = _envelope('execute', 'rejected', attempt_id, request_sha,
                             [error(code, 'admission', str(exc))],
                             {'phase':'admission', 'candidate':None, 'qualified':False})
        emit(envelope)
        return 1

    if not injected:
        try:
            dependencies = _default_boundary(request)
        except BoundaryError as exc:
            errors = [error(exc.code, "admission", exc.message)]
            record = {"phase": "admission", "candidate": None, "qualified": False,
                      "request_sha256": request_sha}
            envelope = _envelope("execute", "rejected", attempt_id, request_sha, errors, record)
            emit(envelope)
            return 1

    admission = dict(admission)
    admission["request_sha256"] = request_sha
    workflow = (workflow_class or ExecuteWorkflow)(
        request, dependencies, admission, codec, controller=controller)
    record, status, rc = workflow.run()
    if getattr(controller, 'await_external_finalization', False):
        record['workload_result'] = {'status': status, 'qualified': record.get('qualified', False)}
        record['controller_terminal'] = {'confirmed': False, 'state': 'awaiting external owner',
                                         'binding': controller.external_binding}
        record['qualified'] = False
        status = 'incomplete'
    envelope = _envelope("execute", status, attempt_id, request_sha, workflow.errors, record)
    return rc if emit(envelope) else 1


def _write_receipt(path, envelope):
    from context_eval.contained.safety import assert_no_link_ancestors, open_dir_nofollow

    target = Path(path)
    try:
        # Validate the whole ancestry, not only the leaf/immediate parent: a
        # linked earlier ancestor followed by an ordinary child must not let the
        # receipt escape the intended tree (B6).
        assert_no_link_ancestors(target)
    except ValueError as exc:
        raise BoundaryError("unsafe-receipt", str(exc)) from exc
    if target.is_symlink():
        raise BoundaryError("unsafe-receipt", "receipt path is a link")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        assert_no_link_ancestors(target)
    except ValueError as exc:
        raise BoundaryError("unsafe-receipt", str(exc)) from exc
    if parent.is_symlink() or not parent.is_dir():
        raise BoundaryError("unsafe-receipt", "receipt parent is not ordinary")
    payload = (json.dumps(envelope) + "\n").encode()
    # Descriptor-anchored exclusive create: the *whole* parent chain is opened
    # from the filesystem root with O_NOFOLLOW at every component, so an earlier
    # ancestor swapped for a link after the check cannot redirect the create,
    # and an already-existing path (including a hardlink) fails closed (C6).
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_fd = open_dir_nofollow(parent)
    try:
        try:
            fd = os.open(target.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                         0o600, dir_fd=dir_fd)
        except FileExistsError as exc:
            raise BoundaryError("unsafe-receipt",
                                "receipt already exists or is not ordinary") from exc
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)



# --------------------------------------------------------------------------- #
# explicit operator recovery inputs
# --------------------------------------------------------------------------- #
RECOVERY_GRANT_SCHEMA = "ce29-recovery-grant/v1"
# Allowance sizing (F1, breadth-01): per owned resource, one observation per
# reconcile pass plus, for each terminal pass, a DELETE and its confirming absence read. Two
# terminal passes are allowed because a provider answers the first absence read
# with ``destroying`` while the deletion completes; the second pass then confirms.
# A request owns at most the workload and the verifier sandbox.
RECOVERY_MAX_OWNED = 2
RECOVERY_TERMINAL_PASSES = 2
RECOVERY_RECONCILE_PASSES = 2


def recovery_allowance_size(owned_count: int) -> dict:
    """Operations and terminal reserve a grant needs for ``owned_count`` resources."""
    return {"api_operations": owned_count * (RECOVERY_RECONCILE_PASSES + 2 * RECOVERY_TERMINAL_PASSES),
            "terminal_reserve": owned_count * 2 * RECOVERY_TERMINAL_PASSES}


RECOVERY_LIMITS = {"api_operations": recovery_allowance_size(RECOVERY_MAX_OWNED)["api_operations"],
                   "stream_bytes": 262144,
                   "terminal_reserve": recovery_allowance_size(RECOVERY_MAX_OWNED)["terminal_reserve"],
                   "window_seconds": 300}
# ``(now + window) - now`` can exceed the window by a few ULPs in binary
# floating point (for example 300.00000000000006 at small monotonic values).
# A valid grant prepared within the window must not be refused for that
# rounding, so the bound allows exactly one millisecond of slack. The window,
# the deadline comparison and every other recovery bound are unchanged.
RECOVERY_WINDOW_TOLERANCE_SECONDS = 0.001
_INPUT_BOUND = 1 << 20


def _private_json(path, label):
    """Read one bounded, private, no-link operator input."""
    try:
        target = Path(path)
        info = target.lstat()
    except OSError as exc:
        raise RecoveryRefused("recovery-input-unavailable", label + " unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RecoveryRefused("recovery-input-unsafe", label + " is not a regular file")
    if info.st_uid not in (os.geteuid(), 0):
        raise RecoveryRefused("recovery-input-owner", label + " owner differs")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise RecoveryRefused("recovery-input-permissions", label + " is not private")
    if info.st_size > _INPUT_BOUND:
        raise RecoveryRefused("recovery-input-oversize", label + " exceeds the input bound")
    try:
        return json.loads(read_bounded(target, _INPUT_BOUND))
    except (OSError, ValueError) as exc:
        raise RecoveryRefused("recovery-input-malformed", label + " is not JSON") from exc


def _boot_id() -> str:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError as exc:
        raise RecoveryRefused("recovery-boot-unavailable", "host boot identity unavailable") from exc
    if not value or len(value) > 128:
        raise RecoveryRefused("recovery-boot-unavailable", "host boot identity malformed")
    return value


def _recovery_now(dependencies) -> float:
    clock = getattr(dependencies, "monotonic", None)
    value = clock() if callable(clock) else time.monotonic()
    now = finite_clock(value)
    if now is None:
        raise RecoveryRefused("recovery-clock-invalid", "recovery clock is not finite")
    return now


def _validate_request_identity(request, journal, attempt_id):
    if request is None:
        return None
    if isinstance(request, (str, os.PathLike)):
        request = _private_json(request, "original request")
    if not isinstance(request, dict) or request.get("attempt_id") != attempt_id:
        raise RecoveryRefused("recovery-request-foreign", "request attempt identity mismatch")
    digest = _request_sha(request)
    if digest is None or digest != journal.data.get("request_sha256"):
        raise RecoveryRefused("recovery-request-foreign", "request digest mismatch")
    return request


def _resolve_recovery_boundary(dependencies, request):
    """Return the injected boundary or build the maintained one from the request."""
    if dependencies is not None:
        return dependencies
    if request is None:
        return None
    from context_eval.contained.daytona import DaytonaBoundary
    try:
        return DaytonaBoundary.from_request(request)
    except Exception as exc:  # unresolved/admitted/endpoint contract
        raise RecoveryRefused("recovery-transport-unavailable",
                              "request does not provide an admitted recovery transport") from exc


def _grant_limits(grant):
    for key, maximum in (("api_operations", RECOVERY_LIMITS["api_operations"]),
                         ("stream_bytes", RECOVERY_LIMITS["stream_bytes"]),
                         ("terminal_reserve", RECOVERY_LIMITS["terminal_reserve"]),
                         ("window_seconds", RECOVERY_LIMITS["window_seconds"])):
        value = grant.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise RecoveryRefused("recovery-grant-invalid", "grant " + key + " malformed")
        if value > maximum:
            raise RecoveryRefused("recovery-grant-invalid",
                                  "grant " + key + " exceeds the released recovery bound")


def _install_or_check_allowance(journal, grant, dependencies, attempt_id):
    """Install one valid first grant or validate the identical existing grant."""
    if grant is None:
        return
    if isinstance(grant, (str, os.PathLike)):
        grant = _private_json(grant, "recovery grant")
    if not isinstance(grant, dict) or grant.get("schema") != RECOVERY_GRANT_SCHEMA:
        raise RecoveryRefused("recovery-grant-invalid", "grant schema is not recognized")
    grant_id = grant.get("id")
    if not isinstance(grant_id, str) or not grant_id or len(grant_id) > 128:
        raise RecoveryRefused("recovery-grant-invalid", "grant identity malformed")
    if grant.get("attempt_id") != attempt_id:
        raise RecoveryRefused("recovery-grant-foreign", "grant attempt identity mismatch")
    if grant.get("request_sha256") != journal.data.get("request_sha256"):
        raise RecoveryRefused("recovery-grant-foreign", "grant request identity mismatch")
    _grant_limits(grant)
    owned = grant.get("owned_ids")
    unreleased = [x for x in (journal.data.get("allocated_ids") or [])
                  if x not in (journal.data.get("released_ids") or [])]
    if (not isinstance(owned, list) or not owned
            or not all(isinstance(x, str) and x for x in owned)
            or len(set(owned)) != len(owned) or set(owned) != set(unreleased)):
        raise RecoveryRefused("recovery-grant-foreign",
                              "grant owned identities differ from owned authority")
    if not callable(getattr(dependencies, "recovery_request", None)):
        raise RecoveryRefused("recovery-unsupported",
                              "boundary exposes no bounded recovery_request")
    now = _recovery_now(dependencies)
    boot = _boot_id()
    if grant.get("boot_id") != boot:
        raise RecoveryRefused("recovery-grant-boot",
                              "grant belongs to a different host boot")
    deadline = finite_clock(grant.get("deadline"))
    prepared = finite_clock(grant.get("prepared_at_monotonic"))
    if deadline is None or prepared is None:
        raise RecoveryRefused("recovery-grant-invalid", "grant deadline malformed")
    if prepared > now:
        raise RecoveryRefused("recovery-grant-invalid", "grant was prepared in the future")
    if deadline - prepared > RECOVERY_LIMITS["window_seconds"] + RECOVERY_WINDOW_TOLERANCE_SECONDS:
        raise RecoveryRefused("recovery-grant-invalid", "grant window exceeds the bound")
    if deadline <= now:
        raise RecoveryRefused("recovery-grant-expired", "grant deadline reached")

    existing = journal.data.get("observation_allowance")
    if existing is not None:
        for key in ("id", "attempt_id", "request_sha256", "boot_id",
                    "api_operations", "stream_bytes", "terminal_reserve"):
            if existing.get(key) != grant.get(key):
                raise RecoveryRefused("recovery-grant-replaced",
                                      "a different recovery grant is already installed")
        if existing.get("owned_ids") != grant.get("owned_ids"):
            raise RecoveryRefused("recovery-grant-replaced",
                                  "installed grant owns a different identity set")
        return

    if grant.get("used_operations") != 0 or grant.get("used_bytes") != 0:
        raise RecoveryRefused("recovery-grant-invalid",
                              "a first grant cannot carry pre-consumed counters")
    expected_revision = grant.get("expected_revision")
    expected_digest = grant.get("expected_journal_sha256")
    if isinstance(expected_revision, bool) or not isinstance(expected_revision, int):
        raise RecoveryRefused("recovery-grant-invalid", "grant expected revision malformed")
    if journal.data.get("revision") != expected_revision:
        raise RecoveryRefused("recovery-grant-stale", "journal revision changed before install")
    try:
        current = journal.path.read_bytes()
    except OSError as exc:
        raise RecoveryRefused("recovery-grant-stale", "journal bytes unavailable") from exc
    if hashlib.sha256(current).hexdigest() != expected_digest:
        raise RecoveryRefused("recovery-grant-stale", "journal bytes changed before install")
    allowance = {
        "id": grant_id, "attempt_id": attempt_id,
        "request_sha256": grant["request_sha256"], "owned_ids": list(owned),
        "boot_id": boot, "prepared_at_monotonic": prepared,
        "deadline": deadline,
        "api_operations": grant["api_operations"], "stream_bytes": grant["stream_bytes"],
        "terminal_reserve": grant["terminal_reserve"],
        "used_operations": 0, "used_bytes": 0,
        "installed_revision": expected_revision,
        "installed_journal_sha256": expected_digest,
    }
    # Validate the complete prospective authority and its first observation route
    # before any journal mutation: coupled reserve/counter bounds and room for one
    # owned GET per unreleased identity. A refused first grant must leave the
    # journal byte-identical and loadable.
    try:
        validate_allowance({**journal.data, "observation_allowance": allowance}, now)
    except RecoveryRefused:
        raise
    if allowance["api_operations"] - allowance["terminal_reserve"] < len(owned):
        raise RecoveryRefused("recovery-reserve-held",
                              "the terminal reserve would be consumed")
    journal.install_recovery_allowance(allowance)

def _validate_stored_authority(journal, dependencies):
    """Validate installed recovery authority on every consuming path."""
    allowance = journal.data.get("observation_allowance")
    if allowance is None:
        return
    if allowance.get("boot_id") != _boot_id():
        raise RecoveryRefused("recovery-grant-boot",
                              "installed authority belongs to a different host boot")
    now = _recovery_now(dependencies)
    deadline = finite_clock(allowance.get("deadline"))
    prepared = finite_clock(allowance.get("prepared_at_monotonic"))
    if deadline is None or prepared is None:
        raise RecoveryRefused("recovery-grant-invalid", "installed allowance deadline malformed")
    if deadline <= now:
        raise RecoveryRefused("recovery-grant-expired", "installed allowance deadline reached")
    if deadline - prepared > RECOVERY_LIMITS["window_seconds"] + RECOVERY_WINDOW_TOLERANCE_SECONDS:
        raise RecoveryRefused("recovery-grant-invalid", "installed allowance window exceeds the bound")
    unreleased = [x for x in (journal.data.get("allocated_ids") or [])
                  if x not in (journal.data.get("released_ids") or [])]
    if not set(unreleased) <= set(allowance.get("owned_ids") or []):
        raise RecoveryRefused("recovery-grant-foreign",
                              "installed authority does not cover the owned identities")


# --------------------------------------------------------------------------- #
# reconcile
# --------------------------------------------------------------------------- #
def reconcile_attempt(attempt_root, attempt_id, *, dependencies=None, request=None,
                      recovery_grant=None):
    """Observe already-owned durable state; never allocate or replay a turn."""
    root = Path(attempt_root)
    if "/" in str(attempt_id) or attempt_id in (".", "..", ""):
        return _envelope("reconcile", "rejected", attempt_id, None,
                         [error("invalid-attempt-id", "recovery", "unsafe attempt id")],
                         {"candidate": None, "qualified": False})
    journal_path = root / attempt_id / "journal.json"
    # Acquire the shared mutation lock *before* load so this recovery cannot
    # observe or mutate a stale revision while an execution owns the journal,
    # and re-read the current revision under the lock (B8).
    try:
        lock_fd = Journal.acquire_mutation_fd(journal_path)
    except JournalError as exc:
        return _envelope("reconcile", "rejected", attempt_id, None,
                         [error("recovery-lock-unavailable", "recovery", str(exc))],
                         {"candidate": None, "qualified": False})
    try:
        try:
            journal = Journal.load(journal_path)
            journal.require_identity(attempt_id=attempt_id)
            journal.validate()
        except JournalMissing as exc:
            return _envelope("reconcile", "not_found", attempt_id, None,
                             [error("journal-unavailable", "recovery", str(exc))],
                             {"candidate": None, "qualified": False})
        except JournalError as exc:
            # Present but unreadable, wrong schema, wrong identity or incoherent:
            # the durable record was altered or damaged, which is a rejection.
            return _envelope("reconcile", "rejected", attempt_id, None,
                             [error("journal-tampered", "recovery", str(exc))],
                             {"candidate": None, "qualified": False})
        request_sha = journal.data.get("request_sha256")
        allocated = [x for x in (journal.data.get("allocated_ids") or [])
                     if x not in (journal.data.get("released_ids") or [])]
        if not allocated:
            return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                             [error("no-owned-identity", "recovery", "no owned resource to observe")],
                             {"phase": journal.data.get("phase"), "request_sha256": request_sha,
                              "candidate": None, "qualified": False, "observations": []})
        try:
            request = _validate_request_identity(request, journal, attempt_id)
            dependencies = _resolve_recovery_boundary(dependencies, request)
        except RecoveryRefused as exc:
            return _envelope("reconcile", "rejected", attempt_id, request_sha,
                             [error(exc.code, "recovery", exc.message)],
                             {"phase": journal.data.get("phase"),
                              "request_sha256": request_sha,
                              "candidate": None, "qualified": False, "observations": []})
        if dependencies is None:
            return _envelope("reconcile", "rejected", attempt_id, request_sha,
                             [error("no-transport", "recovery", "no observation transport")],
                             {"phase": journal.data.get("phase"), "request_sha256": request_sha,
                              "candidate": None, "qualified": False, "observations": []})

        try:
            _install_or_check_allowance(journal, recovery_grant, dependencies, attempt_id)
            _validate_stored_authority(journal, dependencies)
        except RecoveryRefused as exc:
            return _envelope("reconcile", "rejected", attempt_id, request_sha,
                             [error(exc.code, "recovery", exc.message)],
                             {"phase": journal.data.get("phase"),
                              "request_sha256": request_sha,
                              "candidate": None, "qualified": False, "observations": []})

        recovery = RecoveryTransport(dependencies, journal, terminal=False)
        observations = []
        source = None
        try:
            supervision = dependencies.observe("supervision", {}) \
                if hasattr(dependencies, "observe") else None
            if isinstance(supervision, dict):
                source = supervision.get("source")
        except Exception:
            source = None
        try:
            # Validate the whole recovery route (allowance and bounded
            # capability) before any send or save, so a missing/invalid/expired/
            # exhausted/foreign allowance or absent capability preserves state.
            recovery.preflight(len(allocated))
        except RecoveryRefused as exc:
            return _envelope("reconcile", "rejected", attempt_id, request_sha,
                             [error(exc.code, "recovery", exc.message)],
                             {"phase": journal.data.get("phase"),
                              "request_sha256": request_sha,
                              "scan_policy": journal.data.get("scan_policy"),
                              "candidate": None, "qualified": False, "observations": []})
        # Guard the recovery interval: every recovery save must match the exact
        # durable bytes this invocation entered with, so a change made outside
        # the controller (disk-only revocation) latches a stop instead of being
        # overwritten (F01/F01c).
        try:
            journal.begin_guard()
        except JournalError as exc:
            return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                             [error("current-authority-unavailable", "recovery", str(exc))],
                             {"phase": journal.data.get("phase"), "request_sha256": request_sha,
                              "candidate": None, "qualified": False, "observations": []})
        try:
            for resource_id in allocated:
                try:
                    reply = recovery.request("GET", "/sandbox/" + resource_id, timeout=30.0)
                except RecoveryRefused as exc:
                    # A missing/invalid/expired/exhausted/foreign allowance or an
                    # absent bounded capability fails closed before any send or
                    # save and preserves the original attempt state.
                    return _envelope("reconcile", "rejected", attempt_id, request_sha,
                                     [error(exc.code, "recovery", exc.message)],
                                     {"phase": journal.data.get("phase"),
                                      "request_sha256": request_sha,
                                      "scan_policy": journal.data.get("scan_policy"),
                                      "candidate": None, "qualified": False,
                                      "observations": observations})
                except JournalAuthorityLost:
                    return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                                     [error("authority-lost", "recovery",
                                            "durable recovery authority changed")],
                                     {"phase": journal.data.get("phase"),
                                      "request_sha256": request_sha,
                                      "scan_policy": journal.data.get("scan_policy"),
                                      "candidate": None, "qualified": False,
                                      "observations": observations})
                except Exception as exc:  # boundary failure leaves explicit uncertainty
                    # Never persist a raw boundary/exception string that could carry
                    # a detected value; normalize to the exception type and bind the
                    # recorded scan policy the attempt was scanned under (C5).
                    return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                                     [error("observation-failed", "recovery", type(exc).__name__)],
                                     {"phase": journal.data.get("phase"),
                                      "request_sha256": request_sha,
                                      "scan_policy": journal.data.get("scan_policy"),
                                      "candidate": None, "qualified": False,
                                      "observations": observations})
                observation = _owned_observation(reply, resource_id, source)
                if observation.get("foreign") is True:
                    return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                                     [error("observation-identity", "recovery",
                                            "recovery response named a foreign identity")],
                                     {"phase": journal.data.get("phase"),
                                      "request_sha256": request_sha,
                                      "scan_policy": journal.data.get("scan_policy"),
                                      "candidate": None, "qualified": False,
                                      "observations": observations})
                if observation.get("established") is not True:
                    # A malformed body or an error/redirect status does not
                    # establish the owned resource's state; report an
                    # incomplete observation rather than inventing success.
                    return _envelope("reconcile", "incomplete", attempt_id, request_sha,
                                     [error("observation-unestablished", "recovery",
                                            "recovery response did not establish the owned identity")],
                                     {"phase": journal.data.get("phase"),
                                      "request_sha256": request_sha,
                                      "scan_policy": journal.data.get("scan_policy"),
                                      "candidate": None, "qualified": False,
                                      "observations": observations})
                observations.append(observation)
        finally:
            journal.end_guard()
        record = {
            "phase": journal.data.get("phase"),
            "request_sha256": request_sha,
            "scan_policy": journal.data.get("scan_policy"),
            "observations": observations,
            "turns": list(journal.data.get("turns") or []),
            "candidate": journal.data.get("candidate"),
            "retention": journal.data.get("retention"),
            "cleanup": journal.data.get("cleanup"),
            "qualified": False,
        }
        # Reconcile revalidates the durable retention receipt instead of
        # copying a stale acknowledged flag: an absent, stale or mismatched
        # receipt is reported explicitly and never authorizes deletion (F01).
        retention = journal.data.get("retention") or {}
        errors = []
        if retention.get("acknowledged") is True:
            persisted = journal.data.get("scan_disposition") or retention.get("disposition")
            blocker = controller_storage.receipt_blocker(root / attempt_id, {
                "attempt_id": attempt_id,
                "acknowledged": retention.get("acknowledged"),
                "manifest_sha256": retention.get("manifest_sha256")
                or retention.get("expected_manifest_sha256"),
                "scan_policy": journal.data.get("scan_policy")
                or retention.get("scan_policy"),
                "destination": retention.get("destination"),
                "completeness": retention.get("completeness"),
                "disposition": persisted,
                "source": retention.get("source"),
                "identities": retention.get("identities"),
                "root_identity": retention.get("root_identity"),
            })
            if blocker is not None:
                retention = {**retention, "acknowledged": False,
                             "receipt_blocker": blocker}
                record["retention"] = retention
                errors.append(error("retention-receipt-invalid", "recovery", blocker))
        return _envelope("reconcile", "reconciled", attempt_id, request_sha, errors, record)
    finally:
        Journal.release_mutation_fd(lock_fd)


# --------------------------------------------------------------------------- #
# cleanup
# --------------------------------------------------------------------------- #
def _rehash_retained(journal) -> str | None:
    """Recompute the retained-manifest digest from the saved bytes (R7).

    Returns the canonical digest, or ``None`` when the recorded manifest or any
    recorded artifact is missing/unsafe/changed. Deleting sole safe copies must
    not rely on a stored digest that no longer matches the bytes on disk.
    """
    base = journal.path.parent
    manifest_path = base / "retained-manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return None
    try:
        manifest = json.loads(read_bounded(manifest_path, 1 << 20))
    except (ValueError, OSError):
        return None
    if not isinstance(manifest, list):
        return None
    recomputed = []
    for entry in manifest:
        if not isinstance(entry, dict):
            return None
        safe = safe_relative(entry.get("path"))
        if safe is None:
            return None
        target = base / safe.as_posix()
        if target.is_symlink() or not target.is_file():
            return None
        try:
            # Bound the read by the recorded identity so an oversized/tampered
            # artifact is never fully read before its digest is checked (C6).
            data = read_bounded(target, entry.get("size"))
        except (ValueError, OSError):
            return None
        if entry.get("size") != len(data) or entry.get("sha256") != hashlib.sha256(data).hexdigest():
            return None
        recomputed.append({"path": safe.as_posix(), "size": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()})
    return hashlib.sha256(canonical_bytes(recomputed)).hexdigest()


def _acknowledgment_matches(acknowledgement, attempt_id, journal) -> str | None:
    if not isinstance(acknowledgement, dict):
        return "no acknowledgment supplied"
    if acknowledgement.get("acknowledged") is not True:
        return "acknowledgment not asserted"
    if acknowledgement.get("attempt_id") != attempt_id:
        return "acknowledgment attempt identity mismatch"
    retention = journal.data.get("retention") or {}
    if retention.get("acknowledged") is not True:
        return "durable retention is not acknowledged"
    expected = retention.get("expected_manifest_sha256") or retention.get("manifest_sha256")
    if not expected:
        return "no retained manifest bound to this attempt"
    if acknowledgement.get("manifest_sha256") != expected:
        return "acknowledgment manifest identity mismatch"
    # The acknowledgment must bind the scan policy, destination and
    # completeness/disposition it covers, not only the manifest digest (B9/C9).
    # Every recorded identity field is mandatory: an omitted field is not
    # agreement with the attempt's own binding.
    for field in ("scan_policy", "destination", "completeness", "disposition"):
        recorded = retention.get(field)
        if recorded is None:
            return "retention has no " + field + " binding"
        if acknowledgement.get(field) != recorded:
            return "acknowledgment " + field + " mismatch"
    if acknowledgement.get("complete") is True and acknowledgement.get("disposition") == "unsafe":
        return "unsafe disposition cannot be acknowledged as complete"
    # A stale clean acknowledgment must not authorize cleanup after the attempt
    # was durably detected unsafe: the post-scan disposition is the authority, so
    # only a clean disposition may be acknowledged (C5/C9).
    if (journal.data.get("scan_disposition") or retention.get("disposition")) != "clean":
        return "retention disposition is not clean"
    digest = _rehash_retained(journal)
    if digest is None:
        return "retained artifacts missing, unsafe or changed after acknowledgment"
    if digest != expected:
        return "retained manifest no longer matches the acknowledged digest"
    # The durable receipt — not a hash string echoed from the journal — is the
    # authority for deletion. Reopen it through the trusted attempt root and
    # require every mandatory field to bind the independently recomputed
    # inventory and the current persisted disposition (F01/R4).
    persisted = journal.data.get("scan_disposition") or retention.get("disposition")
    discrepancy = controller_storage.receipt_blocker(journal.path.parent, {
        "attempt_id": attempt_id,
        "acknowledged": retention.get("acknowledged"),
        "manifest_sha256": retention.get("manifest_sha256")
        or retention.get("expected_manifest_sha256"),
        "scan_policy": journal.data.get("scan_policy") or retention.get("scan_policy"),
        "destination": retention.get("destination"),
        "completeness": retention.get("completeness"),
        "disposition": persisted,
        "source": retention.get("source"),
        "identities": retention.get("identities"),
        "root_identity": retention.get("root_identity"),
    })
    if discrepancy is not None:
        return discrepancy
    return None


def _deletion_done(status, resource_id, prior_observations) -> bool:
    """Whether a DELETE reply counts as this resource's deletion.

    A 2xx is a deletion. A 404 is one only when an earlier cleanup pass of this same attempt durably
    recorded a successful DELETE of this same owned id: the provider's deletion can still be in
    progress at the first absence read, and the second pass then finds the sandbox already gone
    (B2 live finding). A 404 for an id this attempt never deleted proves nothing and stays unconfirmed.
    """
    if not isinstance(status, int) or isinstance(status, bool):
        return False
    if 200 <= status < 300:
        return True
    return status == 404 and any(
        isinstance(o, dict) and o.get("id") == resource_id and isinstance(o.get("delete_status"), int)
        and 200 <= o["delete_status"] < 300 for o in prior_observations if isinstance(o, dict))


def cleanup_attempt(attempt_root, attempt_id, acknowledgement, *, dependencies=None,
                    request=None):
    root = Path(attempt_root)
    if "/" in str(attempt_id) or attempt_id in (".", "..", ""):
        return _envelope("cleanup", "rejected", attempt_id, None,
                         [error("invalid-attempt-id", "recovery", "unsafe attempt id")],
                         {"candidate": None, "qualified": False})
    journal_path = root / attempt_id / "journal.json"
    # Acquire the shared mutation lock before load and re-read the current
    # revision under it, so cleanup cannot delete against a stale journal while
    # another execution/recovery owns the attempt (B8).
    try:
        lock_fd = Journal.acquire_mutation_fd(journal_path)
    except JournalError as exc:
        return _envelope("cleanup", "rejected", attempt_id, None,
                         [error("recovery-lock-unavailable", "recovery", str(exc))],
                         {"candidate": None, "qualified": False})
    try:
        try:
            journal = Journal.load(journal_path)
            journal.require_identity(attempt_id=attempt_id)
            journal.validate()
        except JournalError as exc:
            code = "journal-unavailable" if isinstance(exc, JournalMissing) else "journal-tampered"
            return _envelope("cleanup", "rejected", attempt_id, None,
                             [error(code, "recovery", str(exc))],
                             {"candidate": None, "qualified": False})
        request_sha = journal.data.get("request_sha256")
        mismatch = _acknowledgment_matches(acknowledgement, attempt_id, journal)
        if mismatch is not None:
            # Safe survivors must not be intentionally deleted without a matching
            # artifact-bound acknowledgment (F8/B9).
            return _envelope("cleanup", "unconfirmed", attempt_id, request_sha,
                             [error("acknowledgment-required", "cleanup", mismatch)],
                             {"candidate": journal.data.get("candidate"), "qualified": False,
                              "cleanup": journal.data.get("cleanup")})
        try:
            request = _validate_request_identity(request, journal, attempt_id)
            dependencies = _resolve_recovery_boundary(dependencies, request)
            if dependencies is not None:
                _validate_stored_authority(journal, dependencies)
        except RecoveryRefused as exc:
            return _envelope("cleanup", "rejected", attempt_id, request_sha,
                             [error(exc.code, "cleanup", exc.message)],
                             {"candidate": journal.data.get("candidate"), "qualified": False})
        if dependencies is None:
            return _envelope("cleanup", "rejected", attempt_id, request_sha,
                             [error("no-transport", "cleanup", "no deletion transport")],
                             {"candidate": journal.data.get("candidate"), "qualified": False})

        allocated = list(journal.data.get("allocated_ids") or [])
        released = set(journal.data.get("released_ids") or [])
        owned = [resource for resource in allocated if resource not in released]
        recovery = RecoveryTransport(dependencies, journal, terminal=True)
        confirmed = True
        lost = False
        observations = []
        prior_cleanup = (journal.data.get("cleanup") or {}).get("observations") or []
        try:
            # Validate the whole terminal route before any send or save, so a
            # finite allowance that cannot confirm every owned deletion refuses
            # without partially cleaning up the attempt.
            recovery.preflight(len(owned))
        except RecoveryRefused as exc:
            return _envelope("cleanup", "rejected", attempt_id, request_sha,
                             [error(exc.code, "cleanup", exc.message)],
                             {"candidate": journal.data.get("candidate"), "qualified": False,
                              "cleanup": journal.data.get("cleanup")})
        # Guard the cleanup interval: every save must match the exact durable
        # bytes this invocation entered with, so an unexpected change (or an
        # unreadable revision) must stop all later sends and saves without
        # overwriting the changed/missing journal (F01a/F01c).
        try:
            journal.begin_guard()
        except JournalError as exc:
            return _envelope("cleanup", "unconfirmed", attempt_id, request_sha,
                             [error("current-authority-unavailable", "cleanup", str(exc))],
                             {"candidate": journal.data.get("candidate"), "qualified": False,
                              "cleanup": journal.data.get("cleanup")})
        try:
            for resource_id in owned:
                # Rebuild committed authority from the current durable bytes
                # immediately before *each* deletion, so a prior boundary call
                # can never leave a later deletion using stale authority and no
                # policy/disposition/digest/identity is cached outside the loop
                # (F01/F01c/R4). An unreadable revision is a stop, not a merge.
                try:
                    journal.current_durable_state()
                except JournalError:
                    journal.lose_authority()
                    lost = True
                    confirmed = False
                    observations.append({"id": resource_id, "error": "current-authority-unavailable"})
                    break
                if _acknowledgment_matches(acknowledgement, attempt_id, journal) is not None:
                    journal.lose_authority()
                    lost = True
                    confirmed = False
                    observations.append({"id": resource_id, "error": "retention-unconfirmed"})
                    break
                try:
                    # Reserve-before-send against the separate finite recovery
                    # allowance (never the original attempt budget): each bounded
                    # DELETE/absence-GET is one durably reserved recovery
                    # operation.
                    delete_reply = recovery.request("DELETE", "/sandbox/" + resource_id, timeout=30.0)
                    get_reply = recovery.request("GET", "/sandbox/" + resource_id, timeout=30.0)
                except RecoveryRefused as exc:
                    lost = True
                    confirmed = False
                    observations.append({"id": resource_id, "error": exc.code})
                    break
                except JournalAuthorityLost:
                    journal.lose_authority()
                    lost = True
                    confirmed = False
                    observations.append({"id": resource_id, "error": "authority-lost"})
                    break
                except Exception as exc:
                    lost = True
                    confirmed = False
                    observations.append({"id": resource_id, "error": str(exc)[:120]})
                    break
                # Confirmation requires a successful deletion and an owned
                # absence that names the requested identity, not a foreign id
                # (R7/B9). A foreign response identity fails closed.
                observation = _owned_observation(get_reply, resource_id, None)
                observation["delete_status"] = delete_reply.get("status")
                observations.append(observation)
                deleted = _deletion_done(delete_reply.get("status"), resource_id, prior_cleanup)
                absent = observation.get("absent") is True and observation.get("foreign") is not True
                if not (deleted and absent):
                    confirmed = False
                    continue
                try:
                    journal.release(resource_id)
                except JournalAuthorityLost:
                    journal.lose_authority()
                    lost = True
                    confirmed = False
                    break
            if not lost:
                try:
                    journal.set_cleanup(confirmed, observations)
                    if confirmed:
                        # The durable cleanup state must be coherent with the
                        # declared phase (F01a); a confirmed standalone cleanup
                        # advances the journal to ``cleanup confirmed``.
                        journal.set_phase("cleanup confirmed")
                except JournalAuthorityLost:
                    lost = True
                    confirmed = False
            return _envelope("cleanup", "confirmed" if confirmed else "unconfirmed", attempt_id,
                             request_sha, [], {"candidate": journal.data.get("candidate"),
                                               "qualified": False,
                                               "cleanup": {"confirmed": confirmed,
                                                           "observations": observations}})
        finally:
            journal.end_guard()
    finally:
        Journal.release_mutation_fd(lock_fd)
