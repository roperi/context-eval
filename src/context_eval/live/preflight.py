"""Plain-words checks before the first sandbox is created.

Each check either prints one line beginning with ``ok`` or raises ``LiveError``
with one sentence about what happened and one next action.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

from . import context as context_module
from . import env as env_module
from . import harbor, selfcheck
from . import request as request_module
from . import task as sealed
from .errors import LiveError

REQUIRED_NAMES = ("DAYTONA_API_KEY",)

# This Daytona account has 10 CPUs; one attempt needs an agent sandbox (2 CPUs) and a
# grader sandbox (2 CPUs), so at most two attempts can run at the same time.  The
# notebook states the limit and refuses a higher number before creating anything.
ACCOUNT_CPU = 10
ATTEMPT_CPU = int(request_module.BASE_LIMITS["workload_cpu"]) \
    + int(request_module.BASE_LIMITS["verifier_cpu"])
MAX_PARALLEL = ACCOUNT_CPU // ATTEMPT_CPU


def check_capacity(experiment, *, log=print) -> int:
    """Refuse a parallel count this account cannot hold, in plain words."""
    raw = experiment.parallel
    count = None
    if not isinstance(raw, bool):
        try:
            count = int(raw)
        except (TypeError, ValueError):
            count = None
        else:
            if isinstance(raw, float) and not raw.is_integer():
                count = None
    hint = "Set parallel=%d in the experiment cell (or 1 for one attempt at a time)." \
        % MAX_PARALLEL
    if count is None:
        raise LiveError(
            "The experiment's parallel value is %r, not a whole number." % (raw,), hint)
    if count < 1:
        raise LiveError(
            "The experiment's parallel value is %d; at least one attempt must run." % count,
            hint,
        )
    if count > MAX_PARALLEL:
        raise LiveError(
            "This Daytona account has %d CPUs and one attempt needs %d, so at most %d "
            "attempts can run at once; the experiment asks for %d."
            % (ACCOUNT_CPU, ATTEMPT_CPU, MAX_PARALLEL, count),
            "Set parallel=%d or less in the experiment cell." % MAX_PARALLEL,
        )
    log(" ok  %d attempt(s) at once: this account has %d CPUs and one attempt needs %d, "
        "so %d is the most" % (count, ACCOUNT_CPU, ATTEMPT_CPU, MAX_PARALLEL))
    return count


def _http_json(url: str, token: str, *, timeout: float = 30.0) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "User-Agent": "context-eval-live-preflight/1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            limit = 2 * 1024 * 1024
            payload = response.read(limit + 1)
            status = response.status
            if len(payload) > limit:
                raise LiveError(
                    "Daytona returned a response larger than the check allows.",
                    "Try again; if it repeats, check the Daytona status page.",
                )
    except urllib.error.HTTPError as exc:
        raise LiveError(
            "Daytona answered HTTP %d for %s." % (exc.code, url.rsplit("/", 1)[-1]),
            "Check that DAYTONA_API_KEY is current and that the organisation can see "
            "this resource, then run the check cell again.",
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LiveError(
            "I could not reach Daytona to run the check.",
            "Check your network connection, then run the check cell again.",
        ) from exc
    if not 200 <= status < 300:
        raise LiveError(
            "Daytona answered HTTP %d for %s." % (status, url.rsplit("/", 1)[-1]),
            "Check DAYTONA_API_KEY and the resource identity, then run the check cell again.",
        )
    try:
        value = json.loads(payload or b"{}")
    except ValueError as exc:
        raise LiveError(
            "Daytona returned a response I cannot read as JSON.",
            "Try again; if it repeats, check the Daytona status page.",
        ) from exc
    if not isinstance(value, dict):
        raise LiveError(
            "Daytona returned an unexpected response shape.",
            "Try again; if it repeats, check the Daytona status page.",
        )
    return value


def _sandbox_items(value) -> list:
    if isinstance(value, list):
        return value
    items = value.get("items") if isinstance(value, dict) else None
    return items if isinstance(items, list) else []


def check_sandbox_permissions(endpoint: str, token: str, *, log=print) -> None:
    """Refuse a key that could create sandboxes it cannot delete, or none at all."""
    granted = _http_json(endpoint + "/api-keys/current", token).get("permissions") or []
    missing = [name for name in ("write:sandboxes", "delete:sandboxes") if name not in granted]
    if missing:
        raise LiveError(
            "Your Daytona key is missing: %s." % ", ".join(missing),
            "In Daytona, create a key with sandbox write and delete, put it in .env, "
            "restart the kernel and run the check cell again.",
        )
    log(" ok  the Daytona key can create and delete sandboxes")


def preflight(experiment, *, network: bool = True, log=print) -> dict:
    """Run the checks and return a small report, or raise ``LiveError``."""
    if sys.version_info < (3, 11):
        raise LiveError(
            "This notebook needs Python 3.11 or newer; this kernel is %d.%d."
            % sys.version_info[:2],
            "Start the notebook with a Python 3.11+ kernel.",
        )
    log(" ok  Python %d.%d" % sys.version_info[:2])

    # Both paths check this: a local-only check must not unlock a parallel count the
    # account cannot hold.
    check_capacity(experiment, log=log)

    names = {name for setup in experiment.setups for name in (
        setup.secret_env_var,
    )}
    required = tuple(sorted(set(REQUIRED_NAMES) | names))
    env_module.require(required)
    log(" ok  key names present: " + ", ".join(required))

    seals = []
    digests = {}
    for label, task in experiment.tasks.items():
        folder = harbor.source_folder(task)
        whose = ("task %s's" % label) if experiment.multi else "the task's"
        if folder is not None:
            # A task built in the notebook must have passed its self-check, for these bytes.
            selfcheck.require(folder)
            log(" ok  self-check passed for %s (%s)" % (
                ("task %s, which you built" % label) if experiment.multi
                else "the task you built", folder.name))
        seal_of_task = sealed.verify_seal(task)
        seals.append(seal_of_task)
        digests[label] = seal_of_task["task"]["digest"]
        log(
            " ok  %s files, hidden test and helper files match their saved fingerprints "
            "(nothing was changed since they were sealed)" % whose
        )
    # One task: the digest itself, as before. Several: one digest per task label.
    seal = next(iter(digests.values())) if not experiment.multi else digests

    # Context packages: never overwrite a task file; warn (never silently) about a leak.
    context_module.check_experiment(experiment, log=log)

    image = experiment.image
    for key in ("id", "name", "region", "control_endpoint", "toolbox_endpoint"):
        if not image.get(key):
            raise LiveError(
                "The experiment's image record has no %s." % key,
                "Use the committed v11 image id and name.",
            )
    if not network:
        log(" ok  local checks only (network checks skipped)")
        return {"seal": seal, "network": False}

    token = env_module.value("DAYTONA_API_KEY")
    endpoint = image["control_endpoint"].rstrip("/")
    if not endpoint.startswith("https://"):
        raise LiveError(
            "The image record's control endpoint is not https.",
            "Use the committed v11 image record with the https control endpoint.",
        )
    check_sandbox_permissions(endpoint, token, log=log)
    snapshot = _http_json(endpoint + "/snapshots/" + image["id"], token)
    seen_id = snapshot.get("id")
    if seen_id != image["id"]:
        raise LiveError(
            "Daytona returned a different snapshot identity than the plan names.",
            "Check the image id in the experiment cell; do not run against a foreign image.",
        )
    state = snapshot.get("state")
    if state != "active":
        if state in ("error", "build_failed", "inactive", "removing"):
            raise LiveError(
                "The v11 snapshot is %r, a terminal state." % state,
                "Ask the image owner to repair or rebuild the snapshot; retrying will not help.",
            )
        raise LiveError(
            "The v11 snapshot is %r, not active yet." % state,
            "Wait until the snapshot is active, then re-run the check.",
        )
    log(" ok  snapshot %s is active (%s)" % (image["name"], image["region"]))

    listing = _http_json(endpoint + "/sandbox?limit=100", token)
    items = _sandbox_items(listing)
    if items:
        shown = []
        for item in items[:10]:
            if isinstance(item, dict):
                shown.append(
                    "%s (%s, %s)" % (item.get("id"), item.get("name"), item.get("state"))
                )
        raise LiveError(
            "There are %d sandbox(es) already in this account: %s."
            % (len(items), "; ".join(shown)),
            "Delete the ones you no longer need in Daytona, then run the check cell again. "
            "This notebook only deletes sandboxes it created itself.",
        )
    log(" ok  no leftover sandboxes in this account")
    return {
        "seal": seal,
        "snapshot_id": image["id"],
        "snapshot_name": image["name"],
        "network": True,
    }
