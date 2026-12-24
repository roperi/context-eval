"""The experiment, its frozen plan and its fingerprints.

A plan is written once by ``Experiment.freeze()`` and then read by every run.
It records the experiment's own values (name, question), the committed task bytes, the
runtime recipes and locks, the image, each setup, the attempt count and the fixed rule and budget.
A run compares the current fingerprints with the frozen ones and refuses,
naming the changed item, instead of silently using a stale plan.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from . import task as sealed

PLAN_SCHEMA = "context-eval-live-plan/v1"
DEFAULT_IMAGE = {
    "id": "5b86fe52-51ab-43d3-9b91-b51e948033e1",
    "name": "ce29-opencode-codex-20261102-v11",
    "region": "eu",
    "platform": "linux/amd64",
    "control_endpoint": "https://app.daytona.io/api",
    "toolbox_endpoint": "https://proxy.app.daytona.io",
}


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest_of(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


@dataclass(frozen=True)
class Budget:
    """A hard cap on the whole experiment, checked before every attempt."""

    max_attempts: int
    max_list_price_usd: float

    def __post_init__(self):
        from .errors import LiveError

        if isinstance(self.max_attempts, bool) or not isinstance(self.max_attempts, int) \
                or self.max_attempts <= 0:
            raise LiveError(
                "The attempt cap must be a positive whole number.",
                "Set Budget(max_attempts=6, max_list_price_usd=0.50).",
            )
        if not isinstance(self.max_list_price_usd, (int, float)) \
                or isinstance(self.max_list_price_usd, bool) \
                or not math.isfinite(float(self.max_list_price_usd)) \
                or self.max_list_price_usd <= 0:
            raise LiveError(
                "The list-price cap must be a positive number of dollars.",
                "Set max_list_price_usd to a small positive value, for example 0.50.",
            )

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    """The decision rule, fixed before the first attempt."""

    pass_rate_at_least: float = 0.8
    beats_others_by_passes: int = 2

    def __post_init__(self):
        from .errors import LiveError

        if not 0 < float(self.pass_rate_at_least) <= 1:
            raise LiveError(
                "The pass-rate threshold must be between 0 and 1.",
                "Use Rule(pass_rate_at_least=0.8, beats_others_by_passes=2).",
            )
        if isinstance(self.beats_others_by_passes, bool) \
                or not isinstance(self.beats_others_by_passes, int) \
                or self.beats_others_by_passes < 0:
            raise LiveError(
                "The lead must be a whole number of passes (0 or more).",
                "Use Rule(pass_rate_at_least=0.8, beats_others_by_passes=2).",
            )

    def as_dict(self) -> dict:
        return asdict(self)


# What the library already knows about each supported harness: the model provider
# path it uses, the one host the agent may reach, and the name of the key saved in
# the Daytona account.  A user's experiment cell only names its own environment
# variable; it never needs these.
HARNESSES = {
    "opencode": {
        "route": "opencode-go",
        "egress_hosts": ("opencode.ai",),
        "secret_reference": "OPENCODE_KEY_57",
    },
    "codex": {
        "route": "openai-native",
        "egress_hosts": ("api.openai.com",),
        "secret_reference": "OPENAI_API_KEY",
    },
}


@dataclass(frozen=True)
class Setup:
    """One setup: a harness, its version, a model and reasoning level, and your key.

    ``api_key_env`` is the name of *your* environment variable that holds the key
    for the model provider.  The library fills in the rest (the provider path, the
    one host the agent may reach, and where the key is saved in Daytona).
    """

    id: str
    harness: str
    version: str
    model: str
    reasoning: str
    api_key_env: str
    route: str | None = None
    egress_hosts: tuple[str, ...] | None = None
    secret_reference: str | None = None
    # Context packages this setup adds to the agent's workspace (see ``context.py``).
    context: tuple = field(default=())

    def __post_init__(self):
        from .errors import LiveError

        known = HARNESSES.get(self.harness)
        if known is None:
            raise LiveError(
                "Setup %s names an unknown harness %r." % (self.id, self.harness),
                "Use harness 'opencode' or 'codex'.",
            )
        route = self.route or known["route"]
        if route != known["route"]:
            raise LiveError(
                "Setup %s pairs %s with the %r provider path." % (self.id, self.harness, route),
                "Leave route out; %s uses %r." % (self.harness, known["route"]),
            )
        object.__setattr__(self, "route", route)
        if not self.egress_hosts:
            object.__setattr__(self, "egress_hosts", tuple(known["egress_hosts"]))
        else:
            object.__setattr__(self, "egress_hosts", tuple(self.egress_hosts))
        if self.secret_reference is None:
            object.__setattr__(self, "secret_reference", known["secret_reference"])
        if not self.id or not self.id.replace("-", "").replace("_", "").isalnum():
            raise LiveError(
                "Setup id %r is not a plain name." % (self.id,),
                "Use letters, digits, '-' or '_'.",
            )
        if not self.api_key_env:
            raise LiveError(
                "Setup %s does not say which environment variable holds its key." % self.id,
                "Set api_key_env, for example api_key_env='OPENAI_API_KEY'.",
            )
        if not self.egress_hosts:
            raise LiveError(
                "Setup %s has no host the agent may reach." % self.id,
                "Leave egress_hosts out to use the harness default.",
            )
        self._check_context()

    def _check_context(self) -> None:
        from .context import Context
        from .errors import LiveError

        object.__setattr__(self, "context", tuple(self.context))
        places = []
        for item in self.context:
            if not isinstance(item, Context):
                raise LiveError(
                    "Setup %s was given %r as context, which is not a Context package." % (
                        self.id, item),
                    "Build each package with Context.file(...) or Context.folder(...).",
                )
            place = item.destination(self)     # refuses `skills` for an unchecked version
            for other in places:
                if place == other or place.startswith(other + "/") or other.startswith(place + "/"):
                    raise LiveError(
                        "Two packages of setup %s land in the same place (%s and %s)."
                        % (self.id, other, place),
                        "Give each package its own destination.",
                    )
            places.append(place)

    def with_context(self, *packages, id: str) -> "Setup":
        """The same setup plus these packages, under a new id."""
        from .errors import LiveError

        if not packages:
            raise LiveError(
                "with_context needs at least one package.",
                "Pass Context.file(...) or Context.folder(...), for example "
                "setup.with_context(skill, id=\"opencode-skill\").",
            )
        return replace(self, id=id, context=tuple(self.context) + tuple(packages))

    @property
    def secret_env_var(self) -> str:
        """The environment variable the saved key is placed in inside the sandbox."""
        return self.api_key_env

    def as_dict(self) -> dict:
        value = asdict(self)
        value.pop("context", None)
        value["egress_hosts"] = list(self.egress_hosts)
        if self.context:
            # Only a setup that has packages gains this key, so every earlier plan keeps
            # its digest.  Read from the bytes on disk now.
            value["context"] = [item.fingerprint() for item in self.context]
        return value


def _task_fingerprint(folder) -> tuple[dict, dict]:
    """``(fingerprint, seal)`` of one task folder."""
    seal = sealed.verify_seal(folder)
    task_fingerprint = {
        "task": seal["task"]["digest"],
        "checks": seal["checks"]["digest"],
        "pack": seal["pack"]["digest"],
        "brief": seal["brief"]["sha256"],
        "base_revision": seal["base_revision"],
    }
    if isinstance(seal.get("harbor"), dict):
        # A task built in the notebook: its source folder is fingerprinted too.
        task_fingerprint["harbor"] = seal["harbor"]["digest"]
    return task_fingerprint, seal


def fingerprints(experiment) -> dict:
    """Everything a run must re-observe before spending money."""
    from .errors import LiveError

    per_task = {label: _task_fingerprint(folder) for label, folder in experiment.tasks.items()}
    runtimes = {label: seal["runtime"] for label, (_, seal) in per_task.items()}
    first_label = next(iter(runtimes))
    for label, runtime in runtimes.items():
        if runtime != runtimes[first_label]:
            raise LiveError(
                "Tasks %r and %r do not share the same harness programs and versions." % (
                    first_label, label),
                "Rebuild the task so that it uses the committed runtime files.",
            )
    runtime = runtimes[first_label]
    if experiment.multi:
        task_key = {"tasks": {label: fp for label, (fp, _) in per_task.items()}}
    else:
        task_key = {"task": per_task[first_label][0]}
    return {
        # (The task is fingerprinted separately, from its bytes, further down.)
        # The values the experiment actually holds (not the saved text of a cell), so an
        # edit you have run but not saved is still what gets frozen.
        "experiment_sha256": digest_of({
            "name": experiment.name,
            "question": experiment.question,
        }),
        **task_key,
        "runtime": runtime,
        "image": dict(experiment.image),
        "setups": [setup.as_dict() for setup in experiment.setups],
        "attempts_per_setup": experiment.attempts,
        "rule": experiment.rule.as_dict(),
        "budget": experiment.budget.as_dict(),
    }


def plan_body(experiment) -> dict:
    return {
        "schema": PLAN_SCHEMA,
        "name": experiment.name,
        "question": experiment.question,
        "attempts": experiment.planned_ids(),
        "fingerprints": fingerprints(experiment),
    }


def plan_digest(body: dict) -> str:
    payload = {key: value for key, value in body.items() if key != "digest"}
    return digest_of(payload)


def plan_path(runs_dir) -> Path:
    return Path(runs_dir) / "plan.json"


def attempt_folders(runs_dir) -> list[str]:
    """Names of the attempt folders already present in an experiment's run folder."""
    root = Path(runs_dir)
    if not root.is_dir():
        return []
    return sorted(
        item.name for item in root.iterdir()
        if item.is_dir() and re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*-\d+", item.name)
    )


def write_plan(experiment, runs_dir) -> dict:
    """Write ``plan.json`` once.  Never replace a plan after an attempt exists.

    * No plan yet: write it.
    * The same plan again: leave the file alone.
    * A different plan and no attempt yet: replace it (nothing was spent on it).
    * A different plan and an attempt exists: refuse, because the earlier attempts
      would then be reported under a rule they were not run under.
    """
    from .errors import LiveError

    body = plan_body(experiment)
    body["digest"] = plan_digest(body)
    root = Path(runs_dir)
    target = plan_path(root)
    started = attempt_folders(root)
    if target.exists():
        try:
            existing = read_plan(root)
        except LiveError:
            if started:
                raise    # say what is really wrong with the plan, not that it "differs"
            existing = None
        if existing is not None and existing.get("digest") == body["digest"]:
            return existing
        if started:
            raise LiveError(
                "This experiment already has %d attempt(s) (%s), so its plan is locked and "
                "the plan you just wrote is different." % (len(started), ", ".join(started)),
                "Put the experiment cell back as it was, or give the experiment a new name "
                "to start a new experiment. Nothing was changed.",
            )
    elif started:
        raise LiveError(
            "This experiment folder has attempts but no plan (%s)." % ", ".join(started),
            "Give the experiment a new name to start a new experiment. Nothing was changed.",
        )
    root.mkdir(parents=True, exist_ok=True)
    temporary = root / ".plan.json.tmp"
    temporary.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(target)
    return body


def read_plan(runs_dir) -> dict:
    from .errors import LiveError

    target = plan_path(runs_dir)
    try:
        body = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise LiveError(
            "There is no frozen plan at %s." % target,
            "Run the experiment cell and the check-and-freeze cell first.",
        ) from exc
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read the frozen plan at %s." % target,
            "Start a new experiment name and freeze again.",
        ) from exc
    if not isinstance(body, dict) or body.get("schema") != PLAN_SCHEMA \
            or not isinstance(body.get("fingerprints"), dict):
        raise LiveError(
            "The frozen plan has the wrong shape.",
            "Start a new experiment name and freeze again.",
        )
    if body.get("digest") != plan_digest(body):
        raise LiveError(
            "The frozen plan does not match its own fingerprint.",
            "Start a new experiment name and freeze again.",
        )
    return body


def first_difference(left, right, path="") -> str | None:
    """The path of the first difference between two JSON values."""
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            name = "%s.%s" % (path, key) if path else key
            if key not in left:
                return name + " (missing from the frozen plan)"
            if key not in right:
                return name + " (missing now)"
            found = first_difference(left[key], right[key], name)
            if found:
                return found
        return None
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return "%s (length %d vs %d)" % (path, len(left), len(right))
        for index, (a, b) in enumerate(zip(left, right)):
            if isinstance(a, dict) and isinstance(b, dict) \
                    and isinstance(a.get("id"), str):
                label = "%s[%s]" % (path, a["id"]) if path else "[%s]" % a["id"]
            else:
                label = "%s[%d]" % (path, index) if path else "[%d]" % index
            found = first_difference(a, b, label)
            if found:
                return found
        return None
    if left != right:
        return "%s (%r vs %r)" % (path, left, right)
    return None


def check_plan(experiment, runs_dir) -> dict:
    """Read the plan and refuse when any frozen input changed."""
    from .errors import LiveError

    plan = read_plan(runs_dir)
    current = fingerprints(experiment)
    difference = first_difference(plan["fingerprints"], current)
    if difference:
        raise LiveError(
            "The frozen plan no longer matches this checkout; %s changed." % difference,
            "Put the changed item back, or run the experiment cell and freeze again "
            "before spending money.",
        )
    if plan.get("attempts") != experiment.planned_ids():
        raise LiveError(
            "The frozen plan's attempt list does not match the experiment.",
            "Freeze the experiment again before spending money.",
        )
    return plan
