"""The notebook-facing experiment, attempt, approval and report steps."""

from __future__ import annotations

import json
import re
import shutil
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from context_eval import walkthrough
from context_eval.contained.daytona import DaytonaBoundary

from . import context as context_module
from . import env as env_module
from . import evidence as evidence_module
from . import harbor, paths, selfcheck, stepped
from . import plan as frozen
from . import preflight as preflight_module
from . import report as report_module
from . import request as request_module
from . import task as sealed
from .controller import LocalController
from .errors import LiveError


@dataclass
class AttemptResult:
    attempt_id: str
    status: str
    return_code: int
    receipt: Path
    evidence_root: Path
    report_path: Path
    verdict: str = "unknown"

    def __repr__(self) -> str:
        return "attempt %s: %s (evidence %s)" % (
            self.attempt_id, self.status, self.evidence_root)


class Attempt:
    """One planned attempt. Nothing runs until ``approve()``."""

    def __init__(self, experiment, setup, number: int, task_label: str | None = None,
                 replaces: "Attempt | None" = None):
        self.experiment = experiment
        self.setup = setup
        self.number = number
        # A lost attempt is replaced once; the replacement runs the slot's own task and
        # setup under a derived name, so the frozen plan (which lists slots) never changes.
        self.replaces = replaces
        # The task this attempt runs. One task: the experiment's own, and the id has no
        # task part (so earlier plans and runs keep their names).
        if task_label is None:
            task_label = next(iter(experiment.tasks))
        self.task_label = task_label
        self.task = experiment.tasks[task_label]
        self.id = ("%s-%s-%d" % (task_label, setup.id, number) if experiment.multi
                   else "%s-%d" % (setup.id, number))
        if replaces is not None:
            self.id = "%s-replace-1" % replaces.id
        self._approved = False

    # -- slots, replacements and what an attempt left behind ---------------------------- #
    @property
    def slot(self) -> "Attempt":
        """The planned attempt this one fills (itself, unless it is a replacement)."""
        return self.replaces if self.replaces is not None else self

    def replacement(self) -> "Attempt":
        """The one attempt that may replace this one if it is lost."""
        return Attempt(self.experiment, self.setup, self.number, self.task_label,
                       replaces=self)

    def has_trace(self) -> bool:
        """The attempt was started: its run folder exists (even with no receipt)."""
        return self.run_dir_path.exists()

    def recorded(self) -> dict:
        """What its own evidence report says: the grade (pass, fail or None) and the cost."""
        try:
            report = json.loads((self.evidence_root / "report.json").read_text(encoding="utf-8"))
            row = (report.get("attempts") or [{}])[0]
        except (OSError, ValueError, AttributeError, IndexError):
            return {"grade": None, "cost": {"state": "unknown"}}
        state = (row.get("correctness") or {}).get("state") if isinstance(row, dict) else None
        cost = (row.get("cost") or {}) if isinstance(row, dict) else {}
        return {"grade": state if state in ("pass", "fail") else None, "cost": cost}

    def is_lost(self) -> bool:
        """Started but ended without a grade: an incomplete scan, a failed sandbox, an interruption.

        An attempt that is still running is not lost: its worker is alive and its slot must not
        be replaced beside it.
        """
        if self.experiment.is_active(self.id):
            return False
        return self.has_trace() and self.recorded()["grade"] is None

    # -- paths ------------------------------------------------------------- #
    @property
    def controller_root(self) -> Path:
        return self.experiment.run_dir / self.id / "controller"

    @property
    def receipt_path(self) -> Path:
        return self.controller_root / "receipt.json"

    @property
    def evidence_root(self) -> Path:
        return self.experiment.run_dir / self.id / "evidence"

    @property
    def record_path(self) -> Path:
        return self.experiment.run_dir / self.id / "attempt.json"

    def summary(self) -> str:
        return "\n".join([
            " Attempt %s" % self.id,
            *(["   task      %s" % self.task_label] if self.experiment.multi else []),
            "   harness   %s %s" % (self.setup.harness, self.setup.version),
            "   model     %s (%s reasoning)" % (self.setup.model, self.setup.reasoning),
            "   key       your %s" % self.setup.api_key_env,
            *["   context   adds %s" % item.describe(self.setup) for item in self.setup.context],
            "   image     %s" % self.experiment.image["name"],
            "   it will   create two sandboxes in your Daytona account and run one model session",
            "   approval  %s" % ("given" if self._approved else "not given yet"),
        ])

    # -- approval ---------------------------------------------------------- #
    def approve(self) -> None:
        """The explicit spend gate. Nothing creates a sandbox before this.

        Refuses unless the checks and the freeze passed for this exact plan in this
        session, so a failed check can never be followed by spending.
        """
        self.experiment.require_ready()
        self._approved = True
        print(" Approved %s. It may now create two sandboxes and call the model." % self.id)

    # -- run --------------------------------------------------------------- #
    @property
    def journal_path(self) -> Path:
        """The attempt's own durable record of the sandboxes it created."""
        return self.controller_root / "retained" / self.id / "journal.json"

    @property
    def cleanup_path(self) -> Path:
        return self.run_dir_path / "cleanup.json"

    @property
    def run_dir_path(self) -> Path:
        return self.experiment.run_dir / self.id

    def _admit(self) -> None:
        """Every refusal that must happen before anything is created."""
        if not self._approved:
            raise LiveError(
                "Attempt %s has no spend approval." % self.id,
                "Run the approval cell for this attempt first.",
            )
        plan = frozen.check_plan(self.experiment, self.experiment.run_dir)
        if self.slot.id not in plan["attempts"]:
            raise LiveError(
                "Attempt %s is not in the frozen plan." % self.id,
                "Start a new experiment name, freeze it, and approve that attempt.",
            )
        if self.replaces is not None:
            if not self.replaces.is_lost():
                raise LiveError(
                    "Attempt %s is not needed: %s has not been lost." % (self.id, self.replaces.id),
                    "Only an attempt that ended without a grade is replaced, and only once.",
                )
            if stepped.owned_ids(self.replaces.journal_path):
                raise LiveError(
                    "Attempt %s lost sandboxes that are not confirmed deleted yet." % self.replaces.id,
                    "Run the clean-up cell for %s first, then approve the replacement."
                    % self.replaces.id,
                )
        if self.receipt_path.is_file():
            raise LiveError(
                "Attempt %s already has a result." % self.id,
                "Use the remaining attempts, or start a new experiment name.",
            )
        if self.run_dir_path.exists():
            raise LiveError(
                "Attempt %s has leftovers from an earlier try (%s)."
                % (self.id, self.run_dir_path),
                "Run its clean-up cell first. If it is clean, start a new experiment name; "
                "do not mix old evidence.",
            )
        state = self.experiment.budget_state()
        # A replacement is not a new planned attempt (the cap was checked against the planned
        # attempts at freeze); its money still counts below.
        if self.replaces is None and state["attempts"] >= self.experiment.budget.max_attempts:
            raise LiveError(
                "The attempt cap of %d is already used." % self.experiment.budget.max_attempts,
                "Stop and report; do not start another attempt.",
            )
        cap = float(self.experiment.budget.max_list_price_usd)
        if state["state"] != "known":
            raise LiveError(
                "The recorded cost is not fully known, so the $%.2f hard cap cannot be "
                "proven." % cap,
                "Inspect the unknown attempt evidence under %s; do not start another "
                "attempt until the cap is provable." % self.experiment.run_dir,
            )
        if state["cost"] >= cap:
            raise LiveError(
                "The recorded list-price cost $%.6f has reached the $%.2f cap."
                % (state["cost"], cap),
                "Stop and report; do not start another attempt.",
            )
        reserve = self.experiment.reserve()
        committed = state["cost"] + state["reserved"] + reserve
        if committed > cap:
            raise LiveError(
                "Starting %s would commit $%.6f: $%.6f recorded plus $%.6f reserved for %d "
                "attempt(s) in flight plus $%.6f for this one, above the $%.2f cap."
                % (self.id, committed, state["cost"], state["reserved"],
                   len(state["active"]), reserve, cap),
                "Wait for an attempt in flight to finish, or raise the cap in the "
                "experiment cell and freeze again; do not start another attempt.",
            )

    def _stage_context(self):
        """Copy this setup's context packages beside the attempt and check them against the plan.

        Returns ``None`` for a setup without packages.  The copy is made from the bytes on disk
        now; if it is not the package the plan froze, the attempt does not start.
        """
        if not self.setup.context:
            return None
        plan = frozen.read_plan(self.experiment.run_dir)
        entry = next((item for item in plan["fingerprints"]["setups"]
                      if item.get("id") == self.setup.id), {})
        start = [member["path"] for member in
                 sealed.measure_tree(sealed.task_root(self.task) / "task")]
        folder = self.run_dir_path / "context"
        existed = self.run_dir_path.exists()
        try:
            staged = context_module.stage(self.setup, start, folder)
            context_module.verify_staged(self.setup, staged, entry.get("context"))
        except BaseException:
            # a refused attempt must not leave a folder that makes it look as if it had run
            shutil.rmtree(folder, ignore_errors=True)
            if not existed:
                try:
                    self.run_dir_path.rmdir()
                except OSError:
                    pass
            raise
        return staged

    def begin(self, *, dependencies=None, controller=None, token=None,
              known_secret=None, log=print, exclusive=True) -> stepped.AttemptRun:
        """Open this attempt: check everything, create nothing, stop before the first call."""
        self._admit()
        # Local checks only: the plan, the seal and the key names. The network
        # checks already ran, and passed, before the approval.
        preflight_module.preflight(self.experiment, network=False, log=lambda *_: None)
        token = token if token is not None else env_module.value("DAYTONA_API_KEY")
        known_secret = (
            known_secret if known_secret is not None
            else env_module.value(self.setup.secret_env_var)
        )
        staged = self._stage_context()
        request = request_module.build_request(
            self.experiment,
            self.setup,
            self.id,
            controller_root=self.controller_root,
            token=token,
            known_secret=known_secret,
            task=self.task,
            context=staged,
        )
        limits = request_module.controller_limits(request)
        self.controller_root.mkdir(parents=True, exist_ok=True)
        (self.controller_root / "retained").mkdir(parents=True, exist_ok=True)
        own_controller = controller is None
        local = controller or LocalController(
            limits,
            root=self.controller_root,
            budget=self.experiment.budget.as_dict(),
        )
        boundary = dependencies or DaytonaBoundary.from_request(request)
        run = stepped.AttemptRun(
            self, request, boundary=boundary, controller=local,
            known_secret=known_secret, own_controller=own_controller, log=log)
        run.start(exclusive=exclusive)
        log(" Attempt %s is open. Nothing has been created yet." % self.id)
        log(" The agent: %s %s, model %s (%s reasoning). The grader: a second sandbox with no "
            "network." % (self.setup.harness, self.setup.version, self.setup.model,
                          self.setup.reasoning))
        log(" Next: %s" % stepped.TITLES[run.next_step()])
        return run

    def run(self, *, dependencies=None, controller=None, token=None,
            known_secret=None, log=print, exclusive=True) -> AttemptResult:
        """All operations in a row: the same stepped path, nothing skipped.

        Prints one line for the attempt (a dot per finished operation).  If anything
        goes wrong it stops the attempt and deletes the sandboxes it created.
        """
        run = self.begin(dependencies=dependencies, controller=controller, token=token,
                         known_secret=known_secret, log=lambda *_: None, exclusive=exclusive)
        # The quiet run prints its own progress line; keep the evidence and clean-up lines
        # visible through the caller's log instead of the no-op used for the step-by-step setup.
        run.log = log
        return self.drive(run, log=log)

    def drive(self, run, *, log=print) -> AttemptResult:
        """Advance an already-open attempt through its operations, then collect it."""
        quiet = log is print
        if quiet:
            print("   %-12s " % self.id, end="", flush=True)
        try:
            for name in stepped.STEP_NAMES:
                if run.next_step() != name:
                    break
                run.step(name)
                if quiet:
                    print(".", end="", flush=True)
                else:
                    log(" %s: %s" % (self.id, stepped.TITLES[name]))
        finally:
            if not run._finished or run.unreleased():
                if quiet:
                    print(" stopped; cleaning up", flush=True)
                    print("     why: %s" % run.plain_why())
                run.clean_up_now()
        result = run.finish()
        if quiet:
            print(" %s, hidden test: %s" % (result.status, result.verdict))
        return result

    def clean_up_now(self, *, boundary=None, token=None, log=print) -> list[dict]:
        """Delete the sandboxes this attempt's own journal lists, from disk alone.

        Works after a kernel restart: it reads the attempt's journal, never lists
        the account, and so can only ever touch sandboxes this attempt created.
        """
        ids = stepped.owned_ids(self.journal_path)
        if boundary is None:
            if not ids:
                log(" Nothing to delete: attempt %s has no sandbox left on record." % self.id)
                return []
            token = token if token is not None else env_module.value("DAYTONA_API_KEY")
            request = request_module.build_request(
                self.experiment, self.setup, self.id,
                controller_root=self.controller_root, token=token,
                known_secret=env_module.value(self.setup.secret_env_var),
                task=self.task)
            boundary = DaytonaBoundary.from_request(request)
        return stepped.cleanup_proof(self, boundary, ids, log=log)

    def _collect(self, run) -> AttemptResult:
        """After the worker ended: write the attempt record and build the evidence."""
        if not self.receipt_path.is_file():
            raise LiveError(
                "The attempt %s produced no receipt." % self.id,
                "Run the clean-up cell, then check runs for %s; do not start another attempt."
                % self.id,
            )
        envelope = self._read_envelope()
        status = str(envelope.get("status") or "unknown")
        rc = run._rc if run._rc is not None else 1
        record = {
            "attempt_id": self.id,
            "task": self.task_label,
            "harness": self.setup.harness,
            "model": self.setup.model,
            "provider": self.setup.route,
            "status": status,
            "return_code": rc,
            "receipt": str(self.receipt_path),
            "errors": envelope.get("errors") or [],
        }
        try:
            built = evidence_module.build_attempt_evidence(
                attempt_id=self.id,
                receipt_path=self.receipt_path,
                retained_root=self.controller_root / "retained",
                evidence_root=self.evidence_root,
                harness=self.setup.harness,
                model=self.setup.model,
                provider=self.setup.route,
                known_secrets=[run.known_secret],
                task_folder=self.task,
            )
        except LiveError as exc:
            self._write_record({**record, "evidence_error": str(exc)})
            raise
        record["evidence"] = str(built["root"])
        record["report"] = str(built["report_path"])
        record["cleanup"] = (envelope.get("record") or {}).get("cleanup") or {}
        self._write_record(record)
        getattr(run, "log", print)(
            " Finished %s: %s. Evidence: %s" % (self.id, status, built["root"]))
        return AttemptResult(
            attempt_id=self.id,
            status=status,
            return_code=rc,
            receipt=self.receipt_path,
            evidence_root=built["root"],
            report_path=built["report_path"],
            verdict=str((envelope.get("record") or {}).get("functional_verdict") or "not graded"),
        )

    def _read_envelope(self) -> dict:
        try:
            value = json.loads(self.receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise LiveError(
                "I cannot read the receipt for %s." % self.id,
                "Keep runs/%s/controller/receipt.json intact and try again." % self.id,
            ) from exc
        return value if isinstance(value, dict) else {"status": "unknown"}

    def _write_record(self, value: dict) -> None:
        self.record_path.parent.mkdir(parents=True, exist_ok=True)
        self.record_path.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    # -- recorded steps ---------------------------------------------------- #
    def _steps(self):
        if not (self.evidence_root / "bundle" / "manifest.json").is_file():
            return None
        try:
            return walkthrough.open_replay(self.evidence_root).attempt(self.id)
        except walkthrough.EvidenceError as exc:
            raise LiveError(
                "I cannot read the evidence for %s: %s." % (self.id, exc),
                "Keep runs/%s/evidence intact and try again." % self.id,
            ) from exc

    def _no_evidence(self) -> str:
        return (
            " Attempt %s has no evidence yet.\n"
            " Approve and run this attempt first; nothing was created." % self.id
        )

    def sandboxes(self):
        steps = self._steps()
        if steps is None:
            return self._no_evidence()
        envelope = self._read_envelope()
        record = envelope.get("record") or {}
        allocations = record.get("allocations") or {}
        lines = [str(steps.sandboxes()), "", " Sandboxes this attempt created:"]
        if not allocations:
            lines.append("   none recorded")
        for role, item in sorted(allocations.items()):
            if isinstance(item, dict):
                lines.append(
                    "   %-9s %s  (%s)" % (role, item.get("id"), item.get("outcome"))
                )
        return "\n".join(lines)

    def agent(self):
        steps = self._steps()
        if steps is None:
            return self._no_evidence()
        return str(steps.behavior()) + "\n\n" + str(steps.transcript())

    def patch(self):
        steps = self._steps()
        return self._no_evidence() if steps is None else str(steps.patch())

    def grade(self):
        steps = self._steps()
        return self._no_evidence() if steps is None else str(steps.grade())

    def usage(self):
        steps = self._steps()
        return self._no_evidence() if steps is None else str(steps.usage())

    def record(self):
        steps = self._steps()
        return self._no_evidence() if steps is None else str(steps.record())

    def cleanup(self) -> str:
        if not self.receipt_path.is_file():
            return self._no_evidence()
        envelope = self._read_envelope()
        record = envelope.get("record") or {}
        cleanup = record.get("cleanup") or {}
        observations = cleanup.get("observations") or []
        lines = [" Attempt %s cleanup" % self.id, ""]
        if not observations:
            lines.append(" No cleanup observation is recorded.")
        else:
            lines.append("   sandbox id                             absent   state")
            for item in observations:
                if not isinstance(item, dict):
                    continue
                lines.append(
                    "   %-38s %-8s %s"
                    % (item.get("id"), "yes" if item.get("absent") else "NO",
                       item.get("state") or "—")
                )
        lines += [
            "",
            " Confirmed: %s" % ("yes" if cleanup.get("confirmed") else "NO"),
        ]
        if not cleanup.get("confirmed"):
            lines.append(
                " The workflow did not confirm deletion. Check Daytona and delete only the "
                "ids listed above; this notebook deletes only sandboxes it created."
            )
        return "\n".join(lines)


_LABEL = re.compile(r"^[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*$")


class _AttemptReporter:
    """One printer for concurrent attempts: every line carries its attempt id."""

    def __init__(self, attempt_id: str, log, lock):
        self.attempt_id = attempt_id
        self._log = log
        self._lock = lock

    def __call__(self, text) -> None:
        lines = str(text).splitlines() or [""]
        for line in lines:
            with self._lock:
                self._log("[%s] %s" % (self.attempt_id, line) if line
                          else "[%s]" % self.attempt_id)


def _normalize_tasks(task, tasks) -> dict:
    """``{label: task folder}`` in order, from ``task=`` or ``tasks=``."""
    if (task is None) == (tasks is None):
        raise LiveError(
            "The experiment needs its task: give either task=... or tasks=[...], not both and "
            "not neither.",
            "Use task=\"runs/built-tasks/<name>\" for one task, or tasks=[...] for several.",
        )
    if task is not None:
        items = [(None, task)]
    elif isinstance(tasks, dict):
        items = list(tasks.items())
    elif isinstance(tasks, (list, tuple)):
        items = [(None, item) for item in tasks]
    else:
        raise LiveError(
            "tasks must be a list of task folders, or a dict of label -> task folder.",
            "Write tasks=[\"runs/built-tasks/a\", \"runs/built-tasks/b\"].",
        )
    if not items:
        raise LiveError("The experiment needs at least one task.",
                        "List the task folders you built.")
    result: dict = {}
    seen: dict = {}
    for label, folder in items:
        resolved = paths.resolve(folder).resolve()
        if label is None:
            label = resolved.name
        label = str(label)
        if len(items) > 1 and not _LABEL.match(label):
            raise LiveError(
                "The task label %r is not a plain name." % label,
                "Use letters, digits, '-' or '_', for example \"2909\".",
            )
        if resolved in seen:
            raise LiveError(
                "The task folder %s is listed twice (%s and %s)." % (resolved.name, seen[resolved], label),
                "List each task once.",
            )
        if label in result:
            raise LiveError(
                "Two tasks share the label %r." % label,
                "Give each task its own label (use a dict: {\"2902\": ..., \"2909\": ...}).",
            )
        seen[resolved] = label
        result[label] = folder
    return result


class Experiment:
    """One experiment cell: setups, attempts, a fixed rule and a hard budget."""

    def __init__(self, *, name, question, setups, task=None, tasks=None, attempts, rule,
                 budget, image=None, parallel=2, runs_dir=None):
        self.name = str(name)
        self.question = str(question)
        self.setups = list(setups)
        # How many attempts step 7 may run at once.  Execution-only: it is not part of
        # the frozen plan, so a plan stays valid whatever N is.
        self.parallel = parallel
        self._active_lock = threading.RLock()
        self._active: dict = {}   # attempt id -> open AttemptRun
        # ``task`` is one task folder; ``tasks`` is a list of folders or {label: folder}.
        self.tasks = _normalize_tasks(task, tasks)
        self.multi = len(self.tasks) > 1
        self.task = next(iter(self.tasks.values()))
        self.attempts = int(attempts)
        self.rule = rule
        self.budget = budget
        self.image = dict(image or frozen.DEFAULT_IMAGE)
        # One folder per experiment, named after it, so a new experiment never
        # reuses an old one's plan, receipts or evidence.
        self.run_dir = Path(runs_dir) if runs_dir is not None else paths.run_dir(self.name)
        self.runs_dir = self.run_dir
        self._checked = None   # plan digest the checks passed for, this session
        self._frozen = None    # plan digest the freeze wrote, this session
        if self.attempts <= 0:
            raise LiveError(
                "The experiment needs at least one attempt per setup.",
                "Set attempts=3 for the descriptive default.",
            )
        if not self.setups:
            raise LiveError(
                "The experiment needs at least one setup.",
                "Add an OpenCode or Codex Setup.",
            )
        ids = [setup.id for setup in self.setups]
        if len(set(ids)) != len(ids):
            raise LiveError(
                "Two setups share an id.",
                "Give each setup a unique id.",
            )
        planned = self.planned_ids()
        self._label_of = {attempt.id: attempt.task_label for attempt in self.planned()}
        # A replacement belongs to its slot's task (it is never listed in the frozen plan).
        self._label_of.update({attempt.replacement().id: attempt.task_label
                               for attempt in self.planned()})
        if len(set(planned)) != len(planned) or len(self._label_of) != 2 * len(planned):
            raise LiveError(
                "Two attempts would get the same name (a task label and a setup id run together "
                "into the same words).",
                "Change a task label or a setup id so the names differ.",
            )

    # -- plan -------------------------------------------------------------- #
    def planned_ids(self) -> list[str]:
        return [attempt.id for attempt in self.planned()]

    def planned(self) -> list[Attempt]:
        return [
            Attempt(self, setup, number, label)
            for label in self.tasks
            for setup in self.setups
            for number in range(1, self.attempts + 1)
        ]

    def task_label_of(self, attempt_id: str) -> str | None:
        """The label of the task a planned attempt runs, or ``None`` if it is not planned."""
        return self._label_of.get(str(attempt_id))

    def replacements(self) -> list[Attempt]:
        """The one possible replacement of every planned attempt (most are never run)."""
        return [attempt.replacement() for attempt in self.planned()]

    # -- attempts in flight -------------------------------------------------- #
    def _track(self, attempt_id: str, run) -> None:
        with self._active_lock:
            self._active[attempt_id] = run

    def _untrack(self, attempt_id: str) -> None:
        with self._active_lock:
            self._active.pop(attempt_id, None)

    def is_active(self, attempt_id: str) -> bool:
        with self._active_lock:
            return attempt_id in self._active

    def active_ids(self) -> list[str]:
        with self._active_lock:
            return list(self._active)

    def reserve(self) -> float:
        """The declared list-price bound held for each attempt in flight."""
        return float(self.budget.max_list_price_usd) / int(self.budget.max_attempts)

    def remaining(self) -> list[Attempt]:
        """Planned attempts not started yet, then the replacements that are due.

        An attempt that is still running is not remaining and not lost; an attempt that was
        started and ended without a grade is lost, its slot is replaced once, and a lost
        replacement is not replaced again.
        """
        due = [attempt for attempt in self.planned()
               if not attempt.has_trace() and not self.is_active(attempt.id)]
        due += [slot.replacement() for slot in self.planned()
                if slot.is_lost() and not slot.replacement().has_trace()
                and not self.is_active(slot.replacement().id)]
        return due

    def attempt(self, key=None) -> Attempt:
        planned = self.planned()
        if key is None:
            return planned[0]
        for attempt in planned + self.replacements():
            if attempt.id == key:
                return attempt
        if not self.multi:
            for attempt in planned:
                if key == "%s-%d" % (attempt.setup.id, attempt.number):
                    return attempt
        raise LiveError(
            "There is no planned attempt %r." % key,
            ("Use one of: " + ", ".join(attempt.id for attempt in planned)
             + (". With several tasks a name is <task>-<setup>-<number>, for example %s."
                % planned[0].id if self.multi else "")),
        )

    def summary(self) -> str:
        task_lines = []
        for label, folder in self.tasks.items():
            seal = sealed.verify_seal(folder)
            task_lines.append(
                "   task       %s%s  (%d files for the agent, %d hidden check files)"
                % (("%s: " % label) if self.multi else "", seal["task_id"],
                   seal["task"]["files"], seal["checks"]["files"]))
        lines = [
            " Experiment: %s" % self.name,
            "",
            "   question   " + self.question,
            *task_lines,
            "   image      %s" % self.image["name"],
            ("   attempts   %d per setup per task x %d setups x %d tasks = %d planned attempts"
             % (self.attempts, len(self.setups), len(self.tasks), len(self.planned_ids()))
             if self.multi else
             "   attempts   %d per setup x %d setups = %d planned attempts"
             % (self.attempts, len(self.setups), len(self.planned_ids()))),
            "   budget     %d attempts, $%.2f list-price equivalent"
            % (self.budget.max_attempts, self.budget.max_list_price_usd),
            "   parallel   up to %s attempt(s) at once (this account has %d CPUs; one attempt "
            "needs %d, so %d is the most)"
            % (self.parallel, preflight_module.ACCOUNT_CPU, preflight_module.ATTEMPT_CPU,
               preflight_module.MAX_PARALLEL),
            "   rule       pass rate at least %.0f%%, lead by at least %d pass(es)%s"
            % (self.rule.pass_rate_at_least * 100, self.rule.beats_others_by_passes,
               ", at least one pass on every task" if self.multi else ""),
            "",
            "   setups:",
        ]
        width = max([10] + [len(setup.id) for setup in self.setups])
        for setup in self.setups:
            lines.append(
                "     %-*s %s %s, model %s (%s reasoning), key from %s"
                % (width, setup.id, setup.harness, setup.version, setup.model, setup.reasoning,
                   setup.api_key_env)
            )
            for item in setup.context:
                lines.append("     %s adds %s" % (" " * width, item.describe(setup)))
        lines += [
            "",
            " Nothing has been frozen and no sandbox has been created yet.",
        ]
        return "\n".join(lines)

    def _built_folders(self) -> list[Path]:
        """The folders of the tasks built in a notebook (they must pass their self-check)."""
        found = []
        for folder in self.tasks.values():
            source = harbor.source_folder(folder)
            if source is not None:
                found.append(source)
        return found

    def _plan_digest(self) -> str:
        return frozen.plan_digest(frozen.plan_body(self))

    def check(self, *, network: bool = True, log=print) -> None:
        """Check keys, the task bytes, the image and leftover sandboxes. Creates nothing."""
        self._checked = None
        preflight_module.preflight(self, network=network, log=log)
        if network:
            # Only the full check (it asks Daytona) can unlock the spend approval.
            self._checked = self._plan_digest()

    def freeze(self) -> dict:
        for folder in self._built_folders():
            selfcheck.require(folder)
        total = len(self.planned_ids())
        if total > self.budget.max_attempts:
            raise LiveError(
                "The plan has %d attempts but the budget allows %d."
                % (total, self.budget.max_attempts),
                "Raise the budget in the experiment cell, or lower the attempt count.",
            )
        existed = frozen.plan_path(self.run_dir).exists()
        plan = frozen.write_plan(self, self.run_dir)
        self._frozen = plan["digest"]
        print(" %s plan %s" % ("Same frozen" if existed else "Frozen", plan["digest"][:16] + "…"))
        print("   attempts: " + ", ".join(plan["attempts"]))
        print("   file: %s" % frozen.plan_path(self.run_dir))
        return plan

    def require_ready(self) -> None:
        """Refuse to spend unless the checks and the freeze passed for this exact plan."""
        if self._checked is None:
            raise LiveError(
                "The checks have not passed in this session, so I will not approve any spend.",
                "Run the check-and-freeze cell and fix whatever it reports; "
                "then run the approval cell again.",
            )
        if self._frozen is None:
            raise LiveError(
                "The plan is not frozen in this session, so I will not approve any spend.",
                "Run the check-and-freeze cell, then run the approval cell again.",
            )
        current = self._plan_digest()
        if current != self._checked or current != self._frozen:
            raise LiveError(
                "The experiment changed after the checks and the freeze, so they no longer "
                "cover what you are about to run.",
                "Run the check-and-freeze cell again, then the approval cell.",
            )
        frozen.check_plan(self, self.run_dir)

    # -- budget ------------------------------------------------------------ #
    def budget_state(self) -> dict:
        """Planned attempts started, and every attempt's spend, replacements and lost ones included.

        An attempt counts as soon as it has left any trace (not only a receipt), so an
        interrupted one is never dropped.  An attempt that is still running has no recorded
        cost yet: its declared reserve stands in for that cost, so it is neither unknown nor
        counted as free.
        """
        active = self.active_ids()
        traced = [attempt for attempt in self.planned() + self.replacements()
                  if attempt.has_trace()]
        known = 0.0
        unknown = []
        for attempt in traced:
            if attempt.id in active:
                continue    # reserved below, not unknown
            cost = attempt.recorded()["cost"]
            if cost.get("state") == "known":
                known += float(cost.get("cost") or 0.0)
            else:
                unknown.append(attempt.id)
        reserve = self.reserve()
        return {
            "attempts": len([attempt for attempt in traced if attempt.replaces is None]),
            "replacements": len([attempt for attempt in traced if attempt.replaces is not None]),
            "cost": known,
            "unknown": unknown,
            "active": active,
            "reserve": reserve,
            "reserved": len(active) * reserve,
            "state": "known" if not unknown else ("partial" if known else "unknown"),
        }

    def spend(self) -> None:
        state = self.budget_state()
        print(" Attempts used: %d of %d%s" % (
            state["attempts"], self.budget.max_attempts,
            (" (plus %d replacement%s of lost attempts)"
             % (state["replacements"], "" if state["replacements"] == 1 else "s"))
            if state["replacements"] else ""))
        if state["state"] == "known":
            print(" List-price cost so far: $%.6f of $%.2f"
                  % (state["cost"], self.budget.max_list_price_usd))
        else:
            print(" List-price cost so far: $%.6f; unknown for %s"
                  % (state["cost"], ", ".join(state["unknown"]) or "an attempt"))
        if state["active"]:
            print(" Reserved for %d attempt(s) in flight: $%.6f (a declared bound of the cap, "
                  "not a provider-enforced stop)" % (len(state["active"]), state["reserved"]))
        print(" Remaining planned attempts: "
              + (", ".join(attempt.id for attempt in self.remaining()) or "none"))

    # -- remaining attempts ------------------------------------------------ #
    def run_remaining(self, approve: bool = False, *, log=print) -> list[AttemptResult]:
        """Run the rest of the plan, up to ``parallel`` attempts at once.

        Each attempt is admitted one at a time on this thread (approval, plan, capacity,
        budget reserve, leftovers) before its worker starts, so two attempts can never both
        pass the money check before either is counted.  The workers then run concurrently and
        every line is prefixed with its attempt id.
        """
        remaining = self.remaining()
        if not remaining:
            print(" Every planned attempt has run and no replacement is due.")
            return []
        if not approve:
            print(" Not approved. These attempts would run, but nothing was created:")
            for attempt in remaining:
                print("   " + attempt.id)
            return []
        try:
            # The capacity check refuses a larger N before any start; the scheduler also
            # clamps, so a directly constructed experiment cannot exceed the account.
            workers = max(1, min(int(self.parallel), preflight_module.MAX_PARALLEL))
        except (TypeError, ValueError):
            workers = 1
        results: list[AttemptResult] = []
        done: set[str] = set()
        print_lock = threading.Lock()
        pool = ThreadPoolExecutor(max_workers=workers)
        futures = {}
        try:
            while True:
                # Fill the free slots.  ``remaining()`` is read again every time so a lost
                # attempt's replacement joins the queue under the same approval.
                while len(futures) < workers:
                    queue = [attempt for attempt in self.remaining()
                             if attempt.id not in done]
                    if not queue:
                        break
                    attempt = queue[0]
                    done.add(attempt.id)
                    if attempt.replaces is not None:
                        print(" %s was lost (no grade); running its one replacement."
                              % attempt.replaces.id)
                    attempt.approve()
                    reporter = _AttemptReporter(attempt.id, log, print_lock)
                    open_run = attempt.begin(exclusive=False, log=reporter)
                    futures[pool.submit(attempt.drive, open_run, log=reporter)] = attempt
                if not futures:
                    break
                finished, _ = wait(futures, return_when=FIRST_COMPLETED)
                for future in finished:
                    attempt = futures.pop(future)
                    results.append(future.result())
        except BaseException as exc:
            # Stop every attempt in flight and delete only the sandboxes each own journal
            # lists.  The first sweep also breaks a worker blocked inside a Daytona call.
            for future in futures:
                future.cancel()
            cleanup_error = None
            try:
                self.clean_up_attempts(log=log)
            except Exception as error:  # noqa: BLE001 - keep the original failure visible
                cleanup_error = error
            # Give the stopped workers time to leave their call, then sweep the journals
            # once more: a worker may have recorded a sandbox after the first sweep.
            wait(list(futures), timeout=60)
            pool.shutdown(wait=False, cancel_futures=True)
            try:
                self.clean_up_attempts(log=log)
            except Exception as error:  # noqa: BLE001 - keep the first failure visible
                cleanup_error = cleanup_error or error
            if cleanup_error is not None:
                log(" The clean-up itself reported trouble: %s. Check the journals under %s."
                    % (cleanup_error, self.run_dir))
            try:
                exc.partial_results = results
            except Exception:
                pass
            raise
        else:
            pool.shutdown(wait=True)
        return results

    def clean_up_attempts(self, *, log=print, boundary=None) -> list[dict]:
        """Stop every attempt in flight and clean every attempt this experiment started.

        It reads only the journals under this experiment's own run folder, so it works after
        a kernel restart and can never delete a sandbox this experiment did not create.
        """
        proofs: list[dict] = []
        with self._active_lock:
            runs = list(self._active.items())
        for attempt_id, run in runs:
            try:
                proofs.extend(run.clean_up_now(boundary=boundary))
            finally:
                self._untrack(attempt_id)
        seen = set()
        for attempt in self.planned() + self.replacements():
            if attempt.id in seen or self.is_active(attempt.id):
                continue
            seen.add(attempt.id)
            if not attempt.journal_path.is_file():
                continue
            if not stepped.owned_ids(attempt.journal_path):
                continue
            proofs.extend(attempt.clean_up_now(boundary=boundary, log=log))
        if not proofs:
            log(" No sandbox is left on record for this experiment.")
        return proofs

    # -- report ------------------------------------------------------------ #
    def report(self):
        summary = report_module.build_experiment(self, self.run_dir)
        print(report_module.render(self, summary))
        return None

    def build_report(self) -> dict:
        """The report object, for a caller that wants values instead of text."""
        return report_module.build_experiment(self, self.run_dir)
