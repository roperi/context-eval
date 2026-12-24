"""The self-check of a task built in the notebook, one check per cell.

A task is trustworthy only if its hidden test tells a fixed repository from an unfixed
one.  Five checks, each its own cell:

1. the hidden test **fails** on the starting commit;
2. it **passes** with the known fix applied (and the nearby checks pass with it);
3. the nearby checks pass with the known fix, on their own;
4. the results are the **same over two runs**;
5. the brief does not quote the hidden test's name or the lines of the fix (and a warning
   when the test's own string inputs appear in it).

Checks 1 to 4 do not run tests on your computer.  They run the *grader itself*: the same
verifier call, in a sandbox with no network, started from the same image, that grades a
real attempt.  So "fails before, passes after" means to the grader what it will mean when
it grades an agent's change.  The only difference is that the "change" is empty (the
starting files) or the known fix, instead of an agent's work.

The result is saved outside the task folder, in ``.generated/<task name>/selfcheck.json``
beside it, and tied to the fingerprint of the task
folder: change any byte of the task afterwards and the saved result no longer counts, so
``freeze()`` refuses until the checks are run again.
"""

from __future__ import annotations

import ast
import json
import re
import time
import types
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from context_eval.contained import dispatch, verifier
from context_eval.contained.errors import IncompleteError
from context_eval.contained.pack_assets import measure_pack
from context_eval.contained.workflow import PROVIDER_TIMEOUT, ExecuteWorkflow

from . import env as env_module
from . import harbor, paths, stepped
from . import request as request_module
from .controller import LocalController
from .errors import LiveError
from .plan import DEFAULT_IMAGE, Setup

CHECKS = ("before", "after", "nearby", "repeat", "brief")
TITLES = {
    "before": "The hidden test fails on the starting commit",
    "after": "The hidden test passes with the known fix",
    "nearby": "The nearby checks pass with the known fix",
    "repeat": "The result is the same over two runs",
    "brief": "The brief does not quote the hidden test's name or the fix's lines",
}


@dataclass
class Grade:
    """What the grader said about one candidate."""

    verdict: str                       # "success", "failed" or "unavailable"
    network: str = "unobserved"        # what the test run saw: "blocked" is the proof
    sandbox: str | None = None
    deleted: bool = False
    notes: list = field(default_factory=list)


# -- the real grader ---------------------------------------------------------------------- #


def _probe_class(session):
    """The real workflow, run for grading only (no agent): same sandbox, same call."""

    class ProbeWorkflow(ExecuteWorkflow):
        def _provider(self, method, path, **kwargs):
            payload = kwargs.get("json")
            line = stepped.describe_call(method, path, payload, kwargs.get("body"))
            if line and "/files/upload-v2" not in path:
                session.say("   " + line)
            reply = super()._provider(method, path, **kwargs)
            said = stepped.describe_reply(method, path, reply)
            if said:
                session.say("   " + said)
            return reply

        def _sealed_candidate_bytes(self) -> bytes:
            return session.candidate

        def _drive(self):
            self.verifier_id = self._allocate("verifier")
            session.sandbox = self.verifier_id
            self._sync_verifier_network_isolation()
            task_files = self._manifest_bytes("task_root", "task_manifest")
            sealed_files = self._manifest_bytes("sealed_verifier_root", "sealed_verifier_manifest")
            candidate = session.candidate
            checks = None
            for rel, data in task_files:
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/task/%s"
                               % (self.verifier_id, rel), body=data)
            for rel, data in sealed_files:
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/checks/%s"
                               % (self.verifier_id, rel), body=data)
                if checks is None:
                    checks = data
            if checks is None:
                raise IncompleteError("verifier-checks-missing", "no hidden-test file admitted")
            self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/candidate.patch"
                           % self.verifier_id, body=candidate)
            session.say("   uploaded %d task files, %d hidden-test files and the candidate change "
                        "(%d bytes)" % (len(task_files), len(sealed_files), len(candidate)))
            pack = self.request.get("pack") or {}
            pack_files, _ = measure_pack(pack, pack["root"],
                                         max_bytes=self.limits["verifier_disk_bytes"],
                                         max_entries=self.limits["api_operations"])
            for rel, data in pack_files.items():
                self._provider("POST", "/toolbox/%s/files/upload-v2?path=/verifier/pack/%s"
                               % (self.verifier_id, rel), body=data)
            pack_request = verifier.build_pack_request(
                request=self.request, candidate=candidate, checks=checks,
                task_bytes_by_path=dict(task_files), attempt_id=self.attempt_id, turns=0,
                sealed_paths=[rel for rel, _ in sealed_files],
                sealed_bytes_by_path=dict(sealed_files))
            pack_request["pack_timeout_seconds"] = min(
                pack_request["pack_timeout_seconds"], PROVIDER_TIMEOUT)
            reply = self._provider(
                "POST", "/toolbox/%s/process/execute-session" % self.verifier_id,
                json={"role": "verifier", "network": "deny-all", "auth": None,
                      "pack_request": pack_request})
            self._parse_verdict(reply, pack_request, candidate, checks)
            session.verdict = self.record["functional_verdict"]
            session.network = (self.record.get("network_isolation") or {}).get("result")
            session.notes = [str(item.get("message")) for item in self.errors
                             if isinstance(item, dict)]
            return self._terminate("completed", 0)

    return ProbeWorkflow


def _receipt_reasons(path) -> list[str]:
    """The reasons the workflow gave for stopping early, from its own receipt."""
    try:
        errors = json.loads(Path(path).read_text(encoding="utf-8")).get("errors") or []
    except (OSError, ValueError, AttributeError):
        return []
    return ["%s (%s)" % (item.get("message"), item.get("code"))
            for item in errors if isinstance(item, dict)]


class SandboxGrader:
    """Grade a candidate change in a real grader sandbox, then delete the sandbox."""

    def __init__(self, folder, *, boundary=None, token=None, log=print):
        self.folder = Path(folder).resolve()
        self.boundary = boundary
        self.token = token
        self.log = log
        self._count = 0

    def grade(self, variant, candidate: bytes) -> Grade:
        with stepped._ACTIVE_LOCK:
            stepped._ACTIVE[:] = [run for run in stepped._ACTIVE
                                  if not run._finished and not run._closed]
            if stepped._ACTIVE:
                raise LiveError(
                    "Attempt %s is still open." % stepped._ACTIVE[0].id,
                    "Finish it or clean it up before running the self-check.")
        runner = harbor.compile_task(self.folder, variant)
        spec = harbor.read_task(self.folder)
        token = self.token if self.token is not None else env_module.value("DAYTONA_API_KEY")
        self._count += 1
        attempt_id = "selfcheck-%s-%s-%d" % (variant or "full", int(time.time()), self._count)
        base = paths.runs_root() / "_selfcheck" / spec["name"] / attempt_id
        controller_root = base / "controller"
        controller_root.mkdir(parents=True, exist_ok=True)
        (controller_root / "retained").mkdir(parents=True, exist_ok=True)
        experiment = types.SimpleNamespace(task=str(runner), image=dict(DEFAULT_IMAGE))
        # The setup is only used to build a valid request; no harness is started and no model
        # is called, so no model key is read (a placeholder stands in).
        setup = Setup(id="selfcheck", harness="opencode", version="2.0.26", model="none",
                      reasoning="none", api_key_env="OPENCODE_API_KEY")
        request = request_module.build_request(
            experiment, setup, attempt_id, controller_root=controller_root, token=token,
            known_secret="selfcheck-placeholder-not-a-key")
        limits = request_module.controller_limits(request)
        controller = LocalController(limits, root=controller_root,
                                     budget={"max_attempts": 1, "max_list_price_usd": 0})
        boundary = self.boundary
        if boundary is None:
            from context_eval.contained.daytona import DaytonaBoundary

            boundary = DaytonaBoundary.from_request(request)
        session = types.SimpleNamespace(
            candidate=candidate, say=self.log, sandbox=None, verdict=None, network=None, notes=[])
        ids, proof = [], []
        try:
            dispatch.execute_request(request, str(controller_root / "receipt.json"),
                                     dependencies=boundary, controller=controller,
                                     workflow_class=_probe_class(session))
        finally:
            journal = controller_root / "retained" / attempt_id / "journal.json"
            ids = stepped.owned_ids(journal)
            proof = stepped.delete_owned(boundary, ids, say=lambda text: self.log("   " + text.strip())) \
                if ids else []
        verdict = session.verdict if session.verdict in ("success", "failed") else "unavailable"
        if verdict == "unavailable" and not session.notes:
            session.notes = _receipt_reasons(controller_root / "receipt.json")
        if ids:
            deleted = bool(proof) and all(item["absent"] for item in proof)
        else:
            deleted = session.sandbox is None     # nothing was ever created, so nothing to delete
        return Grade(verdict=verdict, network=str(session.network or "unobserved"),
                     sandbox=session.sandbox, notes=session.notes, deleted=deleted)


# -- the record --------------------------------------------------------------------------- #


def _record_path(folder) -> Path:
    return harbor.selfcheck_path(folder)


def read_record(folder) -> dict:
    """The saved results, only if they belong to the task's current bytes."""
    try:
        data = json.loads(_record_path(folder).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("fingerprint") != harbor.fingerprint(folder)["digest"]:
        return {}
    return data.get("checks") if isinstance(data.get("checks"), dict) else {}


def _save(folder, name, entry) -> None:
    folder = Path(folder)
    checks = read_record(folder)
    checks[name] = entry
    _record_path(folder).parent.mkdir(parents=True, exist_ok=True)
    _record_path(folder).write_text(json.dumps({
        "fingerprint": harbor.fingerprint(folder)["digest"],
        "checks": checks,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def require(folder) -> None:
    """Refuse, in plain words, unless every check passed for this exact task folder."""
    folder = Path(folder)
    checks = read_record(folder)
    missing = [name for name in CHECKS if not (checks.get(name) or {}).get("passed")]
    if missing:
        raise LiveError(
            "The task %s has not passed its self-check for these bytes (still to pass: %s)."
            % (folder.name, "; ".join(TITLES[name].lower() for name in missing)),
            "Run the self-check cells for the task you built; if you changed the task after "
            "they passed, run them again.")


# -- the five checks ---------------------------------------------------------------------- #


def _leak_check(spec, brief: str, solution: bytes) -> tuple[list[str], list[str]]:
    """What the brief quotes of the fix or of the hidden test: ``(hits, looked_for)``."""
    hits: list[str] = []
    looked: list[str] = []
    for node in spec["fail_to_pass"]:
        name = node.split("::")[-1]
        looked.append("the hidden test's name  " + name)
        if name in brief:
            hits.append("the brief contains the hidden test's name %r" % name)
    for text in fix_lines(solution):
        looked.append("a line of the fix  " + text)
        if text in brief:
            hits.append("the brief quotes a line of the fix: %r" % text)
    return hits, looked


def fix_lines(solution: bytes) -> list[str]:
    """The added lines of the known fix that would give the answer away (code, not notes)."""
    found = []
    file = None
    for row in solution.decode("utf-8", "replace").splitlines():
        if row.startswith("+++ b/"):
            file = row[6:]
            continue
        if not row.startswith("+") or row.startswith("+++") or file is None:
            continue
        text = row[1:].strip()
        if file.endswith((".rst", ".md", ".txt")) or len(text) < 15 or text.startswith("#"):
            continue
        found.append(text)
    return found


def fix_files(solution: bytes) -> list[str]:
    """The code files the known fix changes (notes and documents left out)."""
    found = []
    for row in solution.decode("utf-8", "replace").splitlines():
        if row.startswith("+++ b/"):
            name = row[6:].strip()
            if not name.endswith((".rst", ".md", ".txt")) and name not in found:
                found.append(name)
    return found


def _test_inputs(folder: Path, spec) -> list[str]:
    """String literals the hidden test passes in: parameter values and call arguments.

    Docstrings, the parameter-name argument of ``parametrize`` and ``match=`` text (an
    expected message, not an input) are left out.  Best effort: a test file that cannot be
    read or parsed yields no inputs.
    """
    found: list[str] = []
    for node_id in spec["fail_to_pass"]:
        parts = node_id.split("::")
        module = PurePosixPath(parts[0].replace("\\", "/"))
        if module.parts and module.parts[0] == "tests":
            module = PurePosixPath(*module.parts[1:])
        if module.is_absolute() or ".." in module.parts or not module.parts:
            continue
        try:
            tree = ast.parse((folder / "tests" / Path(*module.parts)).read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            continue
        # Walk the named scope (module, then each class in the id), so a same-named test in
        # another class is not picked, and keep the class decorators: they carry inputs too.
        scope, decorators = tree, []
        for name in parts[1:-1]:
            scope = next((item for item in scope.body
                          if isinstance(item, ast.ClassDef) and item.name == name), None)
            if scope is None:
                break
            decorators = decorators + scope.decorator_list
        if scope is None:
            continue
        target = next((item for item in scope.body
                       if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and item.name == parts[-1]), None)
        if target is None:
            continue
        skip: set[int] = set()
        if (ast.get_docstring(target, clean=False) is not None and target.body
                and isinstance(target.body[0], ast.Expr)):
            skip.add(id(target.body[0].value))
        nodes = [*decorators, target]
        for item in (sub for root in nodes for sub in ast.walk(root)):
            if isinstance(item, ast.Call):
                func = item.func
                if getattr(func, "attr", getattr(func, "id", None)) == "parametrize" and item.args:
                    skip.add(id(item.args[0]))
                for keyword in item.keywords:
                    if keyword.arg == "match":
                        skip.update(id(sub) for sub in ast.walk(keyword.value))
        for sub in (sub for root in nodes for sub in ast.walk(root)):
            if (isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                    and id(sub) not in skip and len(sub.value) >= 3
                    and sub.value not in found):
                found.append(sub.value)
    return found


def _appears(text: str, brief: str) -> bool:
    if re.fullmatch(r"[A-Za-z0-9_]+", text):
        return re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(text), brief) is not None
    return text in brief


class SelfCheck:
    """Run the five checks for one built task."""

    def __init__(self, folder, *, grader=None, log=print):
        self.folder = Path(folder).resolve()
        self.log = log
        self.grader = grader or SandboxGrader(self.folder, log=log)

    # -- helpers ------------------------------------------------------------------------- #
    def _start(self, name):
        self.log("")
        self.log(" Check %d of %d: %s" % (CHECKS.index(name) + 1, len(CHECKS), TITLES[name]))

    def _solution(self) -> bytes:
        try:
            return (self.folder / "solution" / "solution.patch").read_bytes()
        except OSError as exc:
            raise LiveError("The task has no solution/solution.patch.",
                            "Run the cell that takes the known fix, then write the folder.") from exc

    def _grade(self, variant, candidate: bytes, what: str) -> Grade:
        self.log("   asking the grader: %s" % what)
        grade = self.grader.grade(variant, candidate)
        proof = "blocked" if grade.network == "blocked" else grade.network
        self.log("   the grader said: %s   (its test run's attempt to reach the internet: %s; "
                 "sandbox %s deleted: %s)" % (
                     grade.verdict, proof, grade.sandbox or "-", "yes" if grade.deleted else "NO"))
        if grade.verdict == "unavailable":
            raise LiveError(
                "The grader could not give an answer (%s)." % (
                    "; ".join(grade.notes) or "no reason recorded"),
                "This says nothing about your task. Look at the lines above, then run this cell "
                "again.")
        if not grade.deleted:
            raise LiveError(
                "The grader's sandbox %s could not be confirmed deleted." % grade.sandbox,
                "Delete it in Daytona (only that id), then run this cell again.")
        return grade

    def _finish(self, name, passed, summary, **extra):
        _save(self.folder, name, {"passed": bool(passed), "summary": summary,
                                  "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **extra})
        self.log("   result: %s. %s" % ("PASSED" if passed else "FAILED", summary))
        if not passed:
            raise LiveError("Self-check failed: %s." % summary.rstrip("."),
                            "Fix the task (nothing can be frozen until this check passes), "
                            "write the folder again, and run the checks again.")

    # -- 1 ------------------------------------------------------------------------------- #
    def before(self) -> Grade:
        self._start("before")
        grade = self._grade("target", b"", "the target test(s) on the starting files, with no "
                                          "change applied")
        passed = grade.verdict == "failed" and grade.network == "blocked"
        self._finish("before", passed, (
            "the hidden test fails on the starting commit, so it can tell an unfixed repository "
            "from a fixed one." if passed else
            "the hidden test already passes on the starting commit (or the grader's network "
            "block was not proven), so it cannot tell a fix from no fix."
            if grade.verdict == "success" else
            "the grader's network block was not proven."), verdict=grade.verdict)
        return grade

    # -- 2 ------------------------------------------------------------------------------- #
    def after(self) -> Grade:
        self._start("after")
        grade = self._grade(None, self._solution(), "the target and nearby tests with the known "
                                                    "fix applied (exactly as a real attempt is graded)")
        passed = grade.verdict == "success" and grade.network == "blocked"
        self._finish("after", passed, (
            "with the known fix applied, the grader says the task is solved." if passed else
            "with the known fix applied the grader says the hidden test or a nearby check "
            "fails, so the task cannot be solved as written." if grade.verdict != "success" else
            "the grader's network block was not proven."), verdict=grade.verdict)
        return grade

    # -- 3 ------------------------------------------------------------------------------- #
    def nearby(self) -> Grade | None:
        self._start("nearby")
        spec = harbor.read_task(self.folder)
        if not spec["pass_to_pass"]:
            self._finish("nearby", True, "no nearby checks were chosen, so there is nothing to "
                                         "check.", verdict="none")
            return None
        grade = self._grade("nearby", self._solution(),
                            "the nearby checks alone, with the known fix applied")
        passed = grade.verdict == "success" and grade.network == "blocked"
        self._finish("nearby", passed, (
            "the nearby checks pass with the fix, so the fix breaks none of its neighbours."
            if passed else "a nearby check fails with the known fix applied."),
            verdict=grade.verdict)
        return grade

    # -- 4 ------------------------------------------------------------------------------- #
    def repeat(self) -> None:
        self._start("repeat")
        record = read_record(self.folder)
        for name in ("before", "after"):
            if not (record.get(name) or {}).get("passed"):
                raise LiveError("Check '%s' has not passed yet." % name,
                                "Run the checks in order; this one repeats the first two.")
        again_before = self._grade("target", b"", "the first check again (starting files, no change)")
        again_after = self._grade(None, self._solution(), "the second check again (known fix applied)")
        same = (again_before.verdict == record["before"]["verdict"]
                and again_after.verdict == record["after"]["verdict"])
        self._finish("repeat", same, (
            "both checks gave the same answer a second time." if same else
            "the grader gave a different answer the second time, so the test is not "
            "deterministic and cannot be used."))

    # -- 5 ------------------------------------------------------------------------------- #
    def brief(self) -> None:
        self._start("brief")
        spec = harbor.read_task(self.folder)
        brief = (self.folder / "instruction.md").read_text(encoding="utf-8")
        hits, looked = _leak_check(spec, brief, self._solution())
        self.log("   looked for, in the brief:")
        for item in looked:
            self.log("     - " + item)
        for hit in hits:
            self.log("   FOUND: " + hit)
        echoed = [text for text in _test_inputs(self.folder, spec) if _appears(text, brief)]
        if echoed:
            self.log("   WARNING: the brief also contains input(s) the hidden test uses: "
                     + ", ".join(repr(text) for text in echoed) + ".")
            self.log("   That is not a failure: a bug report often shows the input that breaks. "
                     "Decide whether it hands the agent the test.")
        self._finish("brief", not hits, (
            "The brief does not quote the hidden test's name or the fix's lines. It does not "
            "check anything else: it does not judge whether the brief hints at the answer."
            if not hits else "; ".join(hits)))

    # -- all ----------------------------------------------------------------------------- #
    def status(self) -> str:
        record = read_record(self.folder)
        rows = [" Self-check of %s (results count only for the task's current bytes):" % self.folder.name, ""]
        for name in CHECKS:
            entry = record.get(name)
            rows.append("   %-8s %s" % (
                "passed" if entry and entry.get("passed") else
                ("FAILED" if entry else "not run"), TITLES[name]))
        return "\n".join(rows)

