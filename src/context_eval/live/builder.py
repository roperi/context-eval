"""Build a task from zero, one notebook cell at a time.

``TaskBuilder`` writes the Harbor-layout folder described in :mod:`harbor`.  Each method
does one real thing and prints what it did, so a learner sees how a task is made:

    fetch -> show the bug -> write the brief -> take the hidden test -> choose the nearby
    checks -> say which files may change -> take the known fix -> write the folder

The self-check methods (``check_*``) are in :mod:`selfcheck`; ``compare`` shows whether a
built task is the same as the committed sealed one.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

from context_eval.contained.safety import safe_relative

from . import harbor, paths, selfcheck
from . import task as sealed
from .errors import LiveError
from .plan import DEFAULT_IMAGE

DEFAULT_INCLUDE = ("src", "tests", "pyproject.toml", "README.rst", "LICENSE", "CHANGELOG.rst")
GIT_TIMEOUT = 180


def _git(args, *, cwd=None, timeout=GIT_TIMEOUT, binary=False):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""),
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    try:
        done = subprocess.run(
            ["git", *args], cwd=cwd, env=env, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise LiveError(
            "I need the git program to fetch the repository and cannot find it.",
            "Install git, then run this cell again.",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise LiveError(
            "git took longer than %d seconds." % timeout,
            "Check your internet connection, then run this cell again.",
        ) from exc
    if done.returncode != 0:
        note = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise LiveError(
            "git could not do that: %s" % (note[-1] if note else "unknown error"),
            "Check the repository address and commit, then run this cell again.",
        )
    return done.stdout if binary else done.stdout.decode("utf-8", "replace")


def _same_commit(full, recorded) -> bool:
    """A commit id equals a recorded one, written in full or as its first 12 or more letters."""
    recorded = str(recorded or "").lower()
    return len(recorded) >= 12 and str(full).lower().startswith(recorded)


def _numbered(text: str, first: int = 1) -> str:
    return "\n".join("   %4d  %s" % (number, row)
                     for number, row in enumerate(text.splitlines(), first))


def _shown(path: Path) -> str:
    """A path as a person reads it: from the checkout root when it is inside it."""
    try:
        return path.relative_to(paths.root()).as_posix() + "/"
    except (ValueError, LiveError):
        return path.as_posix().rstrip("/") + "/"   # one POSIX-style shape on every OS


class TaskBuilder:
    """Build a task folder step by step, by default under ``runs/built-tasks/<name>/``."""

    def __init__(self, name: str, *, folder=None, cache=None, log=print, grader=None):
        self.name = str(name)
        if not harbor._NAME.match(self.name):
            raise LiveError(
                "The task name %r is not a plain lower-case name." % (name,),
                "Use letters, digits, '-' or '.', for example 'marshmallow-2902-from-zero'.",
            )
        self.log = log
        self.folder = (Path(folder) if folder is not None
                       else paths.runs_root() / "built-tasks" / self.name).resolve()
        self.cache = (Path(cache) if cache is not None
                      else paths.runs_root() / ".fetch" / self.name)
        self.repository = None
        self.fix = None
        self.start = None
        self._brief = None
        self._targets: list[str] = []
        self._nearby: list[str] = []
        self._allowed: list[str] = []
        self._protected: list[str] = []
        self._agent_instruction = harbor.DEFAULT_AGENT_INSTRUCTION
        self._solution = None
        self._hidden: dict[str, bytes] = {}
        self._grader = grader
        self.differences: list[str] = []

    # -- 1. fetch ---------------------------------------------------------------------- #
    def fetch(self, repository: str, fix_commit: str, *, include=DEFAULT_INCLUDE) -> None:
        """Fetch the public repository; the starting commit is the fix commit's parent."""
        repository = str(repository)
        if repository.startswith("-") or not (
                repository.startswith("https://") or Path(repository).is_dir()):
            raise LiveError(
                "The repository address %r is not an https address." % repository,
                "Give the address of a public repository, such as "
                "https://github.com/marshmallow-code/marshmallow.",
            )
        if not fix_commit or str(fix_commit).startswith("-"):
            raise LiveError("The fix commit is empty or malformed.",
                            "Give the commit id of the upstream fix.")
        self.cache.parent.mkdir(parents=True, exist_ok=True)
        if (self.cache / ".git").is_dir():
            self.log(" Updating the copy of the repository fetched earlier ...")
            _git(["fetch", "--filter=blob:none", "origin"], cwd=self.cache)
        else:
            if self.cache.exists():
                shutil.rmtree(self.cache)
            self.log(" Fetching %s ..." % repository)
            _git(["clone", "--quiet", "--filter=blob:none", "--no-checkout", repository,
                  str(self.cache)])
        fix = _git(["rev-parse", "--verify", str(fix_commit) + "^{commit}"],
                   cwd=self.cache).strip()
        parents = _git(["rev-list", "--parents", "-n", "1", fix], cwd=self.cache).split()[1:]
        if len(parents) != 1:
            raise LiveError(
                "Commit %s has %d parents, so its 'before' is not one commit." % (fix[:12], len(parents)),
                "Pick the commit that fixed the bug, not a merge commit.",
            )
        self.repository, self.fix, self.start = repository, fix, parents[0]
        subject = _git(["log", "-1", "--format=%s", fix], cwd=self.cache).strip()
        archive = _git(["archive", "--format=tar", self.start, "--", *include],
                       cwd=self.cache, binary=True)
        workspace = self.folder / "environment" / "workspace"
        if workspace.exists():
            shutil.rmtree(workspace)
        workspace.mkdir(parents=True)
        count = 0
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar:
                if not member.isfile():
                    continue
                relative = safe_relative(member.name)
                handle = tar.extractfile(member)
                if relative is None or handle is None:
                    raise LiveError(
                        "The repository holds a file I will not unpack: %s." % member.name,
                        "Choose a different commit.")
                target = workspace / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(handle.read())
                target.chmod(0o644)
                count += 1
        self.log("\n".join([
            " Fetched the repository and unpacked the starting files.",
            "",
            "   repository      %s" % repository,
            "   fix commit      %s  \"%s\"" % (fix[:12], subject),
            "   starting commit %s  (the fix commit's parent: the code as it was before the fix)"
            % self.start,
            "   starting files  %d, written to %s" % (count, workspace.relative_to(self.folder.parent)),
            "",
            " Look for: the starting commit. The agent will get exactly these files, and no others.",
        ]))

    def _need_fetch(self):
        if self.start is None:
            raise LiveError("No repository has been fetched yet.",
                            "Run the fetch cell first.")

    # -- 2. show the bug --------------------------------------------------------------- #
    def show_source(self, path: str, around: str, *, before: int = 4, after: int = 14) -> None:
        """Show the code around the first line containing ``around``."""
        self._need_fetch()
        file = (self.folder / "environment" / "workspace" / path).resolve()
        root = (self.folder / "environment" / "workspace").resolve()
        if root not in file.parents or not file.is_file():
            raise LiveError("There is no starting file %s." % path,
                            "Give a path inside the repository, such as src/marshmallow/fields.py.")
        rows = file.read_text(encoding="utf-8").splitlines()
        hit = next((i for i, row in enumerate(rows) if around in row), None)
        if hit is None:
            raise LiveError("%s has no line containing %r." % (path, around),
                            "Look for a different piece of text.")
        low, high = max(0, hit - before), min(len(rows), hit + after)
        self.log("\n".join([
            " %s, lines %d to %d, at the starting commit (before any fix):" % (path, low + 1, high),
            "", _numbered("\n".join(rows[low:high]), low + 1), "",
            " Look for: the line the bug lives in.",
        ]))

    def show_bug(self, code: str, *, timeout: float = 30.0) -> None:
        """Run a short reproduction on the starting files and show what comes back.

        This is only a demonstration on your computer, with an empty environment (no keys).
        The self-check later runs the real tests in the grader's sandbox.
        """
        self._need_fetch()
        workspace = self.folder / "environment" / "workspace"
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(workspace / "src"),
               "PYTHONDONTWRITEBYTECODE": "1"}
        # The starting files' own source goes first on the path; nothing else is passed in.
        program = "import sys; sys.path.insert(0, %r)\n%s" % (str(workspace / "src"), code)
        try:
            done = subprocess.run([sys.executable, "-c", program], cwd=workspace, env=env,
                                  capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            raise LiveError("The reproduction ran longer than %d seconds." % timeout,
                            "Make it shorter.") from exc
        out = (done.stdout + done.stderr).strip() or "(no output)"
        self.log("\n".join([
            " Ran this on the starting files:", "",
            *["   >>> " + row for row in code.strip().splitlines()], "",
            " and got:", "", *["   " + row for row in out.splitlines()[-12:]], "",
            " Look for: the behaviour the brief will describe. Nothing has been fixed yet.",
        ]))

    # -- 3. brief ---------------------------------------------------------------------- #
    def brief(self, text: str, *, agent_instruction: str | None = None) -> None:
        """What the agent is told, in your own words."""
        text = str(text)
        if not text.strip():
            raise LiveError("The brief is empty, so the agent would be told nothing.",
                            "Describe the bug the way a user would report it.")
        self._brief = text.strip("\n") + "\n"   # a triple-quoted cell starts with a newline
        if agent_instruction is not None:
            self._agent_instruction = str(agent_instruction)
        self.log("\n".join([
            " The agent will be told:", "",
            *["   " + row for row in (self._brief + "\n" + self._agent_instruction).splitlines()],
            "",
            " The first part is your brief; the last sentence tells the harness how to hand back",
            " its change. The brief should say what is wrong, not how to fix it: the self-check",
            " tests that.",
        ]))

    # -- 4. hidden test and nearby checks ---------------------------------------------- #
    def _module_at(self, ref: str, path: str) -> bytes:
        return _git(["show", "%s:%s" % (ref, path)], cwd=self.cache, binary=True)

    def _describe(self, ids) -> list[str]:
        rows = []
        for node in ids:
            module_path = node.split("::")[0]
            data = self._hidden.get(module_path)
            if data is None:
                data = (self.folder / "environment" / "workspace" / module_path).read_bytes() \
                    if (self.folder / "environment" / "workspace" / module_path).is_file() else b""
            source = sealed._test_source(data.decode("utf-8"), node) if data else None
            rows.append("   " + node)
            if source:
                rows += ["", *("     " + row for row in source.splitlines()), ""]
        return rows

    def hidden_test(self, targets) -> None:
        """Take the target test(s) from the fix commit. The agent never sees them."""
        self._need_fetch()
        targets = [str(item) for item in targets]
        if not targets:
            raise LiveError("No target test was named.", "Name at least one test id.")
        modules = sorted({node.split("::")[0] for node in targets})
        for module in modules:
            if not module.startswith("tests/"):
                raise LiveError(
                    "The test file %s is not under tests/." % module,
                    "Name tests as tests/<file>::<class>::<test>.")
            self._hidden[module] = self._module_at(self.fix, module)
        self._targets = targets
        self.log("\n".join([
            " The hidden test, taken from the fix commit %s:" % self.fix[:12], "",
            *self._describe(targets),
            " It is kept in tests/ of the task and goes only to the grader's sandbox, together with",
            " the agent's change. No model judges: the test passes or it does not.",
        ]))

    def nearby(self, ids) -> None:
        """Checks next to the hidden test that must keep passing."""
        self._need_fetch()
        ids = [str(item) for item in ids]
        for node in ids:
            module = node.split("::")[0]
            if module not in self._hidden:
                if not module.startswith("tests/"):
                    raise LiveError("The test file %s is not under tests/." % module,
                                    "Name tests as tests/<file>::<class>::<test>.")
                self._hidden[module] = self._module_at(self.fix, module)
        self._nearby = ids
        self.log("\n".join([
            " Checks next to it that must still pass (so a fix cannot break its neighbours):", "",
            *self._describe(ids),
        ]))

    # -- 5. which files may change ----------------------------------------------------- #
    def files(self, allowed, protected) -> None:
        self._allowed = [str(item) for item in allowed]
        self._protected = [str(item) for item in protected]
        if not self._allowed:
            raise LiveError("No file is allowed to change.", "List the files the fix may touch.")
        self.log("\n".join([
            " Which files the agent may change:", "",
            "   allowed    " + ", ".join(self._allowed),
            "   protected  " + (", ".join(self._protected) or "(none)"), "",
            " A change that touches a protected file, or any file not allowed, is rejected at the",
            " admission check and is never graded.",
        ]))

    # -- 6. the known fix -------------------------------------------------------------- #
    def solution(self, only=None) -> None:
        """Take the upstream fix, without its tests, as the known solution.

        ``only`` limits the known fix to the listed files or folders. Use it when the
        upstream change also touches files that are not part of fixing the bug (a credits
        file, say): the notebook then says which files it left out.
        """
        self._need_fetch()
        if not self._allowed:
            raise LiveError("The allowed files are not set yet.", "Run the allowed-files cell first.")

        def inside(name, folders):
            return any(name == a or name.startswith(a.rstrip("/") + "/") for a in folders)

        def touched_by(*pathspec):
            raw = _git(["diff", "--name-only", "-z", "--no-renames", self.start, self.fix, "--",
                        *pathspec], cwd=self.cache, binary=True)
            return [item.decode("utf-8", "replace") for item in raw.split(b"\0") if item]

        everything = touched_by(".", ":(exclude)tests")
        if only is not None:
            only = [str(item) for item in only]
            if not only:
                raise LiveError("No file was listed for the known fix.",
                                "List the files of the fix, or leave `only` out.")
            kept = [name for name in everything if inside(name, only)]
            pathspec = kept
        else:
            kept = everything
            pathspec = [".", ":(exclude)tests"]
        left_out = [name for name in everything if name not in kept]
        if only is not None and not kept:
            raise LiveError(
                "No file of the upstream change is among the files you listed: " + ", ".join(only),
                "Check the names in `only`: a file must be touched by the fix, spelled as git "
                "shows it.",
            )
        patch = _git(["diff", "--no-color", "--no-ext-diff", "--no-renames", self.start, self.fix,
                      "--", *pathspec], cwd=self.cache, binary=True) if pathspec else b""
        outside = [item for item in kept if not inside(item, self._allowed)]
        if not patch.strip() or outside:
            raise LiveError(
                "The known fix %s." % ("touches files that are not allowed: " + ", ".join(outside)
                                       if outside else "is empty"),
                "Allow those files, or pick a commit whose fix is only in the source.",
            )
        self._solution = patch
        limited = ", limited to the files you listed" if only is not None else ""
        lines = [" The known fix (the upstream change without its tests%s), kept in solution/:"
                 % limited, "",
                 *["   " + row for row in patch.decode().splitlines()], ""]
        if left_out:
            lines += [" Left out of the known fix: %s." % ", ".join(left_out),
                      " The upstream change touched them too, but they are not part of fixing the",
                      " bug, so the task's solution does not include them.", ""]
        lines += [" It is used only by the self-check, to prove the task can be solved. The agent never",
                  " sees it."]
        self.log("\n".join(lines))

    # -- 7. write the folder ----------------------------------------------------------- #
    def write(self) -> Path:
        """Write the Harbor-layout folder and show each file."""
        self._need_fetch()
        for what, value in (("brief", self._brief), ("hidden test", self._targets),
                            ("allowed files", self._allowed), ("known fix", self._solution)):
            if not value:
                raise LiveError("The %s is not set yet." % what, "Run its cell first.")
        spec = {
            "name": self.name,
            "description": "Fix the bug described in instruction.md (built in the notebook).",
            "repository": self.repository,
            "image": DEFAULT_IMAGE["name"],
            "cpus": 2, "memory_mb": 2048, "storage_mb": 4096,
            "agent_timeout_sec": 1800, "verifier_timeout_sec": 30,
            "start_commit": self.start, "fix_commit": self.fix,
            "fail_to_pass": self._targets, "pass_to_pass": self._nearby,
            "allowed": self._allowed, "protected": self._protected,
            "agent_instruction": self._agent_instruction,
        }
        folder = self.folder
        stale = harbor.generated_dir(folder)
        if stale.is_dir():
            shutil.rmtree(stale)
        tests = folder / "tests"
        if tests.exists():
            shutil.rmtree(tests)
        for module, data in sorted(self._hidden.items()):
            harbor._write(tests / Path(module).relative_to("tests"), data)
        harbor._write(tests / "test.sh", self._test_sh(spec).encode())
        (tests / "test.sh").chmod(0o755)
        harbor._write(folder / "instruction.md", self._brief.encode())
        harbor._write(folder / "solution" / "solution.patch", self._solution)
        harbor._write(folder / "environment" / "image.json", (json.dumps({
            key: DEFAULT_IMAGE[key] for key in ("name", "id", "region", "platform")
        }, indent=2) + "\n").encode())
        harbor._write(folder / "task.toml", harbor.render_task_toml(spec).encode())
        self._show_folder()
        return folder

    @staticmethod
    def _test_sh(spec) -> str:
        nodes = " ".join(spec["fail_to_pass"] + spec["pass_to_pass"])
        return "\n".join([
            "#!/bin/sh",
            "# The Harbor-shaped entry point: lay these tests over the repository's tests/ folder and",
            "# run the target and nearby tests. context-eval grades with its own runner, which does",
            "# the same thing inside a sandbox with no network; this file is the same step as plain",
            "# shell, so the folder reads like any Harbor task.",
            "set -eu",
            "mkdir -p /logs/verifier",
            "echo 0 > /logs/verifier/reward.txt",     # a failed step below leaves a failing reward",
            "cd /workspace",
            "cp -r /tests/. tests/",
            "if PYTHONPATH=src python -m pytest -q -p no:cacheprovider %s; then" % nodes,
            "  echo 1 > /logs/verifier/reward.txt",
            "else",
            "  echo 0 > /logs/verifier/reward.txt",
            "fi",
            "",
        ])

    def _show_folder(self) -> None:
        folder = self.folder
        lines = [" Wrote the task folder %s:" % _shown(folder), ""]
        workspace = folder / "environment" / "workspace"
        count = sum(1 for item in workspace.rglob("*") if item.is_file())
        for item in sorted(folder.rglob("*")):
            relative = item.relative_to(folder).as_posix()
            if item.is_dir() or relative.startswith(workspace.relative_to(folder).as_posix() + "/"):
                continue
            lines.append("   %-34s %7d bytes" % (relative, item.stat().st_size))
        lines.append("   %-34s %7d files (the starting files the agent gets)"
                     % ("environment/workspace/", count))
        lines += ["", " What each part is for:",
                  "   instruction.md   what the agent is told",
                  "   task.toml        limits, and our settings under [metadata.context_eval]",
                  "   environment/     the image every sandbox starts from, and the starting files",
                  "   tests/           the hidden test (and test.sh, the same run as plain shell)",
                  "   solution/        the known fix, used only by the self-check", "",
                  " Those are the files this step wrote into the task folder. What the notebook",
                  " generates from it (the folder the runner reads, what the self-check grades, and the",
                  " self-check results) is rebuilt whenever the task changes, and lives in",
                  "   %s" % _shown(harbor.generated_dir(folder)), ""]
        for name in ("task.toml", "instruction.md"):
            lines += [" --- %s ---" % name,
                      *("   " + row for row in (folder / name).read_text().splitlines()), ""]
        self.log("\n".join(lines))

    # -- a variant of this task, for trying a bad one ------------------------------------ #
    def copy_as(self, name: str, *, hidden_test=None, nearby=None,
                hidden_from=None) -> "TaskBuilder":
        """A new builder with everything this one has, but a different hidden test.

        Used to show what a *bad* task looks like and how the self-check refuses it.
        ``hidden_from="start"`` takes the test files from the starting commit instead of the
        fix commit: when a fix rewrites its own test, the old version is the wrong judge.
        """
        if hidden_from not in (None, "start"):
            raise LiveError("hidden_from %r is not understood." % (hidden_from,),
                            "Use hidden_from=\"start\", or leave it out.")
        self._need_fetch()
        other = TaskBuilder(name, folder=self.folder.parent / name, cache=self.cache,
                           log=self.log, grader=self._grader)
        for key in ("repository", "fix", "start", "_brief", "_agent_instruction", "_allowed",
                    "_protected", "_solution"):
            setattr(other, key, getattr(self, key))
        other._hidden = dict(self._hidden)
        other._targets = [str(i) for i in (hidden_test or self._targets)]
        other._nearby = [str(i) for i in (nearby if nearby is not None else self._nearby)]
        if hidden_from == "start":
            for module in sorted({node.split("::")[0] for node in other._targets + other._nearby}):
                try:
                    other._hidden[module] = self._module_at(self.start, module)
                except LiveError as exc:
                    raise LiveError(
                        "The test file %s does not exist at the starting commit." % module,
                        "Name a test that exists before the fix, or leave `hidden_from` out.",
                    ) from exc
            self.log(" The copy's hidden test files come from the starting commit %s, not the fix "
                     "commit." % self.start[:12])
        workspace = other.folder / "environment" / "workspace"
        if workspace.exists():
            shutil.rmtree(workspace)
        shutil.copytree(self.folder / "environment" / "workspace", workspace)
        return other

    # -- self-check: one check per cell ----------------------------------------------- #
    def _checks(self) -> selfcheck.SelfCheck:
        if not harbor.is_harbor(self.folder):
            raise LiveError("The task folder has not been written yet.",
                            "Run the write-the-folder cell first.")
        return selfcheck.SelfCheck(self.folder, grader=self._grader, log=self.log)

    def check_fails_before(self):
        """Check 1: the hidden test fails on the starting commit."""
        return self._checks().before()

    def check_passes_with_fix(self):
        """Check 2: the hidden test passes with the known fix applied."""
        return self._checks().after()

    def check_nearby(self):
        """Check 3: the nearby checks pass with the known fix."""
        return self._checks().nearby()

    def check_repeatable(self):
        """Check 4: the first two checks give the same answer a second time."""
        return self._checks().repeat()

    def check_brief(self):
        """Check 5: the brief does not quote the hidden test's name or the fix's lines."""
        return self._checks().brief()

    def check_status(self) -> None:
        self.log(self._checks().status())

    # -- compare ----------------------------------------------------------------------- #
    def compare(self, sealed_task: str = "tasks/marshmallow-pr-2902") -> None:
        """Show whether this task is the same as a committed sealed one."""
        built = harbor.compile_task(self.folder)
        theirs = sealed.task_root(sealed_task)
        seal_b, seal_s = sealed._read_seal(built), sealed._read_seal(theirs)
        rows = []

        def row(what, same, note=""):
            rows.append("   %-28s %s" % (what, "same" if same else "DIFFERENT") + (
                "  " + note if note else ""))

        row("starting commit", seal_b["base_revision"] == seal_s["base_revision"],
            seal_b["base_revision"][:12])
        row("starting files", seal_b["task"]["digest"] == seal_s["task"]["digest"],
            "%d files, fingerprint %s" % (seal_b["task"]["files"], seal_b["task"]["digest"][:12]))
        hidden_b = {p: (built / "checks" / "overlay" / p).read_bytes()
                    for p in [m["path"][len("overlay/"):] for m in
                              sealed.measure_tree(built / "checks")
                              if m["path"].startswith("overlay/")]}
        hidden_s = {p.name: p.read_bytes() for p in (theirs / "checks").glob("*.py")}
        row("hidden test file", hidden_b == hidden_s,
            ", ".join(sorted(hidden_b)) or "(none)")
        ids_s = [line.strip() for line in (theirs / "checks" / "selector.txt").read_text().splitlines()
                 if line.strip()]
        spec = harbor.read_task(self.folder)
        row("target tests", spec["fail_to_pass"] == ids_s, "%d test(s)" % len(ids_s))
        near_s = [line.strip() for name in ("nearby-a.txt", "nearby-b.txt")
                  for line in (theirs / "checks" / name).read_text().splitlines() if line.strip()]
        row("nearby checks", spec["pass_to_pass"] == near_s, "%d check(s)" % len(near_s))
        prepared = json.loads((theirs / "prepared-opencode.json").read_text())
        sub = prepared.get("submission") or {}
        row("files the agent may change", spec["allowed"] == sub.get("allowed_paths"))
        row("protected files", spec["protected"] == sub.get("protected_paths"))
        turn_s = prepared["turns"][0]
        turn_b = json.loads((built / "prepared-opencode.json").read_text())["turns"][0]
        row("brief", (theirs / "brief.md").read_bytes() == (built / "brief.md").read_bytes())
        row("message sent to the agent", turn_s == turn_b)
        differences = [line for line in rows if "DIFFERENT" in line]
        self.log("\n".join([
            " This task compared with %s:" % sealed_task, "", *rows, "",
            " Every line says \"same\": building from zero reproduced that task." if not differences
            else " Each DIFFERENT line is explained by what you wrote differently (see the note "
                 "under the table in the notebook).",
        ]))
        self.differences = differences

    def compare_record(self, recorded: dict) -> None:
        """Compare this task with what an earlier decision record kept about it.

        ``recorded`` holds the starting commit (``base_revision``), the fix commit
        (``solution_revision``), the hidden test's name (``sealed_selector``) and the nearby checks
        (``nearby_checks``). Such a record may have kept the nearby checks only as opaque ids, so
        they cannot be compared: they are your choice.
        """
        self._need_fetch()
        if not isinstance(recorded, dict) or not recorded.get("base_revision"):
            raise LiveError(
                "The recorded facts are not a set of facts about a task.",
                "Pass the task's recorded base_revision, solution_revision and sealed_selector.",
            )
        spec = harbor.read_task(self.folder)
        rows = []

        def row(what, same, note=""):
            rows.append("   %-28s %s" % (what, "same" if same else "DIFFERENT")
                        + ("  " + note if note else ""))

        row("starting commit", _same_commit(spec["start_commit"], recorded.get("base_revision")),
            spec["start_commit"][:12])
        row("fix commit", _same_commit(spec["fix_commit"], recorded.get("solution_revision")),
            spec["fix_commit"][:12])
        selector = str(recorded.get("sealed_selector") or "").split()
        row("hidden test", spec["fail_to_pass"] == selector, ", ".join(spec["fail_to_pass"]))
        ours = ", ".join(spec["pass_to_pass"]) or "(none)"
        kept = ", ".join(recorded.get("nearby_checks") or []) or "(none)"
        rows.append("   %-28s %s" % ("nearby checks", "NOT COMPARABLE"))
        self.log("\n".join([
            " This task compared with the recorded facts of %s:" % recorded.get("task_id", "the task"),
            "", *rows, "",
            "   the record kept   %s" % kept,
            "   you chose         %s" % ours, "",
            " The record kept the nearby checks only as opaque ids, so they cannot be compared; the",
            " ones above are this notebook's own choice. Every other line says \"same\": building",
            " from zero reproduced the recorded task." if not any("DIFFERENT" in r for r in rows)
            else " Each DIFFERENT line differs from what the record kept.",
        ]))
        self.differences = [line for line in rows if "DIFFERENT" in line]
