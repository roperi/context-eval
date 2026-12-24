"""A task as a Harbor-layout folder, and how the runner reads one.

A task you build in the notebook is an ordinary folder::

    <task>/
      instruction.md        what the agent is told
      task.toml             limits, and our own settings under [metadata.context_eval]
      environment/          image.json (the image every sandbox starts from)
                            workspace/ (the starting files the agent gets)
      tests/                the hidden test (laid over the repository's tests/ folder
                            for grading) and test.sh, a plain-shell version of the same run
      solution/             solution.patch, the known fix (not the hidden test)

The field names follow Harbor's task format (schema 1.4).  Harbor is not a dependency: this
project keeps its own runner.

The runner already knows how to run a *sealed* task folder (``task/``, ``checks/``,
``pack/``, ``brief.md``, ``prepared-*.json``, ``runtime/``, ``seal.json``).  Rather than
teach the safety-critical runner a second format, :func:`compile_task` derives exactly
that folder from the Harbor one.  It is written outside the task folder, in
``.generated/<task name>/`` beside it (for a task built in the notebook that is under the
git-ignored ``runs/built-tasks/``), so the task folder holds only Harbor-layout files.  The
derived folder is never edited by hand and is rebuilt whenever any source byte changes; the
plan fingerprints the source folder.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import stat
import tomllib
from pathlib import Path

from . import task as sealed
from .errors import LiveError

SCHEMA_VERSION = "1.4"
GENERATED_DIR = ".generated"
VARIANTS = ("target", "nearby")
HERE = Path(__file__).resolve().parent
# The harness recipes and version locks live beside the tasks (source-only in the public export).
RUNTIME_SOURCE = HERE.parents[2] / "tasks" / "_runtime"
PACK_TEMPLATE = HERE / "pack_template"
DEFAULT_AGENT_INSTRUCTION = (
    "Fix the bug described in the brief. Work only in this repository. "
    "Submit your change as the working-tree diff."
)
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


def generated_dir(folder) -> Path:
    """Where the machinery generated from a task folder lives: outside that folder.

    ``<folder's parent>/.generated/<task name>/`` holds ``runner/`` (the folder the runner
    reads), ``probe-target/`` and ``probe-nearby/`` (what the self-check grades) and
    ``selfcheck.json`` (the self-check results).  All of it is rebuilt from the task folder.
    """
    folder = Path(folder).resolve()
    return folder.parent / GENERATED_DIR / folder.name


def selfcheck_path(folder) -> Path:
    return generated_dir(folder) / "selfcheck.json"


def is_harbor(folder) -> bool:
    """True when ``folder`` is a Harbor-layout task (it has a ``task.toml``)."""
    return (Path(folder) / "task.toml").is_file()


# -- task.toml -------------------------------------------------------------------------- #


def _toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError("cannot write %r as TOML" % (value,))


def render_task_toml(spec: dict) -> str:
    """The text of ``task.toml`` for a spec (see :func:`read_task` for the fields)."""
    image = spec["image"]
    lines = [
        '# A Harbor-layout task. Field names follow Harbor task format schema 1.4;',
        '# context-eval settings live under [metadata.context_eval].',
        'schema_version = "%s"' % SCHEMA_VERSION,
        "source = %s" % _toml_value(spec["repository"]),
        "",
        "[task]",
        "name = %s" % _toml_value("context-eval/" + spec["name"]),
        "description = %s" % _toml_value(spec["description"]),
        "",
        "[agent]",
        "timeout_sec = %d" % spec["agent_timeout_sec"],
        "",
        "[verifier]",
        "timeout_sec = %d" % spec["verifier_timeout_sec"],
        'environment_mode = "separate"',
        'network_mode = "no-network"',
        "",
        "[environment]",
        "docker_image = %s" % _toml_value(image),
        "cpus = %d" % spec["cpus"],
        "memory_mb = %d" % spec["memory_mb"],
        "storage_mb = %d" % spec["storage_mb"],
        "",
        "[metadata.context_eval]",
        "start_commit = %s" % _toml_value(spec["start_commit"]),
        "fix_commit = %s" % _toml_value(spec["fix_commit"]),
        "fail_to_pass = %s" % _toml_value(spec["fail_to_pass"]),
        "pass_to_pass = %s" % _toml_value(spec["pass_to_pass"]),
        "allowed = %s" % _toml_value(spec["allowed"]),
        "protected = %s" % _toml_value(spec["protected"]),
        "agent_instruction = %s" % _toml_value(spec["agent_instruction"]),
        "",
    ]
    return "\n".join(lines)


def _bad(folder, what: str) -> LiveError:
    return LiveError(
        "The task folder %s has a problem: %s." % (Path(folder).name, what),
        "Build the task again with the cells above, or fix that file by hand.",
    )


def _positive_int(folder, value, default: int, what: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0 \
            or int(value) != value:
        raise _bad(folder, "%s must be a positive whole number, not %r" % (what, value))
    return int(value)


def _text_list(folder, value, what: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _bad(folder, "%s must be a list of text values" % what)
    return list(value)


def read_task(folder) -> dict:
    """Read ``task.toml`` into the spec the builder writes and the compiler uses."""
    folder = Path(folder)
    path = folder / "task.toml"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _bad(folder, "task.toml cannot be read as TOML") from exc
    if data.get("schema_version") != SCHEMA_VERSION:
        raise _bad(folder, "task.toml schema_version is not %r" % SCHEMA_VERSION)
    ours = (data.get("metadata") or {}).get("context_eval")
    if not isinstance(ours, dict):
        raise _bad(folder, "task.toml has no [metadata.context_eval] section")
    task = data.get("task") or {}
    name = str(task.get("name") or "").split("/")[-1]
    env = data.get("environment") or {}
    spec = {
        "name": name,
        "description": str(task.get("description") or ""),
        "repository": str(data.get("source") or ""),
        "image": str(env.get("docker_image") or ""),
        "cpus": _positive_int(folder, env.get("cpus"), 2, "cpus"),
        "memory_mb": _positive_int(folder, env.get("memory_mb"), 2048, "memory_mb"),
        "storage_mb": _positive_int(folder, env.get("storage_mb"), 4096, "storage_mb"),
        "agent_timeout_sec": _positive_int(folder, (data.get("agent") or {}).get("timeout_sec"), 1800, "agent.timeout_sec"),
        "verifier_timeout_sec": _positive_int(folder, (data.get("verifier") or {}).get("timeout_sec"), 30, "verifier.timeout_sec"),
        "start_commit": ours.get("start_commit") if isinstance(ours.get("start_commit"), str) else "",
        "fix_commit": ours.get("fix_commit") if isinstance(ours.get("fix_commit"), str) else "",
        "fail_to_pass": _text_list(folder, ours.get("fail_to_pass"), "fail_to_pass"),
        "pass_to_pass": _text_list(folder, ours.get("pass_to_pass"), "pass_to_pass"),
        "allowed": _text_list(folder, ours.get("allowed"), "allowed"),
        "protected": _text_list(folder, ours.get("protected"), "protected"),
        "agent_instruction": str(ours.get("agent_instruction") or DEFAULT_AGENT_INSTRUCTION),
    }
    if not _NAME.match(spec["name"]):
        raise _bad(folder, "the task name %r is not a plain lower-case name" % spec["name"])
    if not _FULL_SHA.match(spec["start_commit"]):
        raise _bad(folder, "start_commit is not a full 40-letter commit id")
    if not spec["fail_to_pass"]:
        raise _bad(folder, "no target test is listed (fail_to_pass)")
    if not spec["allowed"]:
        raise _bad(folder, "no file the agent may change is listed (allowed)")
    return spec


# -- the source folder and its fingerprint ----------------------------------------------- #


def _file_member(path: Path, relative: str) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise LiveError(
            "A task file is a link or a special file: %s." % relative,
            "Use ordinary files in the task folder.",
        )
    data = path.read_bytes()
    return {
        "path": relative, "type": "file", "mode": info.st_mode & 0o777, "nlink": 1,
        "link_target": None, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
    }


def source_members(folder) -> list[dict]:
    """Every source byte of the task: the files a person wrote or the builder wrote."""
    folder = Path(folder)
    members: list[dict] = []
    for name in ("instruction.md", "task.toml"):
        path = folder / name
        if not path.is_file():
            raise _bad(folder, "%s is missing" % name)
        members.append(_file_member(path, name))
    for sub in ("environment", "tests", "solution"):
        root = folder / sub
        if not root.is_dir():
            raise _bad(folder, "the %s/ folder is missing" % sub)
        for member in sealed.measure_tree(root):
            members.append({**member, "path": sub + "/" + member["path"]})
    members.sort(key=lambda item: item["path"])
    return members


def fingerprint(folder) -> dict:
    """``{"digest": ..., "files": n}`` of the whole task source folder."""
    members = source_members(folder)
    return {"digest": sealed.tree_digest(members), "files": len(members)}


# -- compile to the runner's folder ------------------------------------------------------ #


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o644)


def _copy_tree(source: Path, target: Path, *, skip=()) -> None:
    for item in sorted(source.rglob("*")):
        relative = item.relative_to(source).as_posix()
        if relative in skip:
            continue
        info = item.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LiveError(
                "A task file is a link or a special file: %s." % relative,
                "Use ordinary files in the task folder.",
            )
        _write(target / relative, item.read_bytes())


def _template(name: str, spec: dict) -> bytes:
    text = (PACK_TEMPLATE / name).read_text(encoding="utf-8")
    text = (text.replace("__TASK_ID__", spec["name"])
                .replace("__BASE__", spec["start_commit"])
                .replace("__TARGET__", spec["fail_to_pass"][0].split("::")[-1]))
    return text.encode("utf-8")


def _build(folder: Path, out: Path, spec: dict, source: dict, variant=None) -> None:
    workspace = folder / "environment" / "workspace"
    if not workspace.is_dir() or not any(workspace.rglob("*")):
        raise _bad(folder, "environment/workspace/ holds no starting files")
    hidden = folder / "tests"
    if not any(item.is_file() and item.name != "test.sh" for item in hidden.rglob("*")):
        raise _bad(folder, "tests/ holds no hidden test file")
    try:
        brief = (folder / "instruction.md").read_bytes()
        brief_text = brief.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _bad(folder, "instruction.md cannot be read as text") from exc
    if not brief_text.strip():
        raise _bad(folder, "instruction.md is empty, so the agent would be told nothing")

    _copy_tree(workspace, out / "task")
    _copy_tree(hidden, out / "checks" / "overlay", skip=("test.sh",))
    # A self-check variant grades only one group, through the very same grader, so the
    # check can say which group failed. The real runner folder (variant None) grades both.
    targets = [] if variant == "nearby" else spec["fail_to_pass"]
    nearby = [] if variant == "target" else spec["pass_to_pass"]
    _write(out / "checks" / "selector.txt", "".join(i + "\n" for i in targets).encode())
    _write(out / "checks" / "nearby.txt", "".join(i + "\n" for i in nearby).encode())
    for name in ("context-eval.pack.yaml", "pack_extension.py", "fixture.json", "task.json"):
        _write(out / "pack" / name, _template(name, spec))
    _copy_tree(RUNTIME_SOURCE, out / "runtime")
    _write(out / "brief.md", brief)

    turn = brief_text + "\n" + spec["agent_instruction"]
    for harness in ("opencode", "codex"):
        prepared = {
            "base_revision": spec["start_commit"],
            "brief": {"path": "brief.md", "sha256": hashlib.sha256(brief).hexdigest()},
            "pack": {
                "id": spec["name"], "manifest_path": "context-eval.pack.yaml",
                "protocol": {"major": 1, "minor": 0}, "version": "1",
            },
            "pack_root": "pack",
            "retain_rejected_evidence": True,
            "schema": "ce29-prepared-task/v1",
            "sealed_verifier_root": "checks",
            "submission": {"allowed_paths": spec["allowed"], "protected_paths": spec["protected"]},
            "task_id": spec["name"],
            "task_root": "task",
            "turns": [turn],
        }
        _write(out / ("prepared-%s.json" % harness),
               (json.dumps(prepared, indent=2, sort_keys=True) + "\n").encode())

    measured = {
        "task": sealed.measure_tree(out / "task", "task"),
        "checks": sealed.measure_tree(out / "checks", "checks"),
        "pack": sealed.measure_tree(out / "pack"),
    }
    runtime = {item.name: hashlib.sha256(item.read_bytes()).hexdigest()
               for item in sorted((out / "runtime").iterdir()) if item.is_file()}
    seal = {
        "base_revision": spec["start_commit"],
        "brief": {"bytes": len(brief), "path": "brief.md",
                  "sha256": hashlib.sha256(brief).hexdigest()},
        "harbor": source,
        "runtime": runtime,
        "schema": sealed.SEAL_SCHEMA,
        "task_id": spec["name"],
    }
    for key in ("task", "checks", "pack"):
        seal[key] = {"digest": sealed.tree_digest(measured[key]),
                     "files": len(measured[key]), "path": key}
    _write(out / "seal.json", (json.dumps(seal, indent=2, sort_keys=True) + "\n").encode())
    _write(out / "source.json", (json.dumps(source, sort_keys=True) + "\n").encode())


def compile_task(folder, variant=None) -> Path:
    """Derive the runner's folder from the Harbor folder; reuse it when nothing changed.

    ``variant`` ("target" or "nearby") derives a self-check folder that grades one group.
    """
    if variant is not None and variant not in VARIANTS:
        raise ValueError("unknown variant %r" % (variant,))
    folder = Path(folder).resolve()
    spec = read_task(folder)
    source = fingerprint(folder)
    out = generated_dir(folder) / ("runner" if variant is None else "probe-" + variant)
    marker = out / "source.json"
    try:
        if json.loads(marker.read_text(encoding="utf-8")) == source and (out / "seal.json").is_file():
            return out
    except (OSError, ValueError):
        pass
    if out.exists() or out.is_symlink():
        if out.is_symlink() or not out.is_dir():
            raise _bad(folder, "%s is not an ordinary folder" % out)
        shutil.rmtree(out)
    try:
        _build(folder, out, spec, source, variant)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return out


def source_folder(task) -> Path | None:
    """The Harbor folder an experiment's ``task`` names, or ``None`` for a sealed task."""
    from . import paths

    folder = paths.resolve(task).resolve()
    return folder if is_harbor(folder) else None
