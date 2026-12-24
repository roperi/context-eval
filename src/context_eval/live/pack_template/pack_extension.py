"""Verifier for a task built from zero (see context_eval.live.harbor).

The grader applies the model's change to a clean copy of the task, then this
program lays the hidden test files over the repository's ``tests/`` folder and
runs the target tests and then the nearby checks with the task's own source on
``PYTHONPATH``.  Only a boolean verdict and short diagnostics leave this process.
It is the same shape as the verifier the case study used.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _ids(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return [line.strip() for line in path.read_text().splitlines() if line.strip()]


def _run(root: Path, nodes: list[str]) -> tuple[bool, str]:
    if not nodes:
        return True, "(none listed)"
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(root / "src") + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *nodes],
            cwd=str(root), env=environment, capture_output=True, text=True, timeout=25,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
    tail = " ".join((completed.stdout + " " + completed.stderr).split())[-500:]
    return completed.returncode == 0, tail


def main() -> int:
    query = json.loads(sys.stdin.read())
    root = Path(query["workspace"].get("applied_root") or query["workspace"]["root"]).resolve()
    checks = Path(query["sealed_selector"]).resolve().parent
    overlay = checks / "overlay"
    for source in sorted(overlay.rglob("*")):
        if source.is_file():
            target = (root / "tests" / source.relative_to(overlay)).resolve()
            if (root / "tests").resolve() not in target.parents:
                raise SystemExit("a hidden-test file would leave tests/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
    target_ok, target_note = _run(root, _ids(checks / "selector.txt"))
    nearby_ok, nearby_note = _run(root, _ids(checks / "nearby.txt"))
    result = dict(query.get("normalized_artifacts") or {})
    result.update({
        "verdicts": {"functional": bool(target_ok and nearby_ok)},
        "diagnostics": {
            "target": {"pass": target_ok, "tail": target_note},
            "nearby": {"pass": nearby_ok, "tail": nearby_note},
        },
    })
    print(json.dumps({
        "protocol": query["protocol"],
        "operation": "verify",
        "request_id": query["request_id"],
        "outcome": "success",
        "result": result,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
