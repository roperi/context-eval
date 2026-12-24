"""Build the admitted contained request from the frozen plan and sealed task.

The recipe is the proven #54 request shape, with two deliberate changes:

* the controller service/project-quota descriptor is replaced by the local
  no-follow storage descriptor;
* the runtime is the v11 snapshot.

The request carries the real Daytona token and the provider key as the scanner's
known secret.  It is built in memory and never written to disk.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import yaml

from context_eval.contained.journal import canonical_bytes

from . import task as sealed
from .controller import controller_storage_descriptor
from .errors import LiveError

PREPARED = {
    "opencode": "prepared-opencode.json",
    "codex": "prepared-codex.json",
}
RECIPES = {
    "opencode": "opencode-hosted-v1.yaml",
    "codex": "codex-hosted-v1.yaml",
}
LOCKS = {
    "opencode": "opencode-2.0.26.lock.json",
    "codex": "codex-0.164.0.lock.json",
}
_COMMON_ENV = {
    "HOME": "/native/home",
    "XDG_CACHE_HOME": "/native/cache",
    "XDG_CONFIG_HOME": "/native/config",
    "XDG_DATA_HOME": "/native/data",
    "XDG_STATE_HOME": "/native/state",
    "TMPDIR": "/native/tmp",
}
HARNESS_ENV = {
    "opencode": {**_COMMON_ENV, "OPENCODE_DB": "/native/data/opencode/opencode.db"},
    "codex": {**_COMMON_ENV, "CODEX_HOME": "/native/codex"},
}
# The proven #54 finite limits.  Only the controller storage contract and the
# runtime change for the live notebook path.
BASE_LIMITS = {
    "api_operations": 16384,
    "chunk_bytes": 65536,
    "controller_cpu": 1,
    "controller_memory_bytes": 268435456,
    "controller_processes": 16,
    "cost_microunits": 50000,
    "creates": 2,
    "error_body_bytes": 65536,
    "events": 16384,
    "frame_bytes": 65536,
    "header_bytes": 65536,
    "lifetime_seconds": 1800,
    "model_calls": 512,
    "native_bytes": 67108864,
    "native_entries": 4096,
    "native_input_calls": 256,
    "output_tokens": 8192,
    "patch_bytes": 65536,
    "pending_rpcs": 64,
    "retries": 0,
    "staging_retention_bytes": 50331648,
    "stream_bytes": 67108864,
    "stream_frames": 65536,
    "stream_setups": 8,
    "submitted_turns": 1,
    "terminal_operations": 1024,
    "terminal_seconds": 120,
    "transfer_seconds": 120,
    "verifier_cpu": 2,
    "verifier_disk_bytes": 4294967296,
    "verifier_memory_bytes": 2147483648,
    "workload_cpu": 2,
    "workload_disk_bytes": 4294967296,
    "workload_memory_bytes": 2147483648,
}


def _read_json(path: Path, what: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveError(
            "I cannot read the %s at %s." % (what, path),
            "Restore it from git, then freeze the experiment again.",
        ) from exc
    if not isinstance(value, dict):
        raise LiveError(
            "The %s at %s has the wrong shape." % (what, path),
            "Restore it from git, then freeze the experiment again.",
        )
    return value


def _harness_identity(recipe: dict, base: Path, harness: str) -> dict:
    declared = (recipe.get("native_lock") or {}).get("harness_identity")
    if not isinstance(declared, dict):
        raise LiveError(
            "The runtime recipe has no harness identity pin.",
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        )
    binary_path = declared.get("binary_path")
    lock_path = declared.get("lock")
    expected_name = LOCKS[harness]
    if not (isinstance(binary_path, str) and binary_path.startswith("/usr/local/bin/")
            and isinstance(lock_path, str) and lock_path
            and not lock_path.startswith("/") and "\\" not in lock_path
            and lock_path.split("/")[-1] == expected_name
            and "runtime/" in lock_path):
        raise LiveError(
            "The runtime recipe's harness identity is not a normalized binary and checkpoint path.",
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        )
    lock_file = (base / "runtime" / expected_name).resolve()
    if base.resolve() not in lock_file.parents:
        raise LiveError(
            "The runtime recipe's lock path leaves the checkpoint.",
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        )
    data = lock_file.read_bytes()
    lock = _read_json(lock_file, "harness lock")
    version = lock.get("version")
    digest = lock.get("binary_sha256")
    if not (isinstance(version, str) and version and isinstance(digest, str)
            and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
        raise LiveError(
            "The harness lock has no version/binary_sha256 pin.",
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        )
    return {
        "binary_path": binary_path,
        "pinned_version": version,
        "pinned_sha256": digest,
        "lock_path": lock_path,
        "lock_sha256": hashlib.sha256(data).hexdigest(),
    }


def build_request(experiment, setup, attempt_id: str, *, controller_root, token: str,
                  known_secret: str, task=None, context=None) -> dict:
    """Build one admitted request for one planned attempt (in memory only).

    ``task`` is the task folder this attempt runs; the experiment's own task when omitted.
    ``context`` is the setup's staged context packages (``context.stage``), or ``None``: a
    request without context is exactly the request it always was.
    """
    if setup.harness not in PREPARED:
        raise LiveError(
            "The setup names an unknown harness.",
            "Use harness 'opencode' or 'codex'.",
        )
    base = sealed.task_root(experiment.task if task is None else task)
    seal = sealed.verify_seal(base)
    prepared = _read_json(base / PREPARED[setup.harness], "prepared task")
    if prepared.get("task_id") != seal["task_id"]:
        raise LiveError(
            "The prepared task names a different task than the seal.",
            "Restore the sealed task from git and freeze again.",
        )
    model = prepared.get("model")
    # A task built in the notebook names no model: the setup is the authority. A
    # sealed task that names one must agree with the setup.
    if model is not None and (
            not isinstance(model, dict)
            or (model.get("model"), model.get("provider"), model.get("effort")) != (
                setup.model, setup.route, setup.reasoning)):
        raise LiveError(
            "Setup %s does not match the prepared task's model, route or reasoning."
            % setup.id,
            "Keep the setup and the committed prepared task in step.",
        )
    brief = prepared.get("brief") or {}
    brief_file = base / str(brief.get("path") or "brief.md")
    try:
        brief_bytes = brief_file.read_bytes()
    except OSError as exc:
        raise LiveError(
            "The committed brief is missing.",
            "Restore tasks/marshmallow-pr-2902/brief.md from git.",
        ) from exc
    if hashlib.sha256(brief_bytes).hexdigest() != brief.get("sha256"):
        raise LiveError(
            "The committed brief no longer matches the prepared task.",
            "Restore the brief from git and freeze again.",
        )
    turns = prepared.get("turns")
    if not isinstance(turns, list) or not turns or any(
            not isinstance(turn, str) or not turn for turn in turns):
        raise LiveError(
            "The prepared task has no usable turns.",
            "Restore tasks/marshmallow-pr-2902/prepared-*.json from git.",
        )
    try:
        brief_text = brief_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LiveError(
            "The committed brief is not UTF-8.",
            "Restore the brief from git.",
        ) from exc
    if not brief_text:
        raise LiveError(
            "The committed brief is empty, so verbatim delivery cannot be checked.",
            "Restore tasks/marshmallow-pr-2902/brief.md from git.",
        )
    if not turns[0].startswith(brief_text):
        raise LiveError(
            "The first turn does not deliver the committed brief verbatim.",
            "Restore tasks/marshmallow-pr-2902/prepared-*.json from git.",
        )

    try:
        recipe = yaml.safe_load((base / "runtime" / RECIPES[setup.harness]).read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise LiveError(
            "I cannot read the runtime recipe for %s." % setup.harness,
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        ) from exc
    if not isinstance(recipe, dict):
        raise LiveError(
            "The runtime recipe is not an object.",
            "Restore tasks/marshmallow-pr-2902/runtime from git.",
        )
    native_lock = copy.deepcopy(recipe.get("native_lock") or {})
    identity = _harness_identity(recipe, base, setup.harness)

    members = {
        "task": sealed.measure_tree(base / "task", "task"),
        "checks": sealed.measure_tree(base / "checks", "checks"),
        "pack": sealed.measure_tree(base / "pack"),
    }
    pack_members = members["pack"]
    manifest_path = (prepared.get("pack") or {}).get("manifest_path")
    manifest_member = next(
        (member for member in pack_members if member["path"] == manifest_path), None
    )
    if manifest_member is None:
        raise LiveError(
            "The verifier pack manifest is not in the committed pack folder.",
            "Restore tasks/marshmallow-pr-2902/pack from git.",
        )

    limits = copy.deepcopy(BASE_LIMITS)
    limits["submitted_turns"] = max(int(limits["submitted_turns"]), len(turns))
    limits["controller_storage"] = controller_storage_descriptor(controller_root)
    limits.pop("controller_service", None)

    roots = sorted(set(HARNESS_ENV[setup.harness].values())
                   - {HARNESS_ENV[setup.harness].get("OPENCODE_DB", "")})
    retained = {
        "root": str(Path(controller_root).resolve() / "retained"),
        "destination": "restricted:controller",
        "exact_opaque_key_detection": "unavailable",
        "known_secret": known_secret,
        "patterns": ["sk-[A-Za-z0-9_-]{20,}"],
        "cache_exclusions": [],
        "native_discovery": {
            "page_limit": 1,
            "consistency_rule": "owned-exit-closed-v1",
            "required_sidecars": [],
            "cache_rules": [],
            "roots": roots,
        },
    }
    image = dict(experiment.image)
    runtime = {
        "admitted": True,
        "identity_kind": "hosted-daytona",
        "identity_source": "observed",
        "snapshot_id": image["id"],
        "snapshot_name": image["name"],
        "source_image": "snapshot:" + image["name"],
        "region": image["region"],
        "platform": image["platform"],
        "control_endpoint": image["control_endpoint"],
        "toolbox_endpoint": image["toolbox_endpoint"],
        "native_lock": native_lock,
        "harness_identity": identity,
        "harness_lock_sha256": identity["pinned_sha256"],
    }
    submission = prepared.get("submission") or {}
    pack_in = prepared.get("pack") or {}
    request = {
        "schema_version": 2,
        "backend": "daytona",
        "attempt_id": attempt_id,
        "task_id": seal["task_id"],
        "base_revision": seal["base_revision"],
        "limits": limits,
        "profile": {
            "harness": setup.harness,
            "native_protocol": recipe["native_protocol"],
            "model": setup.model,
            "provider": setup.route,
            "effort": setup.reasoning,
            "tools": "native-unchanged",
            "system_instructions": "native-unchanged",
            "permissions": "deny-unsupported-approval",
            "context_files": [],
        },
        "settings": {
            "workspace": "/task",
            "inherit_environment": False,
            "egress_hosts": list(setup.egress_hosts),
            "verifier_egress_hosts": [],
            "retain_rejected_evidence": True,
            "environment": dict(HARNESS_ENV[setup.harness]),
        },
        "submission": {
            "format": "utf8-text-patch",
            "version": 1,
            "source": "answer.patch",
            "required": True,
            "allowed_paths": list(submission.get("allowed_paths") or []),
            "protected_paths": list(submission.get("protected_paths") or []),
        },
        "turns": [
            {"ordinal": number, "role": "user", "text": text}
            for number, text in enumerate(turns, 1)
        ],
        "pack": {
            "id": pack_in.get("id"),
            "version": pack_in.get("version"),
            "protocol": copy.deepcopy(pack_in.get("protocol")),
            "operation": "verify",
            "root": str((base / "pack").resolve()),
            "manifest_path": manifest_path,
            "manifest_sha256": manifest_member["sha256"],
            "bundle": pack_members,
        },
        "provider_secret": {
            "reference": setup.secret_reference,
            "env_var": setup.secret_env_var,
            "placeholder": "${%s}" % setup.secret_env_var,
            "hosts": list(setup.egress_hosts),
            "runtime_token": token,
        },
        "release": {
            "allow_execute": True,
            "kind": "operator-release",
            "observation_operations": 512,
        },
        "retained_state": retained,
        "runtime": runtime,
        "task_root": str((base / "task").resolve()),
        "task_manifest": members["task"],
        "sealed_verifier_root": str((base / "checks").resolve()),
        "sealed_verifier_manifest": members["checks"],
    }
    if context is not None:
        # Placed with the task files, part of the pristine side of the patch, protected, and
        # never given to the grader (which still gets only the task files and the patch).
        request["context_root"] = str(Path(context.root).resolve())
        request["context_manifest"] = copy.deepcopy(context.manifest)
        request["profile"]["context_files"] = copy.deepcopy(context.descriptors)
        request["submission"]["protected_paths"] = (
            list(request["submission"]["protected_paths"]) + list(context.protected))
    return request


def request_sha256(request: dict) -> str:
    return hashlib.sha256(canonical_bytes(request)).hexdigest()


def controller_limits(request: dict) -> dict:
    """A controller copy that binds the frozen request digest (no mutation)."""
    limits = copy.deepcopy(request["limits"])
    limits["request_sha256"] = request_sha256(request)
    return limits


def redacted_summary(request: dict) -> dict:
    """A console-safe view: no token, no known secret, no absolute host paths."""
    return {
        "attempt_id": request["attempt_id"],
        "harness": request["profile"]["harness"],
        "model": request["profile"]["model"],
        "route": request["profile"]["provider"],
        "reasoning": request["profile"]["effort"],
        "snapshot": request["runtime"]["snapshot_name"],
        "turns": len(request["turns"]),
        "task_files": len(request["task_manifest"]),
        "secret_reference": request["provider_secret"]["reference"],
        "env_var": request["provider_secret"]["env_var"],
    }
