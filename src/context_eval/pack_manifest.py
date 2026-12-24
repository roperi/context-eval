"""Manifest gate: no resource lookup or extension launch before validation."""

from __future__ import annotations

import os
import pathlib
import shutil
import time
from typing import Any

import yaml

from context_eval.pack_contract import (
    MANIFEST_FILENAME,
    PACK_MANIFEST_MAJOR,
    PACK_MANIFEST_MINOR,
    PackFailure,
    PackManifest,
    ensure_operations,
    minor_compatibility_failure,
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _path_failure(field: str, reason: str, path: pathlib.Path) -> PackFailure:
    return PackFailure("manifest", field, reason, _now(), str(path))


def _validate_resource_map(
    raw_map: Any, collection_name: str, pack_root: pathlib.Path, error_path: pathlib.Path,
) -> dict[str, str] | PackFailure:
    if raw_map is None:
        return _path_failure(collection_name, f"{collection_name} is required", error_path)
    if not isinstance(raw_map, dict):
        return _path_failure(collection_name, f"{collection_name} must be a mapping", error_path)
    if not raw_map:
        return _path_failure(collection_name, f"{collection_name} must declare at least one entry", error_path)
    result: dict[str, str] = {}
    for name, relpath in raw_map.items():
        if not isinstance(name, str) or not name:
            return _path_failure(
                f"{collection_name}.{name}",
                f"{collection_name} name must be a non-empty string", error_path,
            )
        if not isinstance(relpath, str) or not relpath:
            return _path_failure(
                f"{collection_name}.{name}",
                f"{collection_name} path must be a non-empty string", error_path,
            )
        candidate = (pack_root / relpath).resolve()
        if not candidate.is_file() or pack_root.resolve() not in candidate.parents:
            return _path_failure(
                f"{collection_name}.{name}",
                f"declared {collection_name} file is missing or outside pack root: {relpath}",
                error_path,
            )
        result[name] = relpath
    return result


def _check_command_launchable(command: tuple[str, ...], pack_root: pathlib.Path, path: pathlib.Path) -> PackFailure | None:
    if not command:
        return _path_failure("extension.command", "extension command is empty", path)
    executable_name = command[0]
    if os.path.isabs(executable_name):
        if not os.path.isfile(executable_name):
            return _path_failure(
                "extension.command",
                f"absolute command '{executable_name}' is not a file", path,
            )
        return None
    if executable_name.startswith("."):
        pack_relative = (pack_root / executable_name).resolve()
        try:
            pack_relative.relative_to(pack_root.resolve())
        except ValueError:
            return _path_failure(
                "extension.command",
                f"command '{executable_name}' resolves outside pack root", path,
            )
        if not pack_relative.is_file():
            return _path_failure(
                "extension.command",
                f"pack-relative command '{executable_name}' not found at {pack_relative}", path,
            )
        return None
    executable = shutil.which(executable_name)
    if executable is None:
        return _path_failure(
            "extension.command",
            f"command '{executable_name}' is not found on PATH", path,
        )
    return None


def validate_manifest(
    pack_root: pathlib.Path, filename: str = MANIFEST_FILENAME
) -> PackManifest | PackFailure:
    path = pack_root / filename
    try:
        raw: Any = yaml.safe_load(path.read_text())
    except FileNotFoundError:
        return _path_failure("manifest", "manifest file is missing", path)
    except (OSError, yaml.YAMLError) as exc:
        return _path_failure("manifest", f"malformed manifest: {exc}", path)
    if not isinstance(raw, dict):
        return _path_failure("manifest", "manifest must be a mapping", path)

    identity = raw.get("identity")
    if not isinstance(identity, str) or not identity:
        return _path_failure("identity", "identity is required and must be a non-empty string", path)

    version = raw.get("version")
    if not isinstance(version, str) or not version:
        return _path_failure("version", "pack version is required and must be a non-empty string", path)

    contract = raw.get("contract")
    if not isinstance(contract, dict):
        return _path_failure("contract", "contract must be a mapping", path)
    major = contract.get("major")
    if not isinstance(major, int):
        return _path_failure("contract.major", "contract major must be an integer", path)
    if major != PACK_MANIFEST_MAJOR:
        return _path_failure(
            "contract.major",
            f"incompatible manifest major {major}; supported major is {PACK_MANIFEST_MAJOR}", path,
        )
    minor_fail = minor_compatibility_failure(
        phase="manifest", field="contract.minor",
        minor=contract.get("minor", 0), supported=PACK_MANIFEST_MINOR,
        capture_time=_now(),
    )
    if minor_fail is not None:
        return PackFailure(
            minor_fail.phase, minor_fail.field, minor_fail.reason,
            minor_fail.capture_time, str(path),
        )

    fixtures_result = _validate_resource_map(
        raw.get("fixtures"), "fixtures", pack_root, path,
    )
    if isinstance(fixtures_result, PackFailure):
        return fixtures_result
    fixtures = fixtures_result

    tasks_result = _validate_resource_map(
        raw.get("tasks"), "tasks", pack_root, path,
    )
    if isinstance(tasks_result, PackFailure):
        return tasks_result
    tasks = tasks_result

    capabilities_raw = raw.get("capabilities", [])
    if not isinstance(capabilities_raw, list):
        return _path_failure("capabilities", "capabilities must be a list of strings", path)
    seen_caps: set[str] = set()
    for c in capabilities_raw:
        if not isinstance(c, str) or not c:
            return _path_failure("capabilities", "each capability must be a non-empty string", path)
        if c in seen_caps:
            return _path_failure("capabilities", f"duplicate capability: {c}", path)
        seen_caps.add(c)

    ext = raw.get("extension")
    if ext is None:
        return PackManifest(
            identity, version, contract, fixtures, tasks,
            capabilities=tuple(capabilities_raw),
        )

    if not isinstance(ext, dict):
        return _path_failure("extension", "extension must be a mapping", path)

    ext_cmd = ext.get("command")
    if not isinstance(ext_cmd, list) or not ext_cmd:
        return _path_failure("extension.command", "extension command must be a non-empty list", path)
    command_parts: list[str] = []
    for i, part in enumerate(ext_cmd):
        if not isinstance(part, str) or not part:
            return _path_failure(
                f"extension.command[{i}]",
                f"each command element must be a non-empty string, got {type(part).__name__}",
                path,
            )
        command_parts.append(part)
    command = tuple(command_parts)
    launchable_failure = _check_command_launchable(command, pack_root, path)
    if launchable_failure is not None:
        return launchable_failure

    try:
        operations = ensure_operations(ext.get("operations", []))
    except ValueError as exc:
        return _path_failure("extension.operations", str(exc), path)

    deadline = ext.get("deadline_seconds")
    if deadline is not None:
        if not isinstance(deadline, (int, float)) or deadline <= 0:
            return _path_failure(
                "extension.deadline_seconds", "deadline_seconds must be a positive number", path,
            )
        deadline = float(deadline)

    return PackManifest(
        identity, version, contract, fixtures, tasks,
        command=command, operations=operations,
        capabilities=tuple(capabilities_raw), deadline_seconds=deadline,
    )
