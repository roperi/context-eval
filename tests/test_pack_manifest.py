import shutil
import subprocess

import pytest
import yaml

from context_eval.pack_contract import PackFailure, PackManifest
from context_eval.pack_manifest import validate_manifest

if shutil.which("git") is None:
    pytest.skip("git not available", allow_module_level=True)


def _write_pack(root, data):
    """Write a context-eval.pack.yaml to root."""
    (root / "context-eval.pack.yaml").write_text(yaml.dump(data, default_flow_style=False))


# -- Helpers: create fixture/task files --
def _write_fixtures(root, *names):
    for n in names:
        (root / n).write_text("ok")


def _write_tasks(root, *names):
    for n in names:
        (root / n).write_text("ok")


# -- AC-2.1: Valid manifest without extension --


def test_valid_manifest_without_extension_is_accepted(tmp_path):
    _write_fixtures(tmp_path, "codebase.json")
    _write_tasks(tmp_path, "session.json")
    _write_pack(tmp_path, {
        "identity": "neutral-reference",
        "version": "1.0.0",
        "contract": {"major": 1, "minor": 0},
        "fixtures": {"codebase": "codebase.json"},
        "tasks": {"session": "session.json"},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackManifest)
    assert result.identity == "neutral-reference"
    assert result.version == "1.0.0"
    assert result.contract_major == 1
    assert result.fixtures == {"codebase": "codebase.json"}
    assert result.tasks == {"session": "session.json"}
    assert result.operations == frozenset()
    assert result.command == ()
    assert result.capabilities == ()


def test_valid_manifest_with_extension_is_accepted(tmp_path):
    _write_fixtures(tmp_path, "fixture.json")
    _write_tasks(tmp_path, "task.json")
    _write_pack(tmp_path, {
        "identity": "ext-pack",
        "version": "2.0.0",
        "contract": {"major": 1, "minor": 0},
        "fixtures": {"main": "fixture.json"},
        "tasks": {"main": "task.json"},
        "capabilities": ["benchmark", "scoring"],
        "extension": {
            "command": ["python3", "-c", "pass"],
            "operations": ["probe", "verify", "classify"],
        },
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackManifest)
    assert result.operations == frozenset({"probe", "verify", "classify"})
    assert result.command == ("python3", "-c", "pass")
    assert result.capabilities == ("benchmark", "scoring")


def test_valid_manifest_retains_deadline(tmp_path):
    _write_fixtures(tmp_path, "fixture.json")
    _write_tasks(tmp_path, "task.json")
    _write_pack(tmp_path, {
        "identity": "deadlined",
        "version": "0.1.0",
        "contract": {"major": 1},
        "fixtures": {"main": "fixture.json"},
        "tasks": {"main": "task.json"},
        "extension": {
            "command": ["true"],
            "operations": ["probe"],
            "deadline_seconds": 60,
        },
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackManifest)
    assert result.deadline_seconds == 60.0


# -- AC-2.2: Missing, malformed, incomplete, or incompatible manifest --


def test_missing_manifest_is_structured_failure(tmp_path):
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.phase == "manifest"
    assert failure.field == "manifest"
    assert "missing" in failure.reason.lower()


def test_malformed_yaml_is_structured_failure(tmp_path):
    (tmp_path / "context-eval.pack.yaml").write_text("{not: valid: yaml: [}")
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.phase == "manifest"
    assert "malformed" in failure.reason.lower()


def test_incomplete_manifest_missing_identity_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure) and failure.field == "identity"


def test_incomplete_manifest_missing_version_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure) and failure.field == "version"


def test_incomplete_manifest_missing_major_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"minor": 0},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure) and failure.field == "contract.major"


def test_incompatible_major_is_structured_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 99},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.field == "contract.major"
    assert "incompatible" in failure.reason.lower()


def test_incompatible_minor_is_structured_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1, "minor": 99},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.field == "contract.minor"
    assert "unsupported minor" in failure.reason.lower()


def test_missing_fixtures_is_failure(tmp_path):
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "tasks": {"t": "t.json"},
    })
    # Fixtures is required
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.field == "fixtures"


def test_missing_tasks_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"},
    })
    # Tasks is required
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert failure.field == "tasks"


def test_missing_fixture_file_is_failure(tmp_path):
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"missing": "nope"},
        "tasks": {"t": "t.json"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert "fixtures." in failure.field


def test_missing_task_file_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"},
        "tasks": {"missing": "nope"},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert "tasks." in failure.field


# -- AC-2.3: Only explicitly declared operations eligible --


def test_extension_with_unsupported_operations_rejected(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": ["probe", "unknown_op"]},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert "extension.operations" in failure.field or "unsupported" in failure.reason


# -- AC-2.4: Valid without extension --


def test_valid_manifest_without_extension_has_no_operations(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "no-ext", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackManifest)
    assert result.operations == frozenset()
    assert result.command == ()


# -- Edge cases: duplicates, empty operations --


def test_duplicate_operations_are_rejected(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": ["probe", "probe"]},
    })
    assert isinstance(validate_manifest(tmp_path), PackFailure)


def test_empty_operations_list_is_accepted(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": []},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackManifest)
    assert result.operations == frozenset()


def test_extension_missing_command_is_failure(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"operations": ["probe"]},
    })
    assert isinstance(validate_manifest(tmp_path), PackFailure)


def test_manifest_not_a_mapping_is_failure(tmp_path):
    (tmp_path / "context-eval.pack.yaml").write_text("just a string\n")
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure) and failure.phase == "manifest"


def test_duplicate_capabilities_are_rejected(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "capabilities": ["benchmark", "benchmark"],
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert "duplicate capability" in failure.reason


def test_zero_deadline_is_rejected(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": ["probe"], "deadline_seconds": 0},
    })
    failure = validate_manifest(tmp_path)
    assert isinstance(failure, PackFailure)
    assert "deadline" in failure.field


# -- T012: Negative launch/lookup assertions --


def test_invalid_manifest_cannot_use_fixture_path(tmp_path):
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "nonexistent"},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackFailure)


def test_invalid_manifest_cannot_invoke_undefined_operation(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 1},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": ["probe", "unknown_op"]},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackFailure)
    assert not isinstance(result, PackManifest)


def test_incompatible_manifest_cannot_launch_extension(tmp_path):
    _write_fixtures(tmp_path, "f.json")
    _write_tasks(tmp_path, "t.json")
    _write_pack(tmp_path, {
        "identity": "x", "version": "1.0", "contract": {"major": 99},
        "fixtures": {"f": "f.json"}, "tasks": {"t": "t.json"},
        "extension": {"command": ["true"], "operations": ["probe"]},
    })
    result = validate_manifest(tmp_path)
    assert isinstance(result, PackFailure)
    assert result.phase == "manifest" and "major" in result.field


def test_resolve_and_validate_blocks_invalid_manifest(tmp_path):
    """resolve_and_validate returns PackFailure for invalid manifest."""
    from context_eval.pack_resolution import resolve_and_validate
    subprocess.run(
        ["git", "-C", str(tmp_path), "init"], check=True, capture_output=True, text=True
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", "t@t.invalid"],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.name", "T"],
        check=True, capture_output=True, text=True,
    )
    (tmp_path / "context-eval.pack.yaml").write_text(
        "identity: x\nversion: '1.0'\ncontract:\n  major: 1\n"
    )
    (tmp_path / "fixture").write_text("ok")
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "."], check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "-m", "init"],
        check=True, capture_output=True, text=True,
    )
    result = resolve_and_validate(str(tmp_path))
    # Manifest has no fixtures/tasks but that's valid (both default to empty).
    # Use an incompatible major to trigger validation failure.
    (tmp_path / "context-eval.pack.yaml").write_text(
        "identity: x\nversion: '1.0'\ncontract:\n  major: 99\nfixtures:\n  f: fixture\ntasks:\n  t: fixture\n"
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "add", "."], check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "-m", "incompat"],
        check=True, capture_output=True, text=True,
    )
    result = resolve_and_validate(str(tmp_path))
    assert isinstance(result, PackFailure)
    assert "major" in result.field
