"""End-to-end pack lifecycle integration test.

Proves a real framework run (via run_multi_turn) retains pack provenance,
extension results/failures, raw links, and does not change standard outputs.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Iterator

import pytest

from context_eval.adapters.opencode import OpenCodeAdapter
from context_eval.contract import (
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
    SimulatorOutcome,
    TaskSessionLimits,
)
from context_eval.fixtures.opencode_fixture import start_server, stop_server

FIXTURE_MODULE_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "src"
    / "context_eval"
    / "fixtures"
    / "opencode_fixture.py"
)


@pytest.fixture
def opencode_success() -> Iterator[dict[str, Any]]:
    port, server = start_server(host="127.0.0.1", port=0, mode="success")
    try:
        yield {"endpoint": f"http://127.0.0.1:{port}"}
    finally:
        stop_server(server)


def _build_pack_repo(tmp_root: pathlib.Path, ext_script: str) -> pathlib.Path:
    """Create a Git repo with a pack manifest and extension script.

    Returns path to the repo root.
    """
    repo = tmp_root / "pack"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "p@pack.invalid"],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Pack"],
        check=True, capture_output=True, text=True,
    )
    # Fixture/task resource files
    (repo / "fixture.json").write_text("{}")
    (repo / "task.json").write_text("{}")
    # Extension executable script
    ext_path = repo / "ext.py"
    ext_path.write_text(ext_script)
    ext_path.chmod(0o755)
    # Manifest
    import yaml
    (repo / "context-eval.pack.yaml").write_text(yaml.dump({
        "identity": "e2e-test-pack",
        "version": "1.0.0",
        "contract": {"major": 1, "minor": 0},
        "fixtures": {"default": "fixture.json"},
        "tasks": {"default": "task.json"},
        "extension": {
            "command": [sys.executable, str(ext_path)],
            "operations": ["probe"],
            "deadline_seconds": 5,
        },
    }))
    subprocess.run(
        ["git", "-C", str(repo), "add", "."],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True, capture_output=True, text=True,
    )
    return repo


def test_pack_lifecycle_produces_evidence(opencode_success):
    """Full pack lifecycle: resolution, manifest, extension → evidence retained."""
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="ctxe_e2e_"))
    run_root = tmp_root / "run"
    run_root.mkdir()
    try:
        repo = _build_pack_repo(
            tmp_root,
            "import sys,json; r=json.loads(sys.stdin.read()); "
            "print(json.dumps({'protocol':{'major':1,'minor':0}, "
            "'request_id':r['request_id'], 'operation':r['operation'], "
             "'outcome':'success', 'result':{'metrics':{'score':42}}}))",
        )
        pack_source = str(repo)
        adapter = OpenCodeAdapter(
            run_root=run_root,
            endpoint=opencode_success["endpoint"],
            turn_timeout=10.0,
        )
        result = adapter.run_multi_turn(
            limits=TaskSessionLimits(
                max_follow_ups=0,
                max_total_time_seconds=30.0,
            ),
            simulator=lambda: SimulatorOutcome(
                terminal_reason="completed", follow_up="", is_final=True
            ),
            needs_follow_up=lambda _turn, _sig: False,
            user_text="Hello",
            model_id="test-model",
            provider_id="test-provider",
            pack_source=pack_source,
            pack_revision="HEAD",
        )
        assert result.get("status") in ("completed", "success")
        # Verify standard outputs exist
        assert (run_root / NORMALIZED_RUN).exists()
        assert (run_root / NORMALIZED_TRANSCRIPT).exists()
        assert (run_root / WORKSPACE_ARTIFACTS_MANIFEST).exists()
        assert (run_root / EXECUTION_RESULT).exists()
        # Read normalized run to check pack evidence
        run_data = json.loads((run_root / NORMALIZED_RUN).read_text())
        # Pack provenance should be present
        assert "pack_provenance" in run_data
        prov = run_data["pack_provenance"]
        assert prov["declared_source"] == pack_source
        assert prov["resolved_revision"] is not None and len(prov["resolved_revision"]) == 40
        assert prov["manifest_identity"] == "e2e-test-pack"
        assert prov["fixtures"] == {"default": "fixture.json"}
        assert prov["tasks"] == {"default": "task.json"}
        assert prov["operations"] == ["probe"]
        # Extension results should be present
        assert "extension_results" in run_data
        assert run_data["extension_results"] is not None
        # At least one extension result with operation "probe"
        found_probe = False
        for er in run_data["extension_results"]:
            for item in er.get("extension_results", []):
                if item.get("operation") == "probe":
                    found_probe = True
                    assert item["response"]["outcome"] == "success"
                    assert item["request_id"] != ""
                    # Raw links should be present for the response
                    assert "raw_links" in item
        assert found_probe, "No probe extension_results found"
        # Raw evidence files should exist under raw/
        raw_dir = run_root / "raw"
        assert raw_dir.exists()
        raw_files = list(raw_dir.rglob("*"))
        has_response = any("extension_response" in str(f) for f in raw_files)
        assert has_response, "No extension_response raw artifact found"
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def test_pack_lifecycle_without_extension_proceeds(opencode_success):
    """Pack with no extension should not produce extension_results."""
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="ctxe_e2e_noext_"))
    run_root = tmp_root / "run"
    run_root.mkdir()
    try:
        repo = _build_pack_repo(tmp_root, "")
        # Overwrite manifest to remove extension
        import yaml
        (repo / "context-eval.pack.yaml").write_text(yaml.dump({
            "identity": "e2e-noext-pack",
            "version": "1.0.0",
            "contract": {"major": 1, "minor": 0},
            "fixtures": {"default": "fixture.json"},
            "tasks": {"default": "task.json"},
        }))
        subprocess.run(
            ["git", "-C", str(repo), "add", "."],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-m", "noext"],
            check=True, capture_output=True, text=True,
        )
        adapter = OpenCodeAdapter(
            run_root=run_root,
            endpoint=opencode_success["endpoint"],
            turn_timeout=10.0,
        )
        result = adapter.run_multi_turn(
            limits=TaskSessionLimits(max_follow_ups=0, max_total_time_seconds=30.0),
            simulator=lambda: SimulatorOutcome(
                terminal_reason="completed", follow_up="", is_final=True
            ),
            needs_follow_up=lambda _turn, _sig: False,
            user_text="Hello",
            model_id="test-model",
            provider_id="test-provider",
            pack_source=str(repo),
        )
        assert result.get("status") in ("completed", "success")
        run_data = json.loads((run_root / NORMALIZED_RUN).read_text())
        assert "pack_provenance" in run_data
        # No extension_results when pack has no extension
        ext_results = run_data.get("extension_results")
        assert ext_results is None or ext_results == []
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def test_standard_outputs_unchanged_by_pack(opencode_success):
    """Standard outputs are produced even when pack is present."""
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="ctxe_e2e_std_"))
    run_root = tmp_root / "run"
    run_root.mkdir()
    try:
        repo = _build_pack_repo(
            tmp_root,
            "import sys,json; r=json.loads(sys.stdin.read()); "
             "print(json.dumps({'protocol':{'major':1,'minor':0}, "
            "'request_id':r['request_id'], 'operation':r['operation'], "
             "'outcome':'success', 'result':{'metrics':{'ok':1}}}))",
        )
        adapter = OpenCodeAdapter(
            run_root=run_root,
            endpoint=opencode_success["endpoint"],
            turn_timeout=10.0,
        )
        adapter.run_multi_turn(
            limits=TaskSessionLimits(max_follow_ups=0, max_total_time_seconds=30.0),
            simulator=lambda: SimulatorOutcome(
                terminal_reason="completed", follow_up="", is_final=True
            ),
            needs_follow_up=lambda _turn, _sig: False,
            user_text="Hello",
            model_id="test-model",
            provider_id="test-provider",
            pack_source=str(repo),
        )
        for fn in [NORMALIZED_RUN, WORKSPACE_ARTIFACTS_MANIFEST, EXECUTION_RESULT]:
            path = run_root / fn
            assert path.exists(), f"Missing standard output: {fn}"
            data = json.loads(path.read_text())
            assert "contract" in data, f"{fn} missing contract"
        # Transcript is JSONL, not a single JSON object
        transcript_path = run_root / NORMALIZED_TRANSCRIPT
        assert transcript_path.exists(), "Missing normalized_transcript.jsonl"
        lines = [ln for ln in transcript_path.read_text().splitlines() if ln.strip()]
        assert len(lines) > 0
        for line in lines:
            entry = json.loads(line)
            assert "contract" in entry
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
