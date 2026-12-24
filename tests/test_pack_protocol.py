import sys

from context_eval.pack_contract import ExtensionResult, PackFailure, PackManifest
from context_eval.pack_protocol import invoke_extension


def _echo_script(protocol_major: int = 1) -> tuple:
    """Return a command tuple that echoes back the request envelope with outcome."""
    return (
        sys.executable,
        "-c",
        f"import sys,json; r=json.loads(sys.stdin.read()); "
        f"print(json.dumps({{'protocol':{{'major':{protocol_major},'minor':0}}, "
        f"'request_id':r['request_id'], 'operation':r['operation'], "
        f"'outcome':'success', 'result':{{'metrics':{{'ok':1}}}}}}))",
    )


def _manifest(*ops, command=None):
    if command is None:
        command = _echo_script()
    return PackManifest(
        identity="neutral",
        version="1.0.0",
        contract={"major": 1, "minor": 0},
        fixtures={"fixture": "x"},
        tasks={"task": "t"},
        command=command,
        operations=frozenset(ops),
        deadline_seconds=1,
    )


def _request(**overrides) -> dict:
    """Build a minimal valid request dict."""
    base = {
        "run_id": "r",
        "resolved_pack": {"id": "pack-1"},
        "fixture": "f",
        "task": "t",
        "workspace": "/tmp/w",
        "normalized_artifacts": {"run": "nr.json"},
        "execution_result": {"status": "completed"},
        "transcript_links": ["tl.jsonl"],
    }
    base.update(overrides)
    return base


# -- T013: AC-3.1 / AC-3.4: One request, one response --


def test_declared_operation_uses_one_json_request_and_response(tmp_path):
    """Each declared operation receives one JSON stdin request and emits one stdout response."""
    result = invoke_extension(
        _manifest("probe", "verify", "classify"),
        "probe",
        _request(),
        cwd=tmp_path,
    )
    assert isinstance(result, ExtensionResult)
    assert result.response["operation"] == "probe"
    assert result.response["outcome"] == "success"
    assert "request_id" in result.response


def test_request_contains_required_fields(tmp_path):
    """The request includes run ID, resolved pack provenance, fixture, task, etc."""
    cmd = (
        sys.executable,
        "-c",
        "import sys,json; r=json.loads(sys.stdin.read()); "
        # Echo back all required fields in the response for assertion
        "print(json.dumps({'protocol':{'major':1,'minor':0}, 'request_id':r['request_id'], "
        "'operation':r['operation'], 'outcome':'success', 'result':{'metrics':{'ok':1}}, "
        "'run_id':r['run_id'], 'resolved_pack':r['resolved_pack'], "
        "'fixture':r['fixture'], 'task':r['task'], "
        "'workspace':r['workspace'], 'normalized_artifacts':r['normalized_artifacts'], "
        "'execution_result':r['execution_result'], 'transcript_links':r['transcript_links']}))",
    )
    result = invoke_extension(
        _manifest("probe", command=cmd),
        "probe",
        _request(),
        cwd=tmp_path,
    )
    assert isinstance(result, ExtensionResult)
    resp = result.response
    assert resp["run_id"] == "r"
    assert resp["resolved_pack"] == {"id": "pack-1"}
    assert resp["fixture"] == "f"
    assert resp["task"] == "t"
    assert resp["workspace"] == "/tmp/w"
    assert resp["normalized_artifacts"] == {"run": "nr.json"}
    assert resp["execution_result"] == {"status": "completed"}
    assert resp["transcript_links"] == ["tl.jsonl"]


def test_missing_request_field_is_structured_failure(tmp_path):
    """A request missing required fields returns a structured failure."""
    result = invoke_extension(
        _manifest("probe"),
        "probe",
        {"run_id": "r"},  # missing 7 fields
        cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "request"
    assert "missing" in result.reason
    assert "fixture" in result.reason or "task" in result.reason


# -- T016: AC-3.2 / AC-3.5: Compatible response does not mutate core outputs --


def test_compatible_response_is_extension_only_evidence(tmp_path):
    """Successful compatible response is retained as extension evidence."""
    from context_eval.evidence import extension_evidence

    result = invoke_extension(
        _manifest("probe"),
        "probe",
        _request(),
        cwd=tmp_path,
    )
    assert isinstance(result, ExtensionResult)

    evidence = extension_evidence(result)
    assert "extension_results" in evidence
    assert len(evidence["extension_results"]) == 1
    er = evidence["extension_results"][0]
    assert er["operation"] == "probe"
    assert er["response"]["outcome"] == "success"
    assert er["request_id"] != ""
    # No pack_failures when successful
    assert evidence["pack_failures"] == []


def test_extension_cannot_mutate_core_output_names(tmp_path):
    """Extension evidence does not change core normalized output names."""
    from context_eval.contract import STANDARD_OUTPUTS
    from context_eval.evidence import extension_evidence

    result = invoke_extension(
        _manifest("probe"),
        "probe",
        _request(),
        cwd=tmp_path,
    )
    evidence = extension_evidence(result)
    assert tuple(STANDARD_OUTPUTS) == (
        "normalized_run.json",
        "normalized_transcript.jsonl",
        "workspace_artifacts_manifest.json",
        "execution_result.json",
    )
    assert "normalized_run" not in str(evidence.get("extension_results", []))
    assert "normalized_transcript" not in str(evidence.get("extension_results", []))


def test_extension_evidence_additive_to_run_evidence(tmp_path):
    """Extension evidence is additive, not replacing run evidence."""
    from context_eval.evidence import extension_evidence
    from context_eval.orchestrator import add_pack_extension_evidence

    result = invoke_extension(
        _manifest("probe"),
        "probe",
        _request(),
        cwd=tmp_path,
    )
    ev = extension_evidence(result)
    run_evidence = {"run_id": "r", "status": "completed", "failures": []}
    combined = add_pack_extension_evidence(run_evidence, ev)
    assert combined["run_id"] == "r"
    assert combined["status"] == "completed"
    assert "pack_evidence" in combined
    assert combined["pack_evidence"] == ev


# -- T017: Negative protocol scenarios --


def test_unavailable_operation_does_not_launch_process(tmp_path):
    """Undeclared operation returns a failure without launching the process."""
    result = invoke_extension(_manifest("probe"), "verify", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "operation"
    assert "not declared" in result.reason


def test_timeout_returns_structured_failure(tmp_path):
    """Exceeding deadline produces a timeout structured failure."""
    timeout = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", "import time; time.sleep(1)"),
        operations=frozenset({"probe"}), deadline_seconds=0.01,
    )
    result = invoke_extension(timeout, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "deadline"
    assert "timed out" in result.reason.lower() or "timeout" in result.reason.lower()
    assert result.phase == "operation"
    assert result.capture_time is not None


def test_nonzero_exit_returns_structured_failure(tmp_path):
    """Nonzero exit produces a structured failure."""
    nonzero = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", "import sys; sys.exit(42)"),
        operations=frozenset({"probe"}),
    )
    result = invoke_extension(nonzero, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "exit_code"
    assert "exited" in result.reason.lower()


def test_malformed_json_response_is_structured_failure(tmp_path):
    """Non-JSON stdout produces a malformed-response failure."""
    bad = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", "print('not json')"),
        operations=frozenset({"probe"}),
    )
    result = invoke_extension(bad, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "stdout"
    assert "malformed" in result.reason.lower()


def test_absent_stdout_response_is_structured_failure(tmp_path):
    """Empty stdout produces a failure (no response at all)."""
    no_output = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", ""),
        operations=frozenset({"probe"}),
    )
    result = invoke_extension(no_output, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "stdout"


def test_multiple_stdout_lines_is_structured_failure(tmp_path):
    """More than one stdout line produces a multi-response failure."""
    multi = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c",
                 "import json; "
                 "print(json.dumps({'protocol':{'major':1,'minor':0},'request_id':'a','operation':'probe','outcome':'success',"
                 "'result':{'metrics':{'ok':1}}})); "
                 "print(json.dumps({'protocol':{'major':1,'minor':0},'request_id':'b','operation':'probe','outcome':'success',"
                 "'result':{'metrics':{'ok':1}}}))"),
        operations=frozenset({"probe"}),
    )
    result = invoke_extension(multi, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "stdout"
    assert "exactly one" in result.reason.lower()


def test_incompatible_response_protocol_is_structured_failure(tmp_path):
    """Response with incompatible protocol major produces a failure."""
    bad_proto = _manifest("probe", command=_echo_script(protocol_major=99))
    result = invoke_extension(bad_proto, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "protocol.major"
    assert "incompatible" in result.reason.lower()


def test_mismatched_request_id_is_structured_failure(tmp_path):
    """Response with wrong request_id produces a failure."""
    mismatched = (
        sys.executable,
        "-c",
        "import json; print(json.dumps({'protocol':{'major':1}, "
        "'request_id':'wrong-id', 'operation':'probe', 'outcome':'success'}))",
    )
    result = invoke_extension(
        _manifest("probe", command=mismatched),
        "probe", _request(), cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "request_id"


def test_missing_outcome_is_structured_failure(tmp_path):
    """Response missing outcome produces a failure."""
    no_outcome = (
        sys.executable,
        "-c",
        "import sys,json; r=json.loads(sys.stdin.read()); "
        "print(json.dumps({'protocol':{'major':1}, "
        "'request_id':r['request_id'], 'operation':'probe'}))",
    )
    result = invoke_extension(
        _manifest("probe", command=no_outcome),
        "probe", _request(), cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "outcome"


def test_invalid_outcome_is_structured_failure(tmp_path):
    """Response with invalid outcome produces a failure."""
    bad_outcome = (
        sys.executable,
        "-c",
        "import sys,json; r=json.loads(sys.stdin.read()); "
        "print(json.dumps({'protocol':{'major':1}, "
        "'request_id':r['request_id'], 'operation':'probe', 'outcome':'invalid'}))",
    )
    result = invoke_extension(
        _manifest("probe", command=bad_outcome),
        "probe", _request(), cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "outcome"


def test_missing_operation_in_response_is_structured_failure(tmp_path):
    """Response missing operation field produces a failure."""
    no_op = (
        sys.executable,
        "-c",
        "import sys,json; r=json.loads(sys.stdin.read()); "
        "print(json.dumps({'protocol':{'major':1}, "
        "'request_id':r['request_id'], 'outcome':'success'}))",
    )
    result = invoke_extension(
        _manifest("probe", command=no_op),
        "probe", _request(), cwd=tmp_path,
    )
    assert isinstance(result, PackFailure)
    assert result.field == "operation"


def test_pack_failure_evidence_is_structured(tmp_path):
    """PackFailure from protocol has required structured fields."""
    from context_eval.evidence import extension_evidence

    failure = invoke_extension(_manifest("probe"), "verify", _request(), cwd=tmp_path)
    assert isinstance(failure, PackFailure)
    ev = extension_evidence(failure)
    assert ev["extension_results"] == []
    assert len(ev["pack_failures"]) == 1
    pf = ev["pack_failures"][0]
    assert pf["phase"] == "operation"
    assert pf["field"] is not None
    assert pf["reason"] is not None


def test_raw_links_in_timeout_failure(tmp_path):
    """Timeout failure includes raw links with diagnostic."""
    timeout = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", "import sys,time; time.sleep(1); print('slow', file=sys.stderr)"),
        operations=frozenset({"probe"}), deadline_seconds=0.01,
    )
    result = invoke_extension(timeout, "probe", _request(), cwd=tmp_path)
    assert isinstance(result, PackFailure)
    assert result.field == "deadline"
    assert result.raw_links is not None


def test_raw_links_capture_evidence(tmp_path):
    """When a RawArtifactCapture is provided, raw evidence is captured as files."""
    from context_eval.evidence import RawArtifactCapture

    capture = RawArtifactCapture(tmp_path, "test-run")
    nonzero = PackManifest(
        identity="n", version="1.0", contract={"major": 1},
        fixtures={}, tasks={},
        command=(sys.executable, "-c", "import sys; print('error', file=sys.stderr); sys.exit(1)"),
        operations=frozenset({"probe"}),
    )
    result = invoke_extension(nonzero, "probe", _request(), cwd=tmp_path, capture=capture)
    assert isinstance(result, PackFailure)
    assert result.field == "exit_code"
    # Check that raw evidence was captured
    raw_dir = capture.raw_dir / "test-run"
    assert raw_dir.exists()
    files = list(raw_dir.iterdir())
    assert len(files) >= 1
    # One of them should contain stderr
    stderr_content = None
    for f in files:
        content = f.read_text()
        if "error" in content:
            stderr_content = content
            break
    assert stderr_content is not None
    assert "error" in stderr_content
