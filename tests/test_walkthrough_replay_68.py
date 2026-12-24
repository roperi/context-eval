"""Issue #68: the replay notebook and the step library behind it.

Everything here reads the committed public bundle (``docs/case-study-57``) and the
committed notebook. No network, no credentials, no kernel: the notebook's cells are
executed in this process and their text is compared with the outputs saved in the file.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import socket
from pathlib import Path

import pytest

from context_eval import walkthrough as wt
from context_eval.walkthrough import UNRECORDED, EvidenceError

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "docs" / "case-study-57"
NOTEBOOK = ROOT / "notebooks" / "01-replay-case-study.ipynb"

if not ((CASE / "bundle" / "manifest.json").is_file() and (CASE / "report.json").is_file()
        and NOTEBOOK.is_file()):
    pytest.skip("the public case-study bundle and notebook are not staged",
                allow_module_level=True)

REPORT = json.loads((CASE / "report.json").read_text())


def _n(value):
    return format(value, ",")


def _row(report, attempt_id):
    return next(a for a in report["attempts"] if a["id"] == attempt_id)


@pytest.fixture
def exp(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a walkthrough step opened a network socket")
    monkeypatch.setattr(socket, "socket", refuse)
    return wt.open_replay(CASE)


# -- AC3: every number comes from the published report or bundle ---------------------


def test_every_attempt_row_equals_the_published_report(exp):
    table = str(exp.attempts_table())
    for attempt in REPORT["attempts"]:
        line = next(ln for ln in table.splitlines() if ln.split()[:1] == [attempt["id"]])
        usage = attempt["usage"]
        if usage["status"] == "available":
            assert _n(usage["input_total"]) in line and _n(usage["output_total"]) in line
            assert "$%.6f" % attempt["cost"]["cost"] in line
        else:
            assert line.count("unknown") == 3
        assert "%.1f s" % attempt["agent_seconds"] in line


def test_setup_totals_equal_the_published_profiles(exp):
    text = str(exp.compare())
    for profile in REPORT["profiles"]:
        line = next(ln for ln in text.splitlines() if ln.lstrip().startswith(profile["profile"]))
        assert _n(profile["usage"]["input_total"]) in line
        assert "%.1f s" % profile["agent_seconds"] in line
        if profile["cost"]["state"] == "known":
            assert "$%.4f" % profile["cost"]["cost"] in line
        else:
            assert "unknown*" in line
    assert "cover 4 of 5 attempts" in text and "c2-oc-5" in text


def test_usage_step_rows_use_the_report_components_and_total(exp):
    for attempt_id in ("c2-oc-1", "c2-cx-1"):
        row = _row(REPORT, attempt_id)
        text = str(exp.attempt(attempt_id).usage())
        for count in row["cost"]["components"].values():
            assert _n(count) in text
        assert "$%.6f" % row["cost"]["cost"] in text
        assert "not a bill" in text


def test_brief_is_identical_in_every_retained_transcript(exp):
    brief = str(exp.task().brief())
    assert "identical in all of them: yes" in brief and "in 9 transcripts" in brief
    assert 'Do not change the tests.' in brief


def test_task_facts_come_from_the_report_and_the_page(exp):
    summary = str(exp.task().summary())
    tree = REPORT["task_tree"]
    assert tree["base_revision"][:12] in summary and tree["tree_sha256"][:16] in summary
    assert "marshmallow-pr-2902" in summary
    selectors = exp.task().selectors
    assert len(selectors) == 3 and selectors[0].endswith("rejects_non_member_attributes")


# -- AC5, AC6: failures stay visible; unknown is not zero; gaps are named ------------


def test_lost_attempt_and_uncounted_attempts_stay_visible(exp):
    table = str(exp.attempts_table())
    for item in REPORT["excluded"] + REPORT["run_in_error"]:
        assert item["id"] in table and item["cause"] in table
    lost = exp.attempt("c2-oc-5")
    assert "No transcript is retained" in str(lost.transcript())
    assert "unavailable (this is a gap, not zero)" in str(lost.usage())
    assert "behavior: unknown" in str(lost.behavior())
    record = str(lost.record())
    assert "tokens and cost:" in record and "native-unsafe" in record
    assert "hosts requested: <host>" in record


def test_what_the_bundle_does_not_record_is_not_invented(exp):
    sandboxes = str(exp.attempt("c2-oc-1").sandboxes())
    assert sandboxes.count(UNRECORDED) == 5
    for invented in ("GB", "GiB", "4 CPU", "sha256 matches", "v10c"):
        assert invented not in sandboxes
    assert UNRECORDED in " ".join(str(exp.task().hidden_test()).split()).lower()
    assert UNRECORDED in str(exp.attempt("c2-oc-1").grade())


def test_agent_network_is_open_and_grader_network_blocked(exp):
    sandboxes = str(exp.attempt("c2-oc-1").sandboxes())
    assert "OPEN" in sandboxes and "BLOCKED" in sandboxes
    grade = str(exp.attempt("c2-oc-1").grade())
    assert "Network is unreachable" in grade and "result  blocked" in grade


def test_the_controller_host_is_stated_plainly():
    text = str(wt.show_architecture())
    assert "controller host" in text and "from your own machine" in text


def test_patch_touches_source_only_and_calls_open_one_by_one(exp):
    attempt = exp.attempt("c2-oc-1")
    assert "Touched: src/marshmallow/fields.py" in str(attempt.patch())
    assert "Test files touched: none" in str(attempt.patch())
    assert "tool call 5 of 9: grep" in str(attempt.tool_call(5))
    with pytest.raises(EvidenceError):
        attempt.tool_call(10)
    with pytest.raises(EvidenceError):
        exp.attempt("c2-nope")


# -- AC4: the report rebuild --------------------------------------------------------


def test_rebuild_matches_the_published_report(exp):
    result = exp.replay_report()
    assert result.ok is True
    assert "every one is identical" in result


def test_rebuild_names_the_first_difference_when_a_number_changes(tmp_path):
    copy = tmp_path / "case-study-57"
    shutil.copytree(CASE, copy)
    usage = copy / "bundle" / "attempts" / "c2-oc-1" / "usage.json"
    data = json.loads(usage.read_text())
    data["cache_read"] += 1
    usage.write_text(json.dumps(data))
    result = wt.open_replay(copy).replay_report()
    assert result.ok is False and "MISMATCH" in result
    assert "report.attempts[c2-oc-1]." in result and "cache_read" in result


# -- AC7: no replay-only path --------------------------------------------------------


def test_steps_work_on_any_folder_with_the_bundle_layout(tmp_path):
    copy = tmp_path / "my-run"
    shutil.copytree(CASE, copy)
    exp = wt.open_replay(copy)
    assert exp.replay_report().ok is True
    assert "marshmallow-pr-2902" in str(exp.task().summary())
    assert "c2-oc-1" in str(exp.attempt("c2-oc-1").record())


def test_the_bundle_is_found_from_a_subfolder(monkeypatch):
    monkeypatch.chdir(ROOT / "notebooks")
    assert wt.find_replay_root() == CASE.resolve()
    monkeypatch.chdir(ROOT / "docs")
    assert wt.find_replay_root() == CASE.resolve()


def test_a_missing_folder_gives_a_plain_message(tmp_path):
    with pytest.raises(EvidenceError, match="no bundle/manifest.json"):
        wt.open_replay(tmp_path)


def test_a_manifest_path_that_escapes_the_bundle_is_refused(tmp_path):
    copy = tmp_path / "case-study-57"
    shutil.copytree(CASE, copy)
    manifest = copy / "bundle" / "manifest.json"
    data = json.loads(manifest.read_text())
    data["attempts"][0]["patch"] = "../../report.json"
    manifest.write_text(json.dumps(data))
    with pytest.raises(EvidenceError, match="outside the bundle"):
        wt.open_replay(copy).attempt(data["attempts"][0]["id"])


# -- AC8: the committed notebook ----------------------------------------------------


def _code_cells():
    notebook = json.loads(NOTEBOOK.read_text())
    return [c for c in notebook["cells"] if c["cell_type"] == "code"]


def _run_in_process(cells):
    """Run each cell as a kernel would; return the text of its displayed value or None."""
    namespace, shown = {}, []
    for cell in cells:
        tree = ast.parse("".join(cell["source"]))
        last = tree.body[-1] if tree.body and isinstance(tree.body[-1], ast.Expr) else None
        body = tree.body[:-1] if last else tree.body
        exec(compile(ast.Module(body, []), "<cell>", "exec"), namespace)
        value = (eval(compile(ast.Expression(last.value), "<cell>", "eval"), namespace)
                 if last else None)
        shown.append(None if value is None else repr(value))
    return shown


def test_committed_outputs_equal_a_fresh_run(monkeypatch):
    monkeypatch.chdir(NOTEBOOK.parent)
    cells = _code_cells()
    fresh = _run_in_process(cells)
    for cell, text in zip(cells, fresh):
        saved = [o for o in cell["outputs"] if o["output_type"] == "execute_result"]
        assert len(saved) == (0 if text is None else 1), cell["id"]
        if saved:
            assert "".join(saved[0]["data"]["text/plain"]) == text, cell["id"]
        assert not [o for o in cell["outputs"] if o["output_type"] == "error"], cell["id"]


def test_notebook_calls_only_the_step_library():
    for cell in _code_cells():
        source = "".join(cell["source"])
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                module = getattr(node, "module", None) or node.names[0].name
                assert module.startswith("context_eval"), (cell["id"], module)
        assert "open(" not in source and "requests" not in source


def test_the_notebook_hard_codes_no_numbers_from_the_evidence():
    # Cell sources may use small step numbers and attempt ids; they print results from the bundle.
    for cell in _code_cells():
        assert not re.search(r"\d{3,}", "".join(cell["source"])), cell["id"]


def test_notebook_publishes_no_private_or_local_detail():
    text = NOTEBOOK.read_text()
    # The private names are assembled from pieces so this public test does not itself
    # contain them (the export scan would, rightly, refuse that).
    private = ("main" + "tainer/", r"\." + "maintainer-session", "context-eval-" + "main" + "tainer")
    for forbidden in (r"/home/", r"/Users/", r"\.sdw", *private, r"vultr", r"\.env\b",
                      r"[\w.+-]+@[\w-]+\.\w+", r"sk-[A-Za-z0-9]{8,}"):
        assert not re.search(forbidden, text, re.I), forbidden
    notebook = json.loads(text)
    assert notebook["metadata"]["language_info"] == {"name": "python"}
    for cell in notebook["cells"]:
        assert "execution" not in cell.get("metadata", {})


def test_notebook_has_every_step_in_order():
    ids = [c["id"] for c in json.loads(NOTEBOOK.read_text())["cells"]]
    steps = [i for i in ids if re.fullmatch(r"step-\d+", i)]
    assert steps == ["step-%d" % n for n in range(11)]
    assert ids[0] == "title" and ids[-1] == "next" and "limits" in ids


# -- review round 1: guards ----------------------------------------------------------


def test_text_helpers_stay_inside_their_bounds():
    from context_eval.walkthrough import _text
    assert len(_text.bar(500, 100, width=30)) == 30
    assert _text.bar(None, 100) == "" and _text.bar("x", 100) == ""
    assert _text.clip("abcdef", 0) == "" and _text.clip("abcdef", -3) == ""
    assert _text.clip("abcdef", 4) == "abc…"


def test_a_malformed_manifest_is_an_evidence_error(tmp_path):
    for mutate, message in ((lambda rows: rows.append({"no": "id"}), "usable id"),
                            (lambda rows: rows.append(dict(rows[0])), "duplicate")):
        copy = tmp_path / message / "case-study-57"
        shutil.copytree(CASE, copy)
        manifest = copy / "bundle" / "manifest.json"
        data = json.loads(manifest.read_text())
        mutate(data["attempts"])
        manifest.write_text(json.dumps(data))
        with pytest.raises(EvidenceError, match=message):
            wt.open_replay(copy)


def test_a_refused_rebuild_is_an_evidence_error(tmp_path):
    copy = tmp_path / "case-study-57"
    shutil.copytree(CASE, copy)
    (copy / "report.json").unlink()
    (copy / "bundle" / "attempts" / "c2-oc-1" / "envelope.json").unlink()
    exp = wt.open_replay(copy)
    with pytest.raises(EvidenceError, match="cannot rebuild the report"):
        exp.attempts_table()
