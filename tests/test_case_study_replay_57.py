"""Issue #57: the public replay rebuilds the case-study report from the bundle.

This test reads only the committed redacted bundle and the report command. It
uses no network and no credentials, and it compares every attempt and profile
field except the relative evidence links (which depend on the output directory).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "docs" / "case-study-57"
BUNDLE = CASE / "bundle" / "manifest.json"
REPORT = CASE / "report.json"


@pytest.mark.skipif(not BUNDLE.is_file(), reason="the public case-study bundle is not staged")
def test_case_study_replay_matches_the_committed_report(tmp_path):
    from context_eval import usage_report

    assert usage_report.main(["--manifest", str(BUNDLE), "--out", str(tmp_path)]) == 0
    replay = json.loads((tmp_path / "report.json").read_text())
    committed = json.loads(REPORT.read_text())

    def projection(report):
        return {
            "attempts": [
                {key: value for key, value in attempt.items() if key != "links"}
                for attempt in report["attempts"]
            ],
            "profiles": report["profiles"],
            "basis": report["basis"],
            "transcripts": report.get("transcripts", {}),
            "excluded": report.get("excluded", []),
            "run_in_error": report.get("run_in_error", []),
        }

    assert projection(replay) == projection(committed)
    for attempt in replay["attempts"]:
        for key in ("transcript", "patch", "verifier"):
            link = (attempt.get("links") or {}).get(key)
            if link:
                assert (tmp_path / link).resolve().is_file()
