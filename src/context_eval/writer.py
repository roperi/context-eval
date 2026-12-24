"""Writer: validated output construction and atomic ordered publication.

This module produces the four standard normalized output files from captured
adapter results, validates them against the contract, and writes them
atomically through temporary sibling files.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
from typing import Any, Callable, Dict, List, Optional

from context_eval.contract import (
    EXECUTION_RESULT,
    NORMALIZED_RUN,
    NORMALIZED_TRANSCRIPT,
    WORKSPACE_ARTIFACTS_MANIFEST,
    record_has_version_declaration,
)

REPORT_JSON = "report.json"
REPORT_MARKDOWN = "report.md"

REFERENCE_BRIEF_JSON = "reference_brief.json"
REFERENCE_BRIEF_MARKDOWN = "reference_brief.md"
REFERENCE_LEDGER_JSON = "reference_ledger.json"
REFERENCE_CONTRACT_MAJOR = 1
REFERENCE_CONTRACT_MINOR = 0

_REFERENCE_BRIEF_REQUIRED_KEYS = frozenset({
    "run_id",
    "status",
    "verified_successes",
    "per_task_successes",
    "elapsed_time_seconds",
    "uncertainty",
    "declared_differences",
    "capability_gaps",
    "cost_evidence",
    "raw_evidence_links",
    "policy",
    "decision_record",
})

_REFERENCE_LEDGER_REQUIRED_KEYS = frozenset({
    "attempt_id",
    "task_id",
    "profile_id",
    "outcome_kind",
})


def publish_reference_decision(
    run_root: pathlib.Path,
    *,
    run_id: str,
    brief: Dict[str, Any],
    ledger: List[Dict[str, Any]],
    render_markdown: Callable[[Dict[str, Any]], str],
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Validate and atomically publish the reference decision brief and ledger.

    The brief must declare the reference contract version and all required
    fields; every ledger entry must carry attempt/task/profile identity and a
    structured outcome kind. Validation happens before any file is written, so
    an invalid publication is all-or-nothing and never produces a partial
    surface (AC-3.4). A write failure cleans up already-written files so the
    publication remains all-or-nothing.

    ``render_markdown`` renders the brief as bounded markdown for the public
    surface.

    Returns a result dict with ``complete``, ``paths``, and ``failures``.
    """
    result: Dict[str, Any] = {"complete": False, "paths": {}, "failures": []}

    try:
        _validate_reference_brief(brief, run_id)
        _validate_reference_ledger(ledger)
    except ValueError as exc:
        result["failures"].append(
            {
                "code": "REFERENCE_PUBLICATION_VALIDATION_FAILURE",
                "field": "reference_decision",
                "message": str(exc),
            }
        )
        return result

    targets = {
        "brief_json": run_root / REFERENCE_BRIEF_JSON,
        "brief_markdown": run_root / REFERENCE_BRIEF_MARKDOWN,
        "ledger_json": run_root / REFERENCE_LEDGER_JSON,
    }
    written: list[pathlib.Path] = []
    try:
        _atomic_write_json(targets["brief_json"], brief)
        written.append(targets["brief_json"])
        _atomic_write_text(targets["brief_markdown"], render_markdown(brief))
        written.append(targets["brief_markdown"])
        _atomic_write_json(
            targets["ledger_json"],
            {
                "contract": {
                    "major": REFERENCE_CONTRACT_MAJOR,
                    "minor": REFERENCE_CONTRACT_MINOR,
                },
                "run_id": run_id,
                "provenance": provenance or {},
                "entries": ledger,
            },
        )
        written.append(targets["ledger_json"])
    except (OSError, ValueError, TypeError) as exc:
        for path in written:
            try:
                path.unlink()
            except OSError:
                pass
        result["failures"].append(
            {
                "code": "REFERENCE_PUBLICATION_WRITE_FAILURE",
                "field": "reference_decision",
                "message": str(exc),
            }
        )
        return result

    result["paths"] = {
        "brief_json": str(targets["brief_json"]),
        "brief_markdown": str(targets["brief_markdown"]),
        "ledger_json": str(targets["ledger_json"]),
    }
    result["complete"] = True
    return result


def _validate_reference_brief(brief: Dict[str, Any], run_id: str) -> None:
    """Raise ValueError when the brief cannot be published."""
    if not isinstance(brief, dict):
        raise ValueError("reference brief must be a mapping")
    contract = brief.get("reference_contract")
    if (
        not isinstance(contract, dict)
        or contract.get("major") != REFERENCE_CONTRACT_MAJOR
        or contract.get("minor") != REFERENCE_CONTRACT_MINOR
    ):
        raise ValueError(
            f"reference brief must declare contract "
            f"{REFERENCE_CONTRACT_MAJOR}.{REFERENCE_CONTRACT_MINOR}"
        )
    if brief.get("run_id") != run_id:
        raise ValueError("reference brief run_id does not match the run")
    missing = sorted(_REFERENCE_BRIEF_REQUIRED_KEYS - set(brief))
    if missing:
        raise ValueError(f"reference brief missing required fields: {missing}")


def _validate_reference_ledger(ledger: List[Dict[str, Any]]) -> None:
    """Raise ValueError when any ledger entry is invalid."""
    if not isinstance(ledger, list):
        raise ValueError("reference ledger must be a list of entries")
    for entry in ledger:
        if not isinstance(entry, dict):
            raise ValueError("each reference ledger entry must be a mapping")
        missing = sorted(_REFERENCE_LEDGER_REQUIRED_KEYS - set(entry))
        if missing:
            raise ValueError(
                f"reference ledger entry missing required fields: {missing}"
            )
        for key in ("attempt_id", "task_id", "profile_id", "outcome_kind"):
            if not isinstance(entry[key], str) or not entry[key]:
                raise ValueError(
                    f"reference ledger entry field '{key}' must be a non-empty string"
                )


def _safe_report_target(root: pathlib.Path, filename: str) -> pathlib.Path:
    target = (root / filename).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("report path is outside the permitted output boundary") from exc
    return target


def render_markdown(report: Dict[str, Any]) -> str:
    """Render the canonical report without adding format-only semantics."""
    identity = report.get("identity", {})
    lines = [
        "# Context Eval Report",
        "",
        f"- Harness: {identity.get('harness', 'unknown')}",
        f"- Run: {identity.get('run_id', 'unknown')}",
        f"- Report contract: {report.get('report_contract', {})}",
        "",
        "## Outcomes",
        "",
        "```json",
        json.dumps(report.get("outcomes", {}), sort_keys=True),
        "```",
        "",
        "## Findings",
        "",
    ]
    findings = report.get("findings", [])
    if not findings:
        lines.append("No actionable findings were produced.")
    for finding in findings:
        lines.extend(
            [
                f"### {finding.get('finding_id', 'finding')}",
                f"- Classification: {finding.get('classification')}",
                f"- Impact: {finding.get('impact')}",
                f"- Recommended action: {finding.get('recommended_action')}",
                f"- Evidence: `{json.dumps(finding.get('evidence_references', []), sort_keys=True)}`",
                "",
            ]
        )
    lines.extend(
        [
            "## ROI",
            "",
            "```json",
            json.dumps(report.get("roi", {}), sort_keys=True),
            "```",
            "",
            "## Evidence gaps",
            "",
            "```json",
            json.dumps(report.get("evidence_gaps", []), sort_keys=True),
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def write_report_pair(run_root: pathlib.Path, report: Dict[str, Any]) -> Dict[str, Any]:
    """Atomically publish the canonical JSON/Markdown pair and its completeness state."""
    result: Dict[str, Any] = {"complete": False, "paths": {}, "failures": []}
    try:
        json_target, md_target = (
            _safe_report_target(run_root, REPORT_JSON),
            _safe_report_target(run_root, REPORT_MARKDOWN),
        )
        json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        md_text = render_markdown(report)
    except Exception as exc:
        result["failures"].append(
            {"code": "REPORT_SERIALIZATION_FAILURE", "field": "report", "message": str(exc)}
        )
        return result
    for fmt, target, payload in (
        ("json", json_target, json_text),
        ("markdown", md_target, md_text),
    ):
        try:
            _atomic_write_text(target, payload)
            result["paths"][fmt] = str(target)
        except Exception as exc:
            result["failures"].append(
                {"code": "REPORT_WRITE_FAILURE", "field": fmt, "message": str(exc)}
            )
    result["complete"] = len(result["paths"]) == 2 and not result["failures"]
    return result


# ---------------------------------------------------------------------------
# Atomic file writing
# ---------------------------------------------------------------------------


def _atomic_write_bytes(target_path: pathlib.Path, data: bytes) -> None:
    """Write *data* to *target_path* atomically via a temporary sibling file.

    Creates a temporary file in the same directory as *target_path* and
    renames it to *target_path* when the write is complete. If the rename
    fails, the temporary file is left for diagnostic purposes.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    # Use a temporary file in the same directory for atomic rename
    fd, tmp_path_str = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.tmp.",
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.rename(tmp_path_str, str(target_path))
    except BaseException:
        # Clean up the temp file on failure
        try:
            os.unlink(tmp_path_str)
        except OSError:
            pass
        raise


def _atomic_write_text(target_path: pathlib.Path, text: str) -> None:
    """Write *text* to *target_path* atomically."""
    _atomic_write_bytes(target_path, text.encode("utf-8"))


def _atomic_write_json(target_path: pathlib.Path, data: Any) -> None:
    """Write *data* as JSON to *target_path* atomically."""
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    _atomic_write_bytes(target_path, text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------


class Writer:
    """Constructs and atomically publishes validated normalized outputs.

    The writer enforces:
    - Raw evidence is written before any normalized output.
    - Transcript and workspace manifest are written before normalized run
      and execution result.
    - Each file is written via a temporary sibling then atomically renamed.
    - Identity-unattributable runs are refused output.
    - Non-identity field failures record a normalization_failure but do
      not suppress other valid records.
    """

    def __init__(
        self,
        run_root: pathlib.Path,
        run_id: str,
        *,
        identity_unattributable: bool = False,
    ) -> None:
        self._run_root = run_root.resolve()
        self._run_id = run_id
        self._identity_unattributable = identity_unattributable
        self._failures: List[Dict[str, Any]] = []

    @property
    def run_root(self) -> pathlib.Path:
        return self._run_root

    @property
    def run_id(self) -> str:
        return self._run_id

    def _check_identity(self) -> None:
        """Raise RuntimeError if identity is unattributable."""
        if self._identity_unattributable:
            raise RuntimeError(
                f"Cannot write normalized outputs for unattributable run {self._run_id}"
            )

    def record_failure(self, failure: Dict[str, Any]) -> None:
        """Record a normalization failure for inclusion in execution_result.

        This does not write to disk; the caller must include the collected
        failures when writing execution_result.json.
        """
        self._failures.append(failure)

    @property
    def failures(self) -> List[Dict[str, Any]]:
        """Return the list of recorded failures."""
        return list(self._failures)

    def write_normalized_run(self, data: Dict[str, Any]) -> pathlib.Path:
        """Write normalized_run.json atomically.

        Returns the path to the written file.
        """
        self._check_identity()
        target = self._run_root / NORMALIZED_RUN
        _atomic_write_json(target, data)
        return target

    def write_transcript(self, entries: List[Dict[str, Any]]) -> pathlib.Path:
        """Write normalized_transcript.jsonl atomically.

        Each entry is written as one JSON line. Returns the path to the
        written file.
        """
        self._check_identity()
        target = self._run_root / NORMALIZED_TRANSCRIPT
        lines = (
            "\n".join(
                json.dumps(e, indent=None, ensure_ascii=False, separators=(",", ":"))
                for e in entries
            )
            + "\n"
        )
        _atomic_write_text(target, lines)
        return target

    def write_workspace_manifest(self, data: Dict[str, Any]) -> pathlib.Path:
        """Write workspace_artifacts_manifest.json atomically.

        Returns the path to the written file.
        """
        self._check_identity()
        target = self._run_root / WORKSPACE_ARTIFACTS_MANIFEST
        _atomic_write_json(target, data)
        return target

    def write_execution_result(self, data: Dict[str, Any]) -> pathlib.Path:
        """Write execution_result.json atomically.

        Returns the path to the written file.
        """
        self._check_identity()
        target = self._run_root / EXECUTION_RESULT
        _atomic_write_json(target, data)
        return target

    def write_all(
        self,
        *,
        normalized_run: Optional[Dict[str, Any]] = None,
        transcript_entries: Optional[List[Dict[str, Any]]] = None,
        workspace_manifest: Optional[Dict[str, Any]] = None,
        execution_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Optional[pathlib.Path]]:
        """Write all four standard outputs in the required order.

        Order: raw evidence first (caller writes raw/ independently),
        then transcript and workspace manifest, then normalized run and
        execution result last.

        Enforces the always-four rule: all four records must be present
        and each must have a contract version declaration. The sole
        exception is identity-unattributable runs, which must not publish.

        Returns a dict mapping output name to path, or None if skipped.
        """
        self._check_identity()

        # Validate all four records are present (always-four rule, R4)
        missing: list[str] = []
        if normalized_run is None:
            missing.append("normalized_run")
        if transcript_entries is None:
            missing.append("transcript_entries")
        if workspace_manifest is None:
            missing.append("workspace_manifest")
        if execution_result is None:
            missing.append("execution_result")
        if missing:
            raise ValueError(
                f"All four standard outputs are required for attributable runs; "
                f"missing: {', '.join(missing)}"
            )

        # Validate each record has a contract version declaration
        for name, record in [
            ("normalized_run", normalized_run),
            ("workspace_manifest", workspace_manifest),
            ("execution_result", execution_result),
        ]:
            if not record_has_version_declaration(record):
                raise ValueError(f"{name} is missing a valid contract version declaration")
        for entry in transcript_entries or []:
            if not record_has_version_declaration(entry):
                raise ValueError(
                    f"Transcript entry {entry.get('event_id', '?')} "
                    f"is missing a valid contract version declaration"
                )

        paths: Dict[str, Optional[pathlib.Path]] = {
            "normalized_run": None,
            "transcript": None,
            "workspace_manifest": None,
            "execution_result": None,
        }

        # Transcript and workspace are written next
        paths["transcript"] = self.write_transcript(transcript_entries)
        paths["workspace_manifest"] = self.write_workspace_manifest(workspace_manifest)

        # Normalized run and execution result are written last
        paths["normalized_run"] = self.write_normalized_run(normalized_run)
        paths["execution_result"] = self.write_execution_result(execution_result)

        return paths
