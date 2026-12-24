"""Load an evidence folder: a bundle manifest, per-attempt files and a report.

The published case study (``docs/case-study-57``) is one such folder; a live run
will write the same layout, so the steps never care which one they were given.
The loader reads only files inside the folder, offline.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPLAY_DIR = Path("docs") / "case-study-57"


class EvidenceError(Exception):
    """The evidence folder is missing, unreadable, or reaches outside itself."""


def find_replay_root(start=None) -> Path:
    """Find ``docs/case-study-57`` in the working directory or a parent."""
    here = Path(start if start is not None else Path.cwd()).resolve()
    for base in (here, *here.parents):
        candidate = base / REPLAY_DIR
        if (candidate / "bundle" / "manifest.json").is_file():
            return candidate
    raise EvidenceError(
        "Could not find docs/case-study-57 in this folder or any parent. Open the notebook from "
        "inside a checkout of the repository, or pass the folder: open_replay('path/to/case-study-57')."
    )


class Evidence:
    """One evidence folder, read lazily and only from inside itself."""

    def __init__(self, root):
        root = Path(root).resolve()
        if (root / "bundle" / "manifest.json").is_file():
            bundle = root / "bundle"
        elif (root / "manifest.json").is_file():
            bundle, root = root, root.parent
        else:
            raise EvidenceError("no bundle/manifest.json under %s" % root.name)
        self.root = root
        self.bundle_dir = bundle
        self.manifest = self._json(bundle / "manifest.json")
        rows = self.manifest.get("attempts") if isinstance(self.manifest, dict) else None
        if not isinstance(rows, list) or not rows:
            raise EvidenceError("the bundle manifest lists no attempts")
        if any(not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]
               for row in rows):
            raise EvidenceError("the bundle manifest has an attempt without a usable id")
        if len({row["id"] for row in rows}) != len(rows):
            raise EvidenceError("the bundle manifest has duplicate attempt ids")
        self.rows = {row["id"]: row for row in rows}
        self.attempt_ids = [row["id"] for row in rows]
        self._report = None
        self._page = None

    # -- reading -----------------------------------------------------------------
    def _json(self, path: Path):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise EvidenceError("cannot read %s: %s" % (path.name, error)) from error

    def inside(self, relative: str) -> Path:
        path = (self.bundle_dir / relative).resolve()
        if self.bundle_dir not in path.parents:
            raise EvidenceError("%r reaches outside the bundle" % relative)
        return path

    def read_json(self, relative: str):
        return self._json(self.inside(relative))

    def read_text(self, relative: str) -> str:
        try:
            return self.inside(relative).read_text(encoding="utf-8")
        except OSError as error:
            raise EvidenceError("cannot read %s: %s" % (relative, error)) from error

    def label(self, relative: str) -> str:
        """A path as shown to the reader: starts at the evidence folder name."""
        return "%s/bundle/%s" % (self.root.name, relative)

    # -- the published report ----------------------------------------------------
    @property
    def report(self) -> dict:
        """The published ``report.json``; rebuilt from the bundle when absent."""
        if self._report is None:
            path = self.root / "report.json"
            if path.is_file():
                self._report = self._json(path)
            else:
                from context_eval import usage_report
                try:
                    self._report = usage_report.build_report(
                        self.bundle_dir / "manifest.json", self.root)
                except usage_report.ReportRefusedError as error:
                    raise EvidenceError("cannot rebuild the report: %s" % error) from error
        return self._report

    def report_attempt(self, attempt_id: str) -> dict:
        for row in self.report["attempts"]:
            if row["id"] == attempt_id:
                return row
        raise EvidenceError("attempt %s is not in the report" % attempt_id)

    # -- the published page (prose facts that exist nowhere else) -----------------
    @property
    def page(self) -> str:
        if self._page is None:
            path = self.root / "index.md"
            self._page = path.read_text(encoding="utf-8") if path.is_file() else ""
        return self._page

    def section(self, title: str) -> str:
        """The body of a ``## title`` section of the published page ('' if absent)."""
        match = re.search(r"^## %s\s*$(.*?)(?=^## |\Z)" % re.escape(title), self.page,
                          re.M | re.S)
        return match.group(1).strip() if match else ""

    def harness_versions(self) -> dict:
        """``{'opencode': '2.0.26', 'codex': '0.164.0'}`` from the page's Method list."""
        line = re.search(r"^- Harnesses?:\s*(.+)$", self.section("Method"), re.M)
        found = re.findall(r"(OpenCode|Codex)\s+(\d+(?:\.\d+)+)", line.group(1)) if line else []
        return {name.lower(): version for name, version in found}
