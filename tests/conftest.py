"""Minimal fixtures for the exported public test subset."""

from __future__ import annotations

import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest


@pytest.fixture
def run_root() -> Generator[Path, None, None]:
    """Provide a fresh temporary run root for each test."""

    with tempfile.TemporaryDirectory(prefix="context_eval_run_") as tmpdir:
        yield Path(tmpdir)
