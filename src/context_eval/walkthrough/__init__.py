"""context_eval.walkthrough: the step library behind the notebooks.

A notebook step is one call that shows one thing from an evidence folder (a
bundle manifest plus per-attempt files) as plain text. Replay reads the published
case study with no network and no accounts; live notebooks will read the same
layout from your own runs, so the steps are shared.
"""

from __future__ import annotations

from ._text import UNRECORDED, Text
from .evidence import Evidence, EvidenceError, find_replay_root
from .steps import Attempt, Experiment, Task, open_replay, show_architecture

__all__ = [
    "UNRECORDED", "Attempt", "Evidence", "EvidenceError", "Experiment", "Task", "Text",
    "find_replay_root", "open_replay", "show_architecture",
]
