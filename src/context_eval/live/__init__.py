"""context_eval.live: run one real experiment from your own machine.

The package is the notebook-facing path.  It loads key names, checks the sealed
task and the image, freezes an experiment, runs one approved attempt through the
existing contained workflow, then renders the recorded steps and a report that
applies a rule fixed before the first attempt.
"""

from __future__ import annotations

from . import skill_use  # noqa: F401  (ce.skill_use: the skill-use detector)
from .builder import TaskBuilder
from .context import Context
from .env import load_env, require, value
from .errors import LiveError
from .experiment import Attempt, AttemptResult, Experiment
from .image import describe as describe_image
from .plan import (
    DEFAULT_IMAGE,
    Budget,
    Rule,
    Setup,
    check_plan,
    read_plan,
)
from .preflight import preflight
from .stepped import AttemptRun
from .task import SealedTask, sealed_task

open_task = sealed_task

__all__ = [
    "Attempt",
    "AttemptResult",
    "AttemptRun",
    "Budget",
    "Context",
    "DEFAULT_IMAGE",
    "Experiment",
    "LiveError",
    "Rule",
    "SealedTask",
    "Setup",
    "TaskBuilder",
    "check_plan",
    "describe_image",
    "load_env",
    "open_task",
    "preflight",
    "read_plan",
    "require",
    "sealed_task",
    "value",
]
