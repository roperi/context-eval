"""Bounded error records for the schema-2 Daytona envelope.

Only the fields an operator needs are retained. Messages are truncated so a
malformed or hostile input cannot force an unbounded record.
"""
from __future__ import annotations

MAX_MESSAGE = 512


def error(code: str, phase: str, message: str) -> dict:
    """Return one bounded ``code``/``phase``/``message`` error record."""
    return {
        "code": str(code)[:128],
        "phase": str(phase)[:64],
        "message": str(message)[:MAX_MESSAGE],
    }


class IncompleteError(Exception):
    """A bounded step could not reach its completeness precondition."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = str(message)[:MAX_MESSAGE]


class RejectedError(Exception):
    """An admitted request/answer violated a declared safety rule."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = str(message)[:MAX_MESSAGE]


class BoundaryError(IncompleteError):
    """A boundary/provider failure (timeout, OSError, malformed reply).

    Normalized into a durable bounded receipt rather than escaping the command
    (F12): reservations and uncertainty are preserved and no replay occurs.
    """


class BudgetExceededError(RejectedError):
    """A durable aggregate budget (operation/lifetime/storage) was exhausted."""
