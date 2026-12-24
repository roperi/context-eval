"""Plain-words refusals for the live notebook path.

A ``LiveError`` is one sentence about what happened plus one sentence about what
to do next. It is deliberately not a traceback: Jupyter shows it through
``_render_traceback_`` as plain words, and the cell still counts as failed.
"""

from __future__ import annotations


class LiveError(Exception):
    """A live-path refusal a person can act on."""

    def __init__(self, message: str, action: str | None = None):
        self.message = str(message).strip()
        self.action = None if action is None else str(action).strip()
        super().__init__(str(self))

    def __str__(self) -> str:
        if self.action:
            return "%s Next: %s" % (self.message, self.action)
        return self.message

    def _render_traceback_(self) -> list[str]:
        """What Jupyter and VS Code show for this error: plain words, no traceback.

        The cell still counts as failed, so "Run All" stops here.
        """
        lines = ["STOPPED.  " + self.message]
        if self.action:
            lines.append("Next:  " + self.action)
        return ["\n".join(lines)]


def refuse(message: str, action: str | None = None) -> LiveError:
    """Build a ``LiveError`` without raising it (useful in tests)."""
    return LiveError(message, action)


def describe(exc: BaseException) -> str:
    """A short, secret-free description of an unexpected failure."""
    if isinstance(exc, LiveError):
        return str(exc)
    code = getattr(exc, "code", None)
    text = getattr(exc, "message", None) or str(exc) or type(exc).__name__
    if code:
        return "%s (%s)" % (text, code)
    return text
