"""Plain-text rendering helpers for the walkthrough steps.

Every step returns a ``Text``: a string whose notebook display is the raw text, so
a last-expression cell prints readable lines (no quotes, no ``\\n`` escapes) and the
committed output reads the same on GitHub. Nothing here touches files or the network.
"""

from __future__ import annotations

import textwrap

UNRECORDED = "not recorded in the bundle"
WIDTH = 100


class Text(str):
    """A string that displays as itself in a notebook cell."""

    def __repr__(self) -> str:
        return str(self)


def _flatten(block, out):
    if isinstance(block, (list, tuple)):
        for item in block:
            _flatten(item, out)
    else:
        out.append(str(block))


def join(*blocks) -> Text:
    """Join blocks (strings or nested lists of lines) with newlines."""
    lines: list[str] = []
    _flatten(blocks, lines)
    return Text("\n".join(line.rstrip() for line in lines))


def bullets(items, indent: str = " ", width: int = WIDTH) -> list[str]:
    """One wrapped ``- item`` per entry, continuation lines aligned under the text."""
    out: list[str] = []
    for item in items:
        out.extend(textwrap.wrap(" ".join(str(item).split()), width=width,
                                 initial_indent=indent + "- ",
                                 subsequent_indent=indent + "  "))
    return out


def wrap(text: str, indent: str = " ", width: int = WIDTH) -> list[str]:
    """Wrap a paragraph (or several, split on blank lines) to ``width`` columns."""
    out: list[str] = []
    for paragraph in str(text).split("\n\n"):
        collapsed = " ".join(paragraph.split())
        if not collapsed:
            out.append("")
            continue
        out.extend(textwrap.wrap(collapsed, width=width, initial_indent=indent,
                                 subsequent_indent=indent))
        out.append("")
    while out and out[-1] == "":
        out.pop()
    return out


def table(headers, rows, *, indent: str = " ", right=()) -> list[str]:
    """A plain-text table. ``right`` lists the column indexes to right-align."""
    cells = [[str(c) for c in row] for row in rows]
    widths = [len(str(h)) for h in headers]
    for row in cells:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(row):
        parts = []
        for i, cell in enumerate(row):
            parts.append(cell.rjust(widths[i]) if i in right else cell.ljust(widths[i]))
        return indent + "  ".join(parts).rstrip()

    lines = [fmt([str(h) for h in headers]),
             indent + "  ".join("─" * w for w in widths)]
    lines.extend(fmt(row) for row in cells)
    return lines


def count(value) -> str:
    return "unknown" if value is None else format(int(value), ",")


def known(value) -> str:
    """A plain value, or the not-recorded wording when the evidence has none."""
    return UNRECORDED if value is None else str(value)


def seconds(value) -> str:
    return "unknown" if value is None else "%.1f s" % value


def usd(value, places: int = 6) -> str:
    return "unknown" if value is None else "$%.*f" % (places, value)


def bar(value, scale: float, width: int = 30) -> str:
    if not isinstance(value, (int, float)) or value is None or scale <= 0:
        return ""
    return "█" * min(width, max(1 if value else 0, int(round(width * value / scale))))


def clip(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"
