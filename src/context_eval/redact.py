"""Bounded, pattern-based redaction for published case-study evidence (#57).

The public bundle never copies a raw native artifact. Transcripts and patches
are reduced to readable text and passed through this module; the export scan is
the second gate. Redaction is deliberately conservative: a value that looks like
a sandbox/account/host identifier, an absolute host path or a credential is
replaced, and an unredacted match makes the caller fail instead of publishing.
"""

from __future__ import annotations

import ipaddress
import re

_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_SECRET = re.compile(
    r"(?:dtn_secret_|dtn_|sk-|ghp_|gho_|xox[bap]-|AKIA)[A-Za-z0-9_\-.]{6,}")
_BEARER = re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9_\-.=+/]{8,}")
_OPAQUE = re.compile(r"\b[A-Za-z0-9_\-]{40,}={0,2}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(
    r"(?<![\w:])((?:[0-9A-Fa-f:]*:)(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]{2,})(?![\w:])")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HOST = re.compile(
    r"\b(?:ce29-(?:opencode|codex|outer|launcher|controller|slice|[0-9a-f]{16,})[A-Za-z0-9.-]*|"
    r"app(?:-eu)?\.daytona\.io|proxy\.app(?:-eu)?\.daytona\.io|"
    r"api\.openai\.com|opencode\.ai)\b")
# ``(?<!<path>)`` keeps redaction idempotent: a short path such as
# /usr/bin/bash becomes ``<path>/usr/bin/bash``, whose tail must not match again.
_ABS_PATH = re.compile(
    r"(?<![\w/<])(?<!<path>)(?:/(?:home|root|tmp|var|opt|run|usr|etc|native|Users)(?:/[^\s\"'`<>|,)]*)?)")
_SESSION = re.compile(r"\b(?:ses_|msg_|resp_|turn-)[A-Za-z0-9_-]+\b")

_REPLACEMENTS = (
    (_SECRET, "<secret>"),
    (_BEARER, "<credential>"),
    (_UUID, "<id>"),
    (_EMAIL, "<email>"),
    (_IPV4, "<ip>"),
    (_HOST, "<host>"),
    (_SESSION, "<id>"),
    (_OPAQUE, "<opaque>"),
)


def _path_replacement(match: re.Match) -> str:
    """Keep the short repo-relative tail, hide the host prefix."""
    parts = [part for part in match.group(0).split("/") if part]
    # A home directory names a person: drop /home/<user> and /Users/<user> too.
    if parts and parts[0] in ("home", "Users") and len(parts) >= 2:
        parts = parts[2:]
    elif parts and parts[0] == "root":
        parts = parts[1:]
    return "<path>/" + "/".join(parts[-3:]) if parts else "<path>"


def _is_ipv6(value: str) -> bool:
    """A real IPv6 literal. Times such as 12:30:45 and a bare ``::`` do not count."""
    if value.count(":") < 2 or value == "::":
        return False
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def _ipv6_replacement(match: re.Match) -> str:
    return "<ip>" if _is_ipv6(match.group(1)) else match.group(0)


def redact_text(value: str) -> str:
    """Replace identifier-shaped substrings; text is kept readable."""
    if not isinstance(value, str):
        raise TypeError("redaction input must be text")
    # IPv6 first, so an IPv4-mapped form (an IPv4-mapped address) is one literal.
    text = _IPV6.sub(_ipv6_replacement, value)
    for pattern, replacement in _REPLACEMENTS:
        text = pattern.sub(replacement, text)
    return _ABS_PATH.sub(_path_replacement, text)


def redact_value(value):
    """Redact recursively through a JSON-shaped value."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        return {redact_text(str(key)): redact_value(item) for key, item in value.items()}
    return value


def remaining_identifiers(value) -> list[str]:
    """Names of the redaction classes still present in a JSON-shaped value."""
    text = "\n".join(_strings(value))
    found = []
    if any(_is_ipv6(m.group(1)) for m in _IPV6.finditer(text)):
        found.append("ipv6")
    for pattern, name in (
        (_SECRET, "secret"), (_BEARER, "credential"), (_UUID, "uuid"),
        (_EMAIL, "email"), (_IPV4, "ipv4"), (_HOST, "host"), (_ABS_PATH, "absolute-path"),
        (_SESSION, "session-id"), (_OPAQUE, "opaque-token"),
    ):
        if pattern.search(text):
            found.append(name)
    return sorted(set(found))


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
