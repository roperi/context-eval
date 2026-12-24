"""Contained Daytona attempt workflow (#29) — schema-2 dispatch.

This package owns the maintained one-attempt command for the accepted
contained-execution profile. The public entrypoint is
:func:`context_eval.contained.dispatch.inspect_request` /
:func:`execute_request` / :func:`reconcile_attempt` / :func:`cleanup_attempt`.

The workflow talks to the remote provider and native harness only through the
injected primitive seam (``provider_request`` / ``open_raw`` / ``native_read``
/ ``native_write`` / ``observe`` / ``barrier`` / ``monotonic`` / ``resolve``).
The synthetic ``fixture-sse-v2`` profile is a declared test codec gated to an
explicitly injected boundary; ordinary execution rejects it.
"""

from __future__ import annotations

import importlib

# The public entrypoints load on first use. An eager import here pulled the
# workflow, and with it the sandbox bridge and verifier, into every
# ``python -m context_eval.contained.<module>`` start, so runpy printed a
# double-import warning on stderr before the module ran.
_EXPORTS = {
    "SCHEMA_VERSION": "dispatch",
    "inspect_request": "dispatch",
    "execute_request": "dispatch",
    "reconcile_attempt": "dispatch",
    "cleanup_attempt": "dispatch",
}

__all__ = list(_EXPORTS)


def __getattr__(name):
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    return getattr(importlib.import_module("context_eval.contained." + module), name)
