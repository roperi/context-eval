"""Attributable resolution of declared Git sources and clean local worktrees.

Remote Git repositories (https://, http://, git@) are cloned into a temporary
directory and checked out at their resolved commit SHA. Local paths must be a
readable, clean Git worktree whose HEAD matches the requested revision.
"""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import time

from context_eval.pack_contract import PackFailure, PackIdentity, PackManifest
from context_eval.pack_manifest import validate_manifest

# Track temporary clone directories for potential cleanup
_clone_registry: set[str] = set()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _failure(field: str, reason: str, source: str, rev: str | None) -> PackFailure:
    return PackFailure("resolution", field, reason, _now(), source)


def _git_run(*, cwd: str | pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], text=True, capture_output=True, timeout=60
    )


def resolve_pack(source: str, requested_revision: str | None = None) -> PackIdentity | PackFailure:
    if source.startswith(("http://", "https://", "git@", "file://")):
        return _resolve_remote(source, requested_revision)
    return _resolve_local(source, requested_revision)


def _resolve_local(
    source: str, requested_revision: str | None
) -> PackIdentity | PackFailure:
    root = pathlib.Path(source)
    if not root.is_dir() or not root.exists():
        return _failure(
            "source", "local source is unreadable or missing", source, requested_revision
        )

    def _g(*args: str) -> subprocess.CompletedProcess[str]:
        return _git_run(cwd=root, args=list(args))

    if _g("rev-parse", "--is-inside-work-tree").returncode != 0:
        return _failure("source", "source is not a Git worktree", source, requested_revision)
    if _g("status", "--porcelain").stdout.strip():
        return _failure("source", "local Git worktree is dirty", source, requested_revision)
    ref = requested_revision or "HEAD"
    resolved = _g("rev-parse", "--verify", f"{ref}^{{commit}}")
    if resolved.returncode != 0:
        return _failure("revision", "requested revision does not exist", source, requested_revision)
    head = _g("rev-parse", "--verify", "HEAD")
    if head.returncode != 0 or head.stdout.strip() != resolved.stdout.strip():
        return _failure(
            "revision",
            "requested revision does not match local HEAD; supply a separate clean "
            "checkout at that revision or a remote Git source",
            source,
            requested_revision,
        )
    return PackIdentity(source, requested_revision, resolved.stdout.strip(), str(root.resolve()))


def _resolve_remote(
    source: str, requested_revision: str | None
) -> PackIdentity | PackFailure:
    clone_dir = tempfile.mkdtemp(prefix="context_eval_pack_clone_")
    _clone_registry.add(clone_dir)
    try:
        clone_args = ["clone", "--filter=tree:0"]
        clone_result = subprocess.run(
            ["git", *clone_args, source, clone_dir],
            text=True, capture_output=True, timeout=120,
        )
        if clone_result.returncode != 0:
            _cleanup_single(clone_dir)
            return _failure(
                "source",
                f"remote clone failed: {clone_result.stderr.strip()[:512]}",
                source,
                requested_revision,
            )
        ref = requested_revision or "HEAD"
        resolved = _git_run(cwd=clone_dir, args=["rev-parse", "--verify", f"{ref}^{{commit}}"])
        if resolved.returncode != 0:
            _cleanup_single(clone_dir)
            return _failure(
                "revision", "requested revision does not exist at remote source",
                source, requested_revision,
            )
        commit = resolved.stdout.strip()
        checkout = _git_run(cwd=clone_dir, args=["checkout", "--detach", commit])
        if checkout.returncode != 0:
            _cleanup_single(clone_dir)
            return _failure(
                "revision", "resolved remote revision could not be checked out",
                source, requested_revision,
            )
        head = _git_run(cwd=clone_dir, args=["rev-parse", "--verify", "HEAD"])
        status = _git_run(cwd=clone_dir, args=["status", "--porcelain"])
        if head.returncode != 0 or head.stdout.strip() != commit or status.returncode != 0 or status.stdout.strip():
            _cleanup_single(clone_dir)
            return _failure(
                "revision", "remote checkout does not match the clean resolved revision",
                source, requested_revision,
            )
        return PackIdentity(
            source, requested_revision, commit, clone_dir
        )
    except subprocess.TimeoutExpired:
        _cleanup_single(clone_dir)
        return _failure(
            "source", "remote clone timed out after 120s", source, requested_revision,
        )


def _cleanup_single(path: str) -> None:
    import shutil
    try:
        shutil.rmtree(path, ignore_errors=True)
    except Exception:
        pass
    _clone_registry.discard(path)


def cleanup_clones() -> int:
    """Remove all temporary clone directories. Returns count removed."""
    import shutil
    count = 0
    for path in list(_clone_registry):
        try:
            shutil.rmtree(path, ignore_errors=True)
            _clone_registry.discard(path)
            count += 1
        except Exception:
            pass
    return count


def resolve_and_validate(
    source: str, requested_revision: str | None = None
) -> tuple[PackIdentity, PackManifest] | PackFailure:
    identity = resolve_pack(source, requested_revision)
    if isinstance(identity, PackFailure):
        return identity
    manifest = validate_manifest(pathlib.Path(identity.local_path or source))
    return manifest if isinstance(manifest, PackFailure) else (identity, manifest)
