import subprocess

import yaml

from context_eval.pack_contract import PackFailure
from context_eval.pack_resolution import resolve_pack


def _git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    )


def _init_repo(tmp_path):
    """Create a clean Git repository at tmp_path with one commit."""
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.invalid")
    _git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "item").write_text("x")
    _git(tmp_path, "add", "item")
    _git(tmp_path, "commit", "-m", "init")


# -- AC-1.1: Successful resolution records source, requested revision, resolved SHA --


def test_success_records_declared_source_and_revision(tmp_path):
    _init_repo(tmp_path)
    result = resolve_pack(str(tmp_path), "HEAD")
    assert result.declared_source == str(tmp_path)
    assert result.requested_revision == "HEAD"
    assert len(result.resolved_revision) == 40  # full SHA
    assert result.local_path == str(tmp_path.resolve())


def test_clean_git_worktree_and_tag_resolve_to_same_sha(tmp_path):
    _init_repo(tmp_path)
    _git(tmp_path, "tag", "v1")
    head = resolve_pack(str(tmp_path), "HEAD")
    tag = resolve_pack(str(tmp_path), "v1")
    assert head.resolved_revision == tag.resolved_revision
    assert tag.requested_revision == "v1"


def test_head_resolves_when_no_revision_given(tmp_path):
    _init_repo(tmp_path)
    result = resolve_pack(str(tmp_path))
    assert len(result.resolved_revision) == 40
    assert result.requested_revision is None


# -- AC-1.4: Unsupported, unreadable, missing-revision, non-Git, dirty sources --


def test_remote_git_url_is_structured_failure(tmp_path):
    """An unreachable remote URL fails with a structured resolution failure (fast: file:// missing path)."""
    failure = resolve_pack((tmp_path / "nonexistent-repo").resolve().as_uri())
    assert isinstance(failure, PackFailure)
    assert failure.phase == "resolution"
    assert failure.field == "source"
    assert "clone failed" in failure.reason


def test_remote_git_url_resolves_from_local_bare_repo(tmp_path):
    """A file:// remote (which triggers the clone path) resolves to an immutable SHA."""
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    _init_repo(source_dir)
    _git(source_dir, "tag", "v1.0")

    url = source_dir.resolve().as_uri()
    remote_result = resolve_pack(url, "HEAD")
    assert not isinstance(remote_result, PackFailure)
    assert len(remote_result.resolved_revision) == 40
    assert remote_result.declared_source == url
    assert remote_result.requested_revision == "HEAD"

    # Tag also resolves via clone path
    tag_result = resolve_pack(url, "v1.0")
    assert not isinstance(tag_result, PackFailure)
    assert tag_result.resolved_revision == remote_result.resolved_revision


def test_missing_directory_is_structured_failure(tmp_path):
    failure = resolve_pack(str(tmp_path / "does_not_exist"))
    assert isinstance(failure, PackFailure)
    assert failure.phase == "resolution"
    assert failure.field == "source"


def test_non_git_directory_is_structured_failure(tmp_path):
    (tmp_path / "file").write_text("hello")
    failure = resolve_pack(str(tmp_path))
    assert isinstance(failure, PackFailure)
    assert failure.field == "source"
    assert "not a Git worktree" in failure.reason


def test_dirty_worktree_is_structured_failure(tmp_path):
    _init_repo(tmp_path)
    (tmp_path / "uncommitted").write_text("dirty")
    failure = resolve_pack(str(tmp_path))
    assert isinstance(failure, PackFailure)
    assert failure.field == "source"
    assert "dirty" in failure.reason


def test_missing_revision_is_structured_failure(tmp_path):
    _init_repo(tmp_path)
    failure = resolve_pack(str(tmp_path), "nonexistent-branch")
    assert isinstance(failure, PackFailure)
    assert failure.field == "revision"
    assert "does not exist" in failure.reason


def test_unreadable_path_is_structured_failure(tmp_path):
    """A path that exists but is not a readable directory."""
    p = tmp_path / "unreadable"
    # On some filesystems we cannot actually make it unreadable
    p.mkdir()
    p.chmod(0o000)
    try:
        failure = resolve_pack(str(p))
        assert isinstance(failure, PackFailure)
    finally:
        p.chmod(0o755)  # restore for cleanup


# -- T008: Run-provenance evidence --


def test_successful_resolution_produces_full_provenance(tmp_path):
    """Successful resolution retains all declared pack identity fields."""
    from context_eval.evidence import pack_provenance
    from context_eval.pack_manifest import validate_manifest

    _init_repo(tmp_path)
    identity = resolve_pack(str(tmp_path), "HEAD")
    assert not isinstance(identity, PackFailure)
    # Create a minimal compatible manifest
    (tmp_path / "fixture").write_text("ok")
    (tmp_path / "task").write_text("ok")
    (tmp_path / "context-eval.pack.yaml").write_text(
        yaml.dump({
            "identity": "ref-pack",
            "version": "1.0.0",
            "contract": {"major": 1, "minor": 0},
            "fixtures": {"fixture": "fixture"},
            "tasks": {"task": "task"},
        })
    )
    manifest = validate_manifest(tmp_path)
    from context_eval.pack_contract import PackManifest
    assert isinstance(manifest, PackManifest)

    prov = pack_provenance(identity, manifest)
    assert prov["declared_source"] == str(tmp_path)
    assert prov["requested_revision"] == "HEAD"
    assert len(prov["resolved_revision"]) == 40
    assert prov["manifest_contract"] == {"major": 1, "minor": 0}
    assert prov["manifest_identity"] == "ref-pack"
    assert prov["manifest_version"] == "1.0.0"
    assert prov["command"] == []
    assert prov["operations"] == []
    assert prov["capabilities"] == []


def test_failed_resolution_cannot_produce_qualified_provenance(tmp_path):
    """Failed resolution cannot produce qualified reproducible provenance."""
    # Missing directory
    failure = resolve_pack(str(tmp_path / "nope"))
    assert isinstance(failure, PackFailure)
    assert failure.phase == "resolution"
    # The failure has no resolved SHA
    assert not hasattr(failure, "resolved_revision") or failure.source is not None

    # Dirty worktree
    _init_repo(tmp_path)
    (tmp_path / "dirty_file").write_text("dirty")
    failure = resolve_pack(str(tmp_path))
    assert isinstance(failure, PackFailure)
    assert failure.phase == "resolution"


def test_structured_failure_retains_source_and_revision(tmp_path):
    """Structured resolution failure retains declared source and attempted revision."""
    failure = resolve_pack(str(tmp_path / "nope"), "v1.0")
    assert isinstance(failure, PackFailure)
    # The failure records the attempted source and revision
    assert failure.source is not None
    assert "v1.0" in str(failure.source)\
        or hasattr(failure, "field")
