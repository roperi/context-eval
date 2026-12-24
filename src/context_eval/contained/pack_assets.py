"""Measure finite pack assets at admission, upload and verifier consumption.

The neutral manifest validator reads a private copy of measured bytes. It never
opens an unbounded, concurrently replaceable source manifest or runs an extension.
"""
from __future__ import annotations

import hashlib
import math
import stat
import tempfile
from pathlib import Path

from context_eval.contained.safety import assert_no_link_ancestors, read_bounded, safe_relative
from context_eval.pack_contract import PackManifest
from context_eval.pack_manifest import validate_manifest


def measure_pack(pack, root, *, max_bytes, max_entries, exact=False):
    """Return measured files and validated manifest; reject incomplete identity."""
    if type(max_bytes) is not int or max_bytes <= 0 or type(max_entries) is not int or max_entries <= 0:
        raise ValueError('pack limits must be positive integers')
    if not isinstance(pack, dict):
        raise ValueError('pack identity missing')
    manifest_path = safe_relative(pack.get('manifest_path'))
    bundle = pack.get('bundle')
    if manifest_path is None or not isinstance(bundle, list) or not 0 < len(bundle) <= max_entries:
        raise ValueError('finite pack bundle and manifest required')
    root = Path(root)
    assert_no_link_ancestors(root)
    files = {}
    total = 0
    for member in bundle:
        if not isinstance(member, dict):
            raise ValueError('pack member must be an object')
        rel = safe_relative(member.get('path'))
        size = member.get('size')
        if (rel is None or rel.as_posix() in files or member.get('type') != 'file'
                or member.get('link_target') is not None or member.get('nlink') != 1
                or type(member.get('mode')) is not int or not 0 <= member['mode'] <= 0o777
                or type(size) is not int or size < 0):
            raise ValueError('unsafe pack member')
        total += size
        if total > max_bytes:
            raise ValueError('pack exceeds byte limit')
        target = root / rel.as_posix()
        before = target.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('pack member is not an ordinary unlinked file')
        data = read_bounded(target, size)
        after = target.lstat()
        if (before.st_dev, before.st_ino, before.st_nlink, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_nlink, after.st_size, after.st_mtime_ns):
            raise ValueError('pack member changed during read')
        if len(data) != size or hashlib.sha256(data).hexdigest() != member.get('sha256'):
            raise ValueError('pack member identity differs')
        files[rel.as_posix()] = data
    manifest_bytes = files.get(manifest_path.as_posix())
    if manifest_bytes is None or hashlib.sha256(manifest_bytes).hexdigest() != pack.get('manifest_sha256'):
        raise ValueError('pack manifest identity differs')
    if exact:
        # The fresh receiver must contain exactly the declared files/directories.
        # Bound enumeration by this finite set, including directory entries.
        expected = set(files)
        for rel in files:
            expected.update(str(p) for p in Path(rel).parents if str(p) != '.')
        pending = [root]
        seen = set()
        while pending:
            directory = pending.pop()
            for target in directory.iterdir():
                rel = target.relative_to(root).as_posix()
                if rel not in expected or rel in seen or target.is_symlink():
                    raise ValueError('undeclared pack receiver entry')
                seen.add(rel)
                if target.is_dir():
                    pending.append(target)
        if seen != expected:
            raise ValueError('incomplete pack receiver')
    with tempfile.TemporaryDirectory(prefix='ce29-pack-manifest-') as temporary:
        snapshot = Path(temporary)
        for rel, data in files.items():
            target = snapshot / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        manifest = validate_manifest(snapshot, manifest_path.as_posix())
        if not isinstance(manifest, PackManifest):
            raise ValueError('invalid pack manifest')
        if (manifest.identity != pack.get('id') or manifest.version != pack.get('version')
                or dict(manifest.contract) != pack.get('protocol') or pack.get('operation') != 'verify'
                or 'verify' not in manifest.operations or not manifest.command):
            raise ValueError('pack manifest does not match admitted identity/operation')
        if manifest.deadline_seconds is not None and not math.isfinite(manifest.deadline_seconds):
            raise ValueError('pack deadline must be finite')
        # Manifest resource references must name measured files, not a host path.
        for rel in [*manifest.fixtures.values(), *manifest.tasks.values()]:
            safe = safe_relative(rel)
            if safe is None or safe.as_posix() not in files:
                raise ValueError('pack resource outside admitted bundle')
        for argument in manifest.command[1:]:
            if str(root) in argument or str(snapshot) in argument:
                raise ValueError('pack command contains a local source path')
    return files, manifest
