"""Local admission for a schema-2 Daytona attempt request.

Admission is purely local: it validates the request, the required provenance
and finite aggregate limits, the task/check manifests and confirms the attempt
identity is unused. It never reads a credential, allocates a workload or
creates a journal.

F10: missing task/base/pack/runtime/model/auth/control identity, incomplete,
duplicate or unsafe manifests, and unadmitted provenance are rejected before
any outbound activity, so admission (not upload) controls the exact bytes.
"""
from __future__ import annotations

import hashlib
import math
import re
import stat
from pathlib import Path

from context_eval.contained.codec import codec_for
from context_eval.contained.errors import error
from context_eval.contained.opencode_bridge import BridgeProtocolError, materialize_native_protocol
from context_eval.contained.pack_assets import measure_pack
from context_eval.contained.safety import assert_no_link_ancestors, safe_relative

SCHEMA_VERSION = 2
BACKEND = "daytona"

# The 34 finite aggregate limit fields accepted by the admitted request.
LIMIT_KEYS: tuple[str, ...] = (
    "api_operations", "chunk_bytes", "controller_cpu", "controller_memory_bytes",
    "controller_processes", "cost_microunits", "creates", "error_body_bytes",
    "events", "frame_bytes", "header_bytes", "lifetime_seconds", "model_calls",
    "native_bytes", "native_entries", "native_input_calls", "output_tokens",
    "patch_bytes", "pending_rpcs", "retries", "staging_retention_bytes",
    "stream_bytes", "stream_frames", "stream_setups", "submitted_turns",
    "terminal_operations", "terminal_seconds", "transfer_seconds", "verifier_cpu",
    "verifier_disk_bytes", "verifier_memory_bytes", "workload_cpu",
    "workload_disk_bytes", "workload_memory_bytes",
)

# The staging bound must hold the terminal receipt; a smaller one burns a run and
# leaves its sandboxes for explicit recovery (F4).
MIN_STAGING_RETENTION_BYTES = 4096

# Only CPU and duration limits may be fractional; every count and byte limit is
# a whole number.
_FRACTIONAL_LIMITS = frozenset({"controller_cpu", "verifier_cpu", "workload_cpu",
                                "lifetime_seconds", "terminal_seconds", "transfer_seconds"})

# Home and XDG roots are guest paths; a host path would hand the workload the
# controller's configuration and credentials.
_GUEST_HOME_PREFIX = "/native/"
_HOME_ENVIRONMENT_KEYS = frozenset({"HOME", "CODEX_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
                                    "XDG_DATA_HOME", "XDG_STATE_HOME", "TMPDIR"})

_UNTRUSTED_FIELDS = ("environment", "mounts", "privileged", "test_control",
                     "faults", "barriers", "dependencies", "volume_name")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        c in "0123456789abcdef" for c in value.lower())


def _nonempty(value) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not value.startswith("unresolved")


def _safe_id(value) -> bool:
    return (isinstance(value, str) and value and value not in (".", "..")
            and "/" not in value and "\\" not in value)


def _require_string(request, key, errors, label):
    if not _nonempty(request.get(key)):
        errors.append(error("missing-provenance", "admission", label + " required"))


def _validate_limits(limits, errors) -> None:
    if not isinstance(limits, dict):
        errors.append(error("invalid-limits", "admission", "limits must be an object"))
        return
    errors_before = len(errors)
    for key in LIMIT_KEYS:
        if key not in limits:
            errors.append(error("missing-limit", "admission", "missing limit: " + key))
            continue
        value = limits[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(error("invalid-limit", "admission", "limit not numeric: " + key))
            continue
        if not math.isfinite(value):
            errors.append(error("invalid-limit", "admission", "limit not finite: " + key))
            continue
        if key == "retries":
            if type(value) is not int or value != 0:
                errors.append(error("invalid-limit", "admission", "retries must be exactly 0"))
        elif key in _FRACTIONAL_LIMITS:
            if value <= 0:
                errors.append(error("invalid-limit", "admission", "non-positive limit: " + key))
        elif type(value) is not int or value <= 0:
            errors.append(error("invalid-limit", "admission",
                                "limit must be a positive integer: " + key))
        elif key == "staging_retention_bytes" and value < MIN_STAGING_RETENTION_BYTES:
            errors.append(error("invalid-limit", "admission",
                                "staging_retention_bytes below the receipt floor"))
    if errors_before != len(errors):
        return
    # Cross-limit relationships: the terminal phase fits inside the lifetime and
    # the transfer fits in what the terminal phase leaves.
    if not (limits["terminal_seconds"] < limits["lifetime_seconds"]
            and limits["terminal_operations"] < limits["api_operations"]
            and limits["transfer_seconds"]
            <= limits["lifetime_seconds"] - limits["terminal_seconds"]):
        errors.append(error("invalid-limit", "admission", "limit relationship violated"))


# Optional admitted controller resource declarations. They are not numeric
# aggregate limits: ``controller_service`` binds the owned service/cgroup
# identity and ``controller_storage`` binds the durable project-quota root. They
# are validated when present and omitted by requests that do not declare a local
# controller profile, so they never become an unstated default (R5).
def _validate_controller_resources(limits, errors) -> None:
    if not isinstance(limits, dict):
        return
    service = limits.get("controller_service")
    if service is not None:
        if not isinstance(service, dict):
            errors.append(error("invalid-resource", "admission",
                                "controller_service must be an object"))
        else:
            for key in ("unit", "invocation_id", "cgroup"):
                if not _nonempty(service.get(key)):
                    errors.append(error("invalid-resource", "admission",
                                        "controller_service " + key + " required"))
    storage = limits.get("controller_storage")
    if storage is not None:
        if not isinstance(storage, dict):
            errors.append(error("invalid-resource", "admission",
                                "controller_storage must be an object"))
            return
        if not _nonempty(storage.get("kind")):
            errors.append(error("invalid-resource", "admission",
                                "controller_storage kind required"))
        if not _nonempty(storage.get("root")):
            errors.append(error("invalid-resource", "admission",
                                "controller_storage root required"))
        for key in ("hard_bytes", "hard_inodes"):
            value = storage.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                errors.append(error("invalid-resource", "admission",
                                    "controller_storage " + key + " must be a positive integer"))
        for key in ("journal_reserve_bytes", "terminal_reserve_bytes"):
            if key in storage:
                value = storage[key]
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    errors.append(error("invalid-resource", "admission",
                                        "controller_storage " + key + " must be a non-negative integer"))


def _validate_provenance(request, errors) -> None:
    _require_string(request, "task_id", errors, "task id")
    _require_string(request, "base_revision", errors, "base revision")

    pack = request.get("pack")
    if not isinstance(pack, dict):
        errors.append(error("missing-provenance", "admission", "pack identity required"))
    else:
        if not _nonempty(pack.get("id")):
            errors.append(error("missing-provenance", "admission", "pack id required"))
        if not _is_hex64(pack.get("manifest_sha256")):
            errors.append(error("missing-provenance", "admission", "pack manifest hash required"))
        if pack.get("operation") != "verify":
            errors.append(error("missing-provenance", "admission", "pack operation must be verify"))
        protocol = pack.get("protocol")
        if not (isinstance(protocol, dict) and isinstance(protocol.get("major"), int)
                and isinstance(protocol.get("minor"), int)):
            errors.append(error("missing-provenance", "admission", "pack protocol required"))

    runtime = request.get("runtime")
    if not isinstance(runtime, dict):
        errors.append(error("missing-provenance", "admission", "runtime identity required"))
    else:
        for key in ("identity_kind", "snapshot_id", "source_image", "platform"):
            if not _nonempty(runtime.get(key)):
                errors.append(error("missing-provenance", "admission", "runtime " + key + " required"))
        if "snapshot_name" in runtime and not _nonempty(runtime.get("snapshot_name")):
            errors.append(error("invalid-provenance", "admission", "runtime snapshot_name must be non-empty when given"))
        identity = runtime.get("harness_identity")
        if identity is not None:
            if not isinstance(identity, dict):
                errors.append(error("invalid-harness-identity", "admission",
                                    "runtime harness_identity must be an object"))
            else:
                path = identity.get("binary_path")
                relative = (path[len("/usr/local/bin/"):]
                            if isinstance(path, str) and path.startswith("/usr/local/bin/")
                            else "")
                parts = relative.split("/") if relative else []
                if not parts or any(part in ("", ".", "..") for part in parts):
                    errors.append(error("invalid-harness-identity", "admission",
                                        "harness binary path must name a file under /usr/local/bin"))
                if not _nonempty(identity.get("pinned_version")):
                    errors.append(error("invalid-harness-identity", "admission",
                                        "harness pinned version required"))
                for key in ("pinned_sha256", "lock_sha256"):
                    if not _is_hex64(identity.get(key)):
                        errors.append(error("invalid-harness-identity", "admission",
                                            "harness " + key + " must be a 64-hex digest"))
                if not _nonempty(identity.get("lock_path")):
                    errors.append(error("invalid-harness-identity", "admission",
                                        "harness lock path required"))

    secret = request.get("provider_secret")
    if not isinstance(secret, dict) or not _nonempty(secret.get("reference")):
        errors.append(error("missing-provenance", "admission", "provider secret reference required"))

    settings = request.get("settings")
    if not isinstance(settings, dict):
        errors.append(error("missing-provenance", "admission", "settings required"))
    else:
        if not _nonempty(settings.get("workspace")):
            errors.append(error("missing-provenance", "admission", "settings workspace required"))
        if settings.get("inherit_environment") is not False:
            errors.append(error("invalid-settings", "admission", "host environment must not be inherited"))
        environment = settings.get("environment")
        if not isinstance(environment, dict) or not environment:
            errors.append(error("invalid-settings", "admission", "isolated environment required"))
        else:
            for key in sorted(_HOME_ENVIRONMENT_KEYS & set(environment)):
                value = environment[key]
                if not (isinstance(value, str) and value.startswith(_GUEST_HOME_PREFIX)):
                    errors.append(error("invalid-settings", "admission",
                                        "environment " + key + " must be a guest path"))
        # The hosted runtime cannot guarantee a stricter privilege, PID or port
        # posture than it reports, so a request demanding one is refused before
        # launch rather than silently weakened (AC102).
        for key in sorted(settings):
            if key.startswith("required_") and settings[key] is not None:
                errors.append(error("unsupported-requirement", "admission",
                                    "unsupported required setting: " + key))
        if not isinstance(settings.get("egress_hosts"), list):
            errors.append(error("invalid-settings", "admission", "egress hosts list required"))

    submission = request.get("submission")
    if not isinstance(submission, dict):
        errors.append(error("invalid-submission", "admission", "submission required"))
    else:
        if submission.get("format") != "utf8-text-patch":
            errors.append(error("unsupported-submission", "admission", "unsupported submission format"))
        if not _nonempty(submission.get("source")):
            errors.append(error("invalid-submission", "admission", "submission source required"))
        if not isinstance(submission.get("version"), int):
            errors.append(error("invalid-submission", "admission", "submission version required"))
        if submission.get("required") is not True:
            errors.append(error("invalid-submission", "admission", "submission must be required"))
        for key in ("allowed_paths", "protected_paths"):
            if not isinstance(submission.get(key), list):
                errors.append(error("invalid-submission", "admission", key + " list required"))


def _validate_context(request, errors) -> None:
    """The optional context package: an ordinary manifest that never collides silently.

    A context path that is also a task file is refused unless that member declares
    ``replaces``; the library only sets it when the user said ``replace=True``.
    """
    root = request.get("context_root")
    manifest = request.get("context_manifest")
    if not isinstance(root, str) or not Path(root).is_dir():
        errors.append(error("invalid-context-root", "admission", "context root missing"))
        return
    _validate_manifest(Path(root), manifest, errors, "context")
    task_paths = {member.get("path") for member in request.get("task_manifest") or []
                  if isinstance(member, dict)}
    for member in manifest if isinstance(manifest, list) else []:
        if isinstance(member, dict) and member.get("path") in task_paths \
                and member.get("replaces") is not True:
            errors.append(error("duplicate-manifest-path", "admission",
                                "context path is also a task file: " + str(member.get("path"))))


def _validate_manifest(root: Path, manifest, errors, label: str) -> None:
    if not isinstance(manifest, list) or not manifest:
        errors.append(error("invalid-manifest", "admission", label + " manifest required"))
        return
    seen: set[str] = set()
    for member in manifest:
        if not isinstance(member, dict):
            errors.append(error("invalid-manifest", "admission", label + " member malformed"))
            continue
        rel = member.get("path")
        safe = safe_relative(rel)
        if safe is None:
            errors.append(error("unsafe-manifest-path", "admission", label + " unsafe path"))
            continue
        norm = safe.as_posix()
        if norm in seen:
            errors.append(error("duplicate-manifest-path", "admission", label + " duplicate: " + norm))
            continue
        seen.add(norm)
        if "type" in member and member.get("type") != "file":
            errors.append(error("unsafe-manifest-file", "admission", label + " not a regular file"))
            continue
        if member.get("link_target") not in (None,):
            errors.append(error("unsafe-manifest-file", "admission", label + " linked target"))
            continue
        if "nlink" in member and member.get("nlink") != 1:
            errors.append(error("unsafe-manifest-file", "admission", label + " multi-link file"))
            continue
        if "mode" in member and not isinstance(member.get("mode"), int):
            errors.append(error("invalid-manifest", "admission", label + " mode not int"))
            continue
        candidate = root / norm
        try:
            # A nested symlink in an admitted manifest path is unsafe even when
            # the leaf itself is an ordinary file reached through the link; the
            # whole ancestry is validated, not only the leaf (C6).
            assert_no_link_ancestors(candidate)
        except ValueError:
            errors.append(error("unsafe-manifest-file", "admission",
                                label + " crosses a link: " + norm))
            continue
        try:
            info = candidate.lstat()
        except OSError:
            errors.append(error("missing-manifest-file", "admission", label + " missing: " + norm))
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            errors.append(error("unsafe-manifest-file", "admission", label + " not a file: " + norm))
            continue
        data = candidate.read_bytes()
        if member.get("size") != len(data) or member.get("sha256") != _sha256_bytes(data):
            errors.append(error("manifest-mismatch", "admission", label + " mismatch: " + norm))


def _validate_scan_policy(retained, errors) -> None:
    if not isinstance(retained, dict):
        return
    patterns = retained.get("patterns")
    if not isinstance(patterns, list):
        errors.append(error("invalid-scan-policy", "admission", "scan patterns list required"))
        return
    for pattern in patterns:
        if not isinstance(pattern, str):
            errors.append(error("invalid-scan-policy", "admission", "scan pattern not a string"))
            continue
        try:
            re.compile(pattern)
        except re.error:
            # A detector that cannot compile cannot establish coverage: fail
            # closed at admission rather than ignore the configured policy (F5).
            errors.append(error("invalid-scan-policy", "admission",
                                "uncompilable scan pattern"))


def admit_request(request, *, injected: bool):
    """Validate a request.

    Returns ``(errors, admission)``. ``admission`` is ``None`` when rejected.
    ``injected`` is true only when an explicit primitive boundary was supplied;
    the synthetic test profile is refused otherwise.
    """
    errors: list[dict] = []
    if not isinstance(request, dict):
        return [error("invalid-request", "admission", "request must be an object")], None
    for field in _UNTRUSTED_FIELDS:
        if field in request:
            errors.append(error("untrusted-field", "admission", "control field present: " + field))
    if request.get("schema_version") != SCHEMA_VERSION:
        errors.append(error("unsupported-schema", "admission", "request schema must be 2"))
    if request.get("backend") != BACKEND:
        errors.append(error("unsupported-backend", "admission", "backend must be daytona"))

    attempt_id = request.get("attempt_id")
    if not _safe_id(attempt_id):
        errors.append(error("invalid-attempt-id", "admission", "unsafe attempt id"))
    profile = request.get("profile")
    if not isinstance(profile, dict):
        errors.append(error("invalid-profile", "admission", "profile required"))
        profile = {}
    for key in ("harness", "native_protocol", "model", "provider", "effort"):
        if not _nonempty(profile.get(key)):
            errors.append(error("missing-provenance", "admission", "profile " + key + " required"))
    harness = profile.get("harness")
    protocol = profile.get("native_protocol")
    codec = codec_for(harness, protocol)
    if codec is None:
        errors.append(error("unsupported-profile", "admission",
                            "unsupported harness/native protocol"))
    elif not injected and getattr(codec, "requires_injection", False):
        errors.append(error("synthetic-profile-refused", "admission",
                            "synthetic profile requires an injected boundary"))

    _validate_provenance(request, errors)

    turns = request.get("turns")
    if not isinstance(turns, list) or not turns:
        errors.append(error("invalid-turns", "admission", "turns required"))
    else:
        for index, turn in enumerate(turns, 1):
            if not isinstance(turn, dict) or turn.get("ordinal") != index \
                    or not isinstance(turn.get("text"), str):
                errors.append(error("invalid-turn", "admission", "invalid turn: " + str(index)))

    _validate_limits(request.get("limits"), errors)
    cap = (request.get("limits") or {}).get("submitted_turns") if isinstance(request.get("limits"), dict) else None
    if isinstance(turns, list) and type(cap) is int and len(turns) > cap:
        errors.append(error("invalid-turns", "admission", "turns exceed submitted_turns limit"))
    _validate_controller_resources(request.get("limits"), errors)
    runtime = request.get("runtime")
    native_lock = runtime.get("native_lock") if isinstance(runtime, dict) else None
    if harness in ("opencode", "codex") and native_lock is None:
        errors.append(error("invalid-native-protocol", "admission", "resolved native protocol lock required"))
    if native_lock is not None:
        try:
            materialize_native_protocol(native_lock, request.get("limits") or {})
        except (BridgeProtocolError, TypeError, ValueError, AttributeError) as exc:
            errors.append(error("invalid-native-protocol", "admission", str(exc)))

    if harness == "opencode":
        expected = {"HOME": "/native/home", "XDG_DATA_HOME": "/native/data",
                    "XDG_CACHE_HOME": "/native/cache", "XDG_CONFIG_HOME": "/native/config",
                    "XDG_STATE_HOME": "/native/state", "TMPDIR": "/native/tmp",
                    "OPENCODE_DB": "/native/data/opencode/opencode.db"}
        env = (request.get("settings") or {}).get("environment") or {}
        discovery = (request.get("retained_state") or {}).get("native_discovery") or {}
        roots = discovery.get("roots")
        overrides = {"OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT",
                     "OPENCODE_TEST_HOME", "OPENCODE_DISABLE_PROJECT_CONFIG"}
        if (not isinstance(env, dict) or any(env.get(k) != v for k, v in expected.items())
                or overrides.intersection(env) or not isinstance(roots, list)
                or len(roots) != 6 or any(not isinstance(r, str) for r in roots)
                or set(roots) != set(expected.values()) - {expected["OPENCODE_DB"]}):
            errors.append(error("invalid-native-roots", "admission",
                                "pinned OpenCode DB/environment and six exact roots required"))

    if harness == "codex":
        expected = {"HOME": "/native/home", "CODEX_HOME": "/native/codex",
                    "XDG_DATA_HOME": "/native/data", "XDG_CACHE_HOME": "/native/cache",
                    "XDG_CONFIG_HOME": "/native/config", "XDG_STATE_HOME": "/native/state",
                    "TMPDIR": "/native/tmp"}
        env = (request.get("settings") or {}).get("environment") or {}
        discovery = (request.get("retained_state") or {}).get("native_discovery") or {}
        roots = discovery.get("roots")
        # Anything that moves Codex's state, config or credentials outside the admitted roots,
        # or hands it a credential in the clear, is refused. The provider key is a managed secret.
        overrides = {"CODEX_SQLITE_HOME", "CODEX_CONFIG", "CODEX_API_KEY", "OPENAI_API_KEY",
                     "OPENAI_BASE_URL", "CODEX_CA_CERTIFICATE"}
        if (not isinstance(env, dict) or any(env.get(k) != v for k, v in expected.items())
                or overrides.intersection(env) or not isinstance(roots, list)
                or len(roots) != 7 or any(not isinstance(r, str) for r in roots)
                or set(roots) != set(expected.values())):
            errors.append(error("invalid-native-roots", "admission",
                                "pinned Codex home/environment and seven exact roots required"))

    pack = request.get("pack") or {}
    # Hash-only packets survive solely for the explicitly injected legacy codec.
    declared_bundle = any(key in pack for key in ("root", "bundle", "manifest_path", "version"))
    if declared_bundle or not (injected and getattr(codec, "requires_injection", False)):
        try:
            limits = request.get("limits") or {}
            measure_pack(pack, pack.get("root"), max_bytes=limits.get("verifier_disk_bytes"),
                         max_entries=limits.get("api_operations"))
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            errors.append(error("invalid-pack-bundle", "admission", str(exc)))

    task_root = request.get("task_root")
    if not isinstance(task_root, str) or not Path(task_root).is_dir():
        errors.append(error("invalid-task-root", "admission", "task root missing"))
    else:
        _validate_manifest(Path(task_root), request.get("task_manifest"), errors, "task")
    if request.get("context_root") is not None or request.get("context_manifest") is not None:
        _validate_context(request, errors)
    sealed_root = request.get("sealed_verifier_root")
    if not isinstance(sealed_root, str) or not Path(sealed_root).is_dir():
        errors.append(error("invalid-sealed-root", "admission", "sealed verifier root missing"))
    else:
        _validate_manifest(Path(sealed_root), request.get("sealed_verifier_manifest"),
                           errors, "sealed verifier")

    retained = request.get("retained_state")
    if not isinstance(retained, dict) or not isinstance(retained.get("root"), str):
        errors.append(error("invalid-retained-state", "admission", "retained state root required"))
    else:
        if _safe_id(attempt_id):
            # A committed attempt (durable journal) is a duplicate identity. Stray
            # uncommitted files are not: the receiver validates its destination.
            attempt_root = Path(retained["root"]) / attempt_id
            if (attempt_root / "journal.json").exists() or (attempt_root / "attempt.lock").exists():
                errors.append(error("duplicate-attempt", "admission", "attempt identity already exists"))
    _validate_scan_policy(retained, errors)

    if errors:
        return errors, None

    admission = {
        "attempt_id": attempt_id,
        "backend": BACKEND,
        "task_id": request.get("task_id"),
        "base_revision": request.get("base_revision"),
        "harness": harness,
        "native_protocol": protocol,
        "model": profile.get("model"),
        "provider": profile.get("provider"),
        "turns": len(turns),
        "pack_id": request.get("pack", {}).get("id"),
        "runtime": request.get("runtime"),
        "limits": {key: request["limits"][key] for key in LIMIT_KEYS},
    }
    return [], admission


CAPABILITY_GAPS = [
    "hosted-daytona-isolation-unobserved",
    "effective-network-and-storage-controls-unobserved",
    "native-database-consistency-unverified",
    "exact-opaque-provider-key-detection-unavailable",
]
