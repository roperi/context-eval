"""Neutral, versioned contracts for externally supplied benchmark packs."""

from __future__ import annotations

import dataclasses
from typing import Any, Mapping, Sequence

PACK_MANIFEST_MAJOR = 1
PACK_MANIFEST_MINOR = 0
PACK_PROTOCOL_MAJOR = 1
PACK_PROTOCOL_MINOR = 0
SUPPORTED_OPERATIONS = frozenset({"probe", "verify", "classify"})
MANIFEST_FILENAME = "context-eval.pack.yaml"


@dataclasses.dataclass(frozen=True)
class PackFailure:
    phase: str
    field: str
    reason: str
    capture_time: str
    source: str | None = None
    raw_links: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class PackIdentity:
    declared_source: str
    requested_revision: str | None
    resolved_revision: str
    local_path: str | None = None


@dataclasses.dataclass(frozen=True)
class PackManifest:
    identity: str
    version: str
    contract: Mapping[str, int]
    fixtures: Mapping[str, str]
    tasks: Mapping[str, str]
    command: tuple[str, ...] = ()
    operations: frozenset[str] = frozenset()
    capabilities: tuple[str, ...] = ()
    deadline_seconds: float | None = None

    @property
    def contract_major(self) -> int:
        return int(self.contract.get("major", 0))

    @property
    def contract_minor(self) -> int:
        return int(self.contract.get("minor", 0))


@dataclasses.dataclass(frozen=True)
class ProtocolEnvelope:
    protocol: Mapping[str, int]
    operation: str
    payload: Mapping[str, Any]


@dataclasses.dataclass(frozen=True)
class ExtensionResult:
    operation: str
    response: Mapping[str, Any]
    raw_response: Mapping[str, Any]
    diagnostics: Mapping[str, Any]
    raw_links: tuple[dict[str, Any], ...] = ()
    request_id: str = ""


def compatibility_failure(
    *, phase: str, field: str, major: Any, supported: int, capture_time: str
) -> PackFailure | None:
    if major == supported:
        return None
    return PackFailure(
        phase,
        field,
        f"incompatible major version {major}; supported major is {supported}",
        capture_time,
    )


def minor_compatibility_failure(
    *, phase: str, field: str, minor: Any, supported: int, capture_time: str
) -> PackFailure | None:
    if isinstance(minor, int) and minor <= supported:
        return None
    return PackFailure(
        phase,
        field,
        f"unsupported minor version {minor}; supported minor <= {supported}",
        capture_time,
    )


def ensure_operations(operations: Sequence[Any]) -> frozenset[str]:
    if any(not isinstance(op, str) or not op for op in operations):
        raise ValueError("operations must be non-empty strings")
    if len(set(operations)) != len(operations):
        raise ValueError("operations must not contain duplicates")
    unsupported = set(operations) - SUPPORTED_OPERATIONS
    if unsupported:
        raise ValueError(f"unsupported operations: {sorted(unsupported)}")
    return frozenset(operations)
