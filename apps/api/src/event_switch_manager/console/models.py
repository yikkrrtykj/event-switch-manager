"""Versioned console observation and evidence contracts.

The existing ``SwitchObservation`` contract remains the stable integration
shape.  This module adds the richer CON-01 evidence envelope and a conversion
method; it does not change the event plan, capability registry or deployment
state.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import Field, field_validator

from event_switch_manager.domain import DeviceFamily
from event_switch_manager.integrations import (
    Capability,
    ConsoleQuery,
    StackMember,
    Support,
    SwitchObservation,
)

from ..planning.types import Record

CONSOLE_EVIDENCE_SCHEMA_VERSION: Literal[1] = 1
CONSOLE_PARSER_VERSION: Literal["con-01-transcript-v2"] = "con-01-transcript-v2"


class ConsoleSource(StrEnum):
    SIMULATOR = "SIMULATOR"
    RECORDED_FIXTURE = "RECORDED_FIXTURE"
    LIVE_DEVICE = "LIVE_DEVICE"
    AUTHORIZED_LIVE_LAB = "AUTHORIZED_LIVE_LAB"


class LabProvenance(Record):
    """Evidence provenance for a controlled, authorized read-only lab run."""

    experiment_id: str
    target: str
    authorization_digest: str
    expected_pid: str
    expected_release: str
    observed_pid: str | None = None
    observed_release: str | None = None
    com_endpoint: str
    adapter_identity_sha256: str
    artifact_sha256: str
    software_git_sha: str
    operator_confirmed: bool = False
    cleanup_status: str = "UNKNOWN"
    completion_policy: str = "operator-assisted"
    binding_mode: str = "stable-usb"
    identity_confidence: str = "stable"
    bluetooth_direction: str | None = None
    enumerated_bluetooth_direction: str | None = None
    hardware_evidence: Literal["lab-readonly-unverified"] = "lab-readonly-unverified"


class QueryStatus(StrEnum):
    OK = "ok"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    TIMEOUT = "timeout"
    DISCONNECTED = "disconnected"
    INCOMPLETE = "incomplete"


class ObservationCompleteness(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    INCOMPLETE = "incomplete"


class LicenseFeature(Record):
    feature: str
    license_type: str | None = None
    status: str | None = None
    life_time: str | None = None
    period_left: str | None = None
    next_boot: str | None = None


class LicenseObservation(Record):
    """Separate declared, observed, next-boot and active-license claims."""

    declared: str | None = None
    observed: str | None = None
    next_boot: str | None = None
    status: str | None = None
    features: tuple[LicenseFeature, ...] = ()
    active_features: tuple[str, ...] = ()
    ambiguous: bool = False
    active_verified: Literal[False] = False


class ConsoleInterface(Record):
    name: str
    status: str | None = None
    physical: bool = True
    present: bool = True
    member: int | None = None
    port_index: int | None = None
    medium: str | None = None


class ConsoleInventoryMember(Record):
    """One chassis or module row from ``show inventory``.

    ``name`` preserves the device-provided label.  Numeric chassis names map
    directly to stack member numbers; module rows stay distinct and must never
    be treated as a chassis identity.
    """

    name: str
    pid: str | None = None
    serial_number: str | None = None
    member: int | None = None
    component: str = "chassis"
    module_pid: str | None = None
    module_serial: str | None = None


class ConsoleStackMember(Record):
    number: int
    exact_pid: str | None = None
    serial_number: str | None = None
    role: str | None = None
    state: str | None = None
    software_version: str | None = None
    priority: int | None = None
    hardware_version: str | None = None
    mac: str | None = None
    master_star: bool = False
    module_pid: str | None = None
    module_serial: str | None = None


class ConsoleBootEntry(Record):
    member: int | None = None
    boot_path_list: str | None = None
    boot_variable: str | None = None
    config_file: str | None = None
    private_config_file: str | None = None
    manual_boot: str | None = None
    enable_break: str | None = None


class ConsoleStorageEntry(Record):
    total_bytes: int | None = None
    free_bytes: int | None = None
    file_type: str | None = None
    flags: str | None = None
    prefixes: tuple[str, ...] = ()
    alias_conflict: bool = False

    @property
    def primary_prefix(self) -> str | None:
        return self.prefixes[0] if self.prefixes else None


class ConsoleQueryResult(Record):
    query: ConsoleQuery
    command: str
    status: QueryStatus
    output: str = ""
    duration_seconds: float = 0.0
    output_bytes: int = 0
    output_lines: int = 0
    pagination_events: int = 0
    completion_status: str = "candidate-quiet-window"
    command_sent: bool = False
    sent_bytes: int = 0
    response_bytes: int = 0
    failure_stage: str | None = None
    failure_code: str | None = None
    unknown_fields: tuple[str, ...] = ()


class ConsoleObservation(Record):
    schema_version: Literal[1] = CONSOLE_EVIDENCE_SCHEMA_VERSION
    observation_id: UUID = Field(default_factory=uuid4)
    source: ConsoleSource
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    session_identity: str
    port_identity: str | None = None
    family: DeviceFamily | None = None
    hardware_model: str | None = None
    ordering_sku: str | None = None
    exact_pid: str | None = None
    serial_number: str | None = None
    software_version: str | None = None
    license: LicenseObservation = LicenseObservation()
    interfaces: tuple[ConsoleInterface, ...] = ()
    stack: tuple[ConsoleStackMember, ...] = ()
    inventory: tuple[ConsoleInventoryMember, ...] = ()
    boot_entries: tuple[ConsoleBootEntry, ...] = ()
    boot_state: str | None = None
    storage_entries: tuple[ConsoleStorageEntry, ...] = ()
    storage: tuple[str, ...] = ()
    capabilities: tuple[tuple[Capability, Support], ...] = ()
    unknown_fields: tuple[str, ...] = ()
    completeness: ObservationCompleteness = ObservationCompleteness.INCOMPLETE
    parser_version: Literal["con-01-transcript-v2"] = CONSOLE_PARSER_VERSION
    failure_stage: str | None = None
    failure_code: str | None = None
    hardware_verified: Literal[False] = False
    deployment_approved: Literal[False] = False

    @field_validator("captured_at")
    @classmethod
    def _captured_at_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("captured_at must be timezone-aware")
        return value.astimezone(UTC)

    def to_switch_observation(self) -> SwitchObservation:
        """Return the legacy integration shape, not a hardware attestation.

        This conversion intentionally loses source/completeness metadata.  It
        must not be used as a substitute for ``ConsoleEvidence``.
        """
        return SwitchObservation(
            family=self.family,
            model=self.exact_pid or self.hardware_model or "unknown",
            serial_number=self.serial_number or "unknown",
            software_version=self.software_version or "unknown",
            license=self.license.observed or self.license.declared,
            interfaces=tuple(item.name for item in self.interfaces),
            stack=tuple(
                StackMember(
                    number=member.number,
                    model=member.exact_pid or "unknown",
                    serial_number=member.serial_number or "unknown",
                    state=member.state or "unknown",
                )
                for member in self.stack
            ),
            boot_state=self.boot_state,
            config_storage=self.storage,
            capabilities=self.capabilities,
        )


class ConsoleEvidence(Record):
    schema_version: Literal[1] = CONSOLE_EVIDENCE_SCHEMA_VERSION
    observation: ConsoleObservation
    source: ConsoleSource
    fixture_id: str | None = None
    lab_provenance: LabProvenance | None = None
    query_results: tuple[ConsoleQueryResult, ...] = ()
    unsupported_queries: tuple[ConsoleQuery, ...] = ()
    completeness: ObservationCompleteness = ObservationCompleteness.INCOMPLETE
    unknown_fields: tuple[str, ...] = ()
    content_fingerprint: str = ""
    hardware_verified: Literal[False] = False
    deployment_approved: Literal[False] = False

    @field_validator("content_fingerprint")
    @classmethod
    def _fingerprint_shape(cls, value: str) -> str:
        if value and (len(value) != 64 or any(c not in "0123456789abcdef" for c in value)):
            raise ValueError("content_fingerprint must be a lowercase SHA-256 hex digest")
        return value


class ConsoleEvidenceRejected(ValueError):
    """A source or identity cannot be used as R82 production evidence."""


def _canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_evidence_fingerprint(evidence: ConsoleEvidence) -> str:
    payload = evidence.model_dump(mode="json")
    payload.pop("content_fingerprint", None)
    # IDs and capture time identify an evidence instance; they are not content.
    observation = payload.get("observation")
    if isinstance(observation, dict):
        observation.pop("observation_id", None)
        observation.pop("captured_at", None)
        observation.pop("session_identity", None)
    # Query timing is runtime telemetry, not evidence content.
    for result in payload.get("query_results", []):
        if isinstance(result, dict):
            result.pop("duration_seconds", None)
            result.pop("output_bytes", None)
            result.pop("output_lines", None)
            result.pop("pagination_events", None)
            result.pop("completion_status", None)
            result.pop("command_sent", None)
            result.pop("sent_bytes", None)
            result.pop("response_bytes", None)
            result.pop("failure_stage", None)
            result.pop("failure_code", None)
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


_ALLOWED_SHOW_COMMANDS = frozenset({
    "show version",
    "show inventory",
    "show interfaces status",
    "show switch",
    "show license",
    "show boot",
    "show file systems",
})


def _is_safe_readonly_command(command: str) -> bool:
    if not isinstance(command, str):
        return False
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in command):
        return False
    return command in _ALLOWED_SHOW_COMMANDS


def _validate_evidence_invariants(
    *,
    source: ConsoleSource,
    observation_source: ConsoleSource,
    lab_provenance: LabProvenance | None,
    query_results: tuple[ConsoleQueryResult, ...],
    unsupported_queries: tuple[ConsoleQuery, ...],
) -> None:
    if source is ConsoleSource.LIVE_DEVICE or observation_source is ConsoleSource.LIVE_DEVICE:
        raise ConsoleEvidenceRejected("live-device-evidence-disabled")
    if source is ConsoleSource.AUTHORIZED_LIVE_LAB and lab_provenance is None:
        raise ConsoleEvidenceRejected("authorized-live-lab-evidence-requires-provenance")
    if lab_provenance is not None and source is not ConsoleSource.AUTHORIZED_LIVE_LAB:
        raise ConsoleEvidenceRejected("lab-provenance-requires-authorized-live-source")
    if any(not _is_safe_readonly_command(result.command) for result in query_results):
        raise ConsoleEvidenceRejected("non-read-only-query-in-evidence")
    if len(set(unsupported_queries)) != len(unsupported_queries):
        raise ConsoleEvidenceRejected("duplicate-unsupported-query")


def build_evidence(
    observation: ConsoleObservation,
    query_results: tuple[ConsoleQueryResult, ...],
    *,
    fixture_id: str | None = None,
    unsupported_queries: tuple[ConsoleQuery, ...] = (),
    lab_provenance: LabProvenance | None = None,
) -> ConsoleEvidence:
    """Build immutable read-only evidence.

    LIVE_DEVICE remains rejected in the product path.  AUTHORIZED_LIVE_LAB is
    accepted only when an explicit lab provenance envelope is supplied; it is
    still not hardware verification or deployment approval.
    """
    _validate_evidence_invariants(
        source=observation.source,
        observation_source=observation.source,
        lab_provenance=lab_provenance,
        query_results=query_results,
        unsupported_queries=unsupported_queries,
    )
    evidence = ConsoleEvidence(
        observation=observation,
        source=observation.source,
        fixture_id=fixture_id,
        lab_provenance=lab_provenance,
        query_results=query_results,
        unsupported_queries=unsupported_queries,
        completeness=observation.completeness,
        unknown_fields=observation.unknown_fields,
        content_fingerprint="",
    )
    return evidence.model_copy(
        update={"content_fingerprint": compute_evidence_fingerprint(evidence)},
    )


def verify_evidence(evidence: ConsoleEvidence) -> bool:
    """Recompute a fingerprint and re-check source, command and invariant consistency."""
    try:
        _validate_evidence_invariants(
            source=evidence.source,
            observation_source=evidence.observation.source,
            lab_provenance=evidence.lab_provenance,
            query_results=evidence.query_results,
            unsupported_queries=evidence.unsupported_queries,
        )
    except ConsoleEvidenceRejected:
        return False
    return bool(
        evidence.source is evidence.observation.source
        and evidence.completeness is evidence.observation.completeness
        and evidence.unknown_fields == evidence.observation.unknown_fields
        and evidence.content_fingerprint
        == compute_evidence_fingerprint(evidence)
    )
