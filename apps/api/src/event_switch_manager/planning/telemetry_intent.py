"""CIS-04C device-level SNMPv3/Syslog/NTP telemetry intent.

Derived strictly from the immutable Saved Revision, existing device identity,
management VLAN/IP and optional event-scoped opaque credential references.
Raw credential reference strings, community strings, passphrases and NTP keys
are never stored or emitted here.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal
from uuid import UUID

from ..domain import DeviceFamily
from .layer2_intent import Layer2Intent
from .layer3_intent import L3DeviceIntent
from .plan import PlanRevision
from .telemetry_command_evidence import (
    TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    TELEMETRY_EVIDENCE_REGISTRY_ID,
    TelemetryEvidenceRegistry,
)
from .types import Record

TELEMETRY_INTENT_SCHEMA_VERSION: Literal[1] = 1
TELEMETRY_INTENT_CONTRACT_ID: Literal["cis-04c-telemetry-intent-v1"] = (
    "cis-04c-telemetry-intent-v1"
)
_SUPPORTED_FAMILIES = frozenset({
    DeviceFamily.CATALYST_9300,
    DeviceFamily.CATALYST_9200,
})


class TelemetryInputError(ValueError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class TelemetryDeviceIdentity(Record):
    assignment_id: UUID
    hostname: str
    role: str
    family: str | None
    exact_pid: str | None
    pid_evidence: str
    serial_verified: bool
    software_image: str | None
    software_license: str | None
    stack_identity: str


class TelemetryCredentialReference(Record):
    present: bool
    valid: bool
    event_scoped: bool
    secret_availability: Literal["not-available-not-implemented"] = (
        "not-available-not-implemented"
    )
    provider: Literal["not-implemented"] = "not-implemented"
    reason_codes: tuple[str, ...] = ()
    value_not_returned: Literal[True] = True


class TelemetrySnmpPlan(Record):
    planned: bool
    snmpv1_v2c_allowed: Literal[False] = False
    security_level: Literal["priv"] = "priv"
    group_name: str | None = None
    username: str | None = None
    auth_protocol: str | None = None
    priv_protocol: str | None = None
    trap_hosts: tuple[str, ...] = ()
    credential_reference: TelemetryCredentialReference
    engine_id_precondition_required: bool = False
    reason_codes: tuple[str, ...] = ()


class TelemetrySyslogPlan(Record):
    planned: bool
    servers: tuple[str, ...] = ()
    severity: str = "informational"
    source_interface: str | None = None
    timestamps_datetime_msec: bool = True
    reason_codes: tuple[str, ...] = ()


class TelemetryNtpPlan(Record):
    planned: bool
    servers: tuple[str, ...] = ()
    source_interface: str | None = None
    authentication_required: bool = False
    credential_reference: TelemetryCredentialReference
    reason_codes: tuple[str, ...] = ()


class DhcpRelayBoundarySummary(Record):
    issue_number: Literal[30] = 30
    license_status: Literal["UNRESOLVED"] = "UNRESOLVED"
    planned_relay_count: int
    fail_closed_enforced: Literal[True] = True
    reason_codes: tuple[str, ...] = ()


class TelemetrySafety(Record):
    read_only: Literal[True] = True
    candidate_only: Literal[True] = True
    executable: Literal[False] = False
    deployable: Literal[False] = False
    deployment_allowed: Literal[False] = False
    hardware_verified: Literal[False] = False
    device_connection: Literal["none"] = "none"
    device_writes_enabled: Literal[False] = False
    secrets_included: Literal[False] = False
    cli: None = None
    deployment_artifact: None = None


class TelemetryIntent(Record):
    telemetry_intent_schema_version: Literal[1] = TELEMETRY_INTENT_SCHEMA_VERSION
    contract_id: Literal["cis-04c-telemetry-intent-v1"] = (
        TELEMETRY_INTENT_CONTRACT_ID
    )
    event_id: UUID
    revision_id: UUID
    revision_number: int
    revision_hash: str
    assignment_id: UUID
    identity: TelemetryDeviceIdentity
    supported_platform: bool
    planned: bool
    status: Literal["NOT_IMPLEMENTED", "NOT_APPLICABLE", "BLOCKED"]
    evidence_registry_id: str = TELEMETRY_EVIDENCE_REGISTRY_ID
    evidence_registry_fingerprint: str
    evidence_status: Literal["PENDING", "PARTIAL", "REVIEWED"] = "PENDING"
    snmp: TelemetrySnmpPlan
    syslog: TelemetrySyslogPlan
    ntp: TelemetryNtpPlan
    dhcp_relay_boundary: DhcpRelayBoundarySummary
    reason_codes: tuple[str, ...] = ()
    safety: TelemetrySafety = TelemetrySafety()
    intent_fingerprint: str


def _sha256(value: object) -> str:
    canonical = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def telemetry_intent_fingerprint(intent: TelemetryIntent) -> str:
    payload = intent.model_dump(mode="json")
    payload.pop("intent_fingerprint", None)
    return _sha256(payload)


def _credential_meta(
    reference: str | None, event_id: UUID, *, required: bool, prefix_reason: str,
) -> TelemetryCredentialReference:
    if reference is None:
        reasons = (
            (f"{prefix_reason}-credential-missing", "credential-secret-not-available")
            if required else ()
        )
        return TelemetryCredentialReference(
            present=False,
            valid=False,
            event_scoped=False,
            reason_codes=reasons,
        )
    prefix, _, rest = reference.partition(":")
    scope, _, opaque = rest.partition(":")
    try:
        scoped_event = UUID(scope)
    except ValueError:
        scoped_event = None
    valid = bool(prefix == "credref" and scoped_event is not None and opaque)
    event_scoped = scoped_event == event_id if scoped_event is not None else False
    reasons_list: list[str] = []
    if not valid:
        reasons_list.append(f"{prefix_reason}-credential-invalid")
    elif not event_scoped:
        reasons_list.append(f"{prefix_reason}-credential-cross-event")
    reasons_list.append("credential-secret-not-available")
    return TelemetryCredentialReference(
        present=True,
        valid=valid,
        event_scoped=event_scoped,
        reason_codes=tuple(reasons_list),
    )


def _dedupe(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _relay_count(plan_revision: PlanRevision, assignment_id: UUID,
                 l3_device: L3DeviceIntent | None) -> int:
    if l3_device is not None:
        return len(l3_device.dhcp_relays)
    svi_ids = {
        interface.id
        for interface in plan_revision.plan.logical_interfaces
        if interface.assignment_id == assignment_id and interface.kind == "svi"
    }
    return sum(
        1 for relay in plan_revision.plan.dhcp_relays if relay.svi_id in svi_ids
    )


def build_telemetry_intent(
    revision: PlanRevision,
    l2_intent: Layer2Intent,
    assignment_id: UUID,
    *,
    registry: TelemetryEvidenceRegistry = TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    l3_device: L3DeviceIntent | None = None,
) -> TelemetryIntent:
    """Build deterministic SNMPv3/Syslog/NTP intent for one saved assignment."""
    plan = revision.plan
    assignment = next(
        (item for item in plan.assignments if item.id == assignment_id),
        None,
    )
    if assignment is None:
        raise TelemetryInputError("assignment-not-in-saved-revision")
    l2_device = next(
        (item for item in l2_intent.devices
         if item.identity.assignment_id == assignment_id),
        None,
    )
    if l2_device is None:
        raise TelemetryInputError("device-identity-not-in-saved-revision")
    identity = l2_device.identity
    supported_platform = identity.family in _SUPPORTED_FAMILIES
    profile = assignment.telemetry
    declared_vlans = {item.vlan_id for item in l2_intent.vlans}
    mgmt_source_available = (
        plan.management_vlan in declared_vlans
        and assignment.management_ip is not None
    )
    mgmt_svi_name = (
        f"Vlan{plan.management_vlan}" if mgmt_source_available else None
    )

    reviewed_rows = sum(1 for row in registry.rows if row.renderable)
    evidence_status: Literal["PENDING", "PARTIAL", "REVIEWED"] = (
        "PENDING" if reviewed_rows == 0
        else "REVIEWED" if reviewed_rows == len(registry.rows)
        else "PARTIAL"
    )

    snmp_input = profile.snmp if profile is not None else None
    snmp_planned = bool(snmp_input is not None and snmp_input.enabled)
    snmp_cred = _credential_meta(
        snmp_input.credential_reference if snmp_input is not None else None,
        plan.event_id,
        required=snmp_planned,
        prefix_reason="snmp",
    )
    snmp_reasons: list[str] = []
    engine_id_required = False
    if snmp_planned:
        snmp_reasons.extend(snmp_cred.reason_codes)
        if identity.stack_identity != "standalone":
            engine_id_required = True
            snmp_reasons.append("snmpv3-engine-id-stack-precondition")
        if snmp_input is not None and (
            not snmp_input.group_name or not snmp_input.username
        ):
            snmp_reasons.append("snmpv3-identity-incomplete")
        snmp_reasons.append("telemetry-evidence-pending")
    snmp_plan = TelemetrySnmpPlan(
        planned=snmp_planned,
        group_name=snmp_input.group_name if snmp_planned and snmp_input else None,
        username=snmp_input.username if snmp_planned and snmp_input else None,
        auth_protocol=(
            snmp_input.auth_protocol if snmp_planned and snmp_input else None
        ),
        priv_protocol=(
            snmp_input.priv_protocol if snmp_planned and snmp_input else None
        ),
        trap_hosts=(
            tuple(sorted(str(ip) for ip in snmp_input.trap_hosts))
            if snmp_planned and snmp_input else ()
        ),
        credential_reference=snmp_cred,
        engine_id_precondition_required=engine_id_required,
        reason_codes=_dedupe(snmp_reasons),
    )

    syslog_input = profile.syslog if profile is not None else None
    syslog_servers = (
        tuple(sorted(str(ip) for ip in syslog_input.servers))
        if syslog_input is not None else ()
    )
    syslog_planned = bool(syslog_servers)
    syslog_reasons: list[str] = []
    syslog_source: str | None = None
    if syslog_planned and syslog_input is not None:
        if syslog_input.source_management_svi:
            if mgmt_source_available:
                syslog_source = mgmt_svi_name
            else:
                syslog_reasons.append("telemetry-management-source-unavailable")
        syslog_reasons.append("telemetry-evidence-pending")
    syslog_plan = TelemetrySyslogPlan(
        planned=syslog_planned,
        servers=syslog_servers,
        severity=syslog_input.severity if syslog_input is not None else "informational",
        source_interface=syslog_source,
        timestamps_datetime_msec=(
            syslog_input.timestamps_datetime_msec
            if syslog_input is not None else True
        ),
        reason_codes=_dedupe(syslog_reasons),
    )

    ntp_input = profile.ntp if profile is not None else None
    ntp_servers = (
        tuple(sorted(str(ip) for ip in ntp_input.servers))
        if ntp_input is not None else ()
    )
    ntp_planned = bool(ntp_servers)
    ntp_auth_req = bool(ntp_input is not None and ntp_input.authentication_required)
    ntp_cred = _credential_meta(
        ntp_input.credential_reference if ntp_input is not None else None,
        plan.event_id,
        required=ntp_planned and ntp_auth_req,
        prefix_reason="ntp",
    )
    ntp_reasons: list[str] = []
    ntp_source: str | None = None
    if ntp_planned and ntp_input is not None:
        if ntp_input.source_management_svi:
            if mgmt_source_available:
                ntp_source = mgmt_svi_name
            else:
                ntp_reasons.append("telemetry-management-source-unavailable")
        if ntp_auth_req:
            ntp_reasons.extend(ntp_cred.reason_codes)
        ntp_reasons.append("telemetry-evidence-pending")
    ntp_plan = TelemetryNtpPlan(
        planned=ntp_planned,
        servers=ntp_servers,
        source_interface=ntp_source,
        authentication_required=ntp_auth_req,
        credential_reference=ntp_cred,
        reason_codes=_dedupe(ntp_reasons),
    )

    planned = bool(snmp_planned or syslog_planned or ntp_planned)
    relay_count = _relay_count(revision, assignment_id, l3_device)
    dhcp_boundary = DhcpRelayBoundarySummary(
        planned_relay_count=relay_count,
        reason_codes=(
            ("dhcp-relay-license-unresolved", "dhcp-relay-issue-30-fail-closed")
            if relay_count > 0 else ("dhcp-relay-license-unresolved",)
        ),
    )

    if not supported_platform:
        status: Literal["NOT_IMPLEMENTED", "NOT_APPLICABLE", "BLOCKED"] = (
            "NOT_IMPLEMENTED"
        )
        all_reasons = ["telemetry-platform-not-implemented"]
    elif not planned:
        status = "NOT_APPLICABLE"
        all_reasons = []
    else:
        status = "BLOCKED"
        all_reasons = [
            *snmp_plan.reason_codes,
            *syslog_plan.reason_codes,
            *ntp_plan.reason_codes,
            "hardware-not-verified",
        ]

    intent = TelemetryIntent(
        event_id=plan.event_id,
        revision_id=revision.id,
        revision_number=revision.number,
        revision_hash=revision.content_hash,
        assignment_id=assignment_id,
        identity=TelemetryDeviceIdentity(
            assignment_id=assignment_id,
            hostname=identity.hostname,
            role=identity.role.value,
            family=identity.family.value if identity.family else None,
            exact_pid=identity.pid,
            pid_evidence=identity.pid_evidence,
            serial_verified=identity.serial_verified,
            software_image=identity.software_image,
            software_license=identity.software_license,
            stack_identity=identity.stack_identity,
        ),
        supported_platform=supported_platform,
        planned=planned,
        status=status,
        evidence_registry_id=registry.registry_id,
        evidence_registry_fingerprint=registry.fingerprint,
        evidence_status=evidence_status,
        snmp=snmp_plan,
        syslog=syslog_plan,
        ntp=ntp_plan,
        dhcp_relay_boundary=dhcp_boundary,
        reason_codes=_dedupe(all_reasons),
        intent_fingerprint="",
    )
    return intent.model_copy(update={
        "intent_fingerprint": telemetry_intent_fingerprint(intent),
    })


__all__ = [
    "DhcpRelayBoundarySummary",
    "TELEMETRY_INTENT_CONTRACT_ID",
    "TELEMETRY_INTENT_SCHEMA_VERSION",
    "TelemetryCredentialReference",
    "TelemetryDeviceIdentity",
    "TelemetryInputError",
    "TelemetryIntent",
    "TelemetryNtpPlan",
    "TelemetrySafety",
    "TelemetrySnmpPlan",
    "TelemetrySyslogPlan",
    "build_telemetry_intent",
    "telemetry_intent_fingerprint",
]
