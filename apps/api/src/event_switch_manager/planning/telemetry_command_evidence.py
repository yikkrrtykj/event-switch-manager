"""CIS-04C SNMPv3/Syslog/NTP command evidence drafts.

These are deliberately PENDING evidence rows for Cisco IOS XE Dublin 17.12.4
on Catalyst 9300 and 9200.  No independent reviewer has approved them.  The
production registry is non-renderable and emits only BLOCKED candidates until
digest-bound independent review exists.

SNMPv1/v2c community strings, raw auth/priv passphrases and raw NTP keys are
prohibited.  The SNMPv3 user row is marked secret-bearing and can never render
command text from this module.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Literal

from ..domain import DeviceFamily
from .layer3_command_evidence import EvidenceReviewState
from .management_command_evidence import (
    C9200_MANAGEMENT_PIDS,
    C9300_MANAGEMENT_PIDS,
)

TELEMETRY_EVIDENCE_REGISTRY_ID = (
    "cis-04c-telemetry-command-evidence-draft-v1"
)
TELEMETRY_RELEASE = "17.12.4"
TELEMETRY_LICENSES: tuple[str, ...] = (
    "Network Essentials",
    "Network Advantage",
)

URL_9300_SNMP = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/"
    "software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9300_cg/"
    "configuring_simple_network_management_protocol.html"
)
URL_9200_SNMP = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/"
    "software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9200_cg/"
    "configuring_simple_network_management_protocol.html"
)
URL_9300_SYSLOG = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/"
    "software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9300_cg/"
    "configuring_system_message_logs.html"
)
URL_9200_SYSLOG = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/"
    "software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9200_cg/"
    "configuring_system_message_logs.html"
)
URL_9300_NTP = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/"
    "software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9300_cg/"
    "administering_the_device.html"
)
URL_9200_NTP = (
    "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/"
    "software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9200_cg/"
    "administering_the_device.html"
)


class TelemetryCommandTopic(StrEnum):
    SNMP_GROUP = "telemetry-snmp-group"
    SNMP_USER = "telemetry-snmp-user"
    SNMP_HOST = "telemetry-snmp-host"
    SYSLOG_HOST = "telemetry-syslog-host"
    SYSLOG_TRAP = "telemetry-syslog-trap"
    SYSLOG_SOURCE = "telemetry-syslog-source"
    NTP_SERVER = "telemetry-ntp-server"
    NTP_SOURCE = "telemetry-ntp-source"


@dataclass(frozen=True, slots=True)
class TelemetryEvidenceRow:
    evidence_id: str
    family: DeviceFamily
    pids: tuple[str, ...]
    releases: tuple[str, ...]
    licenses: tuple[str, ...]
    topic: TelemetryCommandTopic
    command: str
    configuration_mode: Literal["global"]
    source_url: str
    source_section: str
    preconditions: tuple[str, ...]
    exclusions: tuple[str, ...]
    risks: tuple[str, ...]
    secret_bearing: bool
    review_state: EvidenceReviewState = EvidenceReviewState.PENDING
    reviewer: str = ""
    reviewed_at: str = ""
    findings: tuple[str, ...] = ()
    review_digest: str = ""

    def content_digest(self) -> str:
        payload = {
            "evidence_id": self.evidence_id,
            "family": self.family.value,
            "pids": self.pids,
            "releases": self.releases,
            "licenses": self.licenses,
            "topic": self.topic.value,
            "command": self.command,
            "configuration_mode": self.configuration_mode,
            "source_url": self.source_url,
            "source_section": self.source_section,
            "preconditions": self.preconditions,
            "exclusions": self.exclusions,
            "risks": self.risks,
            "secret_bearing": self.secret_bearing,
        }
        canonical = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @property
    def well_formed(self) -> bool:
        return (
            bool(self.evidence_id)
            and bool(self.source_url)
            and bool(self.source_section)
            and bool(self.command)
            and self.configuration_mode == "global"
        )

    @property
    def renderable(self) -> bool:
        return (
            self.well_formed
            and self.review_state is EvidenceReviewState.REVIEWED
            and bool(self.reviewer)
            and bool(self.reviewed_at)
            and bool(self.findings)
            and self.review_digest == self.content_digest()
        )

    def with_review(
        self, *, reviewer: str, reviewed_at: str, findings: tuple[str, ...],
    ) -> TelemetryEvidenceRow:
        return replace(
            self,
            review_state=EvidenceReviewState.REVIEWED,
            reviewer=reviewer,
            reviewed_at=reviewed_at,
            findings=findings,
            review_digest=self.content_digest(),
        )


@dataclass(frozen=True, slots=True)
class TelemetryEvidenceRegistry:
    rows: tuple[TelemetryEvidenceRow, ...]
    registry_id: str = TELEMETRY_EVIDENCE_REGISTRY_ID
    production: bool = False

    def __post_init__(self) -> None:
        ids = [row.evidence_id for row in self.rows]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate telemetry evidence ID")
        if self.production:
            raise ValueError(
                "Telemetry command evidence is PENDING and has no production Registry",
            )

    @property
    def fingerprint(self) -> str:
        payload = [
            {
                "evidence_id": row.evidence_id,
                "content_digest": row.content_digest(),
                "review_state": row.review_state.value,
                "review_digest": row.review_digest,
            }
            for row in sorted(self.rows, key=lambda item: item.evidence_id)
        ]
        canonical = json.dumps(
            {
                "registry_id": self.registry_id,
                "rows": payload,
                "production": self.production,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @property
    def renderable_count(self) -> int:
        return sum(1 for row in self.rows if row.renderable)

    def find(
        self,
        family: DeviceFamily,
        pid: str,
        release: str,
        license_name: str,
        topic: TelemetryCommandTopic,
    ) -> TelemetryEvidenceRow | None:
        release_key = release.casefold()
        license_key = license_name.casefold()
        for row in self.rows:
            if (
                row.family is family
                and pid.upper() in {item.upper() for item in row.pids}
                and release_key in {item.casefold() for item in row.releases}
                and license_key in {item.casefold() for item in row.licenses}
                and row.topic is topic
            ):
                return row
        return None


_TOPIC_BASE: dict[TelemetryCommandTopic, dict[str, object]] = {
    TelemetryCommandTopic.SNMP_GROUP: {
        "command": "snmp-server group <group> v3 priv",
        "url_kind": "snmp",
        "section": "Configuring SNMP Groups and Users",
        "preconditions": ("snmpv3-enabled", "snmpv3-group-planned"),
        "exclusions": ("no SNMPv1", "no SNMPv2c", "no noAuthNoPriv or authNoPriv"),
        "risks": ("SNMP misconfiguration can expose device MIB telemetry",),
        "secret": False,
    },
    TelemetryCommandTopic.SNMP_USER: {
        "command": "snmp-server user <user> <group> v3 auth <alg> <redacted> priv <enc> <redacted>",
        "url_kind": "snmp",
        "section": "Configuring SNMP Groups and Users",
        "preconditions": (
            "snmpv3-credential-reference-validated",
            "secret-available-through-protected-provider",
            "stack-engine-id-precondition-checked",
        ),
        "exclusions": (
            "never render auth or priv passphrases or placeholders",
            "no SNMPv1/v2c community strings",
        ),
        "risks": ("SNMPv3 user creation handles authentication and privacy secrets",),
        "secret": True,
    },
    TelemetryCommandTopic.SNMP_HOST: {
        "command": "snmp-server host <ip-address> version 3 priv <user>",
        "url_kind": "snmp",
        "section": "SNMP Notifications",
        "preconditions": ("snmpv3-user-planned", "management-reachability-planned"),
        "exclusions": ("no v1 or v2c trap receivers", "no community strings"),
        "risks": ("trap destination errors can send alerts to an unintended host",),
        "secret": False,
    },
    TelemetryCommandTopic.SYSLOG_HOST: {
        "command": "logging host <ip-address>",
        "url_kind": "syslog",
        "section": "Configuring System Message Logs",
        "preconditions": ("syslog-server-planned", "management-reachability-planned"),
        "exclusions": ("only validated unicast IPv4 destinations",),
        "risks": ("unintended logging hosts may receive operational metadata",),
        "secret": False,
    },
    TelemetryCommandTopic.SYSLOG_TRAP: {
        "command": "logging trap <severity>",
        "url_kind": "syslog",
        "section": "Configuring System Message Logs",
        "preconditions": ("syslog-server-planned",),
        "exclusions": ("no undocumented severity levels",),
        "risks": ("high verbosity can increase control-plane logging traffic",),
        "secret": False,
    },
    TelemetryCommandTopic.SYSLOG_SOURCE: {
        "command": "logging source-interface <svi>",
        "url_kind": "syslog",
        "section": "Configuring System Message Logs",
        "preconditions": ("management-svi-declared",),
        "exclusions": ("do not invent an unconfigured source interface",),
        "risks": ("invalid source interface breaks collector correlation",),
        "secret": False,
    },
    TelemetryCommandTopic.NTP_SERVER: {
        "command": "ntp server <ip-address>",
        "url_kind": "ntp",
        "section": "Configuring NTP",
        "preconditions": ("ntp-server-planned", "management-reachability-planned"),
        "exclusions": ("only validated unicast IPv4 destinations", "no raw NTP keys"),
        "risks": ("untrusted NTP sources can skew logs and certificate checks",),
        "secret": False,
    },
    TelemetryCommandTopic.NTP_SOURCE: {
        "command": "ntp source <svi>",
        "url_kind": "ntp",
        "section": "Source IP Address for NTP Packets",
        "preconditions": ("management-svi-declared",),
        "exclusions": ("do not invent an unconfigured source interface",),
        "risks": ("invalid source interface prevents time synchronization",),
        "secret": False,
    },
}


def _rows_for_family(
    family: DeviceFamily,
    pids: tuple[str, ...],
    snmp_url: str,
    syslog_url: str,
    ntp_url: str,
) -> tuple[TelemetryEvidenceRow, ...]:
    urls = {"snmp": snmp_url, "syslog": syslog_url, "ntp": ntp_url}
    family_name = family.value.replace("catalyst-", "")
    rows: list[TelemetryEvidenceRow] = []
    for topic in TelemetryCommandTopic:
        base = _TOPIC_BASE[topic]
        topic_name = topic.value.removeprefix("telemetry-")
        url_kind = str(base["url_kind"])
        rows.append(TelemetryEvidenceRow(
            evidence_id=f"tel-{family_name}-{topic_name}-v1",
            family=family,
            pids=pids,
            releases=(TELEMETRY_RELEASE,),
            licenses=TELEMETRY_LICENSES,
            topic=topic,
            command=str(base["command"]),
            configuration_mode="global",
            source_url=urls[url_kind],
            source_section=str(base["section"]),
            preconditions=tuple(base["preconditions"]),  # type: ignore[arg-type]
            exclusions=tuple(base["exclusions"]),  # type: ignore[arg-type]
            risks=tuple(base["risks"]),  # type: ignore[arg-type]
            secret_bearing=bool(base["secret"]),
        ))
    return tuple(rows)


TELEMETRY_EVIDENCE_ROWS: tuple[TelemetryEvidenceRow, ...] = (
    *_rows_for_family(
        DeviceFamily.CATALYST_9300,
        C9300_MANAGEMENT_PIDS,
        URL_9300_SNMP,
        URL_9300_SYSLOG,
        URL_9300_NTP,
    ),
    *_rows_for_family(
        DeviceFamily.CATALYST_9200,
        C9200_MANAGEMENT_PIDS,
        URL_9200_SNMP,
        URL_9200_SYSLOG,
        URL_9200_NTP,
    ),
)

TELEMETRY_EVIDENCE_DRAFT_REGISTRY = TelemetryEvidenceRegistry(
    TELEMETRY_EVIDENCE_ROWS,
)


def test_only_reviewed_telemetry_registry(
    *,
    reviewer: str = "test-only-reviewer",
    reviewed_at: str = "2026-12-26T00:00:00Z",
    findings: tuple[str, ...] = ("test-only-evidence-review",),
) -> TelemetryEvidenceRegistry:
    """Construct a non-production reviewed registry strictly for unit tests."""
    return TelemetryEvidenceRegistry(
        tuple(
            row.with_review(
                reviewer=reviewer, reviewed_at=reviewed_at, findings=findings,
            )
            for row in TELEMETRY_EVIDENCE_ROWS
        ),
        registry_id="cis-04c-telemetry-command-evidence-test-only-v1",
        production=False,
    )


__all__ = [
    "TELEMETRY_EVIDENCE_DRAFT_REGISTRY",
    "TELEMETRY_EVIDENCE_REGISTRY_ID",
    "TELEMETRY_EVIDENCE_ROWS",
    "TELEMETRY_LICENSES",
    "TELEMETRY_RELEASE",
    "TelemetryCommandTopic",
    "TelemetryEvidenceRegistry",
    "TelemetryEvidenceRow",
    "URL_9200_NTP",
    "URL_9200_SNMP",
    "URL_9200_SYSLOG",
    "URL_9300_NTP",
    "URL_9300_SNMP",
    "URL_9300_SYSLOG",
    "test_only_reviewed_telemetry_registry",
]
