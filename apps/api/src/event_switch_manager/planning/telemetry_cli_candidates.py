"""CIS-04C SNMPv3/Syslog/NTP candidate rendering and independent validation.

Production evidence remains PENDING, so every planned production candidate is
BLOCKED and carries no command text.  The SNMPv3 user topic is permanently
secret-bearing and never renders command text even under a test-only reviewed
registry.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal
from uuid import UUID

from pydantic import JsonValue

from ..domain import DeviceFamily
from .plan import PlanRevision, canonical_plan, plan_hash
from .telemetry_command_evidence import (
    TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    TelemetryCommandTopic,
    TelemetryEvidenceRegistry,
    TelemetryEvidenceRow,
)
from .telemetry_intent import (
    TelemetryIntent,
    telemetry_intent_fingerprint,
)
from .types import Record

TELEMETRY_RENDER_SCHEMA_VERSION: Literal[1] = 1
TELEMETRY_RENDER_CONTRACT_ID: Literal[
    "cis-04c-cisco-telemetry-cli-candidate-v1"
] = "cis-04c-cisco-telemetry-cli-candidate-v1"
TELEMETRY_VALIDATION_SCHEMA_VERSION: Literal[1] = 1
TELEMETRY_VALIDATION_CONTRACT_ID: Literal[
    "cis-04c-telemetry-cli-validation-v1"
] = "cis-04c-telemetry-cli-validation-v1"

_SECRET_SUBSTRINGS = (
    "credref:",
    "community ",
    "password",
    "private key",
    "pre-shared",
)


class TelemetryRenderError(ValueError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


class TelemetryCandidate(Record):
    candidate_id: str
    assignment_id: UUID
    topic: str
    command_context_mode: Literal["global"] = "global"
    command_context_header: Literal["global"] = "global"
    target_name: str
    status: Literal["candidate", "blocked", "unsupported"]
    candidate_text: str | None
    parameters: dict[str, JsonValue] = {}
    evidence_id: str
    evidence_review_state: str
    evidence_content_digest: str
    evidence_source_url: str
    secret_bearing: bool
    requires_field_verification: bool = True
    blocking_reasons: tuple[str, ...] = ()
    candidate_fingerprint: str


class TelemetrySource(Record):
    revision_uuid: UUID
    revision_number: int
    revision_hash: str
    telemetry_intent_fingerprint: str
    evidence_registry_id: str
    evidence_registry_fingerprint: str


class TelemetryDeviceRef(Record):
    assignment_id: UUID
    hostname: str
    family: str | None
    exact_pid: str | None
    software_image: str | None
    software_license: str | None
    stack_identity: str


class TelemetryDocumentSafety(Record):
    candidate_only: Literal[True] = True
    read_only: Literal[True] = True
    executable: Literal[False] = False
    deployable: Literal[False] = False
    deployment_allowed: Literal[False] = False
    device_connection: Literal["none"] = "none"
    running_config_read: Literal[False] = False
    device_writes_enabled: Literal[False] = False
    full_config_generated: Literal[False] = False
    cli: None = None
    deployment_artifact: None = None
    hardware_verified: Literal[False] = False
    secrets_included: Literal[False] = False
    secret_placeholder_included: Literal[False] = False


class TelemetrySummary(Record):
    total: int
    candidates: int
    blocked: int
    skipped: int


class TelemetryCandidateDocument(Record):
    telemetry_render_schema_version: Literal[1] = TELEMETRY_RENDER_SCHEMA_VERSION
    contract_id: Literal["cis-04c-cisco-telemetry-cli-candidate-v1"] = (
        TELEMETRY_RENDER_CONTRACT_ID
    )
    source: TelemetrySource
    assignment_id: UUID
    device: TelemetryDeviceRef
    candidates: tuple[TelemetryCandidate, ...]
    safety: TelemetryDocumentSafety = TelemetryDocumentSafety()
    summary: TelemetrySummary
    render_fingerprint: str


class TelemetryCandidateValidation(Record):
    candidate_id: str
    topic: str
    target_name: str
    status: Literal["candidate", "blocked", "unsupported"]
    independent_verdict: Literal["pass", "blocked", "fail"]
    evidence_id: str
    evidence_review_state: str
    evidence_content_digest: str
    candidate_text_present: bool
    secret_bearing: bool
    secret_text_present: bool
    reason_codes: tuple[str, ...] = ()


class TelemetryValidationSummary(Record):
    total: int
    passed: int
    blocked: int
    failed: int


class TelemetryValidationReport(Record):
    validation_schema_version: Literal[1] = TELEMETRY_VALIDATION_SCHEMA_VERSION
    validation_contract_id: Literal["cis-04c-telemetry-cli-validation-v1"] = (
        TELEMETRY_VALIDATION_CONTRACT_ID
    )
    source: TelemetrySource
    assignment_id: UUID
    device: TelemetryDeviceRef
    integrity: dict[str, bool]
    candidates: tuple[TelemetryCandidateValidation, ...]
    summary: TelemetryValidationSummary
    overall_status: Literal["not-applicable", "blocked", "partial", "pass", "fail"]
    safety: TelemetryDocumentSafety = TelemetryDocumentSafety()
    report_fingerprint: str


def _sha256(value: object) -> str:
    canonical = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _candidate_fingerprint(candidate: TelemetryCandidate) -> str:
    payload = candidate.model_dump(mode="json")
    payload.pop("candidate_fingerprint", None)
    return _sha256(payload)


def _document_fingerprint(document: TelemetryCandidateDocument) -> str:
    payload = document.model_dump(mode="json")
    payload.pop("render_fingerprint", None)
    return _sha256(payload)


def _report_fingerprint(report: TelemetryValidationReport) -> str:
    payload = report.model_dump(mode="json")
    payload.pop("report_fingerprint", None)
    return _sha256(payload)


def _find_evidence(
    intent: TelemetryIntent,
    topic: TelemetryCommandTopic,
    registry: TelemetryEvidenceRegistry,
) -> TelemetryEvidenceRow | None:
    identity = intent.identity
    if (
        identity.family is None
        or identity.exact_pid is None
        or identity.software_image is None
        or identity.software_license is None
    ):
        return None
    try:
        family = DeviceFamily(identity.family)
    except ValueError:
        return None
    return registry.find(
        family,
        identity.exact_pid,
        identity.software_image,
        identity.software_license,
        topic,
    )


def _planned_specs(
    intent: TelemetryIntent,
) -> list[tuple[TelemetryCommandTopic, str, str | None, tuple[str, ...]]]:
    specs: list[tuple[TelemetryCommandTopic, str, str | None, tuple[str, ...]]] = []
    if intent.snmp.planned:
        group = intent.snmp.group_name
        user = intent.snmp.username
        group_blockers: list[str] = []
        if not group:
            group_blockers.append("snmpv3-group-missing")
        specs.append((
            TelemetryCommandTopic.SNMP_GROUP,
            intent.identity.hostname,
            f"snmp-server group {group} v3 priv" if group else None,
            tuple(group_blockers),
        ))
        user_blockers = [
            "credential-secret-not-available",
            "secret-command-not-renderable",
        ]
        if intent.snmp.engine_id_precondition_required:
            user_blockers.append("snmpv3-engine-id-stack-precondition")
        specs.append((
            TelemetryCommandTopic.SNMP_USER,
            user or intent.identity.hostname,
            None,
            tuple(user_blockers),
        ))
        for host in intent.snmp.trap_hosts:
            host_blockers: list[str] = []
            if not user:
                host_blockers.append("snmpv3-username-missing")
            if intent.snmp.engine_id_precondition_required:
                host_blockers.append("snmpv3-engine-id-stack-precondition")
            specs.append((
                TelemetryCommandTopic.SNMP_HOST,
                host,
                f"snmp-server host {host} version 3 priv {user}" if user else None,
                tuple(host_blockers),
            ))
    if intent.syslog.planned:
        for server in intent.syslog.servers:
            specs.append((
                TelemetryCommandTopic.SYSLOG_HOST,
                server,
                f"logging host {server}",
                (),
            ))
        specs.append((
            TelemetryCommandTopic.SYSLOG_TRAP,
            intent.identity.hostname,
            f"logging trap {intent.syslog.severity}",
            (),
        ))
        if intent.syslog.source_interface is not None:
            specs.append((
                TelemetryCommandTopic.SYSLOG_SOURCE,
                intent.syslog.source_interface,
                f"logging source-interface {intent.syslog.source_interface}",
                (),
            ))
    if intent.ntp.planned:
        ntp_auth_blockers = (
            ("ntp-auth-key-not-available",)
            if intent.ntp.authentication_required else ()
        )
        for server in intent.ntp.servers:
            specs.append((
                TelemetryCommandTopic.NTP_SERVER,
                server,
                f"ntp server {server}",
                ntp_auth_blockers,
            ))
        if intent.ntp.source_interface is not None:
            specs.append((
                TelemetryCommandTopic.NTP_SOURCE,
                intent.ntp.source_interface,
                f"ntp source {intent.ntp.source_interface}",
                (),
            ))
    return specs


def _make_candidate(
    intent: TelemetryIntent,
    topic: TelemetryCommandTopic,
    target_name: str,
    rendered_text: str | None,
    extra_blockers: tuple[str, ...],
    row: TelemetryEvidenceRow | None,
) -> TelemetryCandidate:
    blockers = list(extra_blockers)
    if row is None:
        blockers.append("telemetry-evidence-missing")
        evidence_id = ""
        review_state = "missing"
        digest = ""
        source_url = ""
        secret_bearing = topic is TelemetryCommandTopic.SNMP_USER
    else:
        evidence_id = row.evidence_id
        review_state = row.review_state.value
        digest = row.content_digest()
        source_url = row.source_url
        secret_bearing = row.secret_bearing
        if not row.renderable:
            blockers.append("telemetry-evidence-not-renderable")
        if not row.well_formed:
            blockers.append("telemetry-evidence-malformed")
    status: Literal["candidate", "blocked", "unsupported"] = (
        "blocked" if blockers else "candidate"
    )
    text = rendered_text if status == "candidate" else None
    if secret_bearing:
        text = None
        if status == "candidate":
            status = "blocked"
            blockers.append("secret-command-not-renderable")
    if text is None and status == "candidate":
        status = "blocked"
        blockers.append("telemetry-command-text-unavailable")
    candidate = TelemetryCandidate(
        candidate_id="telcand-" + _sha256({
            "topic": topic.value,
            "target": target_name,
            "assignment_id": str(intent.assignment_id),
            "evidence_id": evidence_id,
            "revision": str(intent.revision_id),
        })[:16],
        assignment_id=intent.assignment_id,
        topic=topic.value,
        target_name=target_name,
        status=status,
        candidate_text=text,
        parameters={"secret_bearing": secret_bearing},
        evidence_id=evidence_id,
        evidence_review_state=review_state,
        evidence_content_digest=digest,
        evidence_source_url=source_url,
        secret_bearing=secret_bearing,
        blocking_reasons=tuple(dict.fromkeys(blockers)),
        candidate_fingerprint="",
    )
    return candidate.model_copy(update={
        "candidate_fingerprint": _candidate_fingerprint(candidate),
    })


def _device_ref(intent: TelemetryIntent) -> TelemetryDeviceRef:
    identity = intent.identity
    return TelemetryDeviceRef(
        assignment_id=identity.assignment_id,
        hostname=identity.hostname,
        family=identity.family,
        exact_pid=identity.exact_pid,
        software_image=identity.software_image,
        software_license=identity.software_license,
        stack_identity=identity.stack_identity,
    )


def _source(revision: PlanRevision, intent: TelemetryIntent,
            registry: TelemetryEvidenceRegistry) -> TelemetrySource:
    return TelemetrySource(
        revision_uuid=revision.id,
        revision_number=revision.number,
        revision_hash=revision.content_hash,
        telemetry_intent_fingerprint=intent.intent_fingerprint,
        evidence_registry_id=registry.registry_id,
        evidence_registry_fingerprint=registry.fingerprint,
    )


def _check_registry_allowed(
    registry: TelemetryEvidenceRegistry, *, test_only_registry: bool,
) -> None:
    if not test_only_registry and registry.renderable_count > 0:
        raise TelemetryRenderError("unapproved-telemetry-evidence-registry")


def _unsafe_text(text: str | None) -> bool:
    if text is None:
        return False
    lowered = text.casefold()
    return (
        "\n" in text
        or "\r" in text
        or ";" in text
        or any(token in lowered for token in _SECRET_SUBSTRINGS)
    )


def build_telemetry_cli_candidates(
    revision: PlanRevision,
    intent: TelemetryIntent,
    registry: TelemetryEvidenceRegistry = TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    *,
    test_only_registry: bool = False,
) -> TelemetryCandidateDocument:
    """Build deterministic read-only telemetry candidates for one assignment."""
    if plan_hash(canonical_plan(revision.plan)) != revision.content_hash:
        raise TelemetryRenderError("revision-canonical-hash-mismatch")
    if intent.revision_id != revision.id or intent.revision_hash != revision.content_hash:
        raise TelemetryRenderError("telemetry-intent-revision-mismatch")
    if intent.assignment_id not in {item.id for item in revision.plan.assignments}:
        raise TelemetryRenderError("assignment-not-in-saved-revision")
    if intent.intent_fingerprint != telemetry_intent_fingerprint(intent):
        raise TelemetryRenderError("telemetry-intent-fingerprint-mismatch")
    if (
        intent.evidence_registry_id != registry.registry_id
        or intent.evidence_registry_fingerprint != registry.fingerprint
    ):
        raise TelemetryRenderError("telemetry-intent-registry-mismatch")
    _check_registry_allowed(registry, test_only_registry=test_only_registry)

    candidates = tuple(
        _make_candidate(
            intent,
            topic,
            target_name,
            rendered_text,
            extra_blockers,
            _find_evidence(intent, topic, registry),
        )
        for topic, target_name, rendered_text, extra_blockers in _planned_specs(intent)
    )
    rendered_count = sum(1 for item in candidates if item.status == "candidate")
    blocked_count = sum(1 for item in candidates if item.status != "candidate")
    document = TelemetryCandidateDocument(
        source=_source(revision, intent, registry),
        assignment_id=intent.assignment_id,
        device=_device_ref(intent),
        candidates=candidates,
        summary=TelemetrySummary(
            total=len(candidates),
            candidates=rendered_count,
            blocked=blocked_count,
            skipped=0,
        ),
        render_fingerprint="",
    )
    return document.model_copy(update={
        "render_fingerprint": _document_fingerprint(document),
    })


def validate_telemetry_candidates(
    revision: PlanRevision,
    intent: TelemetryIntent,
    document: TelemetryCandidateDocument,
    registry: TelemetryEvidenceRegistry = TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    *,
    test_only_registry: bool = False,
) -> TelemetryValidationReport:
    """Independently verify telemetry candidates against revision, intent and registry."""
    _check_registry_allowed(registry, test_only_registry=test_only_registry)
    expected_doc = build_telemetry_cli_candidates(
        revision, intent, registry, test_only_registry=test_only_registry,
    )
    expected_by_id = {item.candidate_id: item for item in expected_doc.candidates}
    doc_ids = [item.candidate_id for item in document.candidates]
    integrity = {
        "revision_hash": (
            plan_hash(canonical_plan(revision.plan)) == revision.content_hash
        ),
        "intent_binding": (
            intent.revision_id == revision.id
            and intent.revision_hash == revision.content_hash
            and intent.intent_fingerprint == telemetry_intent_fingerprint(intent)
        ),
        "source_binding": (
            document.source == expected_doc.source
            and document.assignment_id == intent.assignment_id
            and document.device == expected_doc.device
        ),
        "evidence_registry": (
            document.source.evidence_registry_id == registry.registry_id
            and document.source.evidence_registry_fingerprint == registry.fingerprint
        ),
        "document_fingerprint": (
            document.render_fingerprint == _document_fingerprint(document)
        ),
        "candidate_fingerprints": all(
            item.candidate_fingerprint == _candidate_fingerprint(item)
            for item in document.candidates
        ),
        "candidate_ids_unique": len(doc_ids) == len(set(doc_ids)),
        "candidate_set": set(doc_ids) == set(expected_by_id),
        "safety": document.safety == TelemetryDocumentSafety(),
        "summary": (
            document.summary.total == len(document.candidates)
            and document.summary.candidates == sum(
                1 for item in document.candidates if item.status == "candidate"
            )
            and document.summary.blocked == sum(
                1 for item in document.candidates if item.status != "candidate"
            )
        ),
    }

    validations: list[TelemetryCandidateValidation] = []
    for item in document.candidates:
        expected = expected_by_id.get(item.candidate_id)
        reasons: list[str] = []
        secret_text_present = bool(item.secret_bearing and item.candidate_text is not None)
        if expected is None:
            reasons.append("telemetry-candidate-unexpected")
            verdict: Literal["pass", "blocked", "fail"] = "fail"
        elif (
            item.topic != expected.topic
            or item.target_name != expected.target_name
            or item.evidence_id != expected.evidence_id
            or item.evidence_review_state != expected.evidence_review_state
            or item.evidence_content_digest != expected.evidence_content_digest
            or item.evidence_source_url != expected.evidence_source_url
            or item.secret_bearing != expected.secret_bearing
            or item.status != expected.status
            or item.candidate_text != expected.candidate_text
        ):
            reasons.append("telemetry-candidate-mismatch")
            verdict = "fail"
        elif secret_text_present:
            reasons.append("telemetry-secret-text-present")
            verdict = "fail"
        elif _unsafe_text(item.candidate_text):
            reasons.append("telemetry-unsafe-command-text")
            verdict = "fail"
        elif item.status == "candidate" and item.candidate_text is not None:
            verdict = "pass"
        else:
            reasons.extend(item.blocking_reasons)
            verdict = "blocked"
        validations.append(TelemetryCandidateValidation(
            candidate_id=item.candidate_id,
            topic=item.topic,
            target_name=item.target_name,
            status=item.status,
            independent_verdict=verdict,
            evidence_id=item.evidence_id,
            evidence_review_state=item.evidence_review_state,
            evidence_content_digest=item.evidence_content_digest,
            candidate_text_present=item.candidate_text is not None,
            secret_bearing=item.secret_bearing,
            secret_text_present=secret_text_present,
            reason_codes=tuple(dict.fromkeys(reasons)),
        ))

    passed = sum(1 for item in validations if item.independent_verdict == "pass")
    blocked = sum(1 for item in validations if item.independent_verdict == "blocked")
    failed = sum(1 for item in validations if item.independent_verdict == "fail")
    if failed > 0 or not all(integrity.values()):
        overall: Literal["not-applicable", "blocked", "partial", "pass", "fail"] = (
            "fail"
        )
    elif len(validations) == 0:
        overall = "not-applicable"
    elif passed == len(validations):
        overall = "pass"
    elif passed > 0:
        overall = "partial"
    else:
        overall = "blocked"

    report = TelemetryValidationReport(
        source=expected_doc.source,
        assignment_id=intent.assignment_id,
        device=expected_doc.device,
        integrity=integrity,
        candidates=tuple(validations),
        summary=TelemetryValidationSummary(
            total=len(validations),
            passed=passed,
            blocked=blocked,
            failed=failed,
        ),
        overall_status=overall,
        report_fingerprint="",
    )
    return report.model_copy(update={
        "report_fingerprint": _report_fingerprint(report),
    })


__all__ = [
    "TELEMETRY_RENDER_CONTRACT_ID",
    "TELEMETRY_RENDER_SCHEMA_VERSION",
    "TELEMETRY_VALIDATION_CONTRACT_ID",
    "TELEMETRY_VALIDATION_SCHEMA_VERSION",
    "TelemetryCandidate",
    "TelemetryCandidateDocument",
    "TelemetryCandidateValidation",
    "TelemetryDeviceRef",
    "TelemetryDocumentSafety",
    "TelemetryRenderError",
    "TelemetrySource",
    "TelemetrySummary",
    "TelemetryValidationReport",
    "TelemetryValidationSummary",
    "_candidate_fingerprint",
    "_document_fingerprint",
    "_report_fingerprint",
    "build_telemetry_cli_candidates",
    "validate_telemetry_candidates",
]
