"""CIS-04C read-only SNMPv3/Syslog/NTP telemetry and validation API.

The client supplies only the Event/Revision/Assignment UUID path identifiers.
The telemetry intent, PENDING evidence registry, candidates and validation
report are rebuilt from trusted database and frozen objects.  No community
string, passphrase, NTP key or raw credential reference is accepted or
returned, no device is contacted and no configuration is written.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Request, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .api import DatabaseSession
from .planning.layer2_intent import Layer2Intent, build_layer2_intent
from .planning.layer3_intent import L3DeviceIntent
from .planning.plan import PlanRevision
from .planning.telemetry_cli_candidates import (
    TELEMETRY_RENDER_CONTRACT_ID,
    TELEMETRY_VALIDATION_CONTRACT_ID,
    TelemetryCandidateDocument,
    TelemetryRenderError,
    TelemetryValidationReport,
    build_telemetry_cli_candidates,
    validate_telemetry_candidates,
)
from .planning.telemetry_command_evidence import (
    TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
)
from .planning.telemetry_intent import (
    TelemetryInputError,
    TelemetryIntent,
    build_telemetry_intent,
)
from .read_only_api import (
    RawRequestBody,
    api_conflict,
    api_not_found,
    load_revisions_or_error,
    reject_undeclared_request,
    require_event_or_404,
    verify_revision_binding,
)

router = APIRouter(prefix="/api/v1/events/{event_id}")

TELEMETRY_SCOPE_HEADER = "X-Telemetry-Scope"
_FULL_SCOPE = "full"


def _build(
    revision: PlanRevision,
    baseline: PlanRevision | None,
    assignment_id: UUID,
    *,
    l2_intent: Layer2Intent | None = None,
    l3_device: L3DeviceIntent | None = None,
) -> tuple[
    TelemetryIntent, TelemetryCandidateDocument, TelemetryValidationReport,
]:
    assignment = next(
        (item for item in revision.plan.assignments if item.id == assignment_id),
        None,
    )
    if assignment is None:
        raise api_not_found("assignment-not-found", "assignment")
    if assignment.family is None or assignment.family.value not in {
        "catalyst-9300", "catalyst-9200",
    }:
        raise api_conflict("telemetry-platform-not-supported", "assignment")
    evidence_registry = TELEMETRY_EVIDENCE_DRAFT_REGISTRY
    try:
        resolved_l2_intent = (
            l2_intent if l2_intent is not None
            else build_layer2_intent(revision, baseline)
        )
        intent = build_telemetry_intent(
            revision, resolved_l2_intent, assignment_id,
            registry=evidence_registry,
            l3_device=l3_device,
        )
    except TelemetryInputError as exc:
        raise api_conflict(exc.reason_code, "intent") from None
    except ValidationError:
        raise api_conflict("telemetry-intent-build-failed", "intent") from None
    try:
        document = build_telemetry_cli_candidates(
            revision, intent, evidence_registry,
        )
    except (TelemetryRenderError, ValueError) as exc:
        reason = getattr(exc, "reason_code", str(exc))
        raise api_conflict(reason, "candidate") from None
    try:
        report = validate_telemetry_candidates(
            revision, intent, document, evidence_registry,
        )
    except (TelemetryRenderError, ValueError) as exc:
        reason = getattr(exc, "reason_code", str(exc))
        raise api_conflict(reason, "validation") from None
    if not all(report.integrity.values()):
        raise api_conflict("telemetry-validation-integrity-failure", "validation")
    if report.overall_status == "fail":
        raise api_conflict("telemetry-candidate-validation-failed", "validation")
    if document.contract_id != TELEMETRY_RENDER_CONTRACT_ID:
        raise api_conflict("telemetry-render-contract-mismatch", "candidate")
    if report.validation_contract_id != TELEMETRY_VALIDATION_CONTRACT_ID:
        raise api_conflict("telemetry-validation-contract-mismatch", "validation")
    if any(item.secret_text_present for item in report.candidates):
        raise api_conflict("telemetry-secret-text-present", "validation")
    return intent, document, report


def _load(
    session: Session, event_id: UUID, revision_id: UUID, assignment_id: UUID,
) -> tuple[
    TelemetryIntent, TelemetryCandidateDocument, TelemetryValidationReport,
]:
    require_event_or_404(session, event_id)
    revision, baseline = load_revisions_or_error(session, event_id, revision_id)
    verify_revision_binding(revision, event_id, stage="revision")
    if baseline is not None:
        verify_revision_binding(baseline, event_id, stage="baseline")
    return _build(revision, baseline, assignment_id)


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}/telemetry-intent",
    response_model=TelemetryIntent,
)
def read_telemetry_intent(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> TelemetryIntent:
    reject_undeclared_request(request, body)
    intent, _document, _report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[TELEMETRY_SCOPE_HEADER] = _FULL_SCOPE
    return intent


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}"
    "/telemetry-cli-candidates",
    response_model=TelemetryCandidateDocument,
)
def read_telemetry_cli_candidates(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> TelemetryCandidateDocument:
    reject_undeclared_request(request, body)
    _intent, document, _report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[TELEMETRY_SCOPE_HEADER] = _FULL_SCOPE
    return document


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}"
    "/telemetry-cli-validation",
    response_model=TelemetryValidationReport,
)
def read_telemetry_cli_validation(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> TelemetryValidationReport:
    reject_undeclared_request(request, body)
    _intent, _document, report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[TELEMETRY_SCOPE_HEADER] = _FULL_SCOPE
    return report


__all__ = [
    "TELEMETRY_SCOPE_HEADER",
    "read_telemetry_cli_candidates",
    "read_telemetry_cli_validation",
    "read_telemetry_intent",
    "router",
]
