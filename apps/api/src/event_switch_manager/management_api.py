"""CIS-04B read-only management intent and candidate validation API.

The client supplies only the Event/Revision/Assignment UUID path identifiers.
The management intent, PENDING evidence registry, candidates and validation
report are rebuilt from trusted database and frozen objects. No secret is
accepted or returned, no device is contacted and no configuration is written.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Request, Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .api import DatabaseSession
from .planning.layer2_intent import Layer2Intent, build_layer2_intent
from .planning.management_cli_candidates import (
    MANAGEMENT_RENDER_CONTRACT_ID,
    MANAGEMENT_VALIDATION_CONTRACT_ID,
    ManagementCandidateDocument,
    ManagementRenderError,
    ManagementValidationReport,
    build_management_cli_candidates,
    validate_management_candidates,
)
from .planning.management_command_evidence_reviews import (
    production_management_registry,
)
from .planning.management_intent import (
    ManagementInputError,
    ManagementIntent,
    build_management_intent,
)
from .planning.plan import PlanRevision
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

MANAGEMENT_SCOPE_HEADER = "X-Management-Scope"
_FULL_SCOPE = "full"


def _build(
    request_revision: PlanRevision,
    baseline: PlanRevision | None,
    assignment_id: UUID,
    *,
    l2_intent: Layer2Intent | None = None,
) -> tuple[
    ManagementIntent, ManagementCandidateDocument, ManagementValidationReport,
]:
    revision = request_revision
    assignment = next(
        (item for item in revision.plan.assignments if item.id == assignment_id),
        None,
    )
    if assignment is None:
        raise api_not_found("assignment-not-found", "assignment")
    if assignment.family is None or assignment.family.value not in {
        "catalyst-9300", "catalyst-9200",
    }:
        raise api_conflict("platform-not-supported-for-management", "assignment")
    evidence_registry = production_management_registry()
    try:
        resolved_l2_intent = (
            l2_intent if l2_intent is not None
            else build_layer2_intent(revision, baseline)
        )
        intent = build_management_intent(
            revision, resolved_l2_intent, assignment_id,
            evidence_registry=evidence_registry,
        )
    except ManagementInputError as exc:
        raise api_conflict(exc.reason_code, "intent") from None
    except ValidationError:
        raise api_conflict("management-intent-build-failed", "intent") from None
    try:
        document = build_management_cli_candidates(
            revision, intent, evidence_registry,
        )
    except (ManagementRenderError, ValueError) as exc:
        reason = getattr(exc, "reason_code", str(exc))
        raise api_conflict(reason, "candidate") from None
    try:
        report = validate_management_candidates(
            revision, intent, document, evidence_registry,
        )
    except (ManagementRenderError, ValueError) as exc:
        reason = getattr(exc, "reason_code", str(exc))
        raise api_conflict(reason, "validation") from None
    if not all(report.integrity.values()):
        raise api_conflict("management-validation-integrity-failure", "validation")
    if report.overall_status == "fail":
        raise api_conflict("management-candidate-validation-failed", "validation")
    if document.contract_id != MANAGEMENT_RENDER_CONTRACT_ID:
        raise api_conflict("management-render-contract-mismatch", "candidate")
    if report.validation_contract_id != MANAGEMENT_VALIDATION_CONTRACT_ID:
        raise api_conflict("management-validation-contract-mismatch", "validation")
    if any(item.secret_text_present for item in report.candidates):
        raise api_conflict("management-secret-text-present", "validation")
    return intent, document, report


def _load(
    session: Session, event_id: UUID, revision_id: UUID, assignment_id: UUID,
) -> tuple[
    ManagementIntent, ManagementCandidateDocument, ManagementValidationReport,
]:
    require_event_or_404(session, event_id)
    revision, baseline = load_revisions_or_error(session, event_id, revision_id)
    verify_revision_binding(revision, event_id, stage="revision")
    if baseline is not None:
        verify_revision_binding(baseline, event_id, stage="baseline")
    return _build(revision, baseline, assignment_id)


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}/management-intent",
    response_model=ManagementIntent,
)
def read_management_intent(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> ManagementIntent:
    reject_undeclared_request(request, body)
    intent, _document, _report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[MANAGEMENT_SCOPE_HEADER] = _FULL_SCOPE
    return intent


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}"
    "/management-cli-candidates",
    response_model=ManagementCandidateDocument,
)
def read_management_cli_candidates(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> ManagementCandidateDocument:
    reject_undeclared_request(request, body)
    _intent, document, _report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[MANAGEMENT_SCOPE_HEADER] = _FULL_SCOPE
    return document


@router.get(
    "/plan-revisions/{revision_id}/assignments/{assignment_id}"
    "/management-cli-validation",
    response_model=ManagementValidationReport,
)
def read_management_cli_validation(
    event_id: UUID, revision_id: UUID, assignment_id: UUID,
    request: Request, response: Response, session: DatabaseSession,
    body: RawRequestBody,
) -> ManagementValidationReport:
    reject_undeclared_request(request, body)
    _intent, _document, report = _load(
        session, event_id, revision_id, assignment_id,
    )
    response.headers[MANAGEMENT_SCOPE_HEADER] = _FULL_SCOPE
    return report


__all__ = [
    "MANAGEMENT_SCOPE_HEADER",
    "read_management_cli_candidates",
    "read_management_cli_validation",
    "read_management_intent",
    "router",
]
