"""Shared request-validation and revision-loading helpers for read-only APIs."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .api import find_event
from .models import Event, EventPlanRevision
from .planning.persistence import get_revision, revision_view
from .planning.plan import PlanRevision, canonical_plan, plan_hash

REFUSED_HEADERS = ("if-match", "if-none-match")
_EVENT_NOT_FOUND_DETAIL = "Event not found"
_REVISION_NOT_FOUND_DETAIL = "Plan revision not found"


async def read_request_body(request: Request) -> bytes:
    """Read the raw request body on the event loop for sync route handlers."""
    return await request.body()


RawRequestBody = Annotated[bytes, Depends(read_request_body)]


def api_error(
    status_code: int, *, reason_code: str, stage: str, **extra: object,
) -> HTTPException:
    detail: dict[str, object] = {"reason_code": reason_code, "stage": stage}
    detail.update(extra)
    return HTTPException(status_code=status_code, detail=detail)


def api_not_found(reason_code: str, stage: str) -> HTTPException:
    return api_error(404, reason_code=reason_code, stage=stage)


def api_conflict(
    reason_code: str, stage: str, **extra: object,
) -> HTTPException:
    return api_error(409, reason_code=reason_code, stage=stage, **extra)


def reject_undeclared_request(
    request: Request,
    body: bytes,
    *,
    allowed_query: frozenset[str] = frozenset(),
) -> None:
    """Refuse unlisted query params, conditional headers, and any request body."""
    fields = sorted(set(request.query_params.keys()) - allowed_query)
    fields.extend(name for name in REFUSED_HEADERS if name in request.headers)
    content_length = request.headers.get("content-length")
    if (
        body
        or content_length not in (None, "0")
        or "transfer-encoding" in request.headers
    ):
        fields.append("request-body")
    if fields:
        raise HTTPException(
            status_code=400,
            detail={"reason_code": "undeclared-input", "fields": fields},
        )


def require_event_or_404(session: Session, event_id: UUID) -> Event:
    try:
        return find_event(session, event_id)
    except HTTPException as exc:
        if exc.status_code == 404 and exc.detail == _EVENT_NOT_FOUND_DETAIL:
            raise api_not_found("event-not-found", "event") from None
        raise


def load_revisions_or_error(
    session: Session,
    event_id: UUID,
    revision_id: UUID,
    *,
    loader: Callable[
        [UUID, UUID, Session], tuple[PlanRevision, PlanRevision | None],
    ] | None = None,
) -> tuple[PlanRevision, PlanRevision | None]:
    if loader is not None:
        try:
            return loader(event_id, revision_id, session)
        except HTTPException as exc:
            if exc.status_code == 404 and exc.detail == _REVISION_NOT_FOUND_DETAIL:
                raise api_not_found("saved-revision-not-found", "revision") from None
            raise
        except ValidationError:
            raise api_conflict("revision-document-invalid", "revision") from None
    raw_revision = get_revision(session, event_id, revision_id)
    if raw_revision is None:
        raise api_not_found("saved-revision-not-found", "revision")
    try:
        revision = revision_view(session, raw_revision)
        previous = session.scalar(
            select(EventPlanRevision)
            .where(
                EventPlanRevision.event_id == event_id,
                EventPlanRevision.number < revision.number,
            )
            .order_by(EventPlanRevision.number.desc())
            .limit(1)
        )
        baseline = revision_view(session, previous) if previous is not None else None
    except ValidationError:
        raise api_conflict("revision-document-invalid", "revision") from None
    return revision, baseline


def verify_revision_binding(
    revision: PlanRevision,
    event_id: UUID,
    *,
    stage: str,
    hash_fn: Callable[[str], str] = plan_hash,
    **extra: object,
) -> None:
    if hash_fn(canonical_plan(revision.plan)) != revision.content_hash:
        raise api_conflict("revision-canonical-hash-mismatch", stage, **extra)
    if revision.plan.event_id != event_id:
        raise api_conflict("revision-event-mismatch", stage, **extra)


__all__ = [
    "REFUSED_HEADERS",
    "RawRequestBody",
    "api_conflict",
    "api_error",
    "api_not_found",
    "load_revisions_or_error",
    "read_request_body",
    "reject_undeclared_request",
    "require_event_or_404",
    "verify_revision_binding",
]
