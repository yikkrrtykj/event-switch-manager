"""CIS-03-02A read-only Layer 3 intent API.

The route accepts only the three path identifiers.  It rejects every query
parameter, request body and conditional-request header, then loads the saved
revision server-side, re-verifies its canonical hash and Event binding, and
rebuilds the previous saved revision as the planning baseline.  The client can
never supply a hash, fingerprint or document.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import ValidationError

from .api import DatabaseSession
from .planning.layer3_intent import Layer3Intent, build_layer3_intent
from .planning.plan import plan_hash
from .read_only_api import (
    RawRequestBody,
    api_conflict,
    load_revisions_or_error,
    reject_undeclared_request,
    require_event_or_404,
    verify_revision_binding,
)

router = APIRouter(prefix="/api/v1/events/{event_id}")


@router.get("/plan-revisions/{revision_id}/layer3-intent")
def read_layer3_intent(
    event_id: UUID,
    revision_id: UUID,
    request: Request,
    session: DatabaseSession,
    body: RawRequestBody,
) -> Layer3Intent:
    """Build read-only L3 intent for one trusted saved revision."""
    reject_undeclared_request(request, body)
    require_event_or_404(session, event_id)
    revision, baseline = load_revisions_or_error(session, event_id, revision_id)
    verify_revision_binding(revision, event_id, stage="revision", hash_fn=plan_hash)
    if baseline is not None:
        verify_revision_binding(baseline, event_id, stage="baseline", hash_fn=plan_hash)
    try:
        return build_layer3_intent(revision, baseline)
    except ValidationError:
        raise api_conflict("layer3-intent-build-failed", "intent") from None
