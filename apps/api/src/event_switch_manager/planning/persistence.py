from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from event_switch_manager.models import AssignmentIdentity, Device, EventPlanRevision, PhysicalAsset

from .checks import validate_plan
from .plan import EventPlan, PlanRevision, canonical_plan, plan_hash
from .validation import PlanIssue


def _chunked[T](values: Sequence[T], size: int = 500) -> Iterator[Sequence[T]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def current_plan_issues(session: Session, plan: EventPlan) -> tuple[PlanIssue, ...]:
    return (*validate_plan(plan), *check_identities(session, plan))


def check_identities(session: Session, plan: EventPlan) -> tuple[PlanIssue, ...]:
    issues = []
    assignment_ids = list(dict.fromkeys(item.id for item in plan.assignments))
    identities_by_id: dict[UUID, AssignmentIdentity] = {}
    devices_by_id: dict[UUID, Device] = {}
    for batch in _chunked(assignment_ids):
        for identity_row in session.scalars(
            select(AssignmentIdentity).where(AssignmentIdentity.id.in_(batch))
        ):
            identities_by_id[identity_row.id] = identity_row
        for device_row in session.scalars(select(Device).where(Device.id.in_(batch))):
            devices_by_id[device_row.id] = device_row
    for i, assignment in enumerate(plan.assignments):
        identity = identities_by_id.get(assignment.id)
        device = devices_by_id.get(assignment.id)
        if (identity and identity.event_id != plan.event_id) or (
            device and device.event_id != plan.event_id
        ):
            issues.append(PlanIssue(
                path=f"assignments.{i}.id",
                code="assignment_event",
                message="Assignment UUID belongs to another event",
            ))

    asset_ids = list(dict.fromkeys(asset.id for asset in plan.physical_devices))
    serial_keys = list(dict.fromkeys(
        (asset.vendor, asset.verified_serial)
        for asset in plan.physical_devices
        if asset.verified_serial is not None
    ))
    assets_by_id: dict[UUID, PhysicalAsset] = {}
    assets_by_serial: dict[tuple[str, str], PhysicalAsset] = {}
    for batch in _chunked(asset_ids):
        for row in session.scalars(
            select(PhysicalAsset).where(PhysicalAsset.id.in_(batch))
        ):
            assets_by_id[row.id] = row
    for key_batch in _chunked(serial_keys):
        for row in session.scalars(
            select(PhysicalAsset).where(
                tuple_(PhysicalAsset.vendor, PhysicalAsset.verified_serial).in_(key_batch)
            )
        ):
            assets_by_serial[(row.vendor, row.verified_serial)] = row
    for i, asset in enumerate(plan.physical_devices):
        by_id = assets_by_id.get(asset.id)
        serial = asset.verified_serial
        by_serial = (
            None if serial is None else assets_by_serial.get((asset.vendor, serial))
        )
        if (by_id and (by_id.vendor != asset.vendor or (
            serial is not None and by_id.verified_serial.upper() != serial
        ))) or (by_serial and by_serial.id != asset.id):
            issues.append(PlanIssue(
                path=f"physical_devices.{i}",
                code="physical_identity",
                message="Verified vendor and serial already map to a different chassis identity",
            ))
    return tuple(issues)


def find_existing_revision(session: Session, plan: EventPlan) -> EventPlanRevision | None:
    return session.scalar(select(EventPlanRevision).where(
        EventPlanRevision.event_id == plan.event_id,
        EventPlanRevision.content_hash == plan_hash(canonical_plan(plan)),
    ))


def save_revision(session: Session, plan: EventPlan) -> EventPlanRevision:
    """Append a validated, unique revision within the caller's SQLite write transaction."""
    content = canonical_plan(plan)
    digest = plan_hash(content)
    assignment_ids = list(dict.fromkeys(item.id for item in plan.assignments))
    existing_assignments: set[UUID] = set()
    for batch in _chunked(assignment_ids):
        existing_assignments.update(session.scalars(
            select(AssignmentIdentity.id).where(AssignmentIdentity.id.in_(batch))
        ))
    for assignment in plan.assignments:
        if assignment.id not in existing_assignments:
            session.add(AssignmentIdentity(id=assignment.id, event_id=plan.event_id))
            existing_assignments.add(assignment.id)

    verified_asset_ids = list(dict.fromkeys(
        asset.id for asset in plan.physical_devices if asset.verified_serial is not None
    ))
    existing_assets: set[UUID] = set()
    for batch in _chunked(verified_asset_ids):
        existing_assets.update(session.scalars(
            select(PhysicalAsset.id).where(PhysicalAsset.id.in_(batch))
        ))
    for asset in plan.physical_devices:
        if asset.verified_serial is not None and asset.id not in existing_assets:
            session.add(PhysicalAsset(
                id=asset.id, vendor=asset.vendor, verified_serial=asset.verified_serial
            ))
            existing_assets.add(asset.id)
    latest = session.scalar(select(func.max(EventPlanRevision.number)).where(
        EventPlanRevision.event_id == plan.event_id
    ))
    revision = EventPlanRevision(
        event_id=plan.event_id,
        number=(latest or 0) + 1,
        schema_version=plan.schema_version,
        created_at=datetime.now(UTC).replace(tzinfo=None),
        content_hash=digest,
        canonical_json=content,
    )
    session.add(revision)
    session.flush()
    return revision


def revision_view(session: Session, revision: EventPlanRevision) -> PlanRevision:
    plan = EventPlan.model_validate_json(revision.canonical_json)
    issues = current_plan_issues(session, plan)
    errors = tuple(issue for issue in issues if issue.severity == "ERROR")
    warnings = tuple(issue for issue in issues if issue.severity == "WARNING")
    return PlanRevision(
        id=revision.id,
        number=revision.number,
        created_at=revision.created_at.replace(tzinfo=UTC),
        content_hash=revision.content_hash,
        schema_version=revision.schema_version,
        plan=plan,
        warnings=warnings,
        validation_errors=errors,
        validation_status="INVALID" if errors else "VALID_WITH_WARNINGS" if warnings else "VALID",
    )


def get_revision(session: Session, event_id: UUID, revision_id: UUID) -> EventPlanRevision | None:
    return session.scalar(select(EventPlanRevision).where(
        EventPlanRevision.event_id == event_id, EventPlanRevision.id == revision_id
    ))
