"""CIS-04C SNMPv3/Syslog/NTP telemetry and DHCP Relay boundary tests."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from layer3_helpers import make_l3_plan
from pydantic import ValidationError
from test_event_plans import API, ORIGIN

from event_switch_manager.app import create_app
from event_switch_manager.planning.checks import validate_plan
from event_switch_manager.planning.cisco_review_bundle import (
    ReviewBundleError,
    build_cisco_review_bundle,
)
from event_switch_manager.planning.config_assembly import (
    AssemblyApplicability,
    AssemblySectionStatus,
    ConfigurationAssembly,
)
from event_switch_manager.planning.layer2_cli_candidates import (
    L2CliCandidateDocument,
)
from event_switch_manager.planning.layer2_cli_validation import (
    ValidationReport as L2ValidationReport,
)
from event_switch_manager.planning.layer2_intent import build_layer2_intent
from event_switch_manager.planning.layer3_cli_candidates import (
    L3CandidateDocument,
)
from event_switch_manager.planning.layer3_cli_validation import L3ValidationReport
from event_switch_manager.planning.management_cli_candidates import (
    ManagementCandidateDocument,
    ManagementValidationReport,
)
from event_switch_manager.planning.plan import EventPlan, PlanRevision, canonical_plan, plan_hash
from event_switch_manager.planning.telemetry_cli_candidates import (
    TELEMETRY_RENDER_CONTRACT_ID,
    TELEMETRY_VALIDATION_CONTRACT_ID,
    TelemetryCandidateDocument,
    TelemetryDocumentSafety,
    TelemetryRenderError,
    TelemetryValidationReport,
    _document_fingerprint,
    build_telemetry_cli_candidates,
    validate_telemetry_candidates,
)
from event_switch_manager.planning.telemetry_command_evidence import (
    TELEMETRY_EVIDENCE_DRAFT_REGISTRY,
    TELEMETRY_EVIDENCE_REGISTRY_ID,
    TelemetryCommandTopic,
)
from event_switch_manager.planning.telemetry_command_evidence import (
    test_only_reviewed_telemetry_registry as make_reviewed_telemetry_registry,
)
from event_switch_manager.planning.telemetry_intent import (
    TELEMETRY_INTENT_CONTRACT_ID,
    TelemetryIntent,
    build_telemetry_intent,
)
from event_switch_manager.settings import Settings

PINNED_TELEMETRY_REGISTRY_FINGERPRINT = (
    "7e348ef426d3bcb7c059702464c089a4196ca46763206a1338696e64efde7451"
)


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(
        create_app(Settings(database_path=tmp_path / "telemetry.sqlite3")),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN},
    ) as session:
        yield session


def _event(client: TestClient, name: str = "CIS-04C") -> str:
    response = client.post(API + "/events", json={"name": name, "management_vlan": 10})
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _save(client: TestClient, event_id: str, plan: dict[str, Any]) -> dict[str, Any]:
    response = client.post(API + f"/events/{event_id}/plan-revisions", json=plan)
    assert response.status_code == 200, response.text
    return dict(response.json())


def _unique_serials(plan: dict[str, Any], tag: str) -> None:
    for index, device in enumerate(plan["physical_devices"]):
        device["verified_serial"] = f"{tag}-{index}"


def _core(plan: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in plan["assignments"] if item["hostname"] == "L3-Core")


def _planned_telemetry_plan(event_id: str, *, with_relay: bool = True) -> dict[str, Any]:
    plan = make_l3_plan(event_id, static_route_count=1, with_relay=with_relay)
    core = _core(plan)
    core["management_ip"] = "192.168.10.3"
    core["management_domain"] = "example.com"
    core["credential_reference"] = f"credref:{event_id}:netops"
    core["telemetry"] = {
        "snmp": {
            "enabled": True,
            "group_name": "NETOPS-RO",
            "username": "netops-snmp",
            "security_level": "priv",
            "auth_protocol": "sha256",
            "priv_protocol": "aes128",
            "credential_reference": f"credref:{event_id}:snmpv3",
            "trap_hosts": ["192.168.10.50"],
        },
        "syslog": {
            "servers": ["192.168.10.51"],
            "severity": "informational",
            "source_management_svi": True,
            "timestamps_datetime_msec": True,
        },
        "ntp": {
            "servers": ["192.168.10.52"],
            "source_management_svi": True,
            "authentication_required": False,
        },
    }
    return plan


def _base_url(event_id: str, revision_id: str, assignment_id: str) -> str:
    return (
        API + f"/events/{event_id}/plan-revisions/{revision_id}"
        f"/assignments/{assignment_id}"
    )


def _revision_from_saved(saved: dict[str, Any]) -> PlanRevision:
    return PlanRevision.model_validate(saved)


def test_pending_telemetry_registry_is_pinned_and_non_renderable() -> None:
    assert TELEMETRY_EVIDENCE_DRAFT_REGISTRY.registry_id == TELEMETRY_EVIDENCE_REGISTRY_ID
    assert len(TELEMETRY_EVIDENCE_DRAFT_REGISTRY.rows) == 16
    assert TELEMETRY_EVIDENCE_DRAFT_REGISTRY.renderable_count == 0
    assert TELEMETRY_EVIDENCE_DRAFT_REGISTRY.production is False
    assert (
        TELEMETRY_EVIDENCE_DRAFT_REGISTRY.fingerprint
        == PINNED_TELEMETRY_REGISTRY_FINGERPRINT
    )
    user_rows = [
        row for row in TELEMETRY_EVIDENCE_DRAFT_REGISTRY.rows
        if row.topic is TelemetryCommandTopic.SNMP_USER
    ]
    assert len(user_rows) == 2
    assert all(row.secret_bearing for row in user_rows)


def test_legacy_plan_hash_unchanged_without_telemetry() -> None:
    event_id = str(uuid4())
    raw = make_l3_plan(event_id, static_route_count=1)
    without_key = EventPlan.model_validate(raw)
    with_none = copy.deepcopy(raw)
    _core(with_none)["telemetry"] = None
    parsed_none = EventPlan.model_validate(with_none)
    assert canonical_plan(without_key) == canonical_plan(parsed_none)
    assert plan_hash(canonical_plan(without_key)) == plan_hash(canonical_plan(parsed_none))


def test_schema_rejects_snmpv1_v2c_and_raw_secret_fields() -> None:
    event_id = str(uuid4())
    for bad_snmp in (
        {"enabled": True, "community": "public"},
        {"enabled": True, "security_level": "noAuthNoPriv"},
        {"enabled": True, "auth_password": "secret"},
        {"enabled": True, "priv_password": "secret"},
    ):
        plan = _planned_telemetry_plan(event_id)
        _core(plan)["telemetry"]["snmp"].update(bad_snmp)
        with pytest.raises(ValidationError):
            EventPlan.model_validate(plan)

    ntp_secret = _planned_telemetry_plan(event_id)
    _core(ntp_secret)["telemetry"]["ntp"]["ntp_key"] = "raw-key"
    with pytest.raises(ValidationError):
        EventPlan.model_validate(ntp_secret)


def test_validation_rejects_cross_event_credentials_and_invalid_ips() -> None:
    event_id = str(uuid4())
    other_event = str(uuid4())
    plan = _planned_telemetry_plan(event_id)
    _core(plan)["telemetry"]["snmp"]["credential_reference"] = (
        f"credref:{other_event}:snmpv3"
    )
    _core(plan)["telemetry"]["syslog"]["servers"] = ["224.0.0.1", "127.0.0.1", "169.254.1.1"]
    _core(plan)["telemetry"]["ntp"]["servers"] = ["192.168.10.52", "192.168.10.52"]
    _core(plan)["telemetry"]["ntp"]["authentication_required"] = True
    _core(plan)["telemetry"]["ntp"]["credential_reference"] = None
    issues = validate_plan(EventPlan.model_validate(plan))
    codes = {issue.code for issue in issues}
    assert "telemetry_credential_event_mismatch" in codes
    assert "telemetry_server_invalid" in codes
    assert "duplicate" in codes
    assert "telemetry_credential_required" in codes


def test_telemetry_routes_planned_unplanned_chunked_and_unsupported(
    client: TestClient,
) -> None:
    event_id = _event(client, "Telemetry Planned")
    plan = _planned_telemetry_plan(event_id, with_relay=True)
    saved = _save(client, event_id, plan)
    assignment_id = _core(plan)["id"]
    base = _base_url(event_id, saved["id"], assignment_id)

    intent_resp = client.get(base + "/telemetry-intent")
    assert intent_resp.status_code == 200, intent_resp.text
    assert intent_resp.headers["x-telemetry-scope"] == "full"
    intent_body = intent_resp.json()
    assert intent_body["contract_id"] == TELEMETRY_INTENT_CONTRACT_ID
    assert intent_body["status"] == "BLOCKED"
    assert intent_body["planned"] is True
    assert intent_body["snmp"]["snmpv1_v2c_allowed"] is False
    assert intent_body["snmp"]["security_level"] == "priv"
    assert intent_body["snmp"]["credential_reference"]["value_not_returned"] is True
    assert "credref:" not in repr(intent_body).casefold()
    assert intent_body["dhcp_relay_boundary"]["issue_number"] == 30
    assert intent_body["dhcp_relay_boundary"]["license_status"] == "UNRESOLVED"
    assert intent_body["dhcp_relay_boundary"]["fail_closed_enforced"] is True
    assert intent_body["dhcp_relay_boundary"]["planned_relay_count"] == 1

    cand_resp = client.get(base + "/telemetry-cli-candidates")
    assert cand_resp.status_code == 200, cand_resp.text
    assert cand_resp.headers["x-telemetry-scope"] == "full"
    cand_body = cand_resp.json()
    assert cand_body["contract_id"] == TELEMETRY_RENDER_CONTRACT_ID
    assert cand_body["summary"]["total"] == 8
    assert cand_body["summary"]["candidates"] == 0
    assert cand_body["summary"]["blocked"] == 8
    assert all(item["candidate_text"] is None for item in cand_body["candidates"])

    val_resp = client.get(base + "/telemetry-cli-validation")
    assert val_resp.status_code == 200, val_resp.text
    assert val_resp.headers["x-telemetry-scope"] == "full"
    val_body = val_resp.json()
    assert val_body["validation_contract_id"] == TELEMETRY_VALIDATION_CONTRACT_ID
    assert val_body["overall_status"] == "blocked"
    assert val_body["summary"] == {"total": 8, "passed": 0, "blocked": 8, "failed": 0}
    assert all(not item["candidate_text_present"] for item in val_body["candidates"])

    # Transfer-Encoding chunked body bypass must be rejected with 400.
    chunked = client.get(
        base + "/telemetry-intent",
        headers={"Transfer-Encoding": "chunked"},
    )
    assert chunked.status_code == 400

    # Unplanned supported device returns NOT_APPLICABLE with 0 candidates.
    unplanned_event = _event(client, "Telemetry Unplanned")
    unplanned_plan = make_l3_plan(unplanned_event, static_route_count=1)
    _unique_serials(unplanned_plan, "tel-unplanned")
    unplanned_saved = _save(client, unplanned_event, unplanned_plan)
    unplanned_base = _base_url(
        unplanned_event, unplanned_saved["id"], _core(unplanned_plan)["id"],
    )
    assert client.get(unplanned_base + "/telemetry-intent").json()["status"] == (
        "NOT_APPLICABLE"
    )
    assert client.get(
        unplanned_base + "/telemetry-cli-validation",
    ).json()["overall_status"] == "not-applicable"

    # Unsupported platform returns HTTP 409 telemetry-platform-not-supported.
    unsupported_event = _event(client, "Telemetry 2960X")
    unsupported_plan = make_l3_plan(
        unsupported_event,
        core_family="catalyst-2960x",
        core_pid="WS-C2960X-24TS-L",
        core_image="15.2(7)E",
        core_license="LAN Base",
        static_route_count=1,
        with_relay=False,
    )
    _unique_serials(unsupported_plan, "tel-2960x")
    unsupported_saved = _save(client, unsupported_event, unsupported_plan)
    unsupported_base = _base_url(
        unsupported_event, unsupported_saved["id"], _core(unsupported_plan)["id"],
    )
    denied = client.get(unsupported_base + "/telemetry-intent")
    assert denied.status_code == 409
    assert denied.json()["detail"]["reason_code"] == "telemetry-platform-not-supported"


def test_reviewed_test_only_registry_keeps_snmp_user_blocked_and_detects_tampering(
    client: TestClient,
) -> None:
    event_id = _event(client, "Telemetry Reviewed Test")
    plan = _planned_telemetry_plan(event_id)
    saved = _save(client, event_id, plan)
    revision = _revision_from_saved(saved)
    assignment_id = UUID(_core(plan)["id"])
    l2_intent = build_layer2_intent(revision, None)
    reviewed = make_reviewed_telemetry_registry()
    intent = build_telemetry_intent(
        revision, l2_intent, assignment_id, registry=reviewed,
    )

    with pytest.raises(TelemetryRenderError, match="unapproved-telemetry-evidence-registry"):
        build_telemetry_cli_candidates(revision, intent, reviewed)

    document = build_telemetry_cli_candidates(
        revision, intent, reviewed, test_only_registry=True,
    )
    user_candidate = next(
        item for item in document.candidates
        if item.topic == TelemetryCommandTopic.SNMP_USER.value
    )
    assert user_candidate.secret_bearing is True
    assert user_candidate.status == "blocked"
    assert user_candidate.candidate_text is None

    report = validate_telemetry_candidates(
        revision, intent, document, reviewed, test_only_registry=True,
    )
    assert report.overall_status == "partial"
    assert all(report.integrity.values())
    assert report.summary.failed == 0

    # Tampered text injection must fail independent validation.
    tampered_candidates = list(document.candidates)
    group_idx = next(
        idx for idx, item in enumerate(tampered_candidates)
        if item.topic == TelemetryCommandTopic.SNMP_GROUP.value
    )
    tampered_candidates[group_idx] = tampered_candidates[group_idx].model_copy(
        update={"candidate_text": "snmp-server community public RO\nreload"},
    )
    tampered_doc: TelemetryCandidateDocument = document.model_copy(
        update={"candidates": tuple(tampered_candidates)},
    )
    tampered_doc = tampered_doc.model_copy(
        update={"render_fingerprint": _document_fingerprint(tampered_doc)},
    )
    tampered_report = validate_telemetry_candidates(
        revision, intent, tampered_doc, reviewed, test_only_registry=True,
    )
    assert tampered_report.overall_status == "fail"
    assert tampered_report.summary.failed >= 1


def test_assembly_and_review_bundle_integrate_telemetry_and_issue30_boundary(
    client: TestClient,
) -> None:
    # Planned C9300: snmp-syslog-ntp is APPLICABLE / required / BLOCKED.
    event_id = _event(client, "Assembly Telemetry Planned")
    plan = _planned_telemetry_plan(event_id, with_relay=True)
    saved = _save(client, event_id, plan)
    base = _base_url(event_id, saved["id"], _core(plan)["id"])

    assembly = ConfigurationAssembly.model_validate(
        client.get(base + "/config-assembly-preview").json(),
    )
    tel_section = next(
        item for item in assembly.sections if item.section_id == "snmp-syslog-ntp"
    )
    assert tel_section.required is True
    assert tel_section.applicability is AssemblyApplicability.APPLICABLE
    assert tel_section.status is AssemblySectionStatus.BLOCKED
    assert "telemetry-evidence-pending" in tel_section.reason_codes
    assert assembly.completeness.not_implemented_sections == 0

    dhcp_check = next(
        item for item in assembly.cross_layer_checks
        if item.check_id == "dhcp-relay-issue-30"
    )
    assert dhcp_check.status.value == "BLOCKED"
    assert "dhcp-relay-license-unresolved" in dhcp_check.reason_codes

    bundle_resp = client.get(base + "/cisco-review-bundle")
    assert bundle_resp.status_code == 200, bundle_resp.text
    bundle = bundle_resp.json()
    assert bundle["content"]["telemetry"]["layer"] == "telemetry"
    assert bundle["content"]["telemetry"]["overall_status"] == "blocked"
    assert bundle["content"]["telemetry"]["summary"]["total"] == 8
    assert bundle["content"]["dhcp_relay_boundary"]["issue_number"] == 30
    assert bundle["content"]["dhcp_relay_boundary"]["license_status"] == "UNRESOLVED"
    assert bundle["content"]["source_fingerprints"]["telemetry_intent"]
    assert "credref:" not in repr(bundle).casefold()
    assert "private key" not in repr(bundle).casefold()

    # Unplanned C9300: snmp-syslog-ntp is NOT_APPLICABLE.
    unplanned_event = _event(client, "Assembly Telemetry Unplanned")
    unplanned_plan = make_l3_plan(unplanned_event, static_route_count=1)
    _unique_serials(unplanned_plan, "asm-unplanned")
    unplanned_saved = _save(client, unplanned_event, unplanned_plan)
    unplanned_base = _base_url(
        unplanned_event, unplanned_saved["id"], _core(unplanned_plan)["id"],
    )
    unplanned_assembly = ConfigurationAssembly.model_validate(
        client.get(unplanned_base + "/config-assembly-preview").json(),
    )
    unplanned_section = next(
        item for item in unplanned_assembly.sections
        if item.section_id == "snmp-syslog-ntp"
    )
    assert unplanned_section.required is False
    assert unplanned_section.applicability is AssemblyApplicability.NOT_APPLICABLE
    assert unplanned_section.status is AssemblySectionStatus.NOT_APPLICABLE
    assert unplanned_assembly.completeness.not_implemented_sections == 0

    # Unsupported C2960X: snmp-syslog-ntp stays NOT_IMPLEMENTED.
    unsupported_event = _event(client, "Assembly Telemetry 2960X")
    unsupported_plan = make_l3_plan(
        unsupported_event,
        core_family="catalyst-2960x",
        core_pid="WS-C2960X-24TS-L",
        core_image="15.2(7)E",
        core_license="LAN Base",
        static_route_count=1,
        with_relay=False,
    )
    _unique_serials(unsupported_plan, "asm-2960x")
    unsupported_saved = _save(client, unsupported_event, unsupported_plan)
    unsupported_base = _base_url(
        unsupported_event, unsupported_saved["id"], _core(unsupported_plan)["id"],
    )
    unsupported_assembly = ConfigurationAssembly.model_validate(
        client.get(unsupported_base + "/config-assembly-preview").json(),
    )
    unsupported_section = next(
        item for item in unsupported_assembly.sections
        if item.section_id == "snmp-syslog-ntp"
    )
    assert unsupported_section.required is False
    assert unsupported_section.applicability is AssemblyApplicability.NOT_IMPLEMENTED
    assert unsupported_section.status is AssemblySectionStatus.NOT_IMPLEMENTED
    assert unsupported_assembly.completeness.not_implemented_sections == 1


def test_review_bundle_rejects_tampered_telemetry_intent_and_safety(
    client: TestClient,
) -> None:
    event_id = _event(client, "Bundle Telemetry Tamper")
    plan = _planned_telemetry_plan(event_id, with_relay=True)
    saved = _save(client, event_id, plan)
    assignment_id = _core(plan)["id"]
    base = _base_url(event_id, saved["id"], assignment_id)
    revision = _revision_from_saved(saved)

    l2_doc = L2CliCandidateDocument.model_validate(
        client.get(base + "/l2-cli-candidates").json(),
    )
    l2_report = L2ValidationReport.model_validate(
        client.get(base + "/l2-cli-validation").json(),
    )
    l3_doc = L3CandidateDocument.model_validate(
        client.get(base + "/l3-cli-candidates").json(),
    )
    l3_report = L3ValidationReport.model_validate(
        client.get(base + "/l3-cli-validation").json(),
    )
    mgmt_doc = ManagementCandidateDocument.model_validate(
        client.get(base + "/management-cli-candidates").json(),
    )
    mgmt_report = ManagementValidationReport.model_validate(
        client.get(base + "/management-cli-validation").json(),
    )
    tel_intent = TelemetryIntent.model_validate(
        client.get(base + "/telemetry-intent").json(),
    )
    tel_doc = TelemetryCandidateDocument.model_validate(
        client.get(base + "/telemetry-cli-candidates").json(),
    )
    tel_report = TelemetryValidationReport.model_validate(
        client.get(base + "/telemetry-cli-validation").json(),
    )
    assembly = ConfigurationAssembly.model_validate(
        client.get(base + "/config-assembly-preview").json(),
    )

    def build_with(
        *,
        intent: TelemetryIntent = tel_intent,
        document: TelemetryCandidateDocument = tel_doc,
        report: TelemetryValidationReport = tel_report,
    ) -> Any:
        return build_cisco_review_bundle(
            event_id=UUID(event_id),
            event_name="Bundle Telemetry Tamper",
            revision=revision,
            assignment_id=UUID(assignment_id),
            l2_document=l2_doc,
            l2_report=l2_report,
            l3_document=l3_doc,
            l3_report=l3_report,
            management_document=mgmt_doc,
            management_report=mgmt_report,
            assembly=assembly,
            telemetry_intent=intent,
            telemetry_document=document,
            telemetry_report=report,
        )

    tampered_intent = tel_intent.model_copy(
        update={
            "dhcp_relay_boundary": tel_intent.dhcp_relay_boundary.model_copy(
                update={"planned_relay_count": 99},
            ),
        },
    )
    with pytest.raises(
        ReviewBundleError, match="review-bundle-telemetry-intent-fingerprint-mismatch",
    ):
        build_with(intent=tampered_intent)

    wrong_event_intent = tel_intent.model_copy(update={"event_id": uuid4()})
    with pytest.raises(ReviewBundleError, match="review-bundle-telemetry-binding-mismatch"):
        build_with(intent=wrong_event_intent)

    wrong_source_doc = tel_doc.model_copy(
        update={
            "source": tel_doc.source.model_copy(
                update={"telemetry_intent_fingerprint": "0" * 64},
            ),
        },
    )
    wrong_source_doc = wrong_source_doc.model_copy(
        update={"render_fingerprint": _document_fingerprint(wrong_source_doc)},
    )
    with pytest.raises(ReviewBundleError, match="review-bundle-telemetry-binding-mismatch"):
        build_with(document=wrong_source_doc)

    unsafe_safety = TelemetryDocumentSafety.model_construct(
        **{**TelemetryDocumentSafety().model_dump(), "executable": True},
    )
    unsafe_doc = tel_doc.model_copy(update={"safety": unsafe_safety})
    with pytest.raises(ReviewBundleError, match="review-bundle-telemetry-safety-mismatch"):
        build_with(document=unsafe_doc)
