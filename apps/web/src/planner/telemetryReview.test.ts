import { describe, expect, it } from 'vitest'
import { ApiError } from '../api'
import { enUS } from '../locales/en-US'
import { zhCN } from '../locales/zh-CN'
import { canonicalSha256 } from './canonical'
import type { PreviewBinding } from './ciscoPreview'
import type { Revision } from './model'
import {
  TELEMETRY_CANDIDATE_CONTRACT,
  TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT,
  TELEMETRY_EVIDENCE_REGISTRY_ID,
  TELEMETRY_INTENT_CONTRACT,
  TELEMETRY_PROBLEM_KEYS,
  TELEMETRY_VALIDATION_CONTRACT,
  parseTelemetryError,
  validateTelemetryReview,
} from './telemetryReview'
import type {
  TelemetryCandidate,
  TelemetryCandidateValidation,
  TelemetryReview,
} from './telemetryReview'

const hash = (character: string) => character.repeat(64)
const eventId = '11111111-1111-4111-8111-111111111111'
const revisionId = '22222222-2222-4222-8222-222222222222'
const assignmentId = '33333333-3333-4333-8333-333333333333'

const binding = {
  eventId,
  revision: {
    id: revisionId,
    number: 1,
    content_hash: hash('a'),
  } as unknown as Revision,
  assignment: {
    assignmentId,
    hostname: 'L3-Core',
    role: 'core',
    family: 'catalyst-9300',
    physicalDeviceId: '44444444-4444-4444-8444-444444444444',
    pid: 'C9300L-24P-4X',
    image: '17.12.4',
    license: 'Network Advantage',
    stackIdentity: 'standalone',
    isCore: true,
  },
} satisfies PreviewBinding

function withoutKey(value: object, key: string): Record<string, unknown> {
  const copy = { ...value } as Record<string, unknown>
  delete copy[key]
  return copy
}

function reseal(review: TelemetryReview): TelemetryReview {
  for (const candidate of review.document.candidates) {
    candidate.candidate_fingerprint = canonicalSha256(
      withoutKey(candidate, 'candidate_fingerprint'),
    )
  }
  review.intent.intent_fingerprint = canonicalSha256(
    withoutKey(review.intent, 'intent_fingerprint'),
  )
  review.document.source.telemetry_intent_fingerprint = review.intent.intent_fingerprint
  review.report.source.telemetry_intent_fingerprint = review.intent.intent_fingerprint
  review.document.source.evidence_registry_id = review.intent.evidence_registry_id
  review.report.source.evidence_registry_id = review.intent.evidence_registry_id
  review.document.source.evidence_registry_fingerprint =
    review.intent.evidence_registry_fingerprint
  review.report.source.evidence_registry_fingerprint =
    review.intent.evidence_registry_fingerprint
  review.document.render_fingerprint = canonicalSha256(
    withoutKey(review.document, 'render_fingerprint'),
  )
  review.report.report_fingerprint = canonicalSha256(
    withoutKey(review.report, 'report_fingerprint'),
  )
  return review
}

function makeCandidate(topic: string, targetName: string, index: number, secretBearing = false): {
  candidate: TelemetryCandidate
  validation: TelemetryCandidateValidation
} {
  const evidenceId = 'tel-9300-' + topic + '-v1'
  const candidate: TelemetryCandidate = {
    candidate_id: 'telcand-' + String(index).padStart(16, '0'),
    assignment_id: assignmentId,
    topic,
    command_context_mode: 'global',
    command_context_header: 'global',
    target_name: targetName,
    status: 'blocked',
    candidate_text: null,
    parameters: { secret_bearing: secretBearing },
    evidence_id: evidenceId,
    evidence_review_state: 'pending-independent-review',
    evidence_content_digest: hash('e'),
    evidence_source_url: 'https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9300_cg/configuring_simple_network_management_protocol.html',
    secret_bearing: secretBearing,
    requires_field_verification: true,
    blocking_reasons: secretBearing
      ? ['credential-secret-not-available', 'secret-command-not-renderable', 'telemetry-evidence-not-renderable']
      : ['telemetry-evidence-not-renderable'],
    candidate_fingerprint: '',
  }
  const validation: TelemetryCandidateValidation = {
    candidate_id: candidate.candidate_id,
    topic,
    target_name: targetName,
    status: 'blocked',
    independent_verdict: 'blocked',
    evidence_id: evidenceId,
    evidence_review_state: 'pending-independent-review',
    evidence_content_digest: hash('e'),
    candidate_text_present: false,
    secret_bearing: secretBearing,
    secret_text_present: false,
    reason_codes: [...candidate.blocking_reasons],
  }
  return { candidate, validation }
}

function makeFixture(planned: boolean): TelemetryReview {
  const pair = planned
    ? [
      makeCandidate('snmp-user', 'mon-user', 1, true),
      makeCandidate('syslog-host', '192.168.10.20', 2, false),
    ]
    : []
  const source = {
    revision_uuid: revisionId,
    revision_number: 1,
    revision_hash: hash('a'),
    telemetry_intent_fingerprint: '',
    evidence_registry_id: TELEMETRY_EVIDENCE_REGISTRY_ID,
    evidence_registry_fingerprint: TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT,
  }
  const credAbsent = {
    present: false,
    valid: false,
    event_scoped: false,
    secret_availability: 'not-available-not-implemented',
    provider: 'not-implemented',
    reason_codes: [],
    value_not_returned: true,
  }
  const credPresent = {
    present: true,
    valid: true,
    event_scoped: true,
    secret_availability: 'not-available-not-implemented',
    provider: 'not-implemented',
    reason_codes: ['credential-secret-not-available'],
    value_not_returned: true,
  }
  const device = {
    assignment_id: assignmentId,
    hostname: 'L3-Core',
    family: 'catalyst-9300',
    exact_pid: 'C9300L-24P-4X',
    software_image: '17.12.4',
    software_license: 'Network Advantage',
    stack_identity: 'standalone',
  }
  const review: TelemetryReview = {
    intent: {
      telemetry_intent_schema_version: 1,
      contract_id: TELEMETRY_INTENT_CONTRACT,
      event_id: eventId,
      revision_id: revisionId,
      revision_number: 1,
      revision_hash: hash('a'),
      assignment_id: assignmentId,
      identity: {
        ...device,
        role: 'core',
        pid_evidence: 'exact-verified-pid',
        serial_verified: true,
      },
      supported_platform: true,
      planned,
      status: planned ? 'BLOCKED' : 'NOT_APPLICABLE',
      evidence_registry_id: TELEMETRY_EVIDENCE_REGISTRY_ID,
      evidence_registry_fingerprint: TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT,
      evidence_status: 'PENDING',
      snmp: {
        planned,
        snmpv1_v2c_allowed: false,
        security_level: 'priv',
        group_name: planned ? 'MON_RO' : null,
        username: planned ? 'mon-user' : null,
        auth_protocol: planned ? 'sha256' : null,
        priv_protocol: planned ? 'aes128' : null,
        trap_hosts: [],
        credential_reference: planned ? credPresent : credAbsent,
        engine_id_precondition_required: false,
        reason_codes: planned ? ['credential-secret-not-available', 'telemetry-evidence-pending'] : [],
      },
      syslog: {
        planned,
        servers: planned ? ['192.168.10.20'] : [],
        severity: 'informational',
        source_interface: planned ? 'Vlan10' : null,
        timestamps_datetime_msec: true,
        reason_codes: planned ? ['telemetry-evidence-pending'] : [],
      },
      ntp: {
        planned: false,
        servers: [],
        source_interface: null,
        authentication_required: false,
        credential_reference: credAbsent,
        reason_codes: [],
      },
      dhcp_relay_boundary: {
        issue_number: 30,
        license_status: 'UNRESOLVED',
        planned_relay_count: 0,
        fail_closed_enforced: true,
        reason_codes: ['dhcp-relay-license-unresolved'],
      },
      reason_codes: planned ? ['telemetry-evidence-pending'] : [],
      safety: {
        read_only: true,
        candidate_only: true,
        executable: false,
        deployable: false,
        deployment_allowed: false,
        hardware_verified: false,
        device_connection: 'none',
        device_writes_enabled: false,
        secrets_included: false,
        cli: null,
        deployment_artifact: null,
      },
      intent_fingerprint: '',
    },
    document: {
      telemetry_render_schema_version: 1,
      contract_id: TELEMETRY_CANDIDATE_CONTRACT,
      source: { ...source },
      assignment_id: assignmentId,
      device: { ...device },
      candidates: pair.map((item) => item.candidate),
      safety: {
        candidate_only: true,
        read_only: true,
        executable: false,
        deployable: false,
        deployment_allowed: false,
        device_connection: 'none',
        running_config_read: false,
        device_writes_enabled: false,
        full_config_generated: false,
        cli: null,
        deployment_artifact: null,
        hardware_verified: false,
        secrets_included: false,
        secret_placeholder_included: false,
      },
      summary: {
        total: pair.length,
        candidates: 0,
        blocked: pair.length,
        skipped: 0,
      },
      render_fingerprint: '',
    },
    report: {
      validation_schema_version: 1,
      validation_contract_id: TELEMETRY_VALIDATION_CONTRACT,
      source: { ...source },
      assignment_id: assignmentId,
      device: { ...device },
      integrity: {
        revision_hash: true,
        intent_binding: true,
        source_binding: true,
        evidence_registry: true,
        document_fingerprint: true,
        candidate_fingerprints: true,
        candidate_ids_unique: true,
        candidate_set: true,
        safety: true,
        summary: true,
      },
      candidates: pair.map((item) => item.validation),
      summary: {
        total: pair.length,
        passed: 0,
        blocked: pair.length,
        failed: 0,
      },
      overall_status: planned ? 'blocked' : 'not-applicable',
      safety: {
        candidate_only: true,
        read_only: true,
        executable: false,
        deployable: false,
        deployment_allowed: false,
        device_connection: 'none',
        running_config_read: false,
        device_writes_enabled: false,
        full_config_generated: false,
        cli: null,
        deployment_artifact: null,
        hardware_verified: false,
        secrets_included: false,
        secret_placeholder_included: false,
      },
      report_fingerprint: '',
    },
  }
  return reseal(review)
}

describe('CIS-04C telemetry review contract', () => {
  it('accepts valid unplanned and planned blocked reviews', () => {
    expect(validateTelemetryReview(makeFixture(false), binding)).toEqual([])
    expect(validateTelemetryReview(makeFixture(true), binding)).toEqual([])
  })

  it('rejects forbidden secret keys and raw credref strings', () => {
    for (const secretKey of ['community', 'password', 'auth_password', 'ntp_key']) {
      const value = makeFixture(true)
      ;(value.intent as unknown as Record<string, unknown>)[secretKey] = 'redacted-fixture'
      expect(validateTelemetryReview(value, binding)).toContain('telemetry-secret-material')
    }
    const rawRef = makeFixture(true)
    ;(rawRef.intent.snmp.credential_reference as unknown as Record<string, unknown>).reference =
      'credref:' + eventId + ':snmp'
    reseal(rawRef)
    expect(validateTelemetryReview(rawRef, binding)).toContain('telemetry-secret-material')
  })

  it('rejects SNMPv1/v2c and non-authPriv security levels', () => {
    const v2c = makeFixture(true)
    v2c.intent.snmp.snmpv1_v2c_allowed = true
    reseal(v2c)
    expect(validateTelemetryReview(v2c, binding)).toContain('telemetry-snmp-policy')

    const noPriv = makeFixture(true)
    noPriv.intent.snmp.security_level = 'auth'
    reseal(noPriv)
    expect(validateTelemetryReview(noPriv, binding)).toContain('telemetry-snmp-policy')
  })

  it('rejects tampered registry identity or canonical fingerprints', () => {
    const wrongRegistry = makeFixture(true)
    wrongRegistry.intent.evidence_registry_id = 'tampered-registry'
    reseal(wrongRegistry)
    expect(validateTelemetryReview(wrongRegistry, binding)).toContain('telemetry-pending-registry')

    const wrongRegistryFp = makeFixture(true)
    wrongRegistryFp.report.source.evidence_registry_fingerprint = hash('9')
    expect(validateTelemetryReview(wrongRegistryFp, binding)).toContain('telemetry-pending-registry')

    const badIntentFp = makeFixture(true)
    badIntentFp.intent.intent_fingerprint = hash('8')
    expect(validateTelemetryReview(badIntentFp, binding)).toContain('telemetry-intent-fingerprint')

    const badDocFp = makeFixture(true)
    badDocFp.document.render_fingerprint = hash('7')
    expect(validateTelemetryReview(badDocFp, binding)).toContain('telemetry-document-fingerprint')

    const badReportFp = makeFixture(true)
    badReportFp.report.report_fingerprint = hash('6')
    expect(validateTelemetryReview(badReportFp, binding)).toContain('telemetry-report-fingerprint')

    const badCandFp = makeFixture(true)
    badCandFp.document.candidates[0]!.candidate_fingerprint = hash('5')
    badCandFp.document.render_fingerprint = canonicalSha256(
      withoutKey(badCandFp.document, 'render_fingerprint'),
    )
    expect(validateTelemetryReview(badCandFp, binding)).toContain('telemetry-document-fingerprint')
  })

  it('rejects mismatched revision, assignment, or intent bindings', () => {
    const wrongRev = makeFixture(true)
    wrongRev.document.source.revision_number = 2
    wrongRev.document.render_fingerprint = canonicalSha256(
      withoutKey(wrongRev.document, 'render_fingerprint'),
    )
    expect(validateTelemetryReview(wrongRev, binding)).toContain('telemetry-binding')

    const wrongIntentLink = makeFixture(true)
    wrongIntentLink.report.source.telemetry_intent_fingerprint = hash('4')
    wrongIntentLink.report.report_fingerprint = canonicalSha256(
      withoutKey(wrongIntentLink.report, 'report_fingerprint'),
    )
    expect(validateTelemetryReview(wrongIntentLink, binding)).toContain('telemetry-binding')

    const wrongAssignment = makeFixture(true)
    wrongAssignment.intent.assignment_id = '55555555-5555-4555-8555-555555555555'
    reseal(wrongAssignment)
    expect(validateTelemetryReview(wrongAssignment, binding)).toContain('telemetry-binding')
  })

  it('rejects tampered DHCP Relay Issue #30 boundary', () => {
    const value = makeFixture(false)
    value.intent.dhcp_relay_boundary.license_status = 'RESOLVED'
    value.intent.dhcp_relay_boundary.fail_closed_enforced = false
    reseal(value)
    expect(validateTelemetryReview(value, binding)).toContain('telemetry-dhcp-boundary')
  })

  it('rejects non-null CLI text, pass verdicts, and inconsistent summaries', () => {
    const withCli = makeFixture(true)
    withCli.document.candidates[1]!.candidate_text = 'logging host 192.168.10.20'
    reseal(withCli)
    expect(validateTelemetryReview(withCli, binding)).toContain('telemetry-command-text')

    const withPass = makeFixture(true)
    withPass.report.candidates[1]!.independent_verdict = 'pass'
    withPass.report.overall_status = 'partial'
    withPass.report.summary = { total: 2, passed: 1, blocked: 1, failed: 0 }
    reseal(withPass)
    expect(validateTelemetryReview(withPass, binding)).toContain('telemetry-command-text')

    const badEmpty = makeFixture(false)
    badEmpty.report.overall_status = 'blocked'
    reseal(badEmpty)
    expect(validateTelemetryReview(badEmpty, binding)).toContain('telemetry-contract')
  })

  it('rejects empty integrity, tampered document/report safety, non-PENDING status, identity mismatch, duplicates and non-array candidates', () => {
    const emptyIntegrity = makeFixture(true)
    emptyIntegrity.report.integrity = {}
    reseal(emptyIntegrity)
    expect(validateTelemetryReview(emptyIntegrity, binding)).toContain('telemetry-contract')

    const badDocSafety = makeFixture(true)
    badDocSafety.document.safety.executable = true
    reseal(badDocSafety)
    expect(validateTelemetryReview(badDocSafety, binding)).toContain('telemetry-safety')

    const badReportSafety = makeFixture(true)
    badReportSafety.report.safety.device_writes_enabled = true
    reseal(badReportSafety)
    expect(validateTelemetryReview(badReportSafety, binding)).toContain('telemetry-safety')

    const reviewedStatus = makeFixture(true)
    reviewedStatus.intent.evidence_status = 'REVIEWED'
    reseal(reviewedStatus)
    expect(validateTelemetryReview(reviewedStatus, binding)).toContain('telemetry-pending-registry')

    const badIdentity = makeFixture(true)
    badIdentity.intent.identity.hostname = 'Other-Core'
    reseal(badIdentity)
    expect(validateTelemetryReview(badIdentity, binding)).toContain('telemetry-binding')

    const dupCandidate = makeFixture(true)
    dupCandidate.document.candidates[1]!.candidate_id =
      dupCandidate.document.candidates[0]!.candidate_id
    dupCandidate.report.candidates[1]!.candidate_id =
      dupCandidate.report.candidates[0]!.candidate_id
    reseal(dupCandidate)
    expect(validateTelemetryReview(dupCandidate, binding)).toContain('telemetry-candidate-set')

    const nonArray = makeFixture(true)
    ;(nonArray.document as unknown as Record<string, unknown>).candidates = null
    expect(validateTelemetryReview(nonArray, binding)).toContain('telemetry-contract')
  })

  it('parses structured API errors and keeps problem keys localized', () => {
    expect(parseTelemetryError(new ApiError(409, {
      reason_code: 'telemetry-platform-not-supported', stage: 'assignment', failures: [],
    }))).toEqual({
      status: 409,
      reasonCode: 'telemetry-platform-not-supported',
      stage: 'assignment',
      failures: [],
      detail: '',
    })
    for (const key of Object.values(TELEMETRY_PROBLEM_KEYS)) {
      expect(enUS[key]).toBeTruthy()
      expect(zhCN[key]).toBeTruthy()
    }
  })
})
