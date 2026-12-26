import { ApiError } from '../api'
import type { MessageKey } from '../messages'
import { canonicalSha256 } from './canonical'
import { parsePreviewError } from './ciscoPreview'
import type { PreviewBinding, PreviewError } from './ciscoPreview'

export const TELEMETRY_INTENT_CONTRACT = 'cis-04c-telemetry-intent-v1'
export const TELEMETRY_CANDIDATE_CONTRACT = 'cis-04c-cisco-telemetry-cli-candidate-v1'
export const TELEMETRY_VALIDATION_CONTRACT = 'cis-04c-telemetry-cli-validation-v1'
export const TELEMETRY_EVIDENCE_REGISTRY_ID = 'cis-04c-telemetry-command-evidence-draft-v1'
export const TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT =
  '7e348ef426d3bcb7c059702464c089a4196ca46763206a1338696e64efde7451'

export const TELEMETRY_PROBLEM_KEYS: Record<string, MessageKey> = {
  'telemetry-secret-material': 'ciscoTelemetryProblemSecret',
  'telemetry-pending-registry': 'ciscoTelemetryProblemRegistry',
  'telemetry-contract': 'ciscoTelemetryProblemContract',
  'telemetry-intent-fingerprint': 'ciscoTelemetryProblemFingerprint',
  'telemetry-document-fingerprint': 'ciscoTelemetryProblemFingerprint',
  'telemetry-report-fingerprint': 'ciscoTelemetryProblemFingerprint',
  'telemetry-binding': 'ciscoTelemetryProblemBinding',
  'telemetry-snmp-policy': 'ciscoTelemetryProblemSafety',
  'telemetry-safety': 'ciscoTelemetryProblemSafety',
  'telemetry-command-text': 'ciscoTelemetryProblemSafety',
  'telemetry-dhcp-boundary': 'ciscoTelemetryProblemSafety',
  'telemetry-candidate-set': 'ciscoTelemetryProblemContract',
}

const FORBIDDEN_SECRET_KEYS = new Set([
  'community',
  'community_string',
  'password',
  'auth_password',
  'priv_password',
  'ntp_key',
  'private_key',
  'secret_value',
  'credential_value',
  'credential_secret',
  'pre_shared_key',
])

const sha256 = /^[0-9a-f]{64}$/
const TELEMETRY_REQUIRED_INTEGRITY = [
  'revision_hash',
  'intent_binding',
  'source_binding',
  'evidence_registry',
  'document_fingerprint',
  'candidate_fingerprints',
  'candidate_ids_unique',
  'candidate_set',
  'safety',
  'summary',
] as const

function validDocumentSafety(value: unknown): boolean {
  const safety = ordinaryRecord(value)
  return Boolean(
    safety
    && safety.read_only === true
    && safety.candidate_only === true
    && safety.executable === false
    && safety.deployable === false
    && safety.deployment_allowed === false
    && safety.device_connection === 'none'
    && safety.running_config_read === false
    && safety.device_writes_enabled === false
    && safety.full_config_generated === false
    && safety.cli === null
    && safety.deployment_artifact === null
    && safety.hardware_verified === false
    && safety.secrets_included === false
    && safety.secret_placeholder_included === false,
  )
}

export type TelemetryStatus = 'NOT_IMPLEMENTED' | 'NOT_APPLICABLE' | 'BLOCKED'

export interface TelemetryCredentialReference {
  present: boolean
  valid: boolean
  event_scoped: boolean
  secret_availability: string
  provider: string
  reason_codes: string[]
  value_not_returned: boolean
}

export interface TelemetryIntent {
  telemetry_intent_schema_version: number
  contract_id: string
  event_id: string
  revision_id: string
  revision_number: number
  revision_hash: string
  assignment_id: string
  identity: {
    assignment_id: string
    hostname: string
    role: string
    family: string | null
    exact_pid: string | null
    pid_evidence: string
    serial_verified: boolean
    software_image: string | null
    software_license: string | null
    stack_identity: string
  }
  supported_platform: boolean
  planned: boolean
  status: TelemetryStatus
  evidence_registry_id: string
  evidence_registry_fingerprint: string
  evidence_status: 'PENDING' | 'PARTIAL' | 'REVIEWED'
  snmp: {
    planned: boolean
    snmpv1_v2c_allowed: boolean
    security_level: string
    group_name: string | null
    username: string | null
    auth_protocol: string | null
    priv_protocol: string | null
    trap_hosts: string[]
    credential_reference: TelemetryCredentialReference
    engine_id_precondition_required: boolean
    reason_codes: string[]
  }
  syslog: {
    planned: boolean
    servers: string[]
    severity: string
    source_interface: string | null
    timestamps_datetime_msec: boolean
    reason_codes: string[]
  }
  ntp: {
    planned: boolean
    servers: string[]
    source_interface: string | null
    authentication_required: boolean
    credential_reference: TelemetryCredentialReference
    reason_codes: string[]
  }
  dhcp_relay_boundary: {
    issue_number: number
    license_status: string
    planned_relay_count: number
    fail_closed_enforced: boolean
    reason_codes: string[]
  }
  reason_codes: string[]
  safety: {
    read_only: boolean
    candidate_only: boolean
    executable: boolean
    deployable: boolean
    deployment_allowed: boolean
    hardware_verified: boolean
    device_connection: string
    device_writes_enabled: boolean
    secrets_included: boolean
    cli: null
    deployment_artifact: null
  }
  intent_fingerprint: string
}

export interface TelemetryCandidate {
  candidate_id: string
  assignment_id: string
  topic: string
  command_context_mode: string
  command_context_header: string
  target_name: string
  status: 'candidate' | 'blocked' | 'unsupported'
  candidate_text: string | null
  parameters: Record<string, unknown>
  evidence_id: string
  evidence_review_state: string
  evidence_content_digest: string
  evidence_source_url: string
  secret_bearing: boolean
  requires_field_verification: boolean
  blocking_reasons: string[]
  candidate_fingerprint: string
}

export interface TelemetrySource {
  revision_uuid: string
  revision_number: number
  revision_hash: string
  telemetry_intent_fingerprint: string
  evidence_registry_id: string
  evidence_registry_fingerprint: string
}

export interface TelemetryCandidateDocument {
  telemetry_render_schema_version: number
  contract_id: string
  source: TelemetrySource
  assignment_id: string
  device: {
    assignment_id: string
    hostname: string
    family: string | null
    exact_pid: string | null
    software_image: string | null
    software_license: string | null
    stack_identity: string
  }
  candidates: TelemetryCandidate[]
  safety: Record<string, unknown>
  summary: { total: number; candidates: number; blocked: number; skipped: number }
  render_fingerprint: string
}

export interface TelemetryCandidateValidation {
  candidate_id: string
  topic: string
  target_name: string
  status: 'candidate' | 'blocked' | 'unsupported'
  independent_verdict: 'pass' | 'blocked' | 'fail'
  evidence_id: string
  evidence_review_state: string
  evidence_content_digest: string
  candidate_text_present: boolean
  secret_bearing: boolean
  secret_text_present: boolean
  reason_codes: string[]
}

export interface TelemetryValidationReport {
  validation_schema_version: number
  validation_contract_id: string
  source: TelemetrySource
  assignment_id: string
  device: TelemetryCandidateDocument['device']
  integrity: Record<string, boolean>
  candidates: TelemetryCandidateValidation[]
  summary: { total: number; passed: number; blocked: number; failed: number }
  overall_status: 'not-applicable' | 'blocked' | 'partial' | 'pass' | 'fail'
  safety: Record<string, unknown>
  report_fingerprint: string
}

export interface TelemetryReview {
  intent: TelemetryIntent
  document: TelemetryCandidateDocument
  report: TelemetryValidationReport
}

function ordinaryRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function hasSecretMaterial(value: unknown): boolean {
  if (typeof value === 'string') {
    return value.toLowerCase().includes('credref:')
  }
  if (Array.isArray(value)) return value.some(hasSecretMaterial)
  const record = ordinaryRecord(value)
  if (!record) return false
  for (const [key, item] of Object.entries(record)) {
    if (FORBIDDEN_SECRET_KEYS.has(key.toLowerCase())) return true
    if (hasSecretMaterial(item)) return true
  }
  return false
}

function withoutField(value: Record<string, unknown>, key: string): Record<string, unknown> {
  const copy = { ...value }
  delete copy[key]
  return copy
}

export function parseTelemetryError(error: unknown): PreviewError {
  return parsePreviewError(error)
}

async function getJson(path: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch('/api/v1' + path, { signal })
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null
    throw new ApiError(response.status, body?.detail)
  }
  if (response.headers.get('X-Telemetry-Scope') !== 'full') {
    throw new ApiError(409, { reason_code: 'telemetry-scope-missing', stage: 'scope' })
  }
  return await response.json()
}

export async function fetchTelemetryReview(
  eventId: string,
  revisionId: string,
  assignmentId: string,
  signal?: AbortSignal,
): Promise<TelemetryReview> {
  const base = '/events/' + encodeURIComponent(eventId)
    + '/plan-revisions/' + encodeURIComponent(revisionId)
    + '/assignments/' + encodeURIComponent(assignmentId)
  const [intent, document, report] = await Promise.all([
    getJson(base + '/telemetry-intent', signal),
    getJson(base + '/telemetry-cli-candidates', signal),
    getJson(base + '/telemetry-cli-validation', signal),
  ])
  return {
    intent: intent as TelemetryIntent,
    document: document as TelemetryCandidateDocument,
    report: report as TelemetryValidationReport,
  }
}

export function validateTelemetryReview(
  review: TelemetryReview,
  binding: PreviewBinding,
): string[] {
  const problems: string[] = []
  const root = ordinaryRecord(review)
  if (!root) return ['telemetry-contract']
  if (hasSecretMaterial(root)) problems.push('telemetry-secret-material')

  const intent = ordinaryRecord(root.intent) as unknown as TelemetryIntent | null
  const document = ordinaryRecord(root.document) as unknown as TelemetryCandidateDocument | null
  const report = ordinaryRecord(root.report) as unknown as TelemetryValidationReport | null
  if (!intent || !document || !report) return [...problems, 'telemetry-contract']

  if (
    intent.telemetry_intent_schema_version !== 1
    || intent.contract_id !== TELEMETRY_INTENT_CONTRACT
    || document.telemetry_render_schema_version !== 1
    || document.contract_id !== TELEMETRY_CANDIDATE_CONTRACT
    || report.validation_schema_version !== 1
    || report.validation_contract_id !== TELEMETRY_VALIDATION_CONTRACT
  ) {
    problems.push('telemetry-contract')
  }

  const identity = ordinaryRecord(intent.identity)
  if (
    intent.event_id !== binding.eventId
    || intent.revision_id !== binding.revision.id
    || intent.revision_number !== binding.revision.number
    || intent.revision_hash !== binding.revision.content_hash
    || intent.assignment_id !== binding.assignment.assignmentId
    || document.assignment_id !== binding.assignment.assignmentId
    || report.assignment_id !== binding.assignment.assignmentId
    || document.source?.revision_uuid !== binding.revision.id
    || document.source?.revision_number !== binding.revision.number
    || document.source?.revision_hash !== binding.revision.content_hash
    || document.source?.telemetry_intent_fingerprint !== intent.intent_fingerprint
    || report.source?.revision_uuid !== binding.revision.id
    || report.source?.revision_number !== binding.revision.number
    || report.source?.revision_hash !== binding.revision.content_hash
    || report.source?.telemetry_intent_fingerprint !== intent.intent_fingerprint
    || !identity
    || identity.assignment_id !== binding.assignment.assignmentId
    || identity.hostname !== binding.assignment.hostname
    || identity.role !== binding.assignment.role
    || identity.family !== binding.assignment.family
    || identity.exact_pid !== binding.assignment.pid
    || identity.software_image !== binding.assignment.image
    || identity.software_license !== binding.assignment.license
    || identity.stack_identity !== binding.assignment.stackIdentity
  ) {
    problems.push('telemetry-binding')
  }

  if (
    intent.evidence_status !== 'PENDING'
    || intent.evidence_registry_id !== TELEMETRY_EVIDENCE_REGISTRY_ID
    || intent.evidence_registry_fingerprint !== TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT
    || document.source?.evidence_registry_id !== TELEMETRY_EVIDENCE_REGISTRY_ID
    || document.source?.evidence_registry_fingerprint !== TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT
    || report.source?.evidence_registry_id !== TELEMETRY_EVIDENCE_REGISTRY_ID
    || report.source?.evidence_registry_fingerprint !== TELEMETRY_EVIDENCE_REGISTRY_FINGERPRINT
  ) {
    problems.push('telemetry-pending-registry')
  }

  if (
    !sha256.test(intent.intent_fingerprint ?? '')
    || intent.intent_fingerprint !== canonicalSha256(
      withoutField(intent as unknown as Record<string, unknown>, 'intent_fingerprint'),
    )
  ) {
    problems.push('telemetry-intent-fingerprint')
  }
  if (
    !sha256.test(document.render_fingerprint ?? '')
    || document.render_fingerprint !== canonicalSha256(
      withoutField(document as unknown as Record<string, unknown>, 'render_fingerprint'),
    )
  ) {
    problems.push('telemetry-document-fingerprint')
  }
  if (
    !sha256.test(report.report_fingerprint ?? '')
    || report.report_fingerprint !== canonicalSha256(
      withoutField(report as unknown as Record<string, unknown>, 'report_fingerprint'),
    )
  ) {
    problems.push('telemetry-report-fingerprint')
  }

  const snmp = ordinaryRecord(intent.snmp)
  if (!snmp || snmp.snmpv1_v2c_allowed !== false || snmp.security_level !== 'priv') {
    problems.push('telemetry-snmp-policy')
  }

  const boundary = ordinaryRecord(intent.dhcp_relay_boundary)
  if (
    !boundary
    || boundary.issue_number !== 30
    || boundary.license_status !== 'UNRESOLVED'
    || boundary.fail_closed_enforced !== true
  ) {
    problems.push('telemetry-dhcp-boundary')
  }

  const safety = ordinaryRecord(intent.safety)
  if (
    !safety
    || safety.read_only !== true
    || safety.executable !== false
    || safety.deployment_allowed !== false
    || safety.hardware_verified !== false
    || safety.device_writes_enabled !== false
    || safety.secrets_included !== false
    || safety.cli !== null
    || !validDocumentSafety(document.safety)
    || !validDocumentSafety(report.safety)
  ) {
    problems.push('telemetry-safety')
  }

  const integrity = ordinaryRecord(report.integrity)
  if (
    !integrity
    || TELEMETRY_REQUIRED_INTEGRITY.some((key) => integrity[key] !== true)
    || Object.values(integrity).some((flag) => flag !== true)
  ) {
    problems.push('telemetry-contract')
  }

  if (!Array.isArray(document.candidates) || !Array.isArray(report.candidates)) {
    problems.push('telemetry-contract')
    return [...new Set(problems)]
  }
  const docCandidates = document.candidates
  const reportCandidates = report.candidates
  if (
    docCandidates.length !== reportCandidates.length
    || new Set(docCandidates.map((item) => item.candidate_id)).size !== docCandidates.length
    || new Set(reportCandidates.map((item) => item.candidate_id)).size !== reportCandidates.length
  ) {
    problems.push('telemetry-candidate-set')
  }
  const reportById = new Map(reportCandidates.map((item) => [item.candidate_id, item]))
  for (const candidate of docCandidates) {
    if (
      !sha256.test(candidate.candidate_fingerprint ?? '')
      || candidate.candidate_fingerprint !== canonicalSha256(
        withoutField(candidate as unknown as Record<string, unknown>, 'candidate_fingerprint'),
      )
    ) {
      problems.push('telemetry-document-fingerprint')
    }
    const validation = reportById.get(candidate.candidate_id)
    if (!validation) {
      problems.push('telemetry-candidate-set')
      continue
    }
    if (
      candidate.candidate_text !== null
      || validation.candidate_text_present !== false
      || validation.secret_text_present !== false
      || candidate.status !== 'blocked'
      || validation.independent_verdict !== 'blocked'
    ) {
      problems.push('telemetry-command-text')
    }
  }

  const summary = report.summary
  if (docCandidates.length === 0) {
    if (
      report.overall_status !== 'not-applicable'
      || !summary
      || summary.total !== 0
      || summary.passed !== 0
      || summary.blocked !== 0
      || summary.failed !== 0
    ) {
      problems.push('telemetry-contract')
    }
  } else if (
    report.overall_status !== 'blocked'
    || !summary
    || summary.total !== reportCandidates.length
    || summary.passed !== 0
    || summary.failed !== 0
    || summary.blocked !== reportCandidates.length
  ) {
    problems.push('telemetry-command-text')
  }

  return [...new Set(problems)]
}
