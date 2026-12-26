# CIS-04C — SNMPv3 / Syslog / NTP Telemetry Foundation & DHCP Relay Boundary

Status: **software planning/candidate only, PENDING evidence, NOT deployable**

This milestone adds device-level SNMPv3 (`authPriv` only), Syslog and NTP
planning intent, PENDING Cisco IOS XE Dublin 17.12.4 command evidence, a
fail-closed candidate renderer/validator, read-only API endpoints, dynamic
`snmp-syslog-ntp` chapter integration in Device Configuration Assembly, optional
review bundle inclusion, and read-only preview UI integration.

## Delivered contracts

| Contract | Purpose |
| --- | --- |
| `cis-04c-telemetry-intent-v1` | Revision/Assignment-bound SNMPv3/Syslog/NTP intent, opaque credential metadata (value never returned), stack `engineID` note and Issue #30 DHCP Relay boundary summary |
| `cis-04c-telemetry-command-evidence-draft-v1` | 16 PENDING official Cisco IOS XE 17.12.4 evidence rows (8 topics × Catalyst 9300/9200); zero renderable rows |
| `cis-04c-cisco-telemetry-cli-candidate-v1` | Telemetry command candidates; all production candidates are `BLOCKED` with `candidate_text=null` |
| `cis-04c-telemetry-cli-validation-v1` | Independent candidate/evidence/binding/redaction validation report |

## Official Cisco IOS XE Dublin 17.12.x sources

- Catalyst 9300 SNMP: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9300_cg/configuring_simple_network_management_protocol.html`
- Catalyst 9200 SNMP: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9200_cg/configuring_simple_network_management_protocol.html`
- Catalyst 9300 Syslog: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9300_cg/configuring_system_message_logs.html`
- Catalyst 9200 Syslog: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9200_cg/configuring_system_message_logs.html`
- Catalyst 9300 NTP: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9300_cg/administering_the_device.html`
- Catalyst 9200 NTP: `https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-12/configuration_guide/sys_mgmt/b_1712_sys_mgmt_9200_cg/administering_the_device.html`

## Safety invariants

- **SNMPv3 `authPriv` only**: `security_level` is pinned to `priv`,
  `snmpv1_v2c_allowed` is `false`, and SNMPv1/v2c community strings are rejected
  by strict `extra="forbid"` schemas and validation.
- **Zero secrets returned**: raw `credref:` strings, auth/priv passphrases,
  community strings and NTP keys are never persisted or emitted in API
  responses, review bundles or UI state.
- **Secret-bearing SNMPv3 user row**: `telemetry-snmp-user` is permanently
  `secret_bearing=true` and stays `BLOCKED` with `candidate_text=null` even
  under test-only reviewed registries.
- **Stack `engineID` precondition**: non-standalone Catalyst stacks flag
  `snmpv3-engine-id-stack-precondition` per Cisco IOS XE 17.12 SNMPv3 stack
  restrictions.
- **Read-only & non-executable**: `executable=false`, `deployable=false`,
  `deployment_allowed=false`, `hardware_verified=false`,
  `device_connection=none`, `device_writes_enabled=false`, `cli=null`,
  `deployment_artifact=null`.

## Assembly chapter states (`snmp-syslog-ntp`)

| Device / Plan | `required` | `applicability` | `status` |
| --- | --- | --- | --- |
| Unsupported family (`2960X`, `3850`, `C1000`, etc.) | `false` | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` |
| Supported (`9300` / `9200`), no telemetry planned | `false` | `NOT_APPLICABLE` | `NOT_APPLICABLE` |
| Supported (`9300` / `9200`), telemetry planned | `true` | `APPLICABLE` | `BLOCKED` |

## Issue #30 DHCP Relay license boundary

Re-checking Cisco IOS XE Dublin 17.12 `Configuring DHCP`
(`b_1712_ip_9300_cg/configuring_dhcp.html`) and the Catalyst 9300 Data Sheet
yielded no direct Cisco license-tier statement confirming whether `Network
Essentials` supports `ip helper-address` or requiring `Network Advantage`.

- `R30-DHCP-RELAY-LICENSE` remains `UNRESOLVED`.
- `l3-9300-dhcp-relay-v1` is unchanged.
- Production `dhcp-helper-address` candidates and the `dhcp-relay-issue-30`
  cross-layer check remain strictly fail-closed (`BLOCKED`).
- `telemetry_intent` and `cisco_review_bundle` surface this boundary explicitly
  via `dhcp_relay_boundary`.

## API routes (sync, read-only)

```text
GET /api/v1/events/{event_id}/plan-revisions/{revision_id}/assignments/{assignment_id}/telemetry-intent
GET .../telemetry-cli-candidates
GET .../telemetry-cli-validation
```

All three routes use `RawRequestBody` and `reject_undeclared_request`, emit
`X-Telemetry-Scope: full` only after integrity validation passes, and return
HTTP 409 `telemetry-platform-not-supported` for non-9300/9200 families.
