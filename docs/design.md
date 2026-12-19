# Phase 1 Design

## Event model

`Event` represents one normalized log entry.

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `source_type` | string | yes | `sshd`, `web`, or `windows` |
| `line_no` | integer | yes | Source line or CSV record number |
| `raw_line` | string | yes | Exact original line |
| `timestamp` | timezone-aware datetime | yes | Event time |
| `host` | string or null | no | Hostname or system name |
| `user` | string or null | no | Subject or target account |
| `src_ip` | string or null | no | Source address |
| `action` | string | yes | Normalized action such as `login_fail` |
| `status` | integer or string or null | no | HTTP status or other result |
| `method` | string or null | no | HTTP method |
| `path` | string or null | no | Request path |
| `user_agent` | string or null | no | Web client or process string |
| `extra` | mapping | no | Format-specific fields |

Serialization uses ISO 8601 timestamps and a mapping of every field.

## Rule model

Every rule in YAML contains:

- `id`: stable unique identifier.
- `name`: short human-readable name.
- `description`: what behavior the rule detects.
- `type`: `threshold-in-window`, `distinct-count`, `sequence`,
  `pattern-match`, `time-of-day`, or `chain`.
- `parameters`: rule-type-specific thresholds and grouping settings.
- `severity`: `low`, `medium`, `high`, or `critical`.
- `mitre`: `tactic`, `technique_id`, and `technique_name`.
- `recommendation`: defensive action to recommend.
- `references`: supporting URLs or documentation identifiers.

Example 1: threshold by source IP.

```yaml
id: SSH_BRUTE_FORCE
name: SSH brute-force threshold
description: Detects repeated SSH failures from one IP
type: threshold-in-window
parameters:
  action: login_fail
  source_type: sshd
  count: 10
  window_minutes: 5
  group_by: src_ip
severity: high
mitre:
  tactic: Credential Access
  technique_id: T1110.001
  technique_name: Password Guessing
recommendation: Review the source and block or rate-limit it if appropriate.
references:
  - https://attack.mitre.org/techniques/T1110/001/
```

Example 2: distinct-user password spraying.

```yaml
id: SSH_PASSWORD_SPRAY
name: SSH password spray
description: One source fails authentication against several distinct users
type: distinct-count
parameters:
  action: login_fail
  source_type: sshd
  distinct_field: user
  count: 5
  window_minutes: 10
  group_by: src_ip
severity: high
mitre:
  tactic: Credential Access
  technique_id: T1110.003
  technique_name: Password Spraying
recommendation: Investigate targeted accounts and enforce appropriate controls.
references:
  - https://attack.mitre.org/techniques/T1110/003/
```

Example 3: pattern-match web probing.

```yaml
id: WEB_ADMIN_PROBE
name: Administrative path probing
description: Detects requests for administrative paths
type: pattern-match
parameters:
  source_type: web
  field: path
  regex: "(?i)/(?:admin|administrator)(?:/|$)"
severity: medium
mitre:
  tactic: Reconnaissance
  technique_id: TODO-VERIFY
  technique_name: TODO-VERIFY
recommendation: Review source activity and ensure administrative surfaces require authentication.
references: []
```

Uncertain ATT&CK mappings use `TODO-VERIFY` and are recorded in
`docs/verify-mitre.md` in later phases.

## Finding model

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable finding identifier |
| `rule_id` | string | Rule that produced the finding |
| `rule_name` | string | Human-readable rule name |
| `severity` | string | Finding severity |
| `title` | string | Short finding summary |
| `description` | string | Finding explanation |
| `mitre` | mapping | Tactic and technique mapping |
| `recommendation` | string | Defensive recommendation |
| `evidence` | Evidence | Exact supporting events and computed values |
| `parent_finding_ids` | string list | Findings used by a chained rule |
| `timestamp` | timezone-aware datetime | Finding/detection time |
| `metadata` | mapping | Source IP, user, counts, and other context |

## Evidence and trace format

`Evidence` has `rule_id`, `event_refs` (line number, raw line, and parsed event
summary), `computed_values` (named values and units), and `parent_finding_ids`.
The engine retains this structure for `explain_why` and `explain_how`.

Example trace:

```text
rule_id: SSH_BRUTE_FORCE
computed_values:
  failure_count: 14
  window_minutes: 5
  group_value: 198.51.100.23
event_refs:
  - line_no: 8
    raw_line: "Oct 10 12:00:01 host sshd[10]: Failed password..."
parent_finding_ids: []
```

## Severity escalation

Initial severity comes from the rule YAML. Context may increase but never lowers
the configured severity. The engine escalates findings to `critical` when:

- the finding belongs to a chained rule (`CHAIN_*`);
- a successful SSH or Windows login follows repeated failures.

Risk summaries combine finding counts and severity scores per source IP and
per user. They are analyst indicators, not proof of compromise.

