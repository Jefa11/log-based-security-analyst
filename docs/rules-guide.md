# Writing and Tuning a Rule

1. Choose the rule type and add a new YAML entry under `kb/`:
   `threshold-in-window`, `distinct-count`, `sequence`, `pattern-match`,
   `time-of-day`, or `chain`.
2. Supply every required field: `id`, `name`, `description`, `type`,
   `parameters`, `severity`, `mitre`, `recommendation`, and `references`.
3. Keep rule IDs unique and stable. Use a new ID when changing detection
   semantics.
4. Use the existing MITRE techniques only when the mapping is supported. If
   uncertain, use `TODO-VERIFY` and add the rule to `docs/verify-mitre.md`.
5. Run `python cli.py validate-rules`.
6. Run `python tools/evaluate.py` and inspect precision/recall.
7. No engine code change is required for an ordinary declarative rule.

Example:

```yaml
rules:
  - id: MY_NEW_PATTERN
    name: Suspicious path pattern
    description: Detects a custom prohibited path.
    type: pattern-match
    parameters:
      source_type: web
      field: path
      regex: "(?i)/blocked/"
    severity: medium
    mitre:
      tactic: Discovery
      technique_id: TODO-VERIFY
      technique_name: TODO-VERIFY
    recommendation: Review the request and application access controls.
    references: []
```
