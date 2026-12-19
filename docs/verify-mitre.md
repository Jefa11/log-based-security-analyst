# MITRE ATT&CK Verification

Mappings marked `TODO-VERIFY` must be checked against
https://attack.mitre.org before they are considered final.

## Rules requiring verification

| Rule ID | Proposed mapping | Verification needed |
|---|---|---|
| `SSH_CREDENTIAL_STUFFING_DISTINCT_USER` | Credential stuffing-style failures | Confirm the most appropriate sub-technique for distinct-account credential reuse indicators |
| `WEB_PATH_TRAVERSAL` | Path traversal / file discovery | Confirm a technique or sub-technique for this observed web file-access attempt |

## Final review status

The remaining mappings above are unresolved intentionally. They must not be
replaced with an inferred ATT&CK ID; the project will retain `TODO-VERIFY`
until the mappings are checked against the authoritative site.


