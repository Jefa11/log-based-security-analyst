from dataclasses import replace
from typing import Dict, Iterable, List, Mapping, Sequence

from models import Finding


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def escalate_severity(finding: Finding) -> Finding:
    severity = finding.severity.lower()
    rule_id = finding.rule_id
    if (
        rule_id.startswith("CHAIN_")
        or rule_id in {
            "SSH_SUCCESS_AFTER_FAILURES",
            "WINDOWS_SUCCESS_AFTER_FAILURES",
        }
    ):
        severity = "critical"
    return replace(finding, severity=severity)


def explain_why(finding: Finding) -> Dict[str, object]:
    values = finding.evidence.computed_values
    condition = values.get("condition", finding.description)
    event_refs = finding.evidence.event_refs
    why = {
        "finding_id": finding.id,
        "rule": {
            "id": finding.rule_id,
            "name": finding.rule_name,
            "description": finding.description,
        },
        "condition": str(condition),
        "computed_values": dict(values),
        "evidence_lines": [
            {
                "line_no": ref.get("line_no"),
                "raw_line": ref.get("raw_line"),
                "timestamp": ref.get("timestamp"),
            }
            for ref in event_refs
        ],
        "mitre": dict(finding.mitre),
        "recommendation": finding.recommendation,
        "severity": finding.severity,
        "indicator_disclaimer": "This finding is an indicator, not proof of compromise.",
    }
    return why


def explain_why_text(finding: Finding) -> str:
    why = explain_why(finding)
    values = ", ".join(
        f"{key}={value}"
        for key, value in why["computed_values"].items()
        if key != "condition"
    )
    lines = [
        f'Rule {finding.rule_id} ({finding.rule_name}) fired.',
        f'Condition: {why["condition"]}',
    ]
    if values:
        lines.append(f"Computed values: {values}")
    lines.extend(
        f'Evidence line {ref["line_no"]}: {ref["raw_line"]}'
        for ref in why["evidence_lines"]
    )
    lines.append(
        "MITRE mapping: "
        f'{finding.mitre["tactic"]} / '
        f'{finding.mitre["technique_id"]} '
        f'{finding.mitre["technique_name"]}'
    )
    lines.append(f"Severity: {finding.severity}")
    lines.append(f"Recommendation: {finding.recommendation}")
    lines.append("This finding is an indicator, not proof of compromise.")
    return "\n".join(lines)


def explain_how(
    finding: Finding,
    all_findings: Sequence[Finding],
) -> Dict[str, object]:
    by_id = {item.id: item for item in all_findings}

    def derive(item: Finding) -> Dict[str, object]:
        parent_ids = list(item.parent_finding_ids)
        if not parent_ids:
            return {
                "finding_id": item.id,
                "rule_id": item.rule_id,
                "rule_name": item.rule_name,
                "parents": [],
                "condition": item.evidence.computed_values.get(
                    "condition", item.description
                ),
            }
        return {
            "finding_id": item.id,
            "rule_id": item.rule_id,
            "rule_name": item.rule_name,
            "condition": item.evidence.computed_values.get(
                "condition", item.description
            ),
            "parents": [
                derive(by_id[parent_id])
                for parent_id in parent_ids
                if parent_id in by_id
            ],
        }

    return derive(finding)


def explain_how_text(
    finding: Finding,
    all_findings: Sequence[Finding],
) -> str:
    def render(item: Finding, depth: int = 0) -> List[str]:
        indent = "  " * depth
        condition = item.evidence.computed_values.get(
            "condition", item.description
        )
        lines = [
            f"{indent}{item.rule_id}: {item.rule_name}",
            f"{indent}Condition: {condition}",
        ]
        for parent_id in item.parent_finding_ids:
            parent = next(
                (candidate for candidate in all_findings if candidate.id == parent_id),
                None,
            )
            if parent is not None:
                lines.append(f"{indent}Derived from:")
                lines.extend(render(parent, depth + 1))
        return lines

    return "\n".join(render(finding))
