from collections import Counter, defaultdict
from typing import Iterable, Mapping, Sequence

from models import Finding


SEVERITY_ORDER = ("low", "medium", "high", "critical")


def filter_findings(
    findings: Iterable[Finding],
    severities: Iterable[str] = (),
    techniques: Iterable[str] = (),
    source_ips: Iterable[str] = (),
    users: Iterable[str] = (),
) -> list:
    severity_set = set(severities)
    technique_set = set(techniques)
    ip_set = set(source_ips)
    user_set = set(users)
    result = []
    for finding in findings:
        if severity_set and finding.severity not in severity_set:
            continue
        technique_id = finding.mitre.get("technique_id", "")
        if technique_set and technique_id not in technique_set:
            continue
        ip = finding.metadata.get("src_ip")
        if ip_set and ip not in ip_set:
            continue
        finding_users = finding.metadata.get("user")
        if isinstance(finding_users, str):
            finding_users = [finding_users]
        elif finding_users is None:
            finding_users = []
        elif not isinstance(finding_users, (list, tuple, set)):
            finding_users = [finding_users]
        if user_set and not user_set.intersection(set(str(value) for value in finding_users)):
            continue
        result.append(finding)
    return result


def severity_counts(findings: Iterable[Finding]) -> Mapping[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {severity: counts.get(severity, 0) for severity in SEVERITY_ORDER}


def timeline_data(findings: Iterable[Finding]) -> list:
    rows = []
    for finding in findings:
        rows.append({
            "timestamp": finding.timestamp.isoformat(),
            "severity": finding.severity,
            "rule_id": finding.rule_id,
            "technique": finding.mitre.get("technique_id", ""),
        })
    return sorted(rows, key=lambda row: row["timestamp"])


def top_attackers(findings: Iterable[Finding], limit: int = 10) -> list:
    grouped = defaultdict(list)
    severity_score = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    for finding in findings:
        ip = finding.metadata.get("src_ip")
        if ip not in (None, "unknown"):
            grouped[str(ip)].append(finding)
    rows = []
    for ip, items in grouped.items():
        rows.append({
            "source_ip": ip,
            "finding_count": len(items),
            "risk_score": sum(severity_score.get(item.severity.lower(), 0) for item in items),
            "critical_count": sum(item.severity.lower() == "critical" for item in items),
        })
    return sorted(rows, key=lambda row: (-row["risk_score"], -row["finding_count"], row["source_ip"]))[:limit]


def mitre_breakdown(findings: Iterable[Finding]) -> list:
    counts = Counter()
    names = {}
    for finding in findings:
        technique_id = finding.mitre.get("technique_id", "UNKNOWN")
        technique_name = finding.mitre.get("technique_name", "")
        counts[technique_id] += 1
        names[technique_id] = technique_name
    return [
        {
            "technique_id": technique_id,
            "technique_name": names[technique_id],
            "count": count,
        }
        for technique_id, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def findings_table(findings: Iterable[Finding]) -> list:
    rows = []
    for finding in findings:
        user = finding.metadata.get("user", "")
        if isinstance(user, (list, tuple, set)):
            user = ", ".join(str(value) for value in user)
        rows.append({
            "finding_id": finding.id,
            "timestamp": finding.timestamp.isoformat(),
            "severity": finding.severity,
            "rule_id": finding.rule_id,
            "title": finding.title,
            "technique": finding.mitre.get("technique_id", ""),
            "source_ip": finding.metadata.get("src_ip", ""),
            "user": user,
        })
    return rows
