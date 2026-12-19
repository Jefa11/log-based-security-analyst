from collections import defaultdict
from typing import Iterable, Mapping

from models import Finding


SEVERITY_SCORE = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def risk_summary(findings: Iterable[Finding]) -> Mapping[str, object]:
    by_ip = defaultdict(list)
    by_user = defaultdict(list)
    for finding in findings:
        ip = finding.metadata.get("src_ip")
        user = finding.metadata.get("user")
        if ip not in (None, "unknown"):
            by_ip[str(ip)].append(finding)
        if isinstance(user, (str, list, tuple)):
            users = [user] if isinstance(user, str) else user
            for value in users:
                if value not in (None, "unknown"):
                    by_user[str(value)].append(finding)

    def summarize(grouped):
        result = []
        for key, items in grouped.items():
            result.append({
                "key": key,
                "finding_count": len(items),
                "critical_count": sum(item.severity == "critical" for item in items),
                "risk_score": sum(SEVERITY_SCORE.get(item.severity.lower(), 0) for item in items),
                "rule_ids": sorted({item.rule_id for item in items}),
            })
        return sorted(
            result,
            key=lambda item: (-item["risk_score"], -item["finding_count"], item["key"]),
        )

    return {
        "by_source_ip": summarize(by_ip),
        "by_user": summarize(by_user),
    }
