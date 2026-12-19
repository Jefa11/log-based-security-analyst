from datetime import datetime, timezone

from models import Evidence, Finding
from ui.data import (
    filter_findings,
    findings_table,
    mitre_breakdown,
    severity_counts,
    timeline_data,
    top_attackers,
)


UTC = timezone.utc


def finding(finding_id, severity="high", ip="203.0.113.10", user="admin",
            technique="T1110"):
    return Finding(
        id=finding_id,
        rule_id=finding_id,
        rule_name=finding_id,
        severity=severity,
        title=finding_id,
        description="Test",
        mitre={"tactic": "Test", "technique_id": technique,
               "technique_name": "Test Technique"},
        recommendation="Review.",
        evidence=Evidence(rule_id=finding_id),
        timestamp=datetime(2026, 5, 18, 12, 0, tzinfo=UTC),
        metadata={"src_ip": ip, "user": user},
    )


def test_filter_findings_combined():
    items = [
        finding("A", "high", "203.0.113.10", "admin", "T1110"),
        finding("B", "critical", "198.51.100.66", "deploy", "T1078"),
    ]
    result = filter_findings(
        items,
        severities={"critical"},
        techniques={"T1078"},
        source_ips={"198.51.100.66"},
        users={"deploy"},
    )
    assert [item.id for item in result] == ["B"]


def test_severity_counts():
    counts = severity_counts([
        finding("A", "high"),
        finding("B", "high"),
        finding("C", "critical"),
    ])
    assert counts == {"low": 0, "medium": 0, "high": 2, "critical": 1}


def test_timeline_is_sorted():
    first = finding("A")
    second = finding("B")
    second = Finding(
        **{**second.to_dict(), "timestamp": "2026-05-18T11:00:00+00:00",
           "evidence": second.evidence}
    )
    # Rebuild through the dataclass constructor to keep timestamp typed.
    second = Finding(
        id=second.id, rule_id=second.rule_id, rule_name=second.rule_name,
        severity=second.severity, title=second.title,
        description=second.description, mitre=second.mitre,
        recommendation=second.recommendation, evidence=second.evidence,
        timestamp=datetime(2026, 5, 18, 11, 0, tzinfo=UTC),
        metadata=second.metadata,
    )
    rows = timeline_data([first, second])
    assert rows[0]["rule_id"] == "B"
    assert rows[1]["rule_id"] == "A"


def test_top_attackers_and_mitre_breakdown():
    items = [
        finding("A", "high", "203.0.113.10", "admin", "T1110"),
        finding("B", "critical", "203.0.113.10", "admin", "T1078"),
        finding("C", "medium", "198.51.100.7", "bob", "T1110"),
    ]
    attackers = top_attackers(items)
    assert attackers[0]["source_ip"] == "203.0.113.10"
    assert attackers[0]["risk_score"] == 7
    breakdown = mitre_breakdown(items)
    assert breakdown[0]["technique_id"] in {"T1110", "T1078"}
    assert sum(row["count"] for row in breakdown) == 3


def test_findings_table_shape():
    row = findings_table([finding("A")])[0]
    assert row["finding_id"] == "A"
    assert row["technique"] == "T1110"
    assert row["source_ip"] == "203.0.113.10"
