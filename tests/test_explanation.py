from datetime import datetime, timezone

from engine.explanation import (
    escalate_severity,
    explain_how,
    explain_how_text,
    explain_why,
    explain_why_text,
)
from engine.risk import risk_summary
from models import Evidence, Finding


UTC = timezone.utc


def finding(rule_id, severity="high", parents=None, metadata=None):
    evidence = Evidence(
        rule_id=rule_id,
        event_refs=[{
            "line_no": 12,
            "raw_line": "May 18 12:00:00 host sshd[42]: Failed password",
            "timestamp": "2026-05-18T12:00:00+00:00",
        }],
        computed_values={
            "failure_count": 10,
            "window_minutes": 5,
            "condition": "10 failures in 5 minutes",
        },
        parent_finding_ids=list(parents or []),
    )
    return Finding(
        id=finding_id(rule_id),
        rule_id=rule_id,
        rule_name=f"{rule_id} name",
        severity=severity,
        title=f"{rule_id} title",
        description=f"{rule_id} description",
        mitre={
            "tactic": "Credential Access",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
        },
        recommendation="Investigate the source.",
        evidence=evidence,
        parent_finding_ids=list(parents or []),
        timestamp=datetime(2026, 5, 18, 12, 0, tzinfo=UTC),
        metadata=metadata or {"src_ip": "203.0.113.10", "user": "admin"},
    )


def finding_id(rule_id):
    return f"finding-{rule_id}"


def test_explain_why_text_snapshot():
    result = finding("SSH_BRUTE_FORCE")
    text = explain_why_text(result)
    assert text == (
        "Rule SSH_BRUTE_FORCE (SSH_BRUTE_FORCE name) fired.\n"
        "Condition: 10 failures in 5 minutes\n"
        "Computed values: failure_count=10, window_minutes=5\n"
        "Evidence line 12: May 18 12:00:00 host sshd[42]: Failed password\n"
        "MITRE mapping: Credential Access / T1110 Brute Force\n"
        "Severity: high\n"
        "Recommendation: Investigate the source.\n"
        "This finding is an indicator, not proof of compromise."
    )


def test_explain_why_structured():
    result = explain_why(finding("SSH_BRUTE_FORCE"))
    assert result["rule"]["id"] == "SSH_BRUTE_FORCE"
    assert result["evidence_lines"][0]["line_no"] == 12
    assert result["computed_values"]["failure_count"] == 10


def test_three_representative_explanation_snapshots():
    samples = {
        "WINDOWS_ACCOUNT_CREATED": "rule is high severity",
        "WEB_SQL_INJECTION": "rule is high severity",
        "OFF_HOURS_ADMIN_LOGIN": "rule is medium severity",
    }
    for rule_id, expected in samples.items():
        text = explain_why_text(finding(rule_id, severity="high"))
        assert f"Rule {rule_id}" in text
        assert "evidence, not proof" not in text.lower()
        assert "This finding is an indicator, not proof of compromise." in text


def test_explain_how_chain_derivation():
    parent = finding("SSH_BRUTE_FORCE")
    child = finding(
        "CHAIN_COMPROMISE_AFTER_SSH_SUCCESS",
        severity="high",
        parents=[parent.id],
    )
    structured = explain_how(child, [parent, child])
    assert structured["rule_id"] == "CHAIN_COMPROMISE_AFTER_SSH_SUCCESS"
    assert structured["parents"][0]["rule_id"] == "SSH_BRUTE_FORCE"

    text = explain_how_text(child, [parent, child])
    assert "CHAIN_COMPROMISE_AFTER_SSH_SUCCESS" in text
    assert "Derived from:" in text
    assert "SSH_BRUTE_FORCE" in text


def test_context_escalates_success_after_failures_to_critical():
    result = escalate_severity(
        finding("SSH_SUCCESS_AFTER_FAILURES", severity="high")
    )
    assert result.severity == "critical"


def test_context_escalates_chained_rule_to_critical():
    result = escalate_severity(
        finding("CHAIN_WINDOWS_POST_FAILOVER_COMPROMISE", severity="medium")
    )
    assert result.severity == "critical"


def test_risk_summary_by_ip_and_user():
    findings = [
        finding("SSH_BRUTE_FORCE", severity="high"),
        finding("CHAIN_COMPROMISE_AFTER_SSH_SUCCESS", severity="critical"),
    ]
    summary = risk_summary(findings)
    assert summary["by_source_ip"][0]["key"] == "203.0.113.10"
    assert summary["by_source_ip"][0]["finding_count"] == 2
    assert summary["by_source_ip"][0]["risk_score"] == 7
    assert summary["by_user"][0]["key"] == "admin"
    assert summary["by_user"][0]["finding_count"] == 2
