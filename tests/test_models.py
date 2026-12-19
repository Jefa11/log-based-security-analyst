from datetime import datetime, timezone

from models import Event, Evidence, Finding, Rule


def test_event_construction_and_serialization():
    event = Event(
        source_type="sshd",
        line_no=7,
        raw_line="Failed password",
        timestamp=datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc),
        src_ip="203.0.113.10",
        action="login_fail",
        extra={"protocol": "ssh2"},
    )

    encoded = event.to_dict()
    decoded = Event.from_dict(encoded)

    assert decoded == event
    assert encoded["timestamp"] == "2026-01-02T03:04:00+00:00"


def test_rule_construction_and_serialization():
    rule = Rule(
        id="SSH_BRUTE_FORCE",
        name="SSH brute force",
        description="Repeated failures",
        type="threshold-in-window",
        parameters={"count": 10, "window_minutes": 5, "group_by": "src_ip"},
        severity="high",
        mitre={"tactic": "Credential Access", "technique_id": "T1110.001",
               "technique_name": "Password Guessing"},
        recommendation="Review the source.",
        references=["https://attack.mitre.org/techniques/T1110/001/"],
    )

    assert Rule.from_dict(rule.to_dict()) == rule


def test_evidence_construction_and_serialization():
    evidence = Evidence(
        rule_id="SSH_BRUTE_FORCE",
        event_refs=[{"line_no": 7, "raw_line": "Failed password"}],
        computed_values={"failure_count": 12, "window_minutes": 5},
        parent_finding_ids=[],
    )

    assert Evidence.from_dict(evidence.to_dict()) == evidence


def test_finding_construction_and_serialization():
    timestamp = datetime(2026, 1, 2, 3, 9, tzinfo=timezone.utc)
    evidence = Evidence(rule_id="SSH_BRUTE_FORCE")
    finding = Finding(
        id="finding-1",
        rule_id="SSH_BRUTE_FORCE",
        rule_name="SSH brute force",
        severity="high",
        title="Brute force detected",
        description="12 failures in 5 minutes",
        mitre={"tactic": "Credential Access", "technique_id": "T1110.001",
               "technique_name": "Password Guessing"},
        recommendation="Review the source.",
        evidence=evidence,
        timestamp=timestamp,
        metadata={"src_ip": "203.0.113.10"},
    )

    assert Finding.from_dict(finding.to_dict()) == finding
