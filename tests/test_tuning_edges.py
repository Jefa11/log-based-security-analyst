from datetime import datetime, timezone
from pathlib import Path

from engine.engine import run_engine
from engine.tuning import apply_rule_tuning, load_tuning
from models import Event, Rule


UTC = timezone.utc


def make_rule(rule_id="TEST_THRESHOLD", count=3):
    return Rule(
        id=rule_id,
        name=rule_id,
        description="Test",
        type="threshold-in-window",
        parameters={
            "source_type": "sshd",
            "action": "login_fail",
            "count": count,
            "window_minutes": 5,
            "group_by": "src_ip",
        },
        severity="high",
        mitre={"tactic": "Test", "technique_id": "T0001",
               "technique_name": "Test"},
        recommendation="Review.",
        references=[],
    )


def event(line_no, ip="203.0.113.10", user="admin", minute=0):
    return Event(
        source_type="sshd",
        line_no=line_no,
        raw_line=f"line {line_no}",
        timestamp=datetime(2026, 5, 18, 12, minute, tzinfo=UTC),
        src_ip=ip,
        user=user,
        action="login_fail",
    )


def test_allowlist_ignores_ip():
    tuning = {
        "allowlist": {"ips": ["203.0.113.10"], "users": [], "paths": []},
        "rules": {},
    }
    findings = run_engine([make_rule(count=2)],
                          [event(1), event(2, minute=1)], tuning=tuning)
    assert findings == []


def test_allowlist_ignores_user():
    tuning = {
        "allowlist": {"ips": [], "users": ["admin"], "paths": []},
        "rules": {},
    }
    findings = run_engine([make_rule(count=2)],
                          [event(1), event(2, minute=1)], tuning=tuning)
    assert findings == []


def test_disable_and_parameter_override():
    rule = make_rule(count=10)
    config = {
        "allowlist": {"ips": [], "users": [], "paths": []},
        "rules": {
            "TEST_THRESHOLD": {
                "enabled": True,
                "parameters": {"count": 2},
            },
        },
    }
    tuned = apply_rule_tuning([rule], config)
    assert tuned[0].parameters["count"] == 2

    config["rules"]["TEST_THRESHOLD"]["enabled"] = False
    assert apply_rule_tuning([rule], config) == []


def test_empty_single_event_and_duplicate_lines():
    rule = make_rule(count=1)
    assert run_engine([rule], []) == []
    findings = run_engine([rule], [event(1), event(1, minute=0)])
    assert len(findings) == 1


def test_unsorted_timestamps_are_sorted():
    rule = make_rule(count=2)
    events = [event(2, minute=2), event(1, minute=1)]
    findings = run_engine([rule], events)
    assert len(findings) == 1


def test_invalid_tuning_config_reports_problem(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text(
        "allowlist:\n  ips: not-a-list\n",
        encoding="utf-8",
    )
    try:
        load_tuning(path)
    except ValueError as exc:
        assert "allowlist.ips" in str(exc)
    else:
        raise AssertionError("Invalid tuning config was accepted")
