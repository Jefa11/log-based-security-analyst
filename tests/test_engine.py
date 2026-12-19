import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from engine.engine import run_engine
from kb.loader import load_rule_directory
from models import Event, Rule
from parsers.detect import parse_file


ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc


def event(line_no, action, ip="203.0.113.10", user="admin", path="/",
          agent="Mozilla/5.0", source="sshd", status=None, minute=0):
    return Event(
        source_type=source,
        line_no=line_no,
        raw_line=f"line-{line_no}",
        timestamp=datetime(2026, 5, 18, 12, minute, tzinfo=UTC),
        src_ip=ip,
        user=user,
        action=action,
        status=status,
        path=path,
        user_agent=agent,
    )


def rule(rule_id, rule_type, parameters, severity="high"):
    return Rule(
        id=rule_id,
        name=rule_id,
        description="Test rule",
        type=rule_type,
        parameters=parameters,
        severity=severity,
        mitre={"tactic": "Test", "technique_id": "T0001", "technique_name": "Test"},
        recommendation="Investigate.",
        references=[],
    )


def test_threshold_in_window():
    threshold = rule("THRESHOLD", "threshold-in-window", {
        "source_type": "sshd", "action": "login_fail",
        "count": 3, "window_minutes": 5, "group_by": "src_ip",
    })
    events = [event(i, "login_fail", minute=i) for i in range(1, 4)]
    findings = run_engine([threshold], events)
    assert len(findings) == 1
    assert findings[0].evidence.computed_values["event_count"] == 3
    assert len(findings[0].evidence.event_refs) == 3


def test_distinct_count():
    distinct = rule("DISTINCT", "distinct-count", {
        "source_type": "sshd", "action": "login_fail",
        "distinct_field": "user", "count": 3,
        "window_minutes": 5, "group_by": "src_ip",
    })
    events = [event(i, "login_fail", user=user, minute=i) for i, user in enumerate(("a", "b", "c"))]
    findings = run_engine([distinct], events)
    assert len(findings) == 1
    assert findings[0].evidence.computed_values["distinct_count"] == 3


def test_sequence():
    sequence = rule("SEQUENCE", "sequence", {
        "source_type": "sshd", "failure_action": "login_fail",
        "success_action": "login_success", "failure_count": 2,
        "window_minutes": 5, "group_by": "src_ip",
    })
    events = [
        event(1, "login_fail", minute=1),
        event(2, "login_fail", minute=2),
        event(3, "login_success", minute=3),
    ]
    findings = run_engine([sequence], events)
    assert len(findings) == 1
    assert findings[0].evidence.computed_values["failure_count"] == 2


def test_pattern_match():
    pattern = rule("PATTERN", "pattern-match", {
        "source_type": "web", "field": "path", "regex": r"(?i)/admin",
    })
    finding_event = event(
        1, "http_request", source="web", path="/admin/users", minute=1,
    )
    findings = run_engine([pattern], [finding_event])
    assert len(findings) == 1
    assert findings[0].evidence.computed_values["matched_value"] == "/admin/users"


def test_time_of_day():
    timer = rule("OFF_HOURS", "time-of-day", {
        "source_type": "sshd", "action": "login_success",
        "user": "admin", "start_hour": 8, "end_hour": 18,
    })
    finding_event = Event(
        source_type="sshd", line_no=1, raw_line="off-hours",
        timestamp=datetime(2026, 5, 18, 2, 0, tzinfo=UTC),
        src_ip="203.0.113.10", user="admin", action="login_success",
    )
    findings = run_engine([timer], [finding_event])
    assert len(findings) == 1
    assert findings[0].evidence.computed_values["hour"] == 2


def test_chained_rule():
    parent = rule("PARENT", "threshold-in-window", {
        "source_type": "sshd", "action": "login_fail",
        "count": 2, "window_minutes": 5, "group_by": "src_ip",
    })
    derived = rule("DERIVED", "sequence", {
        "source_type": "sshd", "failure_action": "login_fail",
        "success_action": "login_success", "failure_count": 2,
        "window_minutes": 5, "group_by": "src_ip",
    })
    chain = rule("CHAIN", "chain", {
        "parent_rule_id": "PARENT", "correlate_field": "src_ip",
        "window_minutes": 15, "derived_from": "DERIVED",
    })
    events = [
        event(1, "login_fail", minute=1),
        event(2, "login_fail", minute=2),
        event(3, "login_success", minute=3),
    ]
    findings = run_engine([parent, derived, chain], events)
    chained = [finding for finding in findings if finding.rule_id == "CHAIN"]
    assert len(chained) == 1
    assert set(chained[0].parent_finding_ids)
    assert len(chained[0].evidence.event_refs) >= 3


def test_generated_scenario_detected_rule_ids_and_precision_recall():
    rules = load_rule_directory(ROOT / "kb")
    events = []
    for filename in ("auth.log", "access.log", "windows_security.csv"):
        _, parsed, malformed = parse_file(ROOT / "data" / filename)
        assert malformed == 0
        events.extend(parsed)

    findings = run_engine(rules, events)
    detected = {finding.rule_id for finding in findings}

    truth = json.loads(
        (ROOT / "data" / "ground_truth.json").read_text(encoding="utf-8")
    )
    expected = {attack["expected_rule_id"] for attack in truth["attacks"]}
    recalled = expected & detected
    recall = len(recalled) / len(expected)
    precision = len(recalled) / len(detected) if detected else 0.0

    assert recall == 1.0, (expected - detected, sorted(detected))
    assert precision >= 0.60


def test_100k_events_finish_in_reasonable_time():
    threshold = rule("PERF", "threshold-in-window", {
        "source_type": "sshd", "action": "login_fail",
        "count": 3000, "window_minutes": 60, "group_by": "src_ip",
    })
    base = datetime(2026, 5, 18, 12, 0, tzinfo=UTC)
    events = [
        Event(
            source_type="sshd", line_no=i, raw_line=f"line-{i}",
            timestamp=base + timedelta(seconds=i),
            src_ip="203.0.113.10", action="login_fail",
        )
        for i in range(100_000)
    ]
    started = time.perf_counter()
    findings = run_engine([threshold], events)
    elapsed = time.perf_counter() - started
    assert findings
    assert elapsed < 10.0, elapsed
