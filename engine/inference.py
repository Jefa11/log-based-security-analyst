import re
import uuid
from collections import defaultdict, deque
from datetime import timedelta
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

from models import Evidence, Event, Finding, Rule


def _event_ref(event) -> Dict[str, object]:
    if isinstance(event, Mapping):
        return dict(event)
    return {
        "line_no": event.line_no,
        "raw_line": event.raw_line,
        "source_type": event.source_type,
        "timestamp": event.timestamp.isoformat(),
    }


def _finding(
    rule: Rule,
    timestamp,
    evidence_events: Sequence[Event],
    computed_values: Mapping[str, object],
    metadata: Mapping[str, object],
    parent_ids: Optional[Sequence[str]] = None,
) -> Finding:
    evidence = Evidence(
        rule_id=rule.id,
        event_refs=[_event_ref(event) for event in evidence_events],
        computed_values=dict(computed_values),
        parent_finding_ids=list(parent_ids or []),
    )
    key = "|".join([str(event.get("line_no") if isinstance(event, Mapping)
                      else event.line_no) for event in evidence_events])
    return Finding(
        id=f"{rule.id}:{uuid.uuid5(uuid.NAMESPACE_URL, key + rule.id)}",
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        title=rule.name,
        description=rule.description,
        mitre=dict(rule.mitre),
        recommendation=rule.recommendation,
        evidence=evidence,
        parent_finding_ids=list(parent_ids or []),
        timestamp=timestamp,
        metadata=dict(metadata),
    )


def _filtered_events(events: Iterable[Event], rule: Rule) -> List[Event]:
    parameters = rule.parameters
    source_type = parameters.get("source_type")
    action = parameters.get("action")
    status = parameters.get("status")
    result = []
    for event in events:
        if source_type and event.source_type != source_type:
            continue
        if action and event.action != action:
            continue
        if status is not None and str(event.status) != str(status):
            continue
        result.append(event)
    return result


def _group_value(event: Event, field: str):
    return getattr(event, field, None) or "unknown"


def evaluate_threshold(rule: Rule, events: Sequence[Event]) -> List[Finding]:
    p = rule.parameters
    count = int(p["count"])
    minutes = int(p["window_minutes"])
    group_field = p.get("group_by", "src_ip")
    window = timedelta(minutes=minutes)
    grouped = defaultdict(list)
    for event in sorted(_filtered_events(events, rule), key=lambda item: item.timestamp):
        grouped[_group_value(event, group_field)].append(event)

    findings = []
    for group, group_events in grouped.items():
        left = 0
        emitted_end = set()
        for right, event in enumerate(group_events):
            while left <= right and event.timestamp - group_events[left].timestamp > window:
                left += 1
            window_events = group_events[left:right + 1]
            if len(window_events) >= count and right not in emitted_end:
                finding = _finding(
                    rule,
                    event.timestamp,
                    window_events,
                    {
                        "event_count": len(window_events),
                        "window_minutes": minutes,
                        "group_field": group_field,
                        "group_value": group,
                        "condition": f"{len(window_events)} matching events in {minutes} minutes",
                    },
                    {group_field: group},
                )
                findings.append(finding)
                emitted_end.update(range(right, len(group_events)))
    return findings


def evaluate_distinct(rule: Rule, events: Sequence[Event]) -> List[Finding]:
    p = rule.parameters
    count = int(p["count"])
    minutes = int(p["window_minutes"])
    window = timedelta(minutes=minutes)
    group_field = p.get("group_by", "src_ip")
    distinct_field = p["distinct_field"]
    grouped = defaultdict(list)
    for event in sorted(_filtered_events(events, rule), key=lambda item: item.timestamp):
        grouped[_group_value(event, group_field)].append(event)

    findings = []
    for group, group_events in grouped.items():
        left = 0
        emitted = False
        for right, event in enumerate(group_events):
            while left <= right and event.timestamp - group_events[left].timestamp > window:
                left += 1
            window_events = group_events[left:right + 1]
            values = sorted({
                str(_group_value(window_event, distinct_field))
                for window_event in window_events
                if _group_value(window_event, distinct_field) != "unknown"
            })
            if len(values) >= count and not emitted:
                findings.append(_finding(
                    rule,
                    event.timestamp,
                    window_events,
                    {
                        "distinct_count": len(values),
                        "distinct_values": values,
                        "window_minutes": minutes,
                        "group_field": group_field,
                        "group_value": group,
                        "condition": f"{len(values)} distinct {distinct_field} values in {minutes} minutes",
                    },
                    {group_field: group, distinct_field: values},
                ))
                emitted = True
    return findings


def evaluate_sequence(rule: Rule, events: Sequence[Event]) -> List[Finding]:
    p = rule.parameters
    failure_action = p["failure_action"]
    success_action = p["success_action"]
    failure_count = int(p["failure_count"])
    minutes = int(p["window_minutes"])
    window = timedelta(minutes=minutes)
    group_field = p.get("group_by", "src_ip")
    by_group = defaultdict(list)
    relevant = [
        event for event in events
        if event.source_type == p.get("source_type")
        and event.action in {failure_action, success_action}
    ]
    for event in sorted(relevant, key=lambda item: item.timestamp):
        by_group[_group_value(event, group_field)].append(event)

    findings = []
    for group, group_events in by_group.items():
        failures = deque()
        emitted_success_ids = set()
        for event in group_events:
            if event.action == failure_action:
                failures.append(event)
                while failures and event.timestamp - failures[0].timestamp > window:
                    failures.popleft()
            elif event.action == success_action and len(failures) >= failure_count:
                if event.raw_line not in emitted_success_ids:
                    evidence = list(failures) + [event]
                    findings.append(_finding(
                        rule,
                        event.timestamp,
                        evidence,
                        {
                            "failure_count": len(failures),
                            "window_minutes": minutes,
                            "success_time": event.timestamp.isoformat(),
                            "group_field": group_field,
                            "group_value": group,
                            "condition": f"{len(failures)} failures followed by success in {minutes} minutes",
                        },
                        {group_field: group, "user": event.user},
                    ))
                    emitted_success_ids.add(event.raw_line)
    return findings


def evaluate_pattern(rule: Rule, events: Sequence[Event]) -> List[Finding]:
    p = rule.parameters
    field = p["field"]
    try:
        pattern = re.compile(p["regex"])
    except re.error as exc:
        raise ValueError(f"rule {rule.id}: invalid regex: {exc}") from exc
    findings = []
    for event in sorted(_filtered_events(events, rule), key=lambda item: item.timestamp):
        value = getattr(event, field, None)
        if value is not None and pattern.search(str(value)):
            findings.append(_finding(
                rule,
                event.timestamp,
                [event],
                {
                    "field": field,
                    "matched_value": str(value),
                    "regex": p["regex"],
                    "condition": f"{field} matches pattern",
                },
                {field: value, "src_ip": event.src_ip},
            ))
    return findings


def evaluate_time_of_day(rule: Rule, events: Sequence[Event]) -> List[Finding]:
    p = rule.parameters
    start = int(p["start_hour"])
    end = int(p["end_hour"])
    user_filter = p.get("user")
    findings = []
    for event in sorted(_filtered_events(events, rule), key=lambda item: item.timestamp):
        hour = event.timestamp.hour
        outside = hour < start or hour >= end
        if outside and (not user_filter or event.user == user_filter):
            findings.append(_finding(
                rule,
                event.timestamp,
                [event],
                {
                    "hour": hour,
                    "working_hours": f"{start:02d}:00-{end:02d}:00",
                    "condition": f"activity at {hour:02d}:xx outside working hours",
                },
                {"src_ip": event.src_ip, "user": event.user},
            ))
    return findings


def evaluate_chain(rule: Rule, findings: Sequence[Finding]) -> List[Finding]:
    p = rule.parameters
    parent_id = p["parent_rule_id"]
    derived_id = p.get("derived_from")
    correlate_field = p["correlate_field"]
    minutes = int(p["window_minutes"])
    window = timedelta(minutes=minutes)

    parents = [finding for finding in findings if finding.rule_id == parent_id]
    derived = [
        finding for finding in findings
        if derived_id and finding.rule_id == derived_id
    ]
    result = []
    for child in derived:
        for parent in parents:
            parent_value = parent.metadata.get(correlate_field)
            child_value = child.metadata.get(correlate_field)
            if parent_value != child_value or parent_value in (None, "unknown"):
                continue
            delta = child.timestamp - parent.timestamp
            if timedelta(0) <= delta <= window:
                chain_event_refs = []
                for source in (parent, child):
                    chain_event_refs.extend(source.evidence.event_refs)
                result.append(_finding(
                    rule,
                    child.timestamp,
                    chain_event_refs,
                    {
                        "correlate_field": correlate_field,
                        "correlate_value": parent_value,
                        "window_minutes": minutes,
                        "condition": f"{parent_id} plus {derived_id} within {minutes} minutes",
                    },
                    {correlate_field: parent_value},
                    [parent.id, child.id],
                ))
    return result
