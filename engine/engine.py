from pathlib import Path
from typing import Iterable, List, Sequence

from models import Event, Finding, Rule
from engine.inference import (
    evaluate_chain,
    evaluate_distinct,
    evaluate_pattern,
    evaluate_sequence,
    evaluate_threshold,
    evaluate_time_of_day,
)


EVALUATORS = {
    "threshold-in-window": evaluate_threshold,
    "distinct-count": evaluate_distinct,
    "sequence": evaluate_sequence,
    "pattern-match": evaluate_pattern,
    "time-of-day": evaluate_time_of_day,
}


def deduplicate_findings(findings: Iterable[Finding]) -> List[Finding]:
    unique = {}
    for finding in findings:
        key = (
            finding.rule_id,
            tuple(sorted(str(value) for value in finding.metadata.values())),
            finding.timestamp.isoformat(),
        )
        unique.setdefault(key, finding)
    return sorted(unique.values(), key=lambda item: (item.timestamp, item.rule_id))


def run_engine(
    rules: Sequence[Rule],
    events: Sequence[Event],
    tuning=None,
) -> List[Finding]:
    from engine.tuning import (
        apply_rule_tuning,
        filter_allowlisted_events,
        filter_allowlisted_findings,
        load_tuning,
    )
    if tuning is None:
        config = {"allowlist": {"ips": [], "users": [], "paths": []}, "rules": {}}
    elif isinstance(tuning, (str, Path)):
        config = load_tuning(Path(tuning))
    else:
        config = tuning
    rules = apply_rule_tuning(rules, config)
    events = filter_allowlisted_events(events, config)
    findings: List[Finding] = []
    for rule in rules:
        if rule.type == "chain":
            continue
        evaluator = EVALUATORS.get(rule.type)
        if evaluator is not None:
            findings.extend(evaluator(rule, events))

    findings = deduplicate_findings(findings)
    seen_count = -1
    while seen_count != len(findings):
        seen_count = len(findings)
        for rule in rules:
            if rule.type != "chain":
                continue
            new_findings = evaluate_chain(rule, findings)
            for finding in new_findings:
                if finding.id not in {existing.id for existing in findings}:
                    findings.append(finding)
        findings = deduplicate_findings(findings)
    from engine.explanation import escalate_severity
    findings = [escalate_severity(finding) for finding in findings]
    findings = filter_allowlisted_findings(findings, config)
    return findings
