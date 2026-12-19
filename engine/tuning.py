from dataclasses import replace
from pathlib import Path
from typing import Iterable, Mapping, Optional, Sequence

import yaml

from models import Event, Finding, Rule


class TuningError(ValueError):
    pass


def load_tuning(path: Optional[Path] = None) -> Mapping[str, object]:
    if path is None:
        return {"allowlist": {"ips": [], "users": [], "paths": []}, "rules": {}}
    path = Path(path)
    if not path.is_file():
        raise TuningError(f"Tuning config does not exist: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise TuningError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, Mapping):
        raise TuningError(f"{path}: tuning config must be a mapping")
    allowlist = data.get("allowlist", {})
    if not isinstance(allowlist, Mapping):
        raise TuningError(f"{path}: allowlist must be a mapping")
    for key in ("ips", "users", "paths"):
        values = allowlist.get(key, [])
        if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
            raise TuningError(f"{path}: allowlist.{key} must be a list of strings")
    rules = data.get("rules", {})
    if not isinstance(rules, Mapping):
        raise TuningError(f"{path}: rules must be a mapping")
    for rule_id, settings in rules.items():
        if not isinstance(rule_id, str):
            raise TuningError(f"{path}: rule IDs must be strings")
        if not isinstance(settings, Mapping):
            raise TuningError(f"{path}: rules.{rule_id} must be a mapping")
        unknown = set(settings) - {"enabled", "parameters"}
        if unknown:
            raise TuningError(
                f"{path}: rules.{rule_id} has unknown field(s): "
                f"{', '.join(sorted(unknown))}"
            )
        if "enabled" in settings and not isinstance(settings["enabled"], bool):
            raise TuningError(f"{path}: rules.{rule_id}.enabled must be boolean")
        if "parameters" in settings and not isinstance(settings["parameters"], Mapping):
            raise TuningError(f"{path}: rules.{rule_id}.parameters must be a mapping")
    return data


def apply_rule_tuning(rules: Sequence[Rule], config: Mapping[str, object]) -> list:
    rule_settings = config.get("rules", {}) or {}
    tuned = []
    for rule in rules:
        settings = rule_settings.get(rule.id)
        if not isinstance(settings, Mapping):
            tuned.append(rule)
            continue
        if settings.get("enabled", True) is False:
            continue
        overrides = settings.get("parameters", {})
        if overrides:
            parameters = dict(rule.parameters)
            parameters.update(overrides)
            rule = replace(rule, parameters=parameters)
        tuned.append(rule)
    return tuned


def is_allowlisted(event: Event, config: Mapping[str, object]) -> bool:
    allowlist = config.get("allowlist", {}) or {}
    ips = set(allowlist.get("ips", []) or [])
    users = set(allowlist.get("users", []) or [])
    paths = set(allowlist.get("paths", []) or [])
    if event.src_ip in ips:
        return True
    if event.user in users:
        return True
    if event.path in paths:
        return True
    return False


def filter_allowlisted_events(events: Iterable[Event], config: Mapping[str, object]) -> list:
    return [event for event in events if not is_allowlisted(event, config)]


def filter_allowlisted_findings(findings: Iterable[Finding], config: Mapping[str, object]) -> list:
    allowlist = config.get("allowlist", {}) or {}
    ips = set(allowlist.get("ips", []) or [])
    users = set(allowlist.get("users", []) or [])
    result = []
    for finding in findings:
        ip = finding.metadata.get("src_ip")
        user = finding.metadata.get("user")
        if ip in ips:
            continue
        if isinstance(user, str) and user in users:
            continue
        if isinstance(user, (list, tuple, set)) and set(user).intersection(users):
            continue
        result.append(finding)
    return result
