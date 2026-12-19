from pathlib import Path
from typing import Iterable, List, Mapping

import yaml

from models import Rule


SEVERITIES = {"low", "medium", "high", "critical"}
RULE_TYPES = {
    "threshold-in-window",
    "distinct-count",
    "sequence",
    "pattern-match",
    "time-of-day",
    "chain",
}
REQUIRED_FIELDS = {
    "id", "name", "description", "type", "parameters",
    "severity", "mitre", "recommendation", "references",
}


class RuleValidationError(ValueError):
    pass


def _require_string(rule_id: str, field: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RuleValidationError(
            f"rule {rule_id}: field '{field}' must be a non-empty string"
        )


def validate_rule(data: Mapping[str, object]) -> Rule:
    if not isinstance(data, Mapping):
        raise RuleValidationError("rule entry must be a mapping")

    unknown = set(data) - REQUIRED_FIELDS
    missing = REQUIRED_FIELDS - set(data)
    rule_id = str(data.get("id", "<missing>"))
    if missing:
        raise RuleValidationError(
            f"rule {rule_id}: missing required field(s): {', '.join(sorted(missing))}"
        )
    if unknown:
        raise RuleValidationError(
            f"rule {rule_id}: unknown field(s): {', '.join(sorted(unknown))}"
        )

    for field in ("id", "name", "description", "type", "severity", "recommendation"):
        _require_string(rule_id, field, data[field])

    rule_type = data["type"]
    if rule_type not in RULE_TYPES:
        raise RuleValidationError(
            f"rule {rule_id}: field 'type' has unsupported value '{rule_type}'"
        )
    if data["severity"] not in SEVERITIES:
        raise RuleValidationError(
            f"rule {rule_id}: field 'severity' must be one of {sorted(SEVERITIES)}"
        )

    parameters = data["parameters"]
    if not isinstance(parameters, Mapping):
        raise RuleValidationError(
            f"rule {rule_id}: field 'parameters' must be a mapping"
        )
    mitre = data["mitre"]
    if not isinstance(mitre, Mapping):
        raise RuleValidationError(
            f"rule {rule_id}: field 'mitre' must be a mapping"
        )
    mitre_required = {"tactic", "technique_id", "technique_name"}
    mitre_missing = mitre_required - set(mitre)
    if mitre_missing:
        raise RuleValidationError(
            f"rule {rule_id}: mitre missing field(s): {', '.join(sorted(mitre_missing))}"
        )
    for field in mitre_required:
        _require_string(rule_id, f"mitre.{field}", mitre[field])

    references = data["references"]
    if not isinstance(references, list) or not all(isinstance(item, str) for item in references):
        raise RuleValidationError(
            f"rule {rule_id}: field 'references' must be a list of strings"
        )

    return Rule(
        id=data["id"],
        name=data["name"],
        description=data["description"],
        type=rule_type,
        parameters=dict(parameters),
        severity=data["severity"],
        mitre=dict(mitre),
        recommendation=data["recommendation"],
        references=list(references),
    )


def load_rules(paths: Iterable[Path]) -> List[Rule]:
    rules: List[Rule] = []
    ids = set()
    for path in paths:
        try:
            with Path(path).open("r", encoding="utf-8") as handle:
                document = yaml.safe_load(handle)
        except yaml.YAMLError as exc:
            raise RuleValidationError(f"{path}: invalid YAML: {exc}") from exc
        except OSError as exc:
            raise RuleValidationError(f"{path}: cannot read file: {exc}") from exc

        if not isinstance(document, Mapping) or set(document) != {"rules"}:
            raise RuleValidationError(
                f"{path}: top-level YAML must contain only 'rules' and a list under it"
            )
        entries = document["rules"]
        if not isinstance(entries, list):
            raise RuleValidationError(
                f"{path}: field 'rules' must be a list"
            )
        for entry in entries:
            rule = validate_rule(entry)
            if rule.id in ids:
                raise RuleValidationError(
                    f"rule {rule.id}: duplicate rule id"
                )
            ids.add(rule.id)
            rules.append(rule)
    return rules


def load_rule_directory(directory: Path) -> List[Rule]:
    directory = Path(directory)
    return load_rules(sorted(directory.glob("*.yaml")))
