from copy import deepcopy
from pathlib import Path

import pytest

from kb.loader import (
    RuleValidationError,
    load_rule_directory,
    validate_rule,
)


KB = Path(__file__).resolve().parent.parent / "kb"


VALID_RULE = {
    "id": "TEST_RULE",
    "name": "Test rule",
    "description": "A valid test rule",
    "type": "pattern-match",
    "parameters": {"field": "path", "regex": "(/admin)"},
    "severity": "medium",
    "mitre": {
        "tactic": "Reconnaissance",
        "technique_id": "TODO-VERIFY",
        "technique_name": "Test mapping",
    },
    "recommendation": "Review the source.",
    "references": [],
}


def test_all_rule_yaml_files_load():
    rules = load_rule_directory(KB)
    assert len(rules) >= 15
    assert sum(rule.type == "chain" for rule in rules) >= 3
    assert {rule.id for rule in rules} >= {
        "SSH_BRUTE_FORCE",
        "SSH_PASSWORD_SPRAY",
        "SSH_SUCCESS_AFTER_FAILURES",
        "OFF_HOURS_ADMIN_LOGIN",
        "WINDOWS_ACCOUNT_CREATED",
        "WEB_ADMIN_PATH_PROBE",
        "WEB_SQL_INJECTION",
        "WEB_PATH_TRAVERSAL",
        "WEB_SCANNER_USER_AGENT",
        "WEB_404_BURST",
        "CHAIN_COMPROMISE_AFTER_SSH_SUCCESS",
        "CHAIN_WINDOWS_POST_FAILOVER_COMPROMISE",
        "CHAIN_WINDOWS_NEW_ACCOUNT_POST_FAILURE",
    }


def test_every_rule_has_required_severity_recommendation_and_mitre():
    for rule in load_rule_directory(KB):
        assert rule.severity in {"low", "medium", "high", "critical"}
        assert rule.recommendation.strip()
        assert rule.mitre["tactic"].strip()
        assert rule.mitre["technique_id"].strip()
        assert rule.mitre["technique_name"].strip()


@pytest.mark.parametrize("field", [
    "id", "name", "description", "type", "parameters",
    "severity", "mitre", "recommendation", "references",
])
def test_missing_field_is_rejected(field):
    data = deepcopy(VALID_RULE)
    del data[field]
    with pytest.raises(RuleValidationError, match=rf"rule .*missing|required field"):
        validate_rule(data)


def test_invalid_type_is_rejected():
    data = deepcopy(VALID_RULE)
    data["type"] = "unknown-type"
    with pytest.raises(RuleValidationError, match="rule TEST_RULE.*unsupported value"):
        validate_rule(data)


def test_invalid_severity_is_rejected():
    data = deepcopy(VALID_RULE)
    data["severity"] = "urgent"
    with pytest.raises(RuleValidationError, match="rule TEST_RULE.*severity"):
        validate_rule(data)


def test_invalid_parameters_type_is_rejected():
    data = deepcopy(VALID_RULE)
    data["parameters"] = ["field", "path"]
    with pytest.raises(RuleValidationError, match="rule TEST_RULE.*parameters.*mapping"):
        validate_rule(data)


def test_invalid_references_type_is_rejected():
    data = deepcopy(VALID_RULE)
    data["references"] = "https://example.test"
    with pytest.raises(RuleValidationError, match="rule TEST_RULE.*references.*list"):
        validate_rule(data)


def test_unknown_field_is_rejected():
    data = deepcopy(VALID_RULE)
    data["unexpected"] = True
    with pytest.raises(RuleValidationError, match="rule TEST_RULE.*unknown field"):
        validate_rule(data)


def test_invalid_yaml_reports_file_and_yaml_problem(tmp_path):
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("rules:\n  - id: [unterminated\n", encoding="utf-8")
    from kb.loader import load_rules
    with pytest.raises(RuleValidationError, match=r"bad\.yaml.*invalid YAML"):
        load_rules([bad_file])
