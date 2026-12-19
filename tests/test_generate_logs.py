import csv
import json
import re
from pathlib import Path

from tools.generate_logs import generate


def file_hashes(directory: Path):
    return {
        path.name: path.read_bytes()
        for path in sorted(directory.iterdir())
        if path.is_file()
    }


def test_generate_is_deterministic(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"

    generate(12345, first)
    generate(12345, second)

    assert file_hashes(first) == file_hashes(second)


def test_ground_truth_matches_injected_attacks():
    output = Path(__file__).resolve().parent.parent / "data"
    truth = json.loads((output / "ground_truth.json").read_text(encoding="utf-8"))

    attacks = truth["attacks"]
    types = {attack["type"] for attack in attacks}
    assert len(attacks) >= 11
    assert {
        "ssh_brute_force",
        "ssh_password_spray",
        "brute_force_then_success",
        "off_hours_admin_login",
        "web_admin_path_probe",
        "web_sql_injection",
        "web_path_traversal",
        "web_scanner_user_agent",
        "web_404_burst",
        "windows_4625_burst",
        "windows_account_created",
    }.issubset(types)

    for attack in attacks:
        assert attack["src_ip"]
        assert len(attack["time_range"]) == 2
        assert attack["expected_rule_id"]
        assert attack["time_range"][0] <= attack["time_range"][1]


def test_log_formats_are_valid(tmp_path):
    generate(2026, tmp_path)

    auth_lines = (tmp_path / "auth.log").read_text(encoding="utf-8").splitlines()
    assert len(auth_lines) >= 20
    ssh_pattern = re.compile(
        r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+sshd\[\d+\]:"
    )
    assert all(ssh_pattern.match(line) for line in auth_lines)

    access_lines = (tmp_path / "access.log").read_text(encoding="utf-8").splitlines()
    assert len(access_lines) >= 30
    apache_pattern = re.compile(
        r'^(?:\d{1,3}\.){3}\d{1,3}\s+-\s+-\s+\[\d{2}/[A-Z][a-z]{2}/\d{4}:'
        r'\d{2}:\d{2}:\d{2}\s+\+0000\]\s+"(?:GET|POST|HEAD)\s+\S+\s+HTTP/1\.1"'
        r'\s+\d{3}\s+\d+\s+"[^"]*"\s+"[^"]*"'
    )
    assert all(apache_pattern.match(line) for line in access_lines)

    with (tmp_path / "windows_security.csv").open(
        "r", newline="", encoding="utf-8"
    ) as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    assert reader.fieldnames == [
        "TimeCreated", "EventID", "SubjectUserName",
        "TargetUserName", "IpAddress", "Host",
    ]
    assert len(rows) >= 18
    assert {row["EventID"] for row in rows}.issuperset({"4624", "4625", "4720"})
