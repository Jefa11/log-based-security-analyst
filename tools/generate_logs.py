#!/usr/bin/env python3
import argparse
import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List


DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "data"
BASE_TIME = datetime(2026, 5, 18, 8, 0, 0, tzinfo=timezone.utc)


def iso(value: datetime) -> str:
    return value.isoformat()


def ssh_timestamp(value: datetime) -> str:
    return value.strftime("%b %d %H:%M:%S")


def apache_timestamp(value: datetime) -> str:
    return value.strftime("%d/%b/%Y:%H:%M:%S +0000")


def add_ssh_failures(
    lines: List[str],
    start: datetime,
    src_ip: str,
    user: str,
    count: int,
    randomizer: random.Random,
) -> List[dict]:
    injected = []
    for index in range(count):
        timestamp = start + timedelta(seconds=index * 18)
        pid = randomizer.randint(1000, 9999)
        line = (
            f"{ssh_timestamp(timestamp)} server sshd[{pid}]: "
            f"Failed password for invalid user {user} from {src_ip} port "
            f"{randomizer.randint(30000, 60999)} ssh2"
        )
        lines.append(line)
        injected.append({"timestamp": iso(timestamp), "line": line})
    return injected


def generate(seed: int, output_dir: Path) -> Dict[str, object]:
    randomizer = random.Random(seed)
    output_dir.mkdir(parents=True, exist_ok=True)

    ssh_lines: List[str] = []
    web_lines: List[str] = []
    ground_truth: List[dict] = []
    windows_rows: List[dict] = []

    benign_users = ["alice", "bob", "carol", "davis"]
    benign_ips = ["192.0.2.18", "192.0.2.24", "198.51.100.7"]

    # Realistic benign SSH noise.
    for index in range(18):
        timestamp = BASE_TIME - timedelta(minutes=45 - index * 2)
        ip = benign_ips[index % len(benign_ips)]
        user = benign_users[index % len(benign_users)]
        if index % 6 == 0:
            pid = randomizer.randint(1000, 9999)
            ssh_lines.append(
                f"{ssh_timestamp(timestamp)} server sshd[{pid}]: "
                f"Accepted password for {user} from {ip} port "
                f"{randomizer.randint(30000, 60999)} ssh2"
            )
        elif index % 5 == 0:
            pid = randomizer.randint(1000, 9999)
            ssh_lines.append(
                f"{ssh_timestamp(timestamp)} server sshd[{pid}]: "
                f"Failed password for {user} from {ip} port "
                f"{randomizer.randint(30000, 60999)} ssh2"
            )
        else:
            continue

    # SSH brute force.
    brute_ip = "203.0.113.41"
    brute_start = BASE_TIME + timedelta(minutes=10)
    add_ssh_failures(ssh_lines, brute_start, brute_ip, "root", 12, randomizer)
    ground_truth.append({
        "type": "ssh_brute_force",
        "src_ip": brute_ip,
        "time_range": [iso(brute_start), iso(brute_start + timedelta(seconds=198))],
        "expected_rule_id": "SSH_BRUTE_FORCE",
    })

    # Password spraying across many users.
    spray_ip = "203.0.113.77"
    spray_start = BASE_TIME + timedelta(minutes=25)
    for index, user in enumerate(["helpdesk", "finance", "contractor", "admin", "backup", "ops"]):
        timestamp = spray_start + timedelta(seconds=index * 12)
        pid = randomizer.randint(1000, 9999)
        ssh_lines.append(
            f"{ssh_timestamp(timestamp)} server sshd[{pid}]: "
            f"Failed password for invalid user {user} from {spray_ip} port "
            f"{randomizer.randint(30000, 60999)} ssh2"
        )
    ground_truth.append({
        "type": "ssh_password_spray",
        "src_ip": spray_ip,
        "time_range": [iso(spray_start), iso(spray_start + timedelta(seconds=60))],
        "expected_rule_id": "SSH_PASSWORD_SPRAY",
    })

    # Brute force followed by a successful login.
    compromise_ip = "198.51.100.66"
    compromise_start = BASE_TIME + timedelta(minutes=40)
    add_ssh_failures(ssh_lines, compromise_start, compromise_ip, "deploy", 10, randomizer)
    success_time = compromise_start + timedelta(seconds=195)
    pid = randomizer.randint(1000, 9999)
    ssh_lines.append(
        f"{ssh_timestamp(success_time)} server sshd[{pid}]: "
        f"Accepted password for deploy from {compromise_ip} port "
        f"{randomizer.randint(30000, 60999)} ssh2"
    )
    ground_truth.append({
        "type": "brute_force_then_success",
        "src_ip": compromise_ip,
        "time_range": [iso(compromise_start), iso(success_time)],
        "expected_rule_id": "SSH_SUCCESS_AFTER_FAILURES",
    })

    # Off-hours successful admin login.
    offhours_ip = "203.0.113.120"
    offhours_time = BASE_TIME.replace(hour=2, minute=15)
    pid = randomizer.randint(1000, 9999)
    ssh_lines.append(
        f"{ssh_timestamp(offhours_time)} server sshd[{pid}]: "
        f"Accepted password for admin from {offhours_ip} port "
        f"{randomizer.randint(30000, 60999)} ssh2"
    )
    ground_truth.append({
        "type": "off_hours_admin_login",
        "src_ip": offhours_ip,
        "time_range": [iso(offhours_time), iso(offhours_time)],
        "expected_rule_id": "OFF_HOURS_ADMIN_LOGIN",
    })

    # Sort SSH noise and attacks by timestamp based on embedded host timestamps.
    ssh_lines.sort(key=lambda line: datetime.strptime(
        line[:15], "%b %d %H:%M:%S").replace(year=2026, tzinfo=timezone.utc)
    )

    # Benign web traffic plus injected attacks.
    web_users = ["Mozilla/5.0", "curl/8.4.0", "Mozilla/5.0"]
    paths = ["/", "/health", "/assets/app.css", "/api/status", "/login"]
    for index in range(30):
        timestamp = BASE_TIME - timedelta(minutes=50 - index)
        ip = benign_ips[index % len(benign_ips)]
        path = paths[index % len(paths)]
        web_lines.append(
            f'{ip} - - [{apache_timestamp(timestamp)}] "GET {path} HTTP/1.1" '
            f'{200 if path != "/login" else 401} {randomizer.randint(200, 4000)} '
            f'"-" "{web_users[index % len(web_users)]}"'
        )

    web_attacks = [
        ("203.0.113.91", "/admin", "Mozilla/5.0", 404,
         "WEB_ADMIN_PATH_PROBE"),
        ("203.0.113.91", "/administrator", "Mozilla/5.0", 404,
         "WEB_ADMIN_PATH_PROBE"),
        ("203.0.113.92", "/search?q=1%27%20OR%201=1--", "Mozilla/5.0", 500,
         "WEB_SQL_INJECTION"),
        ("203.0.113.93", "/download?file=../../../../etc/passwd", "Mozilla/5.0", 200,
         "WEB_PATH_TRAVERSAL"),
        ("203.0.113.94", "/robots.txt", "sqlmap/1.8", 404,
         "WEB_SCANNER_USER_AGENT"),
        ("203.0.113.95", "/.git/config", "Nikto/2.5.0", 404,
         "WEB_SCANNER_USER_AGENT"),
    ]
    for index, (ip, path, agent, status, rule_id) in enumerate(web_attacks):
        timestamp = BASE_TIME + timedelta(minutes=50 + index)
        web_lines.append(
            f'{ip} - - [{apache_timestamp(timestamp)}] '
            f'"GET {path} HTTP/1.1" {status} {randomizer.randint(100, 1200)} '
            f'"-" "{agent}"'
        )
        attack_type = {
            "WEB_ADMIN_PATH_PROBE": "web_admin_path_probe",
            "WEB_SQL_INJECTION": "web_sql_injection",
            "WEB_PATH_TRAVERSAL": "web_path_traversal",
            "WEB_SCANNER_USER_AGENT": "web_scanner_user_agent",
        }[rule_id]
        ground_truth.append({
            "type": attack_type,
            "src_ip": ip,
            "time_range": [iso(timestamp), iso(timestamp)],
            "expected_rule_id": rule_id,
        })

    # A 404 burst from one source.
    burst_ip = "203.0.113.96"
    burst_start = BASE_TIME + timedelta(minutes=65)
    for index in range(8):
        timestamp = burst_start + timedelta(seconds=index * 20)
        web_lines.append(
            f'{burst_ip} - - [{apache_timestamp(timestamp)}] '
            f'"GET /missing-{index} HTTP/1.1" 404 120 "-" "Mozilla/5.0"'
        )
    ground_truth.append({
        "type": "web_404_burst",
        "src_ip": burst_ip,
        "time_range": [iso(burst_start), iso(burst_start + timedelta(seconds=140))],
        "expected_rule_id": "WEB_404_BURST",
    })

    # Windows 4625 burst, later 4624 success, and account creation.
    windows_ip = "198.51.100.88"
    windows_start = BASE_TIME + timedelta(minutes=75)
    for index in range(10):
        timestamp = windows_start + timedelta(seconds=index * 15)
        windows_rows.append({
            "TimeCreated": iso(timestamp),
            "EventID": "4625",
            "SubjectUserName": "Administrator",
            "TargetUserName": ["backup", "svc_backup", "admin"][index % 3],
            "IpAddress": windows_ip,
            "Host": "WIN-SERVER-01",
        })
    success_time = windows_start + timedelta(seconds=180)
    windows_rows.append({
        "TimeCreated": iso(success_time),
        "EventID": "4624",
        "SubjectUserName": "Administrator",
        "TargetUserName": "admin",
        "IpAddress": windows_ip,
        "Host": "WIN-SERVER-01",
    })
    creation_time = success_time + timedelta(minutes=2)
    windows_rows.append({
        "TimeCreated": iso(creation_time),
        "EventID": "4720",
        "SubjectUserName": "Administrator",
        "TargetUserName": "temporary_admin",
        "IpAddress": windows_ip,
        "Host": "WIN-SERVER-01",
    })
    ground_truth.extend([
        {
            "type": "windows_4625_burst",
            "src_ip": windows_ip,
            "time_range": [iso(windows_start), iso(windows_start + timedelta(seconds=135))],
            "expected_rule_id": "WINDOWS_4625_BURST",
        },
        {
            "type": "windows_success_after_failures",
            "src_ip": windows_ip,
            "time_range": [iso(windows_start), iso(success_time)],
            "expected_rule_id": "WINDOWS_SUCCESS_AFTER_FAILURES",
        },
        {
            "type": "windows_account_created",
            "src_ip": windows_ip,
            "time_range": [iso(creation_time), iso(creation_time)],
            "expected_rule_id": "WINDOWS_ACCOUNT_CREATED",
        },
    ])

    # Benign Windows noise.
    for index in range(8):
        timestamp = BASE_TIME + timedelta(minutes=index * 7)
        windows_rows.append({
            "TimeCreated": iso(timestamp),
            "EventID": "4624",
            "SubjectUserName": benign_users[index % len(benign_users)],
            "TargetUserName": benign_users[index % len(benign_users)],
            "IpAddress": benign_ips[index % len(benign_ips)],
            "Host": "WIN-WORKSTATION-02",
        })

    auth_path = output_dir / "auth.log"
    access_path = output_dir / "access.log"
    windows_path = output_dir / "windows_security.csv"
    truth_path = output_dir / "ground_truth.json"

    auth_path.write_text("\n".join(ssh_lines) + "\n", encoding="utf-8")
    access_path.write_text("\n".join(web_lines) + "\n", encoding="utf-8")

    fieldnames = [
        "TimeCreated", "EventID", "SubjectUserName",
        "TargetUserName", "IpAddress", "Host",
    ]
    with windows_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(sorted(windows_rows, key=lambda row: row["TimeCreated"]))

    truth = {
        "seed": seed,
        "attacks": ground_truth,
    }
    truth_path.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")

    return {
        "auth.log": str(auth_path),
        "access.log": str(access_path),
        "windows_security.csv": str(windows_path),
        "ground_truth.json": str(truth_path),
        "attack_count": len(ground_truth),
    }


def parse_args(argv: Iterable[str] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate deterministic synthetic security logs."
    )
    parser.add_argument("--seed", type=int, default=2026,
                        help="Random seed used to generate deterministic data.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT,
                        help="Output directory (default: data/).")
    return parser.parse_args(argv)


def main(argv: Iterable[str] = None) -> int:
    args = parse_args(argv)
    result = generate(args.seed, args.out)
    print(
        f"Generated {result['attack_count']} labeled attacks in "
        f"{args.out.resolve()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
