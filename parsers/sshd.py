import re
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional, Tuple

from models import Event


SSH_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd(?:\[\d+\])?:\s*(?P<body>.*)$"
)

FAILED = re.compile(
    r"(?:Failed\s+(?:password|publickey)|Invalid\s+user)\s+"
    r"(?:for\s+(?:invalid\s+user\s+)?)?(?P<user>\S+)"
    r"(?:\s+from\s+(?P<ip>[0-9A-Fa-f:.]+))?",
    re.IGNORECASE,
)
FAILED_SIMPLE = re.compile(
    r"(?:Failed\s+password|authentication failure).*?(?:from\s+(?P<ip>[0-9A-Fa-f:.]+))?",
    re.IGNORECASE,
)
ACCEPTED = re.compile(
    r"(?:Accepted\s+(?:password|publickey|keyboard-interactive/pam))\s+"
    r"for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)",
    re.IGNORECASE,
)


def parse_sshd_line(
    raw_line: str,
    line_no: int,
    year: int,
    default_tz=timezone.utc,
) -> Optional[Event]:
    match = SSH_PREFIX.match(raw_line)
    if not match:
        return None

    try:
        timestamp = datetime.strptime(
            f"{year} {match.group('month')} {match.group('day')} "
            f"{match.group('clock')}",
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=default_tz)
    except ValueError:
        return None

    body = match.group("body")
    failed = FAILED.search(body)
    if failed:
        action = "login_fail"
        user = failed.group("user")
        src_ip = failed.group("ip")
    else:
        failed_simple = FAILED_SIMPLE.search(body)
        if failed_simple:
            action = "login_fail"
            user = None
            src_ip = failed_simple.group("ip")
        else:
            accepted = ACCEPTED.search(body)
            if not accepted:
                return None
            action = "login_success"
            user = accepted.group("user")
            src_ip = accepted.group("ip")

    return Event(
        source_type="sshd",
        line_no=line_no,
        raw_line=raw_line,
        timestamp=timestamp,
        host=match.group("host"),
        user=user,
        src_ip=src_ip,
        action=action,
        extra={"sshd_body": body},
    )


def parse_sshd(
    lines: Iterable[str],
    year: int = datetime.now(timezone.utc).year,
) -> Tuple[Iterator[Event], int]:
    events = []
    malformed = 0
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        event = parse_sshd_line(line, line_no, year)
        if event:
            events.append(event)
        else:
            malformed += 1
    return iter(events), malformed
