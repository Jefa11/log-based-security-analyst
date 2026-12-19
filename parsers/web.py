import re
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional, Tuple

from models import Event


COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/(?P<http_version>[^\"]+))?"\s+'
    r"(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)\s+"
    r'"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)"'
)


def parse_web_line(raw_line: str, line_no: int) -> Optional[Event]:
    match = COMBINED.match(raw_line)
    if not match:
        return None
    try:
        timestamp = datetime.strptime(
            match.group("timestamp"),
            "%d/%b/%Y:%H:%M:%S %z",
        )
    except ValueError:
        return None

    status_text = match.group("status")
    status = int(status_text) if status_text != "-" else None
    return Event(
        source_type="web",
        line_no=line_no,
        raw_line=raw_line,
        timestamp=timestamp,
        src_ip=match.group("ip"),
        action="http_request",
        status=status,
        method=match.group("method"),
        path=match.group("path"),
        user_agent=match.group("agent"),
        extra={
            "bytes": None if match.group("bytes") == "-" else int(match.group("bytes")),
            "referer": match.group("referer"),
            "http_version": match.group("http_version"),
        },
    )


def parse_web(
    lines: Iterable[str],
) -> Tuple[Iterator[Event], int]:
    events = []
    malformed = 0
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        event = parse_web_line(line, line_no)
        if event:
            events.append(event)
        else:
            malformed += 1
    return iter(events), malformed
