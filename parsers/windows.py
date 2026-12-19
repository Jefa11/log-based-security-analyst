import csv
from datetime import datetime
from typing import Iterable, Iterator, Mapping, Optional, Tuple

from models import Event


def parse_windows_row(row: Mapping[str, str], line_no: int) -> Optional[Event]:
    try:
        event_id = int(str(row.get("EventID", "")).strip())
        timestamp = datetime.fromisoformat(
            str(row["TimeCreated"]).strip().replace("Z", "+00:00")
        )
    except (KeyError, TypeError, ValueError):
        return None

    if timestamp.tzinfo is None:
        return None

    action = {
        4624: "login_success",
        4625: "login_fail",
        4720: "account_created",
    }.get(event_id)
    if action is None:
        return None

    target = str(row.get("TargetUserName") or "").strip() or None
    subject = str(row.get("SubjectUserName") or "").strip() or None
    src_ip = str(row.get("IpAddress") or "").strip() or None
    host = str(row.get("Host") or "").strip() or None

    return Event(
        source_type="windows",
        line_no=line_no,
        raw_line=",".join(
            str(row.get(field, "")) for field in (
                "TimeCreated", "EventID", "SubjectUserName",
                "TargetUserName", "IpAddress", "Host",
            )
        ),
        timestamp=timestamp,
        host=host,
        user=target or subject,
        src_ip=src_ip,
        action=action,
        status=event_id,
        extra={
            "event_id": event_id,
            "subject_user": subject,
            "target_user": target,
        },
    )


def parse_windows(
    lines: Iterable[str],
) -> Tuple[Iterator[Event], int]:
    events = []
    malformed = 0
    reader = csv.DictReader(lines)
    for line_no, row in enumerate(reader, start=2):
        event = parse_windows_row(row, line_no)
        if event:
            events.append(event)
        else:
            malformed += 1
    return iter(events), malformed
