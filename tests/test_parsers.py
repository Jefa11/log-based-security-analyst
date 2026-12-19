from datetime import timezone
from pathlib import Path

from parsers.detect import detect_format, parse_file
from parsers.sshd import parse_sshd_line
from parsers.web import parse_web_line
from parsers.windows import parse_windows_row


DATA = Path(__file__).resolve().parent.parent / "data"


def test_generated_sample_logs_parse_without_malformed_lines():
    for filename in ("auth.log", "access.log", "windows_security.csv"):
        path = DATA / filename
        format_name, events, malformed = parse_file(path)
        event_list = list(events)
        assert malformed == 0
        assert event_list
        assert all(event.timestamp.tzinfo is not None for event in event_list)


def test_format_auto_detection():
    assert detect_format(DATA / "auth.log") == "sshd"
    assert detect_format(DATA / "access.log") == "web"
    assert detect_format(DATA / "windows_security.csv") == "windows"


def test_malformed_lines_are_counted_not_raised():
    auth = DATA / "auth.log"
    format_name, events, malformed = parse_file(
        auth,
        format="sshd",
        year=2026,
    )
    assert malformed == 0

    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as temp:
        path = Path(temp) / "bad.log"
        path.write_text("not a log line\nalso broken\n", encoding="utf-8")
        _, bad_events, bad_malformed = parse_file(path, format="sshd", year=2026)
        assert list(bad_events) == []
        assert bad_malformed == 2


def test_sshd_ipv6_and_unusual_username():
    line = (
        "May 18 10:22:33 host sshd[42]: Failed password for invalid user "
        "jane-doe@example from 2001:db8::42 port 2222 ssh2"
    )
    event = parse_sshd_line(line, 1, 2026)
    assert event is not None
    assert event.src_ip == "2001:db8::42"
    assert event.user == "jane-doe@example"
    assert event.action == "login_fail"
    assert event.timestamp.tzinfo == timezone.utc


def test_web_quoted_user_agent_with_spaces():
    line = (
        '2001:db8::10 - - [18/May/2026:10:22:33 +0000] '
        '"GET /search?q=test HTTP/1.1" 404 128 "-" '
        '"Mozilla/5.0 (X11; Security Scanner)"'
    )
    event = parse_web_line(line, 9)
    assert event is not None
    assert event.src_ip == "2001:db8::10"
    assert event.user_agent == "Mozilla/5.0 (X11; Security Scanner)"
    assert event.path == "/search?q=test"


def test_windows_missing_fields_are_malformed():
    event = parse_windows_row(
        {"TimeCreated": "not-a-date", "EventID": "4625"},
        2,
    )
    assert event is None
