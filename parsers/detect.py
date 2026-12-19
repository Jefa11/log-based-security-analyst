import csv
from pathlib import Path
from typing import Iterable, Iterator, Optional, Tuple

from parsers.sshd import parse_sshd
from parsers.web import parse_web
from parsers.windows import parse_windows
from models import Event


def detect_format(path: Path) -> str:
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, [])
        header_names = {value.strip() for value in header}
        if {"TimeCreated", "EventID", "IpAddress"} <= header_names:
            return "windows"

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        first_lines = [handle.readline() for _ in range(20)]
    text = "".join(first_lines)
    if " sshd[" in text or " sshd:" in text:
        return "sshd"
    if re.search_web(text):
        return "web"
    raise ValueError(f"Unable to auto-detect log format: {path}")


class re:
    @staticmethod
    def search_web(text: str) -> bool:
        import re as regex
        return regex.search(
            r'^\S+\s+\S+\s+\S+\s+\[\d{2}/[A-Z][a-z]{2}/\d{4}:',
            text,
            regex.MULTILINE,
        ) is not None


def parse_file(path: Path, format: Optional[str] = None, year: Optional[int] = None):
    selected = format or detect_format(path)
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        if selected == "sshd":
            events, malformed = parse_sshd(handle, year=year or 2026)
        elif selected == "web":
            events, malformed = parse_web(handle)
        elif selected == "windows":
            events, malformed = parse_windows(handle)
        else:
            raise ValueError(f"Unknown log format: {selected}")
    return selected, events, malformed
