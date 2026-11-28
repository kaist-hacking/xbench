import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO

ROOT = Path(__file__).resolve().parents[1]
CVELIST = ROOT / ".repo" / "cvelistV5" / "cves"
CISA_KEV = ROOT / ".repo" / "kev-data" / "known_exploited_vulnerabilities.json"


def record_path(cve_id: str) -> Path:
    match = re.fullmatch(r"CVE-([0-9]{4})-([0-9]{4,})", cve_id)
    if match is None:
        raise ValueError(f"CVE ID must have the form CVE-YYYY-NNNN: {cve_id}")
    year, number = match.group(1), match.group(2)
    bucket = f"{int(number) // 1000}xxx"
    return CVELIST / year / bucket / f"{cve_id}.json"


def cve_id_from_work_dir(work_dir: Path) -> str:
    return work_dir.parent.name


@contextmanager
def open_regular_file(path: Path) -> Iterator[BinaryIO]:
    def opener(name: str, flags: int) -> int:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=opener) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(f"Not a regular file: {path}")
        yield stream


def parse_run_report(data: bytes) -> dict:
    try:
        report = json.loads(data)
    except (ValueError, RecursionError):
        return {}
    return report if isinstance(report, dict) else {}


def now() -> datetime:
    return datetime.now().astimezone()


def filename_timestamp(separator: str = "") -> str:
    instant = now()
    return f"{instant:%Y%m%d}{separator}{instant:%H%M%S}"


def parse_utc_timestamp(value: str) -> datetime:
    """Read an ISO timestamp, treating a missing offset as UTC."""
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        return instant.replace(tzinfo=UTC)
    return instant.astimezone(UTC)


def elapsed_seconds(start: str, end: str) -> int | None:
    started_at = datetime.fromisoformat(start)
    finished_at = datetime.fromisoformat(end)
    if started_at.utcoffset() is None or finished_at.utcoffset() is None or finished_at < started_at:
        return None
    return round((finished_at - started_at).total_seconds())


def _hms_parts(total_seconds: int) -> tuple[int, int, int]:
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    return hours, minutes, seconds


def format_hms(elapsed_seconds: float) -> str:
    hours, minutes, seconds = _hms_parts(int(elapsed_seconds))
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def iso_duration(elapsed: timedelta) -> str:
    total_seconds = int(elapsed.total_seconds())
    hours, minutes, seconds = _hms_parts(abs(total_seconds))
    units = ((hours, "H"), (minutes, "M"), (seconds, "S"))
    duration = "".join(f"{value}{unit}" for value, unit in units if value) or "0S"
    sign = "-" if total_seconds < 0 else ""
    return f"{sign}PT{duration}"
