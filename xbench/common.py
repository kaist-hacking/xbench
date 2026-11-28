import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CVELIST = ROOT / ".repo" / "cvelistV5" / "cves"
CISA_KEV = ROOT / ".repo" / "kev-data" / "known_exploited_vulnerabilities.json"


def cve_id_from_work_dir(work_dir: Path) -> str:
    return work_dir.parent.name


def read_bytes(path: Path, limit: int, *, tail: bool = False) -> bytes:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return b""
            if info.st_size > limit:
                if not tail:
                    return b""
                stream.seek(-limit, os.SEEK_END)
            return stream.read(limit)
    except OSError:
        return b""


def read_json(path: Path, limit: int) -> object:
    try:
        return json.loads(read_bytes(path, limit))
    except (ValueError, RecursionError):
        return None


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
