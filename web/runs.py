"""Read job metadata from saved work directories."""

import json
import math
import os
import re
import stat
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from xbench.common import elapsed_seconds, open_regular_file, parse_run_report

from .build_cve_db import CVE_ID

RUN_TIME = re.compile(r"[0-9]{8}[-_][0-9]{6}")


def _run_dirs(work: Path, cve_id: str) -> Iterator[tuple[str, Path]]:
    case = work / cve_id
    if not CVE_ID.fullmatch(cve_id) or case.is_symlink() or not case.is_dir():
        return
    for run in case.iterdir():
        if run.is_symlink() or not run.is_dir():
            continue
        report = run / "run.json"
        nested = run / cve_id
        if not report.is_symlink() and report.is_file():
            yield run.name, run
        elif not nested.is_symlink() and nested.is_dir():
            yield run.name, nested
        elif RUN_TIME.fullmatch(run.name):
            yield run.name, run


def run_cve_ids(work: Path) -> list[str]:
    if not work.is_dir():
        return []
    return [case.name for case in work.iterdir() if any(_run_dirs(work, case.name))]


def _read_bytes(path: Path, limit: int, *, tail: bool = False) -> bytes:
    try:
        with open_regular_file(path) as stream:
            if os.fstat(stream.fileno()).st_size > limit:
                if not tail:
                    return b""
                stream.seek(-limit, os.SEEK_END)
            return stream.read(limit)
    except OSError:
        return b""


def _number(value: object) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        amount = float(value)
    except OverflowError:
        return None
    return amount if math.isfinite(amount) and amount >= 0 else None


@lru_cache(maxsize=512)
def _call_result(
    path: Path, mtime_ns: int, size: int
) -> tuple[bool, float | None, float | None] | None:
    # Size and modification time invalidate results when a writer appends to the log.
    for line in reversed(_read_bytes(path, 256 * 1024, tail=True).splitlines()):
        if not line.lstrip().startswith(b"{"):
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if (
            isinstance(event, dict)
            and event.get("type") == "result"
            and isinstance(event.get("is_error"), bool)
        ):
            return (
                event["is_error"],
                _number(event.get("duration_ms")),
                _number(event.get("total_cost_usd")),
            )
    return None


def _elapsed_seconds(report: dict) -> int | None:
    if report.get("state") not in ("completed", "failed", "timeout"):
        return None
    try:
        start = report.get("run_started_at") or report["started_at"]
        return elapsed_seconds(start, report["updated_at"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _run_summary(run_id: str, directory: Path) -> dict:
    report = parse_run_report(_read_bytes(directory / "run.json", 64 * 1024))
    state = report.get("state")
    agents = set()
    if report.get("agent") in ("codex", "claude"):
        agents.add(report["agent"])
    results = []
    logs = directory / "logs"
    if not logs.is_symlink() and logs.is_dir():
        for log in logs.glob("sbx*.stdout"):
            try:
                info = log.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            name = re.match(r"sbx-(codex|claude)-", log.name)
            if name:
                agents.add(name[1])
            result = _call_result(log, info.st_mtime_ns, info.st_size)
            if result is not None:
                results.append(result)
    durations = [duration for _, duration, _ in results if duration is not None]
    costs = [cost for _, _, cost in results if cost is not None]
    return {
        "id": run_id,
        "state": state
        if state in ("running", "completed", "failed", "timeout")
        else None,
        "stage": report.get("stage") if isinstance(report.get("stage"), str) else None,
        "agent": ", ".join(sorted(agents)) or None,
        "elapsedSeconds": _elapsed_seconds(report),
        "callsSucceeded": sum(not failed for failed, _, _ in results),
        "callsFailed": sum(failed for failed, _, _ in results),
        "callSeconds": _number(sum(durations) / 1000) if durations else None,
        "llmCostUsd": _number(sum(costs)) if costs else None,
    }


def read_runs(work: Path, cve_id: str) -> list[dict]:
    def newest_first(item: tuple[str, Path]) -> tuple[str, str, str]:
        run_id = item[0]
        timestamp = re.search(r"([0-9]{8})(?:[-_]([0-9]{6}))?$", run_id)
        return (
            (timestamp[1], timestamp[2] or "", run_id)
            if timestamp
            else ("", "", run_id)
        )

    runs = sorted(_run_dirs(work, cve_id), key=newest_first, reverse=True)
    return [_run_summary(run_id, directory) for run_id, directory in runs]
