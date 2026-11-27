"""Read job metadata from saved work directories."""

import json
import math
import os
import re
import stat
from collections.abc import Iterator
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from .build_cve_db import CVE_ID

RUN_TIME = re.compile(r"[0-9]{8}[-_][0-9]{6}")


def _run_dirs(work: Path, cve_id: str) -> Iterator[tuple[str, Path]]:
    case = work / cve_id
    if not CVE_ID.fullmatch(cve_id) or case.is_symlink() or not case.is_dir():
        return
    for run in case.iterdir():
        if run.is_symlink() or not run.is_dir():
            continue
        nested = run / cve_id
        if not nested.is_symlink() and nested.is_dir():
            yield run.name, nested
        elif RUN_TIME.fullmatch(run.name):
            yield run.name, run


def run_cve_ids(work: Path) -> list[str]:
    if not work.is_dir():
        return []
    return [case.name for case in work.iterdir() if any(_run_dirs(work, case.name))]


def _read_bytes(path: Path, limit: int, *, tail: bool = False) -> bytes:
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


def _number(value: object) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        amount = float(value)
    except OverflowError:
        return None
    return amount if math.isfinite(amount) and amount >= 0 else None


@lru_cache(maxsize=512)
def _call_result(path: Path, mtime_ns: int, size: int) -> tuple[bool, float | None, float | None] | None:
    # Size and modification time invalidate results when a writer appends to the log.
    for line in reversed(_read_bytes(path, 256 * 1024, tail=True).splitlines()):
        if not line.lstrip().startswith(b"{"):
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(event, dict) and event.get("type") == "result" and isinstance(event.get("is_error"), bool):
            return event["is_error"], _number(event.get("duration_ms")), _number(event.get("total_cost_usd"))
    return None


def _read_json(path: Path, limit: int) -> object:
    try:
        return json.loads(_read_bytes(path, limit))
    except (ValueError, RecursionError):
        return None


@lru_cache(maxsize=1)
def _batch_reports(path: Path, mtime_ns: int, size: int) -> dict[tuple[str, Path], dict]:
    # shortcut: Read up to 16 MiB per batch, use streaming if result files grow larger.
    rows = _read_json(path, 16 * 1024 * 1024)
    if not isinstance(rows, list):
        return {}
    reports = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("status") not in ("completed", "error"):
            continue
        cve_id, directory = row.get("cve_id"), row.get("work_dir")
        if not isinstance(cve_id, str) or not isinstance(directory, str) or not directory:
            continue
        reports[cve_id, path.parent / directory] = {
            "state": "failed" if row["status"] == "error" else "completed",
            "started_at": row.get("started_at"),
            "updated_at": row.get("finished_at"),
        }
    return reports


def _run_report(directory: Path, cve_id: str) -> dict:
    report = _read_json(directory / "run.json", 64 * 1024)
    if isinstance(report, dict) and report.get("cve_id") == cve_id:
        return report
    return {}


def _elapsed_seconds(report: dict) -> int | None:
    if report.get("state") not in ("completed", "failed"):
        return None
    try:
        start = datetime.fromisoformat(report.get("run_started_at") or report["started_at"])
        end = datetime.fromisoformat(report["updated_at"])
        if start.utcoffset() is not None and end.utcoffset() is not None and end >= start:
            return round((end - start).total_seconds())
    except (KeyError, TypeError, ValueError, OverflowError):
        pass
    return None


def _run_summary(run_id: str, directory: Path, cve_id: str, batch_report: dict) -> dict:
    report = _run_report(directory, cve_id)
    outcome = batch_report or report
    state = outcome.get("state")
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
        "state": state if state in ("running", "completed", "failed") else None,
        "stateScope": "stage" if outcome.get("stage") else "run",
        "agent": ", ".join(sorted(agents)) or None,
        "elapsedSeconds": _elapsed_seconds(outcome),
        "callsSucceeded": sum(not failed for failed, _, _ in results),
        "callsFailed": sum(failed for failed, _, _ in results),
        "callSeconds": _number(sum(durations) / 1000) if durations else None,
        "llmCostUsd": _number(sum(costs)) if costs else None,
    }


def read_runs(work: Path, cve_id: str) -> list[dict]:
    def newest_first(item: tuple[str, Path]) -> tuple[str, str, str]:
        run_id = item[0]
        timestamp = re.search(r"([0-9]{8})(?:[-_]([0-9]{6}))?$", run_id)
        return (timestamp[1], timestamp[2] or "", run_id) if timestamp else ("", "", run_id)

    runs = sorted(_run_dirs(work, cve_id), key=newest_first, reverse=True)
    if not runs:
        return []
    path = work.absolute().parent / "results.json"
    try:
        info = path.lstat()
        reports = _batch_reports(path, info.st_mtime_ns, info.st_size)
    except OSError:
        reports = {}
    return [
        _run_summary(run_id, directory, cve_id, reports.get((cve_id, directory.absolute()), {}))
        for run_id, directory in runs
    ]
