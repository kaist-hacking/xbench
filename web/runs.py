"""Read job metadata from saved work directories."""

import json
import math
import os
import re
import stat
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

from xbench.common import elapsed_seconds, parse_run_report

from .build_cve_db import CVE_ID

RUN_TIME = re.compile(r"[0-9]{8}[-_][0-9]{6}")


def run_files_url(cve_id: str, run_id: str, *path: str) -> str:
    return "/runs/" + quote("/".join((cve_id, run_id, *path)), errors="surrogateescape")


def run_directory(run: Path) -> Path | None:
    if run.is_symlink() or not run.is_dir():
        return None
    report = run / "run.json"
    nested = run / run.parent.name
    if not report.is_symlink() and report.is_file():
        return run
    if not nested.is_symlink() and nested.is_dir():
        return nested
    return run if RUN_TIME.fullmatch(run.name) else None


def _run_dirs(work: Path, cve_id: str) -> Iterator[tuple[str, Path]]:
    case = work / cve_id
    if not CVE_ID.fullmatch(cve_id) or case.is_symlink() or not case.is_dir():
        return
    for run in case.iterdir():
        directory = run_directory(run)
        if directory is not None:
            yield run.name, directory


def run_cve_ids(work: Path) -> list[str]:
    if not work.is_dir():
        return []
    return [case.name for case in work.iterdir() if any(_run_dirs(work, case.name))]


def _read_bytes(path: Path, limit: int, *, tail: bool = False) -> bytes:
    def opener(name: str, flags: int) -> int:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        with open(path, "rb", opener=opener) as stream:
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


class _CallResult(NamedTuple):
    failed: bool
    duration_ms: float | None
    cost_usd: float | None
    failure_reason: str | None


def _error_line(message: object) -> str | None:
    if not isinstance(message, str) or not message.strip():
        return None
    line = message.strip().splitlines()[0]
    visible = "".join(
        char if char.isprintable() else " " for char in line[:512]
    ).strip()
    if len(line) > 512 and visible:
        return visible + "…"
    return visible or None


def _codex_session_error(sessions: Path) -> str | None:
    if sessions.is_symlink() or not sessions.is_dir():
        return None
    rollouts = sessions.rglob("rollout-*.jsonl")
    path = next(rollouts, None)
    # Multiple rollouts can include subagents, so use the stage's stderr in that case.
    if path is None or next(rollouts, None) is not None:
        return None
    tail = _read_bytes(path, 64 * 1024, tail=True).rstrip()
    event = parse_run_report(tail.rsplit(b"\n", 1)[-1])
    payload = event.get("payload")
    if (
        event.get("type") == "event_msg"
        and isinstance(payload, dict)
        and payload.get("type") == "task_complete"
    ):
        error = payload.get("error")
        if isinstance(error, dict):
            return _error_line(error.get("message")) or _error_line(
                error.get("codex_error_info")
            )
    return None


def _codex_stderr_error(path: Path) -> str | None:
    lines = _read_bytes(path, 16 * 1024, tail=True).rstrip().splitlines()
    if (
        len(lines) >= 2
        and lines[-2] == b"tokens used"
        and lines[-1].replace(b",", b"").isdigit()
    ):
        del lines[-2:]
    if lines and lines[-1].startswith(b"ERROR: "):
        message = lines[-1].removeprefix(b"ERROR: ").decode("utf-8", "replace")
        return _error_line(message)
    return None


@lru_cache(maxsize=512)
def _call_result(path: Path, mtime_ns: int, size: int) -> _CallResult | None:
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
            return _CallResult(
                event["is_error"],
                _number(event.get("duration_ms")),
                _number(event.get("total_cost_usd")),
                _error_line(event.get("result")) if event["is_error"] else None,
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


def _run_summary(cve_id: str, run_id: str, directory: Path) -> dict:
    report = parse_run_report(_read_bytes(directory / "run.json", 64 * 1024))
    state = report.get("state")
    stage = report.get("stage") if isinstance(report.get("stage"), str) else None
    failed_stage = stage.replace("_", "-") if stage and state == "failed" else None
    recorded_agent = report.get("agent")
    if recorded_agent not in ("codex", "claude"):
        recorded_agent = None
    agents = {recorded_agent} if recorded_agent else set()
    results = []
    stage_reasons = {}
    logs = directory / "logs"
    if not logs.is_symlink() and logs.is_dir():
        files = {path.name: path for path in logs.glob("*")}
        for log in files.values():
            if not log.match("sbx*.stdout"):
                continue
            try:
                info = log.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            name = re.fullmatch(r"sbx-(codex|claude)-(.+)\.stdout", log.name)
            if name:
                agents.add(name[1])
            result = _call_result(log, info.st_mtime_ns, info.st_size)
            if result is not None:
                results.append(result)
            if (
                name
                and name[2] == failed_stage
                and (not recorded_agent or name[1] == recorded_agent)
            ):
                stage_reasons[name[1]] = result.failure_reason if result else None
        if failed_stage and recorded_agent != "claude":
            sessions = files.get(f"codex-codex-{failed_stage}.sessions")
            stderr = files.get(f"sbx-codex-{failed_stage}.stderr")
            reason = _codex_session_error(sessions) if sessions else None
            if not reason and stderr:
                reason = _codex_stderr_error(stderr)
            if reason:
                agents.add("codex")
                stage_reasons["codex"] = reason
    durations = [call.duration_ms for call in results if call.duration_ms is not None]
    costs = [call.cost_usd for call in results if call.cost_usd is not None]
    return {
        "id": run_id,
        "filesUrl": run_files_url(cve_id, run_id) + "/",
        "state": state
        if state in ("running", "completed", "failed", "timeout")
        else None,
        "stage": stage,
        "failureReason": next(iter(stage_reasons.values()))
        if len(stage_reasons) == 1
        else None,
        "agent": ", ".join(sorted(agents)) or None,
        "elapsedSeconds": _elapsed_seconds(report),
        "callsSucceeded": sum(not call.failed for call in results),
        "callsFailed": sum(call.failed for call in results),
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
    return [_run_summary(cve_id, run_id, directory) for run_id, directory in runs]
