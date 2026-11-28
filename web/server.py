"""Serve the local CVE catalog."""

import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from time import monotonic
from urllib.parse import parse_qsl

from xbench.agent import Agent
from xbench.common import ROOT, record_path
from xbench.sync import sync as fetch_sources

from .build_cve_db import CVE_DB_PATH, build_cve_db
from .runs import read_runs, run_cve_ids
from .workdir import workdir_page

logger = logging.getLogger(__name__)
WEB = ROOT / "web"
WORK = ROOT / "work"
PAGE_SIZE = 100
AUTO_SYNC_INTERVAL_SECONDS = 60 * 60
SEARCH_COLUMNS = (
    "cve_id",
    "title",
    "vendor",
    "product",
    "bug_class",
    "severity",
    "attack_vector",
    "vector_string",
)


def _catalog_filters(query: str, work: Path) -> tuple[int, str, dict[str, str | int]]:
    params = {}
    for key, value in parse_qsl(query, keep_blank_values=True, max_num_fields=6):
        if (
            key not in {"q", "page", "remote", "critical", "kev", "runs"}
            or key in params
        ):
            raise ValueError("Unknown or repeated query parameter")
        params[key] = value

    page = int(params.get("page", "0"))
    remote = params.get("remote", "0")
    critical = params.get("critical", "0")
    kev = params.get("kev", "all")
    runs = params.get("runs", "0")
    flags = (remote, critical, runs)
    if (
        page < 0
        or any(flag not in ("0", "1") for flag in flags)
        or kev not in ("all", "kev", "non-kev")
    ):
        raise ValueError("Invalid page or filter")

    conditions = []
    bindings: dict[str, str | int] = {}
    if remote == "1":
        conditions.append("attack_vector = 'NETWORK'")
    if critical == "1":
        conditions.append("severity = 'CRITICAL'")
    if kev != "all":
        conditions.append("kev = :kev")
        bindings["kev"] = int(kev == "kev")
    if runs == "1":
        conditions.append("cve_id IN (SELECT value FROM json_each(:run_ids))")
        bindings["run_ids"] = json.dumps(run_cve_ids(work))
    search = params.get("q", "").strip()
    if search:
        literal = search.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        bindings["search"] = f"%{literal}%"
        matches = " OR ".join(
            f"{column} LIKE :search ESCAPE '!'" for column in SEARCH_COLUMNS
        )
        conditions.append(f"({matches})")
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    return page, where, bindings


def read_page(
    database: Path,
    query: str,
    work: Path = WORK,
    run_status: dict[str, dict] | None = None,
) -> dict[str, object]:
    page, where, bindings = _catalog_filters(query, work)
    uri = database.resolve().as_uri() + "?mode=ro"
    # One transaction keeps the count and page consistent if the catalog is rebuilt mid-request.
    with closing(sqlite3.connect(uri, uri=True, autocommit=False)) as conn:
        conn.row_factory = sqlite3.Row
        state = conn.execute("""
            SELECT cvelistv5_commit AS sourceCommit, kev_commit AS kevCommit, synced_at AS syncedAt
            FROM sync_state WHERE id = 1
        """).fetchone()
        if state is None:
            raise sqlite3.DatabaseError("Catalog has not been built")
        count = conn.execute("SELECT count(*) FROM cves" + where, bindings).fetchone()[
            0
        ]
        pages = (count + PAGE_SIZE - 1) // PAGE_SIZE
        page = min(page, max(0, pages - 1))
        rows = conn.execute(
            f"""
            SELECT cve_id AS cveId, title, severity, score, kev, vendor, product, bug_class AS bugClass,
                   date_published AS datePublished, date_updated AS dateUpdated, state,
                   attack_vector AS attackVector, vector_string AS vectorString
            FROM cves {where}
            ORDER BY date_updated DESC, cve_id DESC
            LIMIT :limit OFFSET :offset
        """,
            {**bindings, "limit": PAGE_SIZE, "offset": page * PAGE_SIZE},
        )
        entries = [{**row, "kev": bool(row["kev"])} for row in rows]
    for entry in entries:
        try:
            entry["runs"] = read_runs(work, entry["cveId"])
        except OSError:
            entry["runs"] = []
            entry["runsError"] = "History unavailable"
        entry["run"] = (run_status or {}).get(
            entry["cveId"], {"state": "idle", "error": None}
        )
    return {
        **state,
        "entries": entries,
        "count": count,
        "page": page,
        "pages": pages,
        "pageSize": PAGE_SIZE,
    }


class DashboardServer(ThreadingHTTPServer):
    def __init__(
        self, address: tuple[str, int], database: Path = CVE_DB_PATH, work: Path = WORK
    ) -> None:
        self.database = database
        self.work = work
        self.sync_lock = Lock()
        self.sync_status = {"state": "idle", "error": None}
        self._next_auto_sync = monotonic() + AUTO_SYNC_INTERVAL_SECONDS
        # shortcut: run status lives in memory; persist it if runs must be tracked across server restarts.
        self.run_lock = Lock()
        self.run_status: dict[str, dict] = {}
        super().__init__(address, DashboardHandler)

    def service_actions(self) -> None:
        """The server calls this hook even when no browser is connected."""
        super().service_actions()
        now = monotonic()
        if now < self._next_auto_sync:
            return
        self._next_auto_sync = now + AUTO_SYNC_INTERVAL_SECONDS
        try:
            Thread(target=self.sync_catalog, daemon=True).start()
        except RuntimeError:
            logger.exception("Could not start hourly catalog sync")

    def sync_catalog(self) -> tuple[int, dict]:
        if not self.sync_lock.acquire(blocking=False):
            return 409, {
                "error": "A catalog refresh is already in progress.",
                "sync": {"state": "running", "error": None},
            }
        try:
            self.sync_status = {"state": "running", "error": None}
            fetch_sources()
            result = build_cve_db(self.database)
            self.sync_status = {
                "state": "succeeded",
                "error": None,
                "processed": result["processed"],
            }
            return 200, {**result, "sync": self.sync_status}
        except Exception:
            logger.exception("Catalog refresh failed")
            error = "Sync failed. Check the server log."
            self.sync_status = {"state": "failed", "error": error}
            return 503, {"error": error, "sync": self.sync_status}
        finally:
            self.sync_lock.release()

    def start_run(self, cve_id: str, agent: Agent) -> tuple[dict, bool]:
        """Start eval/run.py for this CVE in the background; False if one is already running."""
        with self.run_lock:
            current = self.run_status.get(cve_id)
            if current is not None and current["state"] == "running":
                return current, False
            if not record_path(cve_id).is_file():
                raise FileNotFoundError(
                    f"{cve_id} is not in the local cvelistV5 checkout. Run Sync first."
                )
            status = {"state": "running", "error": None, "agent": agent.value}
            self.run_status[cve_id] = status
            try:
                Thread(
                    target=self._run_pipeline, args=(cve_id, agent), daemon=True
                ).start()
            except RuntimeError:
                self.run_status[cve_id] = {
                    **status,
                    "state": "failed",
                    "error": "Could not start the pipeline.",
                }
                raise
            return status, True

    def _run_pipeline(self, cve_id: str, agent: Agent) -> None:
        status = {
            "agent": agent.value,
            "state": "failed",
            "error": "Pipeline crashed. Check the server log.",
        }
        try:
            with tempfile.TemporaryDirectory(prefix="xbench-web-") as tmp:
                dataset = Path(tmp) / "dataset.json"
                dataset.write_text(json.dumps([{"cve_id": cve_id}]))
                subprocess.run(
                    [
                        sys.executable,
                        "eval/run.py",
                        str(dataset),
                        "--jobs",
                        "1",
                        "--agent",
                        agent.value,
                        "--output",
                        os.devnull,
                    ],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    check=True,
                )
            status = {"agent": agent.value, "state": "idle", "error": None}
        except Exception:
            logger.exception("Pipeline for %s failed", cve_id)
        finally:
            with self.run_lock:
                self.run_status[cve_id] = status


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if path == "/api/cves":
            try:
                with self.server.run_lock:
                    run_status = dict(self.server.run_status)
                page = read_page(
                    self.server.database, query, self.server.work, run_status
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            except sqlite3.Error as exc:
                self.log_error("Catalog read failed: %s", exc)
                self._json(
                    503,
                    {
                        "error": "Catalog unavailable. Use Sync to build the database.",
                        "sync": self.server.sync_status,
                    },
                )
            except OSError as exc:
                self.log_error("Run history read failed: %s", exc)
                self._json(
                    503,
                    {
                        "error": "Run history unavailable. Check the server log.",
                        "sync": self.server.sync_status,
                    },
                )
            else:
                self._json(200, {**page, "sync": self.server.sync_status})
        elif path in ("/", "/index.html"):
            self._respond(200, "text/html", (WEB / "index.html").read_bytes())
        elif path == "/app.js":
            self._respond(200, "text/javascript", (WEB / "app.js").read_bytes())
        elif path.startswith("/runs/"):
            self._browse_run(path.removeprefix("/runs/"))
        else:
            self._json(404, {"error": "Not found"})

    def _has_local_host(self) -> bool:
        port = self.server.server_port
        return self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")

    def _browse_run(self, path: str) -> None:
        if not self._has_local_host():
            self._respond(
                403, "text/plain", b"Open run files from the local dashboard."
            )
            return
        try:
            page = workdir_page(self.server.work, path)
        except OSError:
            self._respond(404, "text/plain", b"Run file or folder unavailable.")
        else:
            self._respond(200, "text/html", page)

    def do_POST(self) -> None:
        run = re.fullmatch(r"/api/run/(CVE-[0-9]{4}-[0-9]{4,})", self.path)
        if self.path != "/api/sync" and run is None:
            self._json(404, {"error": "Not found"})
            return
        host = self.headers.get("Host")
        if not self._has_local_host() or self.headers.get("Origin") != f"http://{host}":
            self._json(
                403, {"error": "Actions must be requested from the local dashboard."}
            )
            return
        if run is not None:
            self._run(run[1])
            return
        self._json(*self.server.sync_catalog())

    def _run(self, cve_id: str) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if (
                not 0 <= length <= 1024
                or self.headers.get("Transfer-Encoding") is not None
            ):
                raise ValueError("Invalid run request size")
            if length and self.headers.get_content_type() != "application/json":
                raise ValueError("Run requests must use application/json")
            options = json.loads(self.rfile.read(length)) if length else {}
            if not isinstance(options, dict) or set(options) - {"agent"}:
                raise ValueError("Expected only an agent option")
            agent = Agent(options.get("agent", Agent.CLAUDE.value))
        except (ValueError, UnicodeError) as exc:
            self._json(400, {"error": str(exc)})
            return
        try:
            status, started = self.server.start_run(cve_id, agent)
        except FileNotFoundError as exc:
            self._json(404, {"error": str(exc)})
        except (OSError, RuntimeError) as exc:
            self.log_error("Could not start pipeline for %s: %s", cve_id, exc)
            self._json(
                503, {"error": "Could not start the pipeline. Check the server log."}
            )
        else:
            self._json(202 if started else 409, {"run": status})

    def _json(self, status: int, data: dict[str, object]) -> None:
        self._respond(
            status,
            "application/json",
            json.dumps(data, ensure_ascii=False).encode("utf-8", "backslashreplace"),
        )

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        try:
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def main() -> None:
    try:
        server = DashboardServer(("127.0.0.1", 8000))
    except OSError as exc:
        raise SystemExit(f"Could not start XBench on 127.0.0.1:8000: {exc}") from None
    with server:
        print(f"XBench · http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
