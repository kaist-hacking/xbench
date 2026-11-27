"""Serve the local CVE catalog."""

import json
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qsl

from xbench.common import ROOT
from xbench.sync import sync as fetch_sources

from .build_cve_db import CVE_DB_PATH, build_cve_db
from .runs import read_runs, run_cve_ids

WEB = ROOT / "web"
WORK = ROOT / "work"
PAGE_SIZE = 100
SEARCH_COLUMNS = ("cve_id", "title", "vendor", "product", "bug_class", "severity", "attack_vector", "vector_string")


def _catalog_filters(query: str, work: Path) -> tuple[int, str, dict[str, str | int]]:
    params = {}
    for key, value in parse_qsl(query, keep_blank_values=True, max_num_fields=6):
        if key not in {"q", "page", "remote", "critical", "kev", "runs"} or key in params:
            raise ValueError("Unknown or repeated query parameter")
        params[key] = value

    page = int(params.get("page", "0"))
    remote = params.get("remote", "0")
    critical = params.get("critical", "0")
    kev = params.get("kev", "all")
    runs = params.get("runs", "0")
    flags = (remote, critical, runs)
    if page < 0 or any(flag not in ("0", "1") for flag in flags) or kev not in ("all", "kev", "non-kev"):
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
        matches = " OR ".join(f"{column} LIKE :search ESCAPE '!'" for column in SEARCH_COLUMNS)
        conditions.append(f"({matches})")
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    return page, where, bindings


def read_page(database: Path, query: str, work: Path = WORK) -> dict[str, object]:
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
        count = conn.execute("SELECT count(*) FROM cves" + where, bindings).fetchone()[0]
        pages = (count + PAGE_SIZE - 1) // PAGE_SIZE
        page = min(page, max(0, pages - 1))
        rows = conn.execute(f"""
            SELECT cve_id AS cveId, title, severity, score, kev, vendor, product, bug_class AS bugClass,
                   date_published AS datePublished, date_updated AS dateUpdated, state,
                   attack_vector AS attackVector, vector_string AS vectorString
            FROM cves {where}
            ORDER BY date_updated DESC, cve_id DESC
            LIMIT :limit OFFSET :offset
        """, {**bindings, "limit": PAGE_SIZE, "offset": page * PAGE_SIZE})
        entries = [{**row, "kev": bool(row["kev"])} for row in rows]
    for entry in entries:
        try:
            entry["runs"] = read_runs(work, entry["cveId"])
        except OSError:
            entry["runs"] = []
            entry["runsError"] = "History unavailable"
    return {**state, "entries": entries, "count": count, "page": page, "pages": pages, "pageSize": PAGE_SIZE}


class DashboardServer(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], database: Path = CVE_DB_PATH, work: Path = WORK) -> None:
        self.database = database
        self.work = work
        self.sync_lock = Lock()
        self.sync_status = {"state": "idle", "error": None}
        super().__init__(address, DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if path == "/api/cves":
            try:
                page = read_page(self.server.database, query, self.server.work)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            except sqlite3.Error as exc:
                self.log_error("Catalog read failed: %s", exc)
                self._json(503, {"error": "Catalog unavailable. Use Sync to build the database.", "sync": self.server.sync_status})
            except OSError as exc:
                self.log_error("Run history read failed: %s", exc)
                self._json(503, {"error": "Run history unavailable. Check the server log.", "sync": self.server.sync_status})
            else:
                self._json(200, {**page, "sync": self.server.sync_status})
        elif path in ("/", "/index.html"):
            self._respond(200, "text/html", (WEB / "index.html").read_bytes())
        elif path == "/app.js":
            self._respond(200, "text/javascript", (WEB / "app.js").read_bytes())
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/api/sync":
            self._json(404, {"error": "Not found"})
            return
        port = self.server.server_port
        host = self.headers.get("Host")
        if host not in (f"localhost:{port}", f"127.0.0.1:{port}") or self.headers.get("Origin") != f"http://{host}":
            self._json(403, {"error": "Refresh the catalog from the local dashboard."})
            return
        if not self.server.sync_lock.acquire(blocking=False):
            self._json(409, {"error": "A catalog refresh is already in progress.", "sync": {"state": "running", "error": None}})
            return
        self.server.sync_status = {"state": "running", "error": None}
        try:
            fetch_sources()
            result = build_cve_db(self.server.database)
        except Exception as exc:
            self.log_error("Catalog refresh failed: %s", exc)
            error = "Sync failed. Check the server log."
            self.server.sync_status = {"state": "failed", "error": error}
            self._json(503, {"error": error, "sync": self.server.sync_status})
        else:
            self.server.sync_status = {"state": "succeeded", "error": None, "processed": result["processed"]}
            self._json(200, {**result, "sync": self.server.sync_status})
        finally:
            self.server.sync_lock.release()

    def _json(self, status: int, data: dict[str, object]) -> None:
        self._respond(status, "application/json", json.dumps(data, ensure_ascii=False).encode("utf-8"))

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
