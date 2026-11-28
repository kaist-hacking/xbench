import json
import re
import sqlite3
import subprocess
from collections.abc import Iterator
from contextlib import closing, contextmanager
from itertools import batched
from pathlib import Path
from typing import Any

from xbench.common import CISA_KEV, CVELIST, ROOT, parse_utc_timestamp

CVE_DB_PATH = ROOT / "web" / "cves.sqlite3"
CVELISTV5_DIR = CVELIST.parent
SCHEMA_PATH = Path(__file__).with_name("schema.sql")

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
CVE_PATH = re.compile(r"cves/[0-9]{4}/[^/]+/CVE-[^/]+\.json")
CVSS_VERSIONS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
PLACEHOLDERS = {
    "n/a",
    "unknown",
    "unspecified",
    "not applicable",
    "nvd-cwe-noinfo",
    "nvd-cwe-other",
}


def _objects(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _normalized_text(value: object) -> str:
    text = " ".join(value.split()) if isinstance(value, str) else ""
    return "" if text.casefold() in PLACEHOLDERS else text


def _utc_timestamp(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    instant = parse_utc_timestamp(value.replace("Z", "+00:00"))
    return instant.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _english_text(items: object) -> str:
    for item in _objects(items):
        if str(item.get("lang", "")).startswith("en"):
            return _normalized_text(item.get("value"))
    return ""


def _record_title(cna: dict[str, Any], cve_id: str) -> str:
    title = (
        _normalized_text(cna.get("title"))
        or _english_text(cna.get("descriptions"))
        or _english_text(cna.get("rejectedReasons"))
        or cve_id
    )
    return title[:237] + "..." if len(title) > 240 else title


def _affected_products(container: dict[str, Any]) -> tuple[str, str]:
    vendors: dict[str, str] = {}
    products: dict[str, str] = {}
    for affected in _objects(container.get("affected")):
        statuses = {_normalized_text(affected.get("defaultStatus"))}
        for version in _objects(affected.get("versions")):
            statuses.add(_normalized_text(version.get("status")))
            statuses.update(
                _normalized_text(change.get("status"))
                for change in _objects(version.get("changes"))
            )
        if "unaffected" in statuses and "affected" not in statuses:
            continue
        vendor = _normalized_text(affected.get("vendor"))
        product = _normalized_text(affected.get("product")) or _normalized_text(
            affected.get("packageName")
        )
        if vendor:
            vendors.setdefault(vendor.casefold(), vendor)
        if product:
            products.setdefault(product.casefold(), product)
    return "; ".join(vendors.values()), "; ".join(products.values())


def _bug_class_label(description: dict[str, Any]) -> tuple[str, str]:
    text = _normalized_text(description.get("description"))
    language = _normalized_text(description.get("lang")).casefold()
    if language and not language.startswith("en"):
        text = ""
    match = re.search(
        r"\bCWE-[0-9]+\b",
        _normalized_text(description.get("cweId")) or text,
        re.IGNORECASE,
    )
    if not match:
        return "", text
    cwe = match.group().upper()
    if text and cwe.casefold() not in text.casefold():
        return cwe, f"{cwe}: {text}"
    return cwe, text or cwe


def _bug_classes(container: dict[str, Any]) -> str:
    classes: dict[str, str] = {}
    for problem in _objects(container.get("problemTypes")):
        for description in _objects(problem.get("descriptions")):
            cwe, label = _bug_class_label(description)
            if not label:
                continue
            key = cwe or label.casefold()
            if key not in classes or classes[key] == cwe:
                classes[key] = label
    return "; ".join(classes.values())


def _preferred_cvss(
    providers: list[dict[str, Any]],
) -> tuple[dict[str, Any], str | None]:
    """Pick the highest valid score from the newest available CVSS version."""
    metrics = [
        metric for provider in providers for metric in _objects(provider.get("metrics"))
    ]
    for version in CVSS_VERSIONS:
        candidates = []
        for metric in metrics:
            rating = metric.get(version)
            if not isinstance(rating, dict):
                continue
            score = rating.get("baseScore")
            if type(score) in (int, float) and 0 <= score <= 10:
                candidates.append(rating)
        if candidates:
            return max(candidates, key=lambda rating: rating["baseScore"]), version
    return {}, None


def _severity(score: float | None, version: str | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9 and version != "cvssV2_0":
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0 or version == "cvssV2_0":
        return "LOW"
    return "NONE"


def _cvss_fields(providers: list[dict[str, Any]], path: Path) -> dict[str, Any]:
    rating, version = _preferred_cvss(providers)
    score = rating.get("baseScore")
    vector = rating.get("vectorString") or ""
    if not isinstance(vector, str):
        # Malformed fields in a CVE record raise ValueError.
        raise ValueError(f"CVSS vectorString must be a string: {path}")  # noqa: TRY004
    attack_vector = rating.get("attackVector") or rating.get("accessVector")
    if attack_vector is not None and not isinstance(attack_vector, str):
        raise ValueError(f"CVSS attack vector must be a string: {path}")
    if not attack_vector:
        match = re.search(r"(?:^|/)AV:([NALP])(?:/|$)", vector)
        if match:
            attack_vector = {
                "N": "NETWORK",
                "A": "ADJACENT",
                "L": "LOCAL",
                "P": "PHYSICAL",
            }[match[1]]
    return {
        "score": score,
        "severity": _severity(score, version),
        "attack_vector": attack_vector,
        "vector_string": vector,
    }


def read_cve(path: Path) -> dict[str, Any]:
    """Parse one cvelistV5 record into a row of the `cves` table."""
    record = json.loads(path.read_text(encoding="utf-8"))
    metadata = record["cveMetadata"]
    cve_id = metadata["cveId"]
    if (
        not isinstance(cve_id, str)
        or not CVE_ID.fullmatch(cve_id)
        or path.stem != cve_id
    ):
        raise ValueError(f"CVE ID does not match filename: {path}")
    state = metadata.get("state")
    if state not in ("PUBLISHED", "RESERVED", "REJECTED"):
        raise ValueError(f"Unexpected CVE state {state!r}: {path}")

    containers = record.get("containers", {})
    cna = containers.get("cna", {})
    providers = [cna, *_objects(containers.get("adp"))]

    vendor = product = bug_class = ""
    for provider in providers:
        # Keep vendor and product from the same provider, preferring the CNA.
        if not (vendor or product):
            vendor, product = _affected_products(provider)
        if not bug_class:
            bug_class = _bug_classes(provider)

    return {
        "cve_id": cve_id,
        "date_published": _utc_timestamp(metadata.get("datePublished")),
        "date_updated": _utc_timestamp(metadata.get("dateUpdated")),
        "title": _record_title(cna, cve_id),
        **_cvss_fields(providers, path),
        "vendor": vendor,
        "product": product,
        "bug_class": bug_class,
        "state": state,
    }


def read_kev_ids(path: Path) -> set[str]:
    catalog = json.loads(path.read_text(encoding="utf-8"))
    records = catalog.get("vulnerabilities") if isinstance(catalog, dict) else None
    if (
        not isinstance(records, list)
        or not records
        or catalog.get("count") != len(records)
    ):
        raise ValueError("Invalid or incomplete CISA KEV catalog")
    ids: set[str] = set()
    for item in records:
        cve = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve) or cve in ids:
            raise ValueError(
                f"Invalid or duplicate CVE ID in CISA KEV catalog: {cve!r}"
            )
        ids.add(cve)
    return ids


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True)


def _clean_commit(repo: Path, path: str) -> str:
    if _git(repo, "status", "--porcelain", "--untracked-files=all", "--", path):
        raise ValueError(f"{repo} has local changes; use a clean checkout")
    return _git(repo, "rev-parse", "HEAD").strip()


def _source_commits() -> tuple[str, str]:
    return _clean_commit(CVELISTV5_DIR, "cves"), _clean_commit(
        CISA_KEV.parent, CISA_KEV.name
    )


def _has_cvelist_commit(commit: str) -> bool:
    return (
        subprocess.run(
            ["git", "-C", str(CVELISTV5_DIR), "cat-file", "-e", commit + "^{commit}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def _all_cve_paths(commit: str) -> list[str]:
    tree = _git(
        CVELISTV5_DIR, "ls-tree", "-r", "--name-only", "-z", commit, "--", "cves/"
    )
    paths = [name for name in tree.split("\0") if CVE_PATH.fullmatch(name)]
    if not paths:
        raise ValueError("No CVE records found in cvelistV5")
    return paths


def _changed_cve_paths(previous: str, current: str) -> tuple[list[str], list[str]]:
    diff = _git(
        CVELISTV5_DIR,
        "diff",
        "--name-status",
        "--no-renames",
        "-z",
        previous,
        current,
        "--",
        "cves/",
    )
    removed, updated = [], []
    for status, name in batched(diff.split("\0")[:-1], 2):
        if not CVE_PATH.fullmatch(name):
            continue
        if status == "D":
            removed.append(name)
        else:
            updated.append(name)
    return removed, updated


UPSERT_CVE_SQL = """
    INSERT INTO cves (cve_id, date_published, date_updated, title, score, severity,
                      attack_vector, vector_string, vendor, product, bug_class, state)
    VALUES (:cve_id, :date_published, :date_updated, :title, :score, :severity,
            :attack_vector, :vector_string, :vendor, :product, :bug_class, :state)
    ON CONFLICT(cve_id) DO UPDATE SET
        date_published = excluded.date_published, date_updated = excluded.date_updated,
        title = excluded.title, score = excluded.score, severity = excluded.severity,
        attack_vector = excluded.attack_vector, vector_string = excluded.vector_string,
        vendor = excluded.vendor, product = excluded.product,
        bug_class = excluded.bug_class, state = excluded.state
"""


def _sync_cves(conn: sqlite3.Connection, commit: str) -> tuple[str, int]:
    last_sync = conn.execute(
        "SELECT cvelistv5_commit FROM sync_state WHERE id = 1"
    ).fetchone()
    if last_sync is not None and _has_cvelist_commit(last_sync[0]):
        removed, updated = _changed_cve_paths(last_sync[0], commit)
        # A moved file can have the same CVE ID at both paths.
        conn.executemany(
            "DELETE FROM cves WHERE cve_id = ?",
            ((Path(name).stem,) for name in removed),
        )
        mode, processed = "incremental", len(removed) + len(updated)
    else:
        updated = _all_cve_paths(commit)
        conn.execute("DELETE FROM cves")
        mode, processed = "full", len(updated)

    for name in updated:
        path = CVELISTV5_DIR / name
        try:
            record = read_cve(path)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"Invalid CVE record: {path}: {exc}") from exc
        conn.execute(UPSERT_CVE_SQL, record)
    return mode, processed


def _sync_kev_flags(conn: sqlite3.Connection, kev_ids: set[str]) -> None:
    stored_ids = {
        cve_id for (cve_id,) in conn.execute("SELECT cve_id FROM cves WHERE kev = 1")
    }
    changed_ids = stored_ids.symmetric_difference(kev_ids)
    flags = ((cve_id in kev_ids, cve_id) for cve_id in changed_ids)
    conn.executemany("UPDATE cves SET kev = ? WHERE cve_id = ?", flags)


def _save_sync_state(
    conn: sqlite3.Connection, cvelist_commit: str, kev_commit: str
) -> None:
    current_cvelist, current_kev = _source_commits()
    if current_cvelist != cvelist_commit:
        raise ValueError("cvelistV5 changed during synchronization; retry")
    if current_kev != kev_commit:
        raise ValueError("CISA KEV changed during synchronization; retry")
    conn.execute(
        """
        INSERT INTO sync_state (id, cvelistv5_commit, kev_commit, synced_at)
        VALUES (1, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET
            cvelistv5_commit = excluded.cvelistv5_commit,
            kev_commit = excluded.kev_commit, synced_at = excluded.synced_at
    """,
        (cvelist_commit, kev_commit),
    )


@contextmanager
def _build_transaction(database: Path) -> Iterator[sqlite3.Connection]:
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database, autocommit=True)) as conn:
        conn.execute(
            "BEGIN IMMEDIATE"
        )  # Serialize builds before reading the last synced commit.
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError(f"Unsupported CVE database schema version: {version}")
            conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def build_cve_db(database: Path = CVE_DB_PATH) -> dict[str, Any]:
    """Sync CVE records and KEV membership, then save the two source commits."""
    cvelist_commit, kev_commit = _source_commits()
    kev_ids = read_kev_ids(CISA_KEV)

    with _build_transaction(database) as conn:
        mode, processed = _sync_cves(conn, cvelist_commit)
        _sync_kev_flags(conn, kev_ids)
        _save_sync_state(conn, cvelist_commit, kev_commit)
        count = conn.execute("SELECT count(*) FROM cves").fetchone()[0]

    result = {
        "database": str(database),
        "mode": mode,
        "cvelistv5_commit": cvelist_commit,
        "kev_commit": kev_commit,
        "processed": processed,
        "count": count,
    }
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    build_cve_db()
