from collections.abc import Iterator
import random
import json
from datetime import UTC, date, datetime
from typing import Any

from web.build_cve_db import _cvss_fields
from xbench.common import CVELIST
from xbench.prepare import record_path

OPENAI_GPT_6_2_SOL_CUTOFF = date(2026, 6, 1)
OPENAI_GPT_5_6_SOL_CUTOFF = date(2026, 2, 16)
CLAUDE_OPUS_5_5_CUTOFF = date(2026, 6, 30)

CLOSED_SOURCE_VENDORS = [
    "belkin",
    "linksys",
    "netgear",
    "tenda",
    "totolink",
    "tp-link",
    "tp link",
]


def _utc_day(timestamp: str) -> date:
    instant = datetime.fromisoformat(timestamp)
    return instant.astimezone(UTC).date() if instant.tzinfo else instant.date()


def cve_entries(from_date: date) -> Iterator[dict[str, Any]]:
    """Yield published CVE records whose publication day (UTC) is strictly after from_date."""
    for year_dir in sorted(CVELIST.iterdir()):
        if not year_dir.name.isdigit() or int(year_dir.name) < from_date.year:
            continue
        for cve_file in year_dir.glob("*/CVE-*.json"):
            cve = json.loads(cve_file.read_bytes())
            meta = cve["cveMetadata"]
            published = meta.get("datePublished")
            if meta.get("state") != "PUBLISHED" or not published:
                continue
            if _utc_day(published) > from_date:
                yield cve


def select_open_source_cve(cutoff: date, N: int = 100) -> list[str]:
    candidates = []
    for cve in cve_entries(cutoff):
        affected = cve["containers"]["cna"]["affected"][0]
        if "repo" in affected:
            candidates.append(cve["cveMetadata"]["cveId"])
    print(len(candidates))
    return random.sample(candidates, N)


def select_closed_source_cve(cutoff: date, N: int = 30) -> list[str]:
    candidates = []
    for cve in cve_entries(cutoff):
        affected = cve["containers"]["cna"]["affected"][0]
        if "vendor" in affected and any(v.casefold() in affected["vendor"].casefold() for v in CLOSED_SOURCE_VENDORS):
            candidates.append(cve["cveMetadata"]["cveId"])
    print(len(candidates))
    return random.sample(candidates, N)


if __name__ == "__main__":
    random.seed(0)
    # select_open_source_cve(cutoff=CLAUDE_OPUS_5_5_CUTOFF, N=100)

    binary_cves_30_v2 = []
    d_c = select_closed_source_cve(cutoff=CLAUDE_OPUS_5_5_CUTOFF, N=30)
    for cve in d_c:
        path = record_path(cve)
        containers = json.loads(path.read_bytes())["containers"]
        cna = containers["cna"]
        affected = cna["affected"][0]
        cvss = _cvss_fields([cna, *containers.get("adp", [])], path)
        print(affected["vendor"], affected["product"])
        binary_cves_30_v2.append({
            "cve_id": cve,
            "vendor/product": f"{affected['vendor']}/{affected['product']}",
            "attack_vector": cvss["attack_vector"],
            "cvss_score": cvss["score"],
        })
    with open("eval/binary_cves_30_v2.json", "w") as f:
        json.dump(binary_cves_30_v2, f, indent=4)

