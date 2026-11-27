import argparse
import json
import re
import shutil
from pathlib import Path
from datetime import datetime
from xbench.common import CVELIST, CISA_KEV, ROOT


def record_path(cve_id: str) -> Path:
    match = re.fullmatch(r"CVE-([0-9]{4})-([0-9]{4,})", cve_id)
    if match is None:
        raise ValueError(f"CVE ID must have the form CVE-YYYY-NNNN: {cve_id}")
    year, number = match.group(1), match.group(2)
    bucket = f"{int(number) // 1000}xxx"
    return CVELIST / year / bucket / f"{cve_id}.json"


def cisa_entry(cve_id: str) -> dict | None:
    assert CISA_KEV.is_file()
    catalog = json.loads(CISA_KEV.read_text(encoding="utf-8"))
    for entry in catalog.get("vulnerabilities", []):
        if isinstance(entry, dict) and entry.get("cveID") == cve_id:
            return entry
    return None


def prepare(cve_id: str) -> Path:
    work_dir = ROOT / "work" / cve_id / datetime.now().strftime("%Y%m%d_%H%M%S")
    work_dir.mkdir(parents=True, exist_ok=True)
    record = record_path(cve_id)
    if not record.is_file():
        raise FileNotFoundError(
            f"{cve_id} not found at {record}. Run `python3 -m xbench.sync` "
            f"to update the local cvelistV5 checkout, then retry."
        )

    meta_cvelistv5 = work_dir / "meta-cvelistv5.json"
    shutil.copyfile(record, meta_cvelistv5)

    entry = cisa_entry(cve_id)
    if entry is not None:
        (work_dir / "meta-cisa-kev.json").write_text(
            json.dumps(entry, indent=2) + "\n", encoding="utf-8"
        )

    return work_dir

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("cve_id", help="CVE ID")
    args = parser.parse_args()
    work_dir = prepare(args.cve_id)
    print(f"Prepared work directory: {work_dir}")
