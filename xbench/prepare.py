import argparse
import json
import shutil
from pathlib import Path

from xbench.common import CISA_KEV, ROOT, filename_timestamp, record_path


def cisa_entry(cve_id: str) -> dict | None:
    assert CISA_KEV.is_file()
    catalog = json.loads(CISA_KEV.read_text(encoding="utf-8"))
    for entry in catalog.get("vulnerabilities", []):
        if isinstance(entry, dict) and entry.get("cveID") == cve_id:
            return entry
    return None


def prepare(cve_id: str) -> Path:
    work_dir = ROOT / "work" / cve_id / filename_timestamp("_")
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
