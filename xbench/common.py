from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CVELIST = ROOT / ".repo" / "cvelistV5" / "cves"
CISA_KEV = ROOT / ".repo" / "kev-data" / "known_exploited_vulnerabilities.json"

def cve_id_from_work_dir(work_dir: Path) -> str:
    return work_dir.parent.name