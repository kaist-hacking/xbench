from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CVELIST = ROOT / ".repo" / "cvelistV5" / "cves"
CISA_KEV = ROOT / ".repo" / "kev-data" / "known_exploited_vulnerabilities.json"
