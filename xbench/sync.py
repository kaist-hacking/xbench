import os
import subprocess
from pathlib import Path
from typing import Any

from web.build_cve_db import CVE_DB_PATH, build_cve_db
from xbench.common import CISA_KEV, CVELIST

CVELISTV5_GITHUB_URL = "https://github.com/CVEProject/cvelistV5"
CVELISTV5_DIR = CVELIST.parent
KEV_GITHUB_URL = "https://github.com/cisagov/kev-data"
KEV_DIR = CISA_KEV.parent


def sync_catalog(database: Path) -> dict[str, Any]:
    """Update both source checkouts, then sync the SQLite catalog."""
    for directory, url in (
        (CVELISTV5_DIR, CVELISTV5_GITHUB_URL),
        (KEV_DIR, KEV_GITHUB_URL),
    ):
        if (directory / ".git").exists():
            command = ["git", "-C", directory, "pull", "--ff-only", url]
        else:
            directory.parent.mkdir(parents=True, exist_ok=True)
            command = ["git", "clone", url, directory]
        subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            check=True,
        )
    return build_cve_db(database)


def sync() -> None:
    sync_catalog(CVE_DB_PATH)


if __name__ == "__main__":
    sync()
