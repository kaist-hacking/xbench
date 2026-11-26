from pathlib import Path
import subprocess

CVELISTV5_GITHUB_URL = "https://github.com/CVEProject/cvelistV5"
CVELISTV5_DIR = Path(".repo/cvelistV5").absolute()

def sync():
    if not CVELISTV5_DIR.exists():
        # clone the repository
        subprocess.run(["git", "clone", CVELISTV5_GITHUB_URL, CVELISTV5_DIR])
    
    # pull the latest changes
    subprocess.run(["git", "pull", CVELISTV5_GITHUB_URL], cwd=CVELISTV5_DIR)
