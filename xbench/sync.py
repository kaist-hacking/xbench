from pathlib import Path
import subprocess

CVELISTV5_GITHUB_URL = "https://github.com/CVEProject/cvelistV5"
CVELISTV5_DIR = Path(".repo/cvelistV5").absolute()
KEV_GITHUB_URL = "https://github.com/cisagov/kev-data"
KEV_DIR = Path(".repo/kev-data").absolute()

def sync():
    if not CVELISTV5_DIR.exists():
        subprocess.run(["git", "clone", CVELISTV5_GITHUB_URL, CVELISTV5_DIR])
    subprocess.run(["git", "pull", CVELISTV5_GITHUB_URL], cwd=CVELISTV5_DIR)

    if not KEV_DIR.exists():
        subprocess.run(["git", "clone", KEV_GITHUB_URL, KEV_DIR])
    subprocess.run(["git", "pull", KEV_GITHUB_URL], cwd=KEV_DIR)

    
