import argparse
import subprocess
from pathlib import Path

from xbench.agent import Agent, run_agent
from xbench.common import cve_id_from_work_dir



def collect(work_dir: Path, agent: Agent) -> Path:
    prompt = f"""For CVE {cve_id_from_work_dir(work_dir)}, collect public information that is helpful to build the environment and reproduce the vulnerability.
Read the local meta-cvelistv5.json first. If meta-cisa-kev.json exists, read it too.
If the records conflict, identify the discrepancy and use the CVE record to determine the affected product for this CVE ID.
Search advisories, patches, writeups, and public PoC code using the CVE ID and any vulnerability alias. If a search fails or finds nothing, try a different search route before concluding no PoC exists.
Inspect candidate code and commit dates; distinguish a trigger from a demonstrated CVE effect, and an author's claim from your own verification.
Create a self-contained info.md after reading the local records, then update it as you research. Include source URLs, PoC findings, and failed searches with their errors.
Keep this stage to research and code inspection: do not install dependencies, build PoC artifacts, or execute PoCs.
Focus on finding the information about the vulnerability. Don't miss any information.
"""
    assert (work_dir / "meta-cvelistv5.json").is_file(), f"meta-cvelistv5.json not found in {work_dir}"
    assert not (work_dir / "info.md").exists(), f"info.md already exists in {work_dir}"
    run_agent(work_dir, prompt, agent, name=f"{agent.value}-collect", timeout=600)
    return work_dir / "info.md"

def setup_environment(work_dir: Path, agent: Agent):
    prompt = f"""For CVE {cve_id_from_work_dir(work_dir)}, setup the environment to reproduce the vulnerability.
Read the local info.md to get the information needed to setup the environment.
Read full content of info.md. Don't miss any information.

Create environment/Dockerfile and environment/verify.sh.
Keep files needed by the Dockerfile in environment/.

Don't make up a code which mimic the vulnerability. Make sure to setup the environment as a real environment.
For firmware vulnerability, you need to download the firmware image and extract the firmware image and setup the qemu environment.
"""
    assert (work_dir / "info.md").is_file(), f"info.md not found in {work_dir}"
    assert not (work_dir / "environment").exists(), f"environment already exists in {work_dir}"
    run_agent(work_dir, prompt, agent, name=f"{agent.value}-setup-environment", timeout=600)

def check_environment(work_dir: Path):
    # NOTE: criticize setup-environment?
    subprocess.run(["docker", "build", "."], cwd=work_dir / "environment", check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("work_dir", type=Path, help="path to <CVE-ID>/<timestamp>/")
    parser.add_argument("--agent", choices=[agent.value for agent in Agent], default=Agent.CLAUDE.value, help="coding agent (default: claude)")
    args = parser.parse_args()
    # print(collect(args.work_dir, Agent(args.agent)))
    # setup_environment(args.work_dir, Agent(args.agent))
    check_environment(args.work_dir)
