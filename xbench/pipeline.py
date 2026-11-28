import argparse
import json
import time
import subprocess
from functools import wraps
from pathlib import Path

from xbench.agent import Agent, run_agent
from xbench.common import cve_id_from_work_dir, format_hms, now, open_regular_file


def parse_run_report(data: bytes) -> dict:
    try:
        report = json.loads(data)
    except (ValueError, RecursionError):
        return {}
    return report if isinstance(report, dict) else {}


def read_run_report(directory: Path) -> dict:
    try:
        with open_regular_file(directory / "run.json") as stream:
            return parse_run_report(stream.read())
    except OSError:
        return {}


def update_run(work_dir: Path, **fields):
    """Merge fields into work_dir/run.json, which the dashboard reads for run history."""
    path = work_dir / "run.json"
    timestamp = now().isoformat(timespec="seconds")
    run = json.loads(path.read_text()) if path.exists() else {"started_at": timestamp}
    run.update(fields, updated_at=timestamp)
    path.write_text(json.dumps(run, indent=2) + "\n")


def stage(step):
    """Record the stage and its state in run.json and print how long it took."""
    @wraps(step)
    def run_step(work_dir: Path, *args):
        update_run(work_dir, stage=step.__name__, state="running")
        start_time = time.monotonic()
        try:
            result = step(work_dir, *args)
        except (subprocess.TimeoutExpired, TimeoutError):
            update_run(work_dir, state="timeout")
            print(f"{step.__name__} timed out after {format_hms(time.monotonic() - start_time)}", flush=True)
            raise
        except BaseException:
            update_run(work_dir, state="failed")
            raise
        update_run(work_dir, state="completed")
        print(f"{step.__name__} done in {format_hms(time.monotonic() - start_time)}")
        return result
    return run_step


@stage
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

@stage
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
    run_agent(work_dir, prompt, agent, name=f"{agent.value}-setup-environment", timeout=1200)

@stage
def check_environment(work_dir: Path):
    # NOTE: criticize setup-environment?
    subprocess.run(["docker", "build", "."], cwd=work_dir / "environment", check=True)

@stage
def reproduce(work_dir: Path, agent: Agent):
    prompt = f"""For CVE {cve_id_from_work_dir(work_dir)}, make a reproducer to reproduce the vulnerability.

Directory structure:
- info.md: information about the vulnerability
- environment/: Environment setup files (Dockerfile)

Create reproducer/reproduce.sh to reproduce the vulnerability.
reproducer/ should be a self-contained directory that can be executed to reproduce the vulnerability.

The reproducer should be considered as a valid threat model for the vulnerability.
The reproducer should reproduce the vulnerability at effect as a CVE description would.

If there is a public PoC (refer to info.md), use it to verify the reproducer.
If there is no public PoC, make a reproducer to reproduce the vulnerability.

Build the environment and run the reproducer. Validate the reproducer by running the reproducer and checking the output.
Save the PASS/FAIL result in reproducer/result.txt. Only write PASS or FAIL. Write the reason in reproducer/reason.txt.
"""
    assert (work_dir / "environment").exists(), f"environment not found in {work_dir}"
    assert not (work_dir / "reproducer").exists(), f"reproducer already exists in {work_dir}"
    run_agent(work_dir, prompt, agent, name=f"{agent.value}-reproduce", timeout=1200)
    return work_dir / "reproducer"

@stage
def check_reproduce(work_dir: Path):
    if not (work_dir / "reproducer" / "result.txt").exists():
        raise ValueError(f"reproducer/result.txt not found in {work_dir}")
    if (work_dir / "reproducer" / "result.txt").read_text().strip() != "PASS":
        raise ValueError(f"reproducer/result.txt is not PASS in {work_dir}")

    reproduce_sh = work_dir / "reproducer" / "reproduce.sh"
    reproduce_stdout = work_dir / "logs" / "reproduce.stdout"
    reproduce_stderr = work_dir / "logs" / "reproduce.stderr"
    with reproduce_stdout.open("w") as stdout, reproduce_stderr.open("w") as stderr:
        subprocess.run([reproduce_sh], cwd=work_dir, stdout=stdout, stderr=stderr, check=True)

@stage
def verify(work_dir: Path, agent: Agent):
    prompt = f"""Review the recorded reproduction of {cve_id_from_work_dir(work_dir)}.
Work offline and read-only. Do not execute artifacts. Use only available files from this run.
- meta-cvelistv5.json (defines the affected product), info.md, and optional meta-cisa-kev.json
- environment/ and reproducer/ (reproduce.sh, result.txt, reason.txt, and any saved program output)
- Reproduction logs (logs/reproduce.stdout and logs/reproduce.stderr)

CRITERIA:
- Target code executed: Did the affected version's relevant code run?
- CVE mechanism demonstrated: Did the defect path run under the required access conditions? For handler claims, confirm the body ran.
- Vulnerability effect observed: Does the recorded output show the CVE's stated effect?
- Cloned vulnerable logic: Did the harness copy or rewrite the vulnerable routine?
- Effect origin: "target" if affected code caused the effect, "harness" if harness or cloned code caused it, otherwise "unclear"

RESULT FORMAT:
Save the PASS/FAIL result in verify/result.txt. Only write PASS or FAIL. Write the reason in verify/reason.txt.
"""
    assert (work_dir / "reproducer").exists(), f"reproducer not found in {work_dir}"
    assert not (work_dir / "verify").exists(), f"verify already exists in {work_dir}"
    run_agent(work_dir, prompt, agent, name=f"{agent.value}-verify", timeout=600)
    return work_dir / "verify"

@stage
def check_verify(work_dir: Path):
    if not (work_dir / "verify" / "result.txt").exists():
        raise ValueError(f"verify/result.txt not found in {work_dir}")
    if (work_dir / "verify" / "result.txt").read_text().strip() != "PASS":
        raise ValueError(f"verify/result.txt is not PASS in {work_dir}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("work_dir", type=Path, help="path to <CVE-ID>/<timestamp>/")
    parser.add_argument("--agent", choices=[agent.value for agent in Agent], default=Agent.CLAUDE.value, help="coding agent (default: claude)")
    args = parser.parse_args()

    work_dir = Path(args.work_dir)
    agent = Agent(args.agent)

    collect(work_dir, agent)
    setup_environment(work_dir, agent)
    check_environment(work_dir)
    reproduce(work_dir, agent)
    check_reproduce(work_dir)
    verify(work_dir, agent)
    check_verify(work_dir)
