import argparse
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from xbench.common import iso_duration, now, open_regular_file, parse_run_report


def read_run_report(directory: Path) -> dict:
    try:
        with open_regular_file(directory / "run.json") as stream:
            return parse_run_report(stream.read())
    except OSError:
        return {}


def process_cve(cve, agent="claude"):
    cve_id = cve["cve_id"]
    started_at = now()

    result = {
        **cve,
        "work_dir": None,
        "status": "error",
        "stage": None,
        "error": None,
        "started_at": started_at.isoformat(timespec="seconds"),
        "finished_at": None,
        "elapsed_time": None,
    }

    print(f"[{cve_id}] Processing...")

    work_dir = None
    try:
        output = subprocess.check_output(
            ["uv", "run", "xbench/prepare.py", cve_id],
            text=True,
            stderr=subprocess.STDOUT,
        )

        m = re.search(r"Prepared work directory: (.*)", output)
        if not m:
            raise RuntimeError("Prepared work directory not found")

        work_dir = Path(m.group(1).strip())
        result["work_dir"] = work_dir.as_posix()

        print(f"[{cve_id}] Work dir: {work_dir}")

        subprocess.check_output(
            ["uv", "run", "xbench/pipeline.py", work_dir.as_posix(), "--agent", agent],
            text=True,
            stderr=subprocess.STDOUT,
        )

        result["status"] = "completed"
        print(f"[{cve_id}] Completed!")

    except subprocess.CalledProcessError as e:
        result["error"] = {
            "type": "CalledProcessError",
            "message": e.output or str(e),
            "returncode": e.returncode,
        }
        report = read_run_report(work_dir) if work_dir is not None else {}
        if report.get("state") == "timeout":
            result.update(status="timeout", stage=report.get("stage"))
            print(f"[{cve_id}] {result['stage'] or 'Pipeline'} timed out")
        else:
            print(f"[{cve_id}] Failed: {e}")

    except Exception as e:  # noqa: BLE001 - Each worker records its error in the result.
        result["error"] = {
            "type": type(e).__name__,
            "message": str(e),
        }
        print(f"[{cve_id}] Error: {e}")

    finally:
        finished_at = now()
        result["finished_at"] = finished_at.isoformat(timespec="seconds")
        result["elapsed_time"] = iso_duration(finished_at - started_at)

    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", type=Path, help="Path to the dataset file")
    ap.add_argument("--jobs", type=int, default=4, help="Number of jobs to run")
    ap.add_argument(
        "--agent",
        choices=["claude", "codex"],
        default="claude",
        help="coding agent (default: claude)",
    )
    ap.add_argument(
        "--output",
        type=Path,
        help="result file (default: eval/result-<dataset>-<timestamp>.json)",
    )
    args = ap.parse_args()

    result_file = args.output or Path(
        f"eval/result-{args.dataset.stem}-{now():%Y%m%d%H%M%S}.json"
    )
    results = []

    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = {
            executor.submit(process_cve, cve, args.agent): cve["cve_id"]
            for cve in json.loads(Path(args.dataset).read_text())
        }

        for future in as_completed(futures):
            results.append(future.result())

            with result_file.open("w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)

    results.sort(key=lambda x: x["cve_id"])

    with result_file.open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    completed = sum(r["status"] == "completed" for r in results)
    errors = sum(r["status"] == "error" for r in results)
    timeouts = sum(r["status"] == "timeout" for r in results)

    print("\nAll jobs finished.")
    print(f"Total: {len(results)}")
    print(f"Completed: {completed}")
    print(f"Errors: {errors}")
    print(f"Timeouts: {timeouts}")
    print(f"Results saved to: {result_file}")
