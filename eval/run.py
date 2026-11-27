import subprocess
from pathlib import Path
import re
import json
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse

def now():
    return datetime.now().astimezone()


def iso_duration(elapsed: timedelta) -> str:
    total_seconds = int(elapsed.total_seconds())
    hours, remainder = divmod(abs(total_seconds), 3600)
    minutes, seconds = divmod(remainder, 60)
    units = ((hours, "H"), (minutes, "M"), (seconds, "S"))
    duration = "".join(f"{value}{unit}" for value, unit in units if value) or "0S"
    sign = "-" if total_seconds < 0 else ""
    return f"{sign}PT{duration}"


def process_cve(cve):
    cve_id = cve["cve_id"]
    started_at = now()

    result = {
        **cve,
        "work_dir": None,
        "status": "error",
        "error": None,
        "started_at": started_at.isoformat(timespec="seconds"),
        "finished_at": None,
        "elapsed_time": None,
    }

    print(f"[{cve_id}] Processing...")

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
            ["uv", "run", "xbench/pipeline.py", work_dir.as_posix()],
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
        print(f"[{cve_id}] Failed: {e}")

    except Exception as e:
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
    args = ap.parse_args()

    result_file = Path(f"eval/result-{args.dataset.stem}-{datetime.now().strftime('%Y%m%d%H%M%S')}.json")
    results = []

    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = {
            executor.submit(process_cve, cve): cve["cve_id"]
            for cve in json.loads(Path(args.dataset).read_text())[:1]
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

    print(f"\nAll jobs finished.")
    print(f"Total: {len(results)}")
    print(f"Completed: {completed}")
    print(f"Errors: {errors}")
    print(f"Results saved to: {result_file}")
