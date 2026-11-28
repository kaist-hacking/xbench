# XBench

## Setup

1. Install Docker Sandbox (https://docs.docker.com/ai/sandboxes/install/)

2. Install dependencies
```sh
uv sync
```

## How to run

```sh
# Manually sync the CVE catalog
uv run xbench.sync

# Start the web dashboard
uv run xbench.web

# Prepare a work directory and run the pipeline
uv run xbench/prepare.py CVE-XXXX-XXXX
uv run xbench/pipeline.py <work_dir>
```

## CVE dashboard

Run `uv run xbench.web` to start the local catalog server at [127.0.0.1:8000](http://127.0.0.1:8000/).
Every hour after startup, the server fetches cvelistV5 and CISA KEV and updates `web/cves.sqlite3`. Select **Sync** to refresh immediately. A failed fetch leaves the last successful database available.

**Has runs** filters the catalog to CVEs with saved work directories. Expand a history to see recorded job states and agent usage. Select a run ID to browse its folders and preview the first 256 KiB of a UTF-8 text file. Runs without a final job state appear as **Outcome unreported**. The dashboard refreshes every five seconds.
