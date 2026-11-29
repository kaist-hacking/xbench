# XBench

![XBench](./xbench.png)

## Setup

1. Install Docker Sandbox (https://docs.docker.com/ai/sandboxes/install/)

2. Install dependencies
```sh
uv sync
```

## How to run

```sh
# Update the CVE and KEV checkouts and the SQLite catalog (same as the dashboard Sync button)
uv run xbench.sync

# Start the web dashboard at [127.0.0.1:8000](http://127.0.0.1:8000/)
uv run xbench.web

# Prepare a work directory and run the pipeline
uv run xbench/prepare.py CVE-XXXX-XXXX
uv run xbench/pipeline.py <work_dir>
```
