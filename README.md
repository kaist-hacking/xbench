# XBench

![XBench](./xbench.png)

## Setup

1. Install Docker Sandboxes (https://docs.docker.com/ai/sandboxes/install/)

2. Install dependencies
```sh
uv sync
```

## How to run

```sh
# Update CVE database
uv run xbench.sync

# Start the web dashboard at 127.0.0.1:8000
uv run xbench.web

# Prepare a work directory and run the pipeline
uv run xbench/prepare.py CVE-XXXX-XXXX
uv run xbench/pipeline.py <work_dir>
```

## How it works

4 stages:
1. Collect information about the CVE
2. Setup the environment
3. Reproduce the CVE
4. Verify the reproducer

## License

The [MIT License](LICENSE) covers the original XBench code.
Third-party materials in the evaluation archive are subject to their original terms.
