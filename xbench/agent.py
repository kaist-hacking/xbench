from pathlib import Path
import json
from contextlib import ExitStack
from pathlib import Path
from enum import Enum
import subprocess
from uuid import uuid4
import time
class Agent(Enum):
    CODEX = "codex"
    CLAUDE = "claude"

def run_agent(workspace: Path, prompt: str, agent: Agent, name: str = "test", timeout: int = 300):
    match agent:
        case Agent.CODEX:
            command = ["codex", "exec", "--skip-git-repo-check", "--model", "gpt-5.6-sol"]
        case Agent.CLAUDE:
            command = ["claude", "--print", "--output-format", "json", "--dangerously-skip-permissions", "--model", "claude-opus-5-5"]
        case _:
            raise ValueError(f"Invalid agent: {agent}")

    sbx_name = f"xbench-{time.time()}"
    cleanup = ["sbx", "rm", "--force", sbx_name]
    log_dir = workspace / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    with ExitStack() as streams:
        sbx_stdout = streams.enter_context(log_dir / f"sbx-{name}.stdout").open("wb")
        sbx_stderr = streams.enter_context(log_dir / f"sbx-{name}.stderr").open("wb")
        subprocess.run(cleanup, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=60)
        try:
            subprocess.run(
                ["sbx", "create", "--name", sbx_name, agent.value, str(workspace.resolve())],
                stdout=sbx_stdout, stderr=sbx_stderr, check=True, timeout=60
            )
            subprocess.run(
                ["sbx", "exec", "-i", sbx_name, *command],
                input=prompt, text=True, stdout=sbx_stdout, stderr=sbx_stderr, check=True, timeout=timeout
            )
        finally:
            subprocess.run(cleanup, stdout=sbx_stdout, stderr=sbx_stderr, check=True, timeout=60)
