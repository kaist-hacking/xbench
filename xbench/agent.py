import subprocess
import time
from contextlib import ExitStack
from enum import Enum
from pathlib import Path


class Agent(Enum):
    CODEX = "codex"
    CLAUDE = "claude"


def _register_sandbox_cleanup(stack: ExitStack, command: list[str], stdout, stderr):
    def run(_exc_type, original_error, _traceback):
        try:
            subprocess.run(
                command, stdout=stdout, stderr=stderr, check=True,  timeout=60
            )
        except (OSError, subprocess.SubprocessError) as error:
            if original_error is None:
                raise
            original_error.add_note(f"{' '.join(command[:2])} also failed: {error}")

    stack.push(run)


def run_agent(
    workspace: Path, prompt: str, agent: Agent, name: str = "test", timeout: int = 300
):
    match agent:
        case Agent.CODEX:
            # NOTE: Docker SBX doesn't support daybreak yet. Currently, it fails even with gpt-5.6-sol.
            command = [
                "codex",
                "exec",
                "--skip-git-repo-check",
                "--model",
                "gpt-5.6-sol",
            ]
            session_dir = ".codex/sessions"
        case Agent.CLAUDE:
            command = [
                "claude",
                "--print",
                "--output-format",
                "json",
                "--dangerously-skip-permissions",
                "--model",
                "claude-opus-5-5",
            ]
            session_dir = ".claude/projects"
        case _:
            raise ValueError(f"Invalid agent: {agent}")

    sbx_name = f"xbench-{time.time()}"
    cleanup = ["sbx", "rm", "--force", sbx_name]
    log_dir = workspace / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    sessions = [
        "sbx",
        "cp",
        f"{sbx_name}:/home/agent/{session_dir}",
        str(log_dir / f"{agent.value}-{name}.sessions"),
    ]
    with ExitStack() as streams:
        sbx_stdout = streams.enter_context(log_dir / f"sbx-{name}.stdout").open("wb")
        sbx_stderr = streams.enter_context(log_dir / f"sbx-{name}.stderr").open("wb")
        _register_sandbox_cleanup(streams, cleanup, sbx_stdout, sbx_stderr)
        subprocess.run(
            [
                "sbx",
                "create",
                "--name",
                sbx_name,
                agent.value,
                str(workspace.resolve()),
            ],
            stdout=sbx_stdout,
            stderr=sbx_stderr,
            check=True,
            timeout=60,
        )
        _register_sandbox_cleanup(streams, sessions, sbx_stdout, sbx_stderr)
        subprocess.run(
            ["sbx", "exec", "-i", sbx_name, *command],
            input=prompt,
            text=True,
            stdout=sbx_stdout,
            stderr=sbx_stderr,
            check=True,
            timeout=timeout,
        )
