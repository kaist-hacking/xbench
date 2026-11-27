from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from xbench.agent import Agent, run_agent


@pytest.mark.skip
@pytest.mark.parametrize("agent", [Agent.CODEX, Agent.CLAUDE])
def test_hello_world(agent: Agent):
    with TemporaryDirectory() as tmp_dir:
        workspace = Path(tmp_dir)
        run_agent(workspace, "Write 'hello world' in test.txt.", agent)
        assert (workspace / "test.txt").read_text().strip() == "hello world"
