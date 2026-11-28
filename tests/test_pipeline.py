import json
import subprocess

import pytest

from xbench.pipeline import stage


@pytest.mark.parametrize(
    ("error", "state"),
    [
        (subprocess.TimeoutExpired("worker", 60), "timeout"),
        (TimeoutError(), "timeout"),
        (ValueError("worker failed"), "failed"),
    ],
)
def test_stage_records_failure(tmp_path, capsys, error, state):
    @stage
    def sample(work_dir):
        raise error

    with pytest.raises(type(error)) as raised:
        sample(tmp_path)

    assert raised.value is error
    report = json.loads((tmp_path / "run.json").read_text())
    assert (report["stage"], report["state"]) == ("sample", state)
    if state == "timeout":
        assert "sample timed out" in capsys.readouterr().out
