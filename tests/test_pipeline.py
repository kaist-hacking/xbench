import subprocess

import pytest

from xbench.pipeline import read_run_report, stage


@pytest.mark.parametrize(("error", "state"), [
    (subprocess.TimeoutExpired("worker", 60), "timeout"),
    (TimeoutError(), "timeout"),
    (ValueError("worker failed"), "failed"),
])
def test_stage_records_failure(tmp_path, capsys, error, state):
    @stage
    def sample(work_dir):
        raise error

    with pytest.raises(type(error)) as raised:
        sample(tmp_path)

    assert raised.value is error
    report = read_run_report(tmp_path)
    assert (report["stage"], report["state"]) == ("sample", state)
    if state == "timeout":
        assert "sample timed out" in capsys.readouterr().out
