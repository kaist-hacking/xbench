from datetime import timedelta

import pytest

from eval.run import iso_duration


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (3723.9, "PT1H2M3S"),
        (0.9, "PT0S"),
        (60, "PT1M"),
        (25 * 3600, "PT25H"),
        (-90, "-PT1M30S"),
    ],
)
def test_iso_duration(seconds, expected):
    assert iso_duration(timedelta(seconds=seconds)) == expected
