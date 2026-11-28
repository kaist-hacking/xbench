from datetime import UTC, datetime

from xbench.common import elapsed_seconds, filename_timestamp, format_hms, parse_utc_timestamp


def test_format_hms():
    assert format_hms(0.9) == "00:00:00"
    assert format_hms(90_061.9) == "25:01:01"


def test_filename_timestamp(monkeypatch):
    instant = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    monkeypatch.setattr("xbench.common.now", lambda: instant)
    assert filename_timestamp() == "20260102030405"
    assert filename_timestamp("_") == "20260102_030405"


def test_parse_utc_timestamp():
    expected = "2026-01-01T23:30:00+00:00"
    assert parse_utc_timestamp("2026-01-02T08:30:00+09:00").isoformat() == expected
    assert parse_utc_timestamp("2026-01-01T23:30:00").isoformat() == expected


def test_elapsed_seconds():
    start = "2026-01-01T00:00:00Z"
    end = "2026-01-01T09:00:01.6+09:00"
    assert elapsed_seconds(start, end) == 2
    assert elapsed_seconds(end, start) is None
    assert elapsed_seconds("2026-01-01T00:00:00", end) is None
