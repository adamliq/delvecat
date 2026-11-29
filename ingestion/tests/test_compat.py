"""Times as Splunk and the catalog write them, read the same on Python 3.9 and later."""

from datetime import datetime, timedelta, timezone

import pytest

from delvecat_ingest.compat import parse_iso


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-11-01T00:00:00Z", datetime(2026, 11, 1, tzinfo=timezone.utc)),
        ("2026-11-06T07:34:27+0000", datetime(2026, 11, 6, 7, 34, 27, tzinfo=timezone.utc)),
        ("2026-11-06T07:34:27+00:00", datetime(2026, 11, 6, 7, 34, 27, tzinfo=timezone.utc)),
        ("2026-11-06", datetime(2026, 11, 6)),
    ],
)
def test_reads_z_and_offsets_without_a_colon(text, expected):
    assert parse_iso(text) == expected


def test_keeps_the_offset():
    assert parse_iso("2026-11-06T07:34:27.123-0500").utcoffset() == timedelta(hours=-5)
    assert parse_iso("2026-11-06T07:34:27+05:30").utcoffset() == timedelta(hours=5, minutes=30)
    with pytest.raises(ValueError):
        parse_iso("not a time")
