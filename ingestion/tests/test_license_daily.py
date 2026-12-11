"""Licence used a day, from the licence manager's rollover summaries: totals only."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


class Searches(FixtureTransport):
    def __init__(self, rows):
        super().__init__(FIXTURE)
        self.rows = rows

    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "health_license_daily":
            assert "type=RolloverSummary" in spl and "stats sum(b)" in spl
            return self.rows
        return super().search(name, spl, earliest, latest)


def _daily(transport):
    return build_here(transport, "acme")["instances"][0]["properties"].get("licenseDaily")


def test_a_day_at_a_time_in_mb():
    d = _daily(FixtureTransport(FIXTURE))
    assert d["start"] == "2026-10-07" and len(d["counts"]) == 30
    assert d["counts"][-1] == round(4800380928 / 2**20, 1)


def test_missing_days_are_zero_and_bad_rows_are_skipped():
    rows = [
        {"day": "2026-11-01", "bytes": str(2**20)},
        {"day": "2026-11-03", "bytes": str(3 * 2**20)},
        {"day": "not a day", "bytes": "5"},
        {"day": "2026-11-04"},
    ]
    assert _daily(Searches(rows)) == {"start": "2026-11-01", "counts": [1.0, 0, 3.0]}


def test_nothing_recorded_leaves_it_out():
    assert _daily(Searches([])) is None
