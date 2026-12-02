"""Ingest delay: how far a sourcetype's newest events are behind indexing, in the worst of
the indexes it is in."""

from __future__ import annotations

from pathlib import Path

import pytest

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.usage import extract_ingest_delay
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
NOW = 1793950000


def row(index, sourcetype, delay):
    return {"index": index, "sourcetype": sourcetype, "indexed": str(NOW),
            "newest": str(NOW - delay)}  # fmt: skip


class Rows(FixtureTransport):
    def __init__(self, rows):
        super().__init__(FIXTURE)
        self.rows = rows

    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "health_ingest_delay":
            return self.rows
        if name == "health_future_events":
            return []
        return super().search(name, spl, earliest, latest)


def _delays(rows):
    out = ExtractResult()
    extract_ingest_delay(Ctx(Rows(rows), "acme"), out)
    return [(e["name"], e["properties"]["observed"]["ingestDelaySecs"]) for e in out.entities]


@pytest.mark.parametrize("order", [1, -1])
def test_a_sourcetype_takes_its_worst_index(order):
    rows = [row("network", "syslog", 10), row("security", "syslog", 7200), row("web", "access", 5)]
    assert sorted(_delays(rows[::order])) == [("access", 5), ("syslog", 7200)]


def test_late_index_raises_the_critical_check_whatever_the_row_order():
    rows = [row("network", "acme:fw", 10), row("security", "acme:fw", 7200)]
    for ordered in (rows, rows[::-1]):
        bundle = build_here(Rows(ordered), "acme")
        fw = next(e for e in bundle["entities"] if e["id"] == "acme:sourcetype:acme:fw")
        assert fw["properties"]["observed"]["ingestDelaySecs"] == 7200
        checks = {c["check"]: c["status"] for c in fw["health"]["checks"]}
        assert checks["ingestDelay"] == "critical"
