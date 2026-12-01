"""Hosts and sources cut at their limit are reported as partial (R-16)."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.connectors.splunk.data import extract_hosts, extract_sources
from delvecat_ingest.model import ExtractResult


class Rows:
    def __init__(self, n: int):
        self.n = n

    def search(self, name, spl, **_kw):
        return [
            {"host": f"h{i}", "source": f"s{i}", "count": "1", "indexes": "main"}
            for i in range(self.n)
        ]


def test_a_full_list_says_it_may_be_cut():
    ctx = Ctx(Rows(3), "x", Options(max_hosts=3, max_sources=5))
    n, message = extract_hosts(ctx, ExtractResult())
    assert n == 3 and "only the 3 hosts" in message and "--max-hosts" in message
    assert extract_sources(ctx, ExtractResult()) == 3  # under its limit: complete
