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


class Pairs:
    """Rows of the host and sourcetype search, already cut to the top hosts per sourcetype."""

    def __init__(self, rows):
        self.rows = rows
        self.spl = ""

    def search(self, name, spl, **_kw):
        self.spl = spl
        return self.rows


def _kept(ctx, out, hosts, sourcetypes):
    from delvecat_ingest.connectors.splunk.common import add_global

    for h in hosts:
        add_global(ctx, out, "host", h, observed={"eventCount": 1})
    for s in sourcetypes:
        add_global(ctx, out, "sourcetype", s, observed={"eventCount": 1})


def test_hosts_link_to_the_sourcetypes_they_send():
    from delvecat_ingest.connectors.splunk.data import extract_host_sourcetypes

    rows = [
        {
            "host": "web01",
            "sourcetype": "access_combined",
            "count": "9",
            "hostCount": "2",
            "sourcetypeCount": "2",
        },
        {
            "host": "web02",
            "sourcetype": "access_combined",
            "count": "5",
            "hostCount": "2",
            "sourcetypeCount": "1",
        },
        {
            "host": "web01",
            "sourcetype": "syslog",
            "count": "3",
            "hostCount": "1",
            "sourcetypeCount": "2",
        },
        # A host the host limit left out: counted, not linked.
        {
            "host": "quiet",
            "sourcetype": "syslog",
            "count": "1",
            "hostCount": "1",
            "sourcetypeCount": "1",
        },
    ]
    t = Pairs(rows)
    ctx = Ctx(t, "sh", Options(max_hosts_per_sourcetype=2))
    out = ExtractResult()
    _kept(ctx, out, ["web01", "web02"], ["access_combined", "syslog"])
    assert extract_host_sourcetypes(ctx, out) == 3
    assert "by host, sourcetype" in t.spl and "rank <= 2" in t.spl
    links = {(x["from"], x["to"], x["type"]) for x in out.edges}
    assert ("sh:host:web01", "sh:sourcetype:syslog", "feeds") in links
    assert ("sh:host:web02", "sh:sourcetype:access_combined", "feeds") in links
    assert not any("quiet" in x["from"] for x in out.edges)
    obs = {(e["type"], e["name"]): e["properties"]["observed"] for e in out.entities}
    assert obs[("sourcetype", "access_combined")]["hostCount"] == 2
    assert obs[("host", "web01")]["sourcetypeCount"] == 2


def test_a_sourcetype_with_more_hosts_than_the_limit_is_reported():
    from delvecat_ingest.connectors.splunk.data import extract_host_sourcetypes

    rows = [
        {
            "host": "a",
            "sourcetype": "wineventlog",
            "count": "9",
            "hostCount": "40000",
            "sourcetypeCount": "1",
        }
    ]
    ctx = Ctx(Pairs(rows), "sh", Options(max_hosts_per_sourcetype=1))
    out = ExtractResult()
    _kept(ctx, out, ["a"], ["wineventlog"])
    n, message = extract_host_sourcetypes(ctx, out)
    assert n == 1 and "more than 1 hosts" in message and "--max-hosts-per-sourcetype" in message
    assert out.entities[1]["properties"]["observed"]["hostCount"] == 40000


def test_no_links_when_turned_off():
    from delvecat_ingest.connectors.splunk.data import extract_host_sourcetypes

    t = Pairs([])
    assert (
        extract_host_sourcetypes(Ctx(t, "sh", Options(max_hosts_per_sourcetype=0)), ExtractResult())
        == 0
    )
    assert t.spl == ""
