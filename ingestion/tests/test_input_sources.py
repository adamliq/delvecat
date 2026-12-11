"""Inputs feed the observed sources and hosts their events carry."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors.splunk.data import STREAMS_KEY
from delvecat_ingest.health import link_inputs
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def ent(type_, name, **kw):
    return {"id": f"i:{type_}:{name}", "type": type_, "name": name, "instance": "i", **kw}


def test_inputs_feed_the_files_their_paths_cover():
    files = [
        ent("source", n)
        for n in (
            "/var/log/app/a.log",
            "/var/log/app/sub/b.log",
            "/var/log/other.log",
            "/srv/x/deep/y.log",
            "C:\\Logs\\X.log",
        )
    ]
    dir_in = ent("input", "monitor:///var/log/app", properties={"kind": "monitor"})
    glob_in = ent("input", "monitor:///var/log/*.log", properties={"kind": "monitor"})
    win_in = ent("input", "monitor://c:\\logs", properties={"kind": "monitor"})
    deep = ent("input", "monitor:///srv/.../y.log", properties={"kind": "monitor"})
    off = ent(
        "input", "monitor:///var/log/other.log", properties={"kind": "monitor"}, disabled=True
    )
    other = {**ent("source", "/var/log/app/c.log"), "id": "j:source:c", "instance": "j"}
    edges: list[dict] = []
    assert link_inputs([*files, dir_in, glob_in, win_in, deep, off, other], edges, []) == (5, 0)
    got = {(x["from"].split(":", 2)[2], x["to"].split(":", 2)[2]) for x in edges}
    assert got == {
        ("monitor:///var/log/app", "/var/log/app/a.log"),
        ("monitor:///var/log/app", "/var/log/app/sub/b.log"),
        ("monitor:///var/log/*.log", "/var/log/other.log"),
        ("monitor://c:\\logs", "C:\\Logs\\X.log"),
        ("monitor:///srv/.../y.log", "/srv/x/deep/y.log"),
    }  # "*" stays within one directory: /var/log/*.log does not read /var/log/app/a.log
    assert {x["type"] for x in edges} == {"feeds"} and {x["origin"] for x in edges} == {"inferred"}


def test_the_build_links_an_input_to_its_file_and_source_searches_to_it():
    b = build_here(FixtureTransport(FIXTURE), "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in b["edges"]}
    log = "acme:source:/opt/splunk/var/log/splunk/splunkd-utility.log"
    assert (
        "acme:input:search/monitor:///opt/splunk/var/log/splunk/splunkd-utility.log",
        log,
        "feeds",
    ) in edges or any(
        f.endswith("monitor:///opt/splunk/var/log/splunk/splunkd-utility.log")
        and t == log
        and k == "feeds"
        for f, t, k in edges
    )
    # A search on a wildcard source= reads the files it matches.
    assert any(
        t == "acme:source:/opt/splunk/var/log/splunk/splunkd.log" and k == "reads"
        for _, t, k in edges
    )


def names(edges, to_type):
    return {
        (x["from"].split(":", 2)[2], x["to"].split(":", 2)[2], x["origin"])
        for x in edges
        if x["to"].split(":", 2)[1] == to_type
    }


def inst(rows=None, complete=True, home=None, server="web01"):
    props = {"serverName": server}
    if rows is not None:
        props[STREAMS_KEY] = {
            "rows": rows,
            "complete": complete,
            **({"splunkHome": home} if home else {}),
        }
    return {"id": "i", "properties": props}


def test_source_naming_rules():
    srcs = [
        ent("source", n)
        for n in (
            "/opt/splunk/var/log/splunk/splunkd.log",
            "/var/log/app/a.log",
            "/var/log/app/old.tar.gz:inner/a.log",
            "/var/log/app/skip.gz",
            "WinEventLog:Security",
            "XmlWinEventLog:System",
            "Perfmon:CPU",
            "http:orders",
            "udp:514",
            "custom",
            "/opt/splunk/etc/apps/tools/bin/poll.sh",
        )
    ]
    ins = [
        ent("input", "monitor://$SPLUNK_HOME/var/log/splunk", properties={"kind": "monitor"}),
        ent(
            "input",
            "monitor:///var/log/app",
            properties={"kind": "monitor", "blacklist": r"skip\.gz$"},
        ),
        ent("input", "WinEventLog://Security", properties={"kind": "WinEventLog"}),
        ent("input", "WinEventLog://System", properties={"kind": "WinEventLog", "renderXml": True}),
        ent("input", "perfmon://CPU", properties={"kind": "perfmon"}),
        ent("input", "http://orders", properties={"kind": "http"}),
        ent("input", "udp://514", properties={"kind": "udp"}),
        ent("input", "monitor:///srv/z", properties={"kind": "monitor", "source": "custom"}),
        {**ent("input", "script://./bin/poll.sh", properties={"kind": "script"}), "app": "tools"},
    ]
    edges: list[dict] = []
    n, _ = link_inputs([*srcs, *ins], edges, [])
    got = {(f, t) for f, t, _ in names(edges, "source")}
    assert got == {
        ("monitor://$SPLUNK_HOME/var/log/splunk", "/opt/splunk/var/log/splunk/splunkd.log"),
        ("monitor:///var/log/app", "/var/log/app/a.log"),
        ("monitor:///var/log/app", "/var/log/app/old.tar.gz:inner/a.log"),  # archive member
        ("WinEventLog://Security", "WinEventLog:Security"),
        ("WinEventLog://System", "XmlWinEventLog:System"),
        ("perfmon://CPU", "Perfmon:CPU"),
        ("http://orders", "http:orders"),
        ("udp://514", "udp:514"),
        ("monitor:///srv/z", "custom"),  # its source setting
        ("script://./bin/poll.sh", "/opt/splunk/etc/apps/tools/bin/poll.sh"),
    }  # skip.gz is blacklisted
    assert n == len(got)


def test_a_file_two_inputs_cover_goes_to_the_more_specific():
    f = ent("source", "/var/log/splunk/audit.log")
    broad = ent("input", "monitor:///var/log/splunk", properties={"kind": "monitor"})
    narrow = ent("input", "monitor:///var/log/splunk/audit.log", properties={"kind": "monitor"})
    edges: list[dict] = []
    link_inputs([f, broad, narrow], edges, [])
    assert {x for x, _, _ in names(edges, "source")} == {"monitor:///var/log/splunk/audit.log"}


def test_streams_confirm_sources_and_give_hosts():
    f, g = ent("source", "/var/log/a.log"), ent("source", "udp:514")
    h1, h2, h3 = ent("host", "web01"), ent("host", "fw1"), ent("host", "fw2")
    mon = ent("input", "monitor:///var/log/a.log", properties={"kind": "monitor", "index": "app"})
    wrong = ent("input", "monitor:///var/log", properties={"kind": "monitor", "index": "other"})
    net = ent("input", "udp://514", properties={"kind": "udp", "sourcetype": "syslog"})
    rows = [
        ["app", "app:log", "/var/log/a.log", "web01"],
        ["main", "syslog", "udp:514", "fw1"],
        ["main", "syslog", "udp:514", "fw2"],
    ]
    instances = [inst(rows)]
    edges: list[dict] = []
    link_inputs([f, g, h1, h2, h3, mon, wrong, net], edges, instances)
    assert names(edges, "source") == {
        ("monitor:///var/log/a.log", "/var/log/a.log", "observed"),
        ("udp://514", "udp:514", "observed"),
    }
    # The senders of a network input; the host its file's events carried.
    assert names(edges, "host") == {
        ("monitor:///var/log/a.log", "web01", "observed"),
        ("udp://514", "fw1", "observed"),
        ("udp://514", "fw2", "observed"),
    }
    assert STREAMS_KEY not in instances[0]["properties"]  # not kept


def test_data_sent_to_another_index_is_not_the_inputs():
    f, h = ent("source", "/var/log/a.log"), ent("host", "web01")
    mon = ent("input", "monitor:///var/log/a.log", properties={"kind": "monitor", "index": "app"})
    edges: list[dict] = []
    link_inputs([f, h, mon], edges, [inst([["other", "x", "/var/log/a.log", "web01"]])])
    assert edges == []


def test_hosts_by_settings_when_no_streams():
    h1, h2 = ent("host", "Web01"), ent("host", "db01")
    st_a = ent("sourcetype", "a")
    plain = ent("input", "monitor:///x", properties={"kind": "monitor", "sourcetype": "a"})
    named = ent("input", "monitor:///n", properties={"kind": "monitor", "host": "db01"})
    decide = ent(
        "input", "monitor:///d", properties={"kind": "monitor", "host": "$decideOnStartup"}
    )
    by_ip = ent("input", "udp://514", properties={"kind": "udp", "host": "db01"})
    by_none = ent(
        "input", "tcp://9", properties={"kind": "tcp", "host": "db01", "connectionHost": "none"}
    )
    by_path = ent("input", "monitor:///p", properties={"kind": "monitor", "hostSegment": "3"})
    syslog = ent("input", "monitor:///s", properties={"kind": "monitor", "sourcetype": "syslog"})
    hec = ent("input", "http://t", properties={"kind": "http"})
    entities = [h1, h2, st_a, plain, named, decide, by_ip, by_none, by_path, syslog, hec]
    edges = [{"from": h1["id"], "to": st_a["id"], "type": "feeds"}]
    link_inputs(entities, edges, [inst()])
    assert names(edges, "host") == {
        ("monitor:///x", "Web01", "inferred"),  # the server's name, any case
        ("monitor:///n", "db01", "inferred"),  # its host setting
        ("monitor:///d", "Web01", "inferred"),
        ("tcp://9", "db01", "inferred"),  # connection_host = none: its host setting
    }  # the sender (udp), the path, a syslog header and HEC events decide the others


def test_streams_read_in_full_show_no_host_for_an_input_without_data():
    h = ent("host", "web01")
    mon = ent("input", "monitor:///x", properties={"kind": "monitor"})
    edges: list[dict] = []
    link_inputs([h, mon], edges, [inst([])])
    assert edges == []
    edges = []
    link_inputs([h, mon], edges, [inst([], complete=False)])
    assert names(edges, "host") == {("monitor:///x", "web01", "inferred")}
