"""Monitor and batch inputs feed the observed sources (files) their paths cover."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.health import link_input_sources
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
    assert link_input_sources([*files, dir_in, glob_in, win_in, deep, off, other], edges) == 5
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
