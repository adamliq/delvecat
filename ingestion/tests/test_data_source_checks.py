"""Data source checks: parsing settings, parsing warnings by kind, made-up sourcetype names,
the default index, overlapping monitor inputs, blocked queues, hourly gaps, indexes nothing
reads and sourcetypes thrown away at index time."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.usage import (
    extract_hourly_gaps,
    extract_parsing_warnings,
    extract_queue_blocked,
)
from delvecat_ingest.health import apply_usage, evaluate_health, thresholds
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.transport import FixtureTransport

AS_OF = "2026-11-06T12:00:00Z"
FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
SEARCHED = {"usageAdhocSearches"}


def ent(type_, name, instance="i", **kw):
    props = kw.pop("properties", {})
    return entity(
        id=f"{instance}:{type_}:{name}",
        type=type_,
        name=name,
        instance=instance,
        properties=props,
        **kw,
    )


def checks(e):
    return {
        (c["check"], c["status"]): c["message"] for c in (e.get("health") or {}).get("checks", [])
    }


def ids(e):
    return {c for c, _ in checks(e)}


def daily(n, days=7):
    return {"dailyEvents": {"start": "2026-10-31", "counts": [n] * days}}


class Rows:
    """A transport that answers every search with the rows given."""

    as_of = AS_OF

    def __init__(self, rows):
        self.rows = rows

    def search(self, name, spl, earliest="-24h", latest="now"):
        self.spl = spl
        return self.rows


# --- parsing warnings by kind ------------------------------------------------------------


def test_parsing_warnings_are_counted_by_kind_in_the_search():
    t = Rows(
        [
            {"component": "LineBreakingProcessor", "kind": "truncated", "count": "5",
             "data_sourcetype": "a"},
            {"component": "DateParserVerbose", "kind": "timestamp", "count": "7",
             "data_sourcetype": "a"},
            {"component": "LineBreakingProcessor", "kind": "other", "count": "1",
             "data_sourcetype": "a"},
        ]
    )  # fmt: skip
    out = ExtractResult()
    extract_parsing_warnings(Ctx(t, "i"), out)
    assert "eval kind=case(" in t.spl and "stats count by component, kind" in t.spl
    obs = out.entities[0]["properties"]["observed"]
    assert obs["parsingWarnings"] == {"LineBreakingProcessor": 6, "DateParserVerbose": 7}
    assert obs["parsingKinds"] == {"truncated": 5, "timestamp": 7, "other": 1}
    st = ent("sourcetype", "a", properties={"observed": obs})
    evaluate_health([st], AS_OF)
    c = checks(st)
    assert "the rest of each of those events is lost" in c[("truncated", "critical")]
    assert c[("timestampFallback", "warning")].startswith("No usable timestamp found 7 times")
    assert ("parsing", "warning") in c and ("eventBreaking", "warning") not in c


def test_older_catalogs_keep_the_summed_parsing_check():
    old = Rows([{"component": "AggregatorMiningProcessor", "count": "2", "data_sourcetype": "a"}])
    out = ExtractResult()
    extract_parsing_warnings(Ctx(old, "i"), out)
    obs = out.entities[0]["properties"]["observed"]
    assert "parsingKinds" not in obs
    st = ent("sourcetype", "a", properties={"observed": obs})
    evaluate_health([st], AS_OF)
    assert checks(st) == {("parsing", "warning"): "Parsing warnings: AggregatorMiningProcessor 2"}


# --- parsing settings ---------------------------------------------------------------------


def test_busy_sourcetypes_without_line_breaking_or_timestamp_rules():
    bare = ent("sourcetype", "acme:app", properties={"observed": daily(5000)})
    half = ent(
        "sourcetype",
        "acme:half",
        properties={
            "definedIn": ["a"],
            # Splunk's defaults are not choices: only SHOULD_LINEMERGE = false counts here.
            "parsing": {
                "SHOULD_LINEMERGE": False,
                "TRUNCATE": 10000,
                "MAX_TIMESTAMP_LOOKAHEAD": 128,
            },
            "observed": daily(5000),
        },
    )
    good = ent(
        "sourcetype",
        "acme:good",
        properties={
            "definedIn": ["a"],
            "parsing": {"SHOULD_LINEMERGE": "false", "TIME_FORMAT": "%F %T"},
            "observed": daily(5000),
        },
    )
    quiet = ent("sourcetype", "acme:quiet", properties={"observed": daily(10)})
    json_ = ent(
        "sourcetype",
        "acme:json",
        properties={"parsing": {"INDEXED_EXTRACTIONS": "json"}, "observed": daily(5000)},
    )
    pretrained = ent("sourcetype", "access_combined", properties={"observed": daily(5000)})
    windows = ent("sourcetype", "WinEventLog:System", properties={"observed": daily(5000)})
    own = ent(
        "sourcetype",
        "mongod",
        properties={"observed": {**daily(5000), "eventsByIndex": {"_internal": 9}}},
    )
    all_ = [bare, half, good, quiet, json_, pretrained, windows, own]
    evaluate_health(all_, AS_OF)
    msg = checks(bare)[("parsingSettings", "warning")]
    assert msg.startswith("About 5,000 events a day, but it has no props on this instance")
    assert "line breaking and timestamp rules" in msg
    msg = checks(half)[("parsingSettings", "warning")]
    assert "its props set no timestamp rules" in msg
    assert "TRUNCATE" in msg and "SHOULD_LINEMERGE = false" not in msg
    for e in (good, quiet, json_, pretrained, windows, own):
        assert "parsingSettings" not in ids(e), e["name"]


# --- names Splunk made up ----------------------------------------------------------------


def test_made_up_sourcetype_names():
    small = ent(
        "sourcetype",
        "export-too_small",
        properties={"observed": {"eventCount": 50, "eventsByIndex": {"main": 50}}},
    )
    learned = ent("sourcetype", "app_log-2", properties={"observed": daily(3)})
    internal = ent(
        "sourcetype",
        "supervisor-too_small",
        properties={"observed": {"eventCount": 5, "eventsByIndex": {"_internal": 5}}},
    )
    named = ent("sourcetype", "acme:app", properties={"observed": {"eventCount": 5}})
    evaluate_health([small, learned, internal, named], AS_OF)
    msg = checks(small)[("unconfiguredSourcetype", "warning")]
    assert "too small to learn" in msg and "50 events in main" in msg
    assert "a variant Splunk learned" in checks(learned)[("unconfiguredSourcetype", "warning")]
    assert not checks(internal) and not checks(named)


# --- the default index ----------------------------------------------------------------------


def test_inputs_that_set_no_index_send_to_the_default_index():
    main = ent("index", "main", properties={"observed": daily(200)})
    loose = ent(
        "input", "monitor:///var/log/x.log", properties={"kind": "monitor", "index": "default"}
    )
    unset = ent("input", "udp://514", properties={"kind": "udp"})
    placed = ent(
        "input", "monitor:///var/log/y.log", properties={"kind": "monitor", "index": "web"}
    )
    receiver = ent("input", "splunktcp://9997", properties={"kind": "splunktcp"})
    deployed = ent(
        "input",
        "app:monitor:///z",
        properties={"kind": "monitor", "index": "main", "deploymentApp": "app"},
    )
    off = ent("input", "udp://515", properties={"kind": "udp"}, disabled=True)
    evaluate_health([main, loose, unset, placed, receiver, deployed, off], AS_OF)
    msg = checks(main)[("defaultIndex", "warning")]
    assert "about 200 events a day, and 2 inputs that set no index send here" in msg
    assert "monitor:///var/log/x.log, udp://514" in msg
    # An input naming main outright is listed as well.
    assert "and 1 more name it outright (app:monitor:///z)" in msg
    assert "goes to main, the default index" in checks(loose)[("defaultIndex", "warning")]
    for e in (placed, receiver, deployed):
        assert not checks(e)


def test_threat_intel_downloads_do_not_count_as_writing_to_main():
    main = ent("index", "main", properties={"observed": daily(200)})
    intel = ent("input", "threatlist://acme_blocklist", properties={"kind": "threatlist"})
    named = ent("input", "http://k8s", properties={"kind": "http", "index": "main"})
    evaluate_health([main, intel, named], AS_OF)
    msg = checks(main)[("defaultIndex", "warning")]
    assert "1 input sends here by name (http://k8s)" in msg
    assert "threatlist" not in msg and not checks(intel)


def test_the_stacks_own_default_index_and_a_quiet_one():
    main = ent("index", "main", properties={"observed": daily(200)})
    other = ent("index", "catchall", properties={"defaultIndex": True, "observed": daily(0)})
    loose = ent("input", "udp://514", properties={"kind": "udp"})
    evaluate_health([main, other, loose], AS_OF)
    # The stack sends unset inputs to catchall, which takes no data: nothing to say.
    assert not checks(main) and not checks(other) and not checks(loose)


# --- overlapping monitor inputs -------------------------------------------------------------


def mon(path, instance="i", app=None, **props):
    name = f"{app}:monitor://{path}" if app else f"monitor://{path}"
    p = {"kind": "monitor", **props}
    if app:
        p.update(deploymentApp=app, stanza=f"monitor://{path}")
    return ent("input", name, instance=instance, properties=p)


def test_monitor_inputs_reading_the_same_files():
    folder = mon("/var/log/acme")
    file_ = mon("/var/log/acme/app.log")
    glob = mon("/var/log/web*/access.log")
    web = mon("/var/log/web01/access.log")
    filtered = mon("/var/log/acme/sub", whitelist=r"\.json$")
    elsewhere = mon("/var/log/other.log")
    other_stack = mon("/var/log/acme/app.log", instance="j")
    off = ent(
        "input", "monitor:///var/log/acme/x.log", properties={"kind": "monitor"}, disabled=True
    )
    all_ = [folder, file_, glob, web, filtered, elsewhere, other_stack, off]
    evaluate_health(all_, AS_OF)
    assert "(monitor:///var/log/acme/app.log)" in checks(folder)[("duplicateMonitor", "warning")]
    assert "(monitor:///var/log/acme)" in checks(file_)[("duplicateMonitor", "warning")]
    assert ("duplicateMonitor", "warning") in checks(glob) and (
        "duplicateMonitor",
        "warning",
    ) in checks(web)
    for e in (filtered, elsewhere, other_stack):
        assert not checks(e), e["name"]


def test_deployment_app_monitors_overlap_where_the_apps_reach_the_same_machines():
    a = mon("/var/log/app", app="a")
    b = mon("/var/log/app/x.log", app="b")
    c = mon("/var/log/app/y.log", app="c")
    apps = [ent("deploymentApp", n) for n in ("a", "b", "c")]
    linux, web = ent("serverClass", "linux"), ent("serverClass", "web")
    edges = [
        {"from": linux["id"], "to": apps[0]["id"], "type": "deploys"},
        {"from": linux["id"], "to": apps[1]["id"], "type": "deploys"},
        {"from": web["id"], "to": apps[2]["id"], "type": "deploys"},
    ]
    evaluate_health([a, b, c, *apps, linux, web], AS_OF, None, edges)
    assert "app.log" not in str(checks(a)) and "b:monitor" in str(checks(a))
    assert ("duplicateMonitor", "warning") in checks(b)
    assert not checks(c)  # deployed by another class to other machines


# --- blocked queues --------------------------------------------------------------------------


def test_blocked_queues_go_to_the_forwarder_else_the_host():
    t = Rows(
        [
            {"host": "uf1", "name": "parsingqueue", "blocked": "576"},  # 20% of a day
            {"host": "idx1", "name": "indexqueue", "blocked": "20"},  # under 1%: nothing
            {"host": "idx2", "name": "typingqueue", "blocked": "144"},  # 5%
        ]
    )
    out = ExtractResult()
    extract_queue_blocked(Ctx(t, "i"), out)
    assert "blocked=true" in t.spl
    uf_host, uf = ent("host", "uf1"), ent("forwarder", "uf1")
    idx1, idx2 = ent("host", "idx1"), ent("host", "idx2")
    entities = [uf_host, uf, idx1, idx2]
    apply_usage(entities, out.usage, [])
    evaluate_health(entities, AS_OF)
    msg = checks(uf)[("queueBlocked", "critical")]
    assert "parsingqueue 20%" in msg and not checks(uf_host)
    assert not checks(idx1)
    assert "typingqueue 5%" in checks(idx2)[("queueBlocked", "warning")]


def test_blocked_queues_in_pipeline_order_name_the_furthest_along():
    t = Rows(
        [
            {"host": "uf1", "name": "tcpout_primary_indexers", "blocked": "605"},  # 21%
            {"host": "uf1", "name": "parsingqueue", "blocked": "2390"},  # 83%
        ]
    )
    out = ExtractResult()
    extract_queue_blocked(Ctx(t, "i"), out)
    uf = ent("forwarder", "uf1")
    apply_usage([uf], out.usage, [])
    evaluate_health([uf], AS_OF)
    msg = checks(uf)[("queueBlocked", "critical")]
    assert "(parsingqueue 83%, tcpout_primary_indexers 21%; tcpout_primary_indexers," in msg
    assert "(the receivers or the network)" in msg


# --- hourly gaps ------------------------------------------------------------------------------


def test_gaps_in_hourly_data_that_resumed():
    t = Rows(
        [
            {"sourcetype": "fw", "gap": "4", "gaps": "2", "activeHours": "150", "first": "0",
             "last": str(167 * 3600)},
            {"sourcetype": "fw", "gap": "2", "gaps": "3", "activeHours": "150", "first": "0",
             "last": str(167 * 3600)},
            {"sourcetype": "batch", "gap": "20", "gaps": "6", "activeHours": "28", "first": "0",
             "last": str(167 * 3600)},
            {"sourcetype": "short", "gap": "2", "gaps": "1", "activeHours": "160", "first": "0",
             "last": str(167 * 3600)},
        ]
    )  # fmt: skip
    out = ExtractResult()
    extract_hourly_gaps(Ctx(t, "i"), out)
    assert "span=1h" in t.spl and "where gap>=2" in t.spl
    got = {e["name"]: e for e in out.entities}
    assert got["fw"]["properties"]["observed"]["hourlyGaps"]["gaps"] == {"4": 2, "2": 3}
    assert got["fw"]["properties"]["observed"]["hourlyGaps"]["spanHours"] == 168
    evaluate_health(list(got.values()), AS_OF)
    msg = checks(got["fw"])[("dataGaps", "warning")]
    assert "stopped 2 times for 3 hours or more" in msg and "longest 4 hours" in msg
    assert not checks(got["batch"])  # sends in a few hours a day: no hourly rhythm to break
    assert not checks(got["short"])  # only short pauses


# --- indexes nothing reads ----------------------------------------------------------------------


def test_index_taking_data_that_nothing_reads():
    lonely = ent("index", "archive", properties={"observed": daily(400)})
    read = ent("index", "web", properties={"observed": daily(400)})
    via_st = ent("index", "os", properties={"observed": daily(400)})
    adhoc = ent("index", "fw", properties={"observed": daily(400)}, usage={"adhocSearches": 3})
    summary = ent("index", "summary_x", properties={"observed": daily(400)})
    internal = ent("index", "_internal", properties={"observed": daily(400)})
    stopped = ent(
        "index", "old", properties={"observed": {"dailyEvents": {"counts": [5, 5, 0, 0]}}}
    )
    st = ent("sourcetype", "linux", properties={"observed": {"eventsByIndex": {"os": 10}}})
    dash, rep, report = ent("dashboard", "d"), ent("savedSearch", "r"), ent("savedSearch", "w")
    edges = [
        {"from": dash["id"], "to": read["id"], "type": "reads"},
        {"from": rep["id"], "to": st["id"], "type": "reads"},
        {"from": report["id"], "to": summary["id"], "type": "writes"},
    ]
    all_ = [lonely, read, via_st, adhoc, summary, internal, stopped, st, dash, rep, report]
    evaluate_health(all_, AS_OF, None, edges, SEARCHED)
    assert checks(lonely)[("indexUnread", "warning")].startswith("Takes about 400 events a day")
    for e in (read, via_st, adhoc, summary, internal, stopped):
        assert "indexUnread" not in ids(e), e["name"]
    # Without the ad-hoc search counts, nobody can say it is unread.
    evaluate_health(all_, AS_OF, None, edges)
    assert not checks(lonely)


# --- thrown away at index time ------------------------------------------------------------------


def test_sourcetype_all_of_whose_events_go_to_null_queue():
    drop_all = ent(
        "transform",
        "drop_all",
        app="a",
        properties={"REGEX": ".", "indexTime": [{"action": "drop"}]},
    )
    drop_some = ent("transform", "drop_hb", app="a", properties={"REGEX": "heartbeat"})
    keep = ent("transform", "keep_err", app="a", properties={"REGEX": "ERROR"})

    def st(name, rules, **obs):
        return ent("sourcetype", name, properties={"indexTime": rules, "observed": obs})

    rule = {"rule": "TRANSFORMS-x", "transform": "drop_all", "app": "a", "actions": ["drop"]}
    gone = st("debug", [rule])
    partly = st("fw", [{**rule, "transform": "drop_hb"}])
    kept = st(
        "app",
        [rule, {"rule": "TRANSFORMS-y", "transform": "keep_err", "app": "a", "actions": ["keep"]}],
    )
    seen = st("web", [rule], eventCount=10)  # events are indexed: the rule is not where it runs
    evaluate_health([drop_all, drop_some, keep, gone, partly, kept, seen], AS_OF)
    assert (
        "drop_all (TRANSFORMS-x) sends all of them to nullQueue"
        in checks(gone)[("nullQueued", "warning")]
    )
    for e in (partly, kept, seen):
        assert not checks(e), e["name"]


# --- the demo -------------------------------------------------------------------------------------


def test_thresholds_are_reported():
    t = thresholds()
    assert t["parsingMinEventsPerDay"] == 1000 and t["dataGapHours"] == 3
    assert t["queueBlockedCriticalRatio"] == 0.1


def test_the_build_finds_the_demo_data_cases():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    found = {
        (e["type"], e["name"], c["check"], c["status"])
        for e in bundle["entities"]
        for c in (e.get("health") or {}).get("checks", [])
    }
    assert {
        ("sourcetype", "acme:uf:splunkd", "parsingSettings", "warning"),
        ("sourcetype", "acme:fw", "truncated", "critical"),
        ("sourcetype", "acme:app", "timestampFallback", "warning"),
        ("sourcetype", "splunk_migration", "eventBreaking", "warning"),
        ("sourcetype", "export-too_small", "unconfiguredSourcetype", "warning"),
        ("index", "main", "defaultIndex", "warning"),
        ("input", "monitor:///var/log/acme/batch/export.log", "defaultIndex", "warning"),
        ("input", "monitor:///var/log/acme/batch", "duplicateMonitor", "warning"),
        ("forwarder", "uf-linux-01", "queueBlocked", "critical"),
        ("sourcetype", "acme:fw", "dataGaps", "warning"),
        ("index", "acme_archive", "indexUnread", "warning"),
        ("sourcetype", "acme:debug", "nullQueued", "warning"),
    } <= found  # fmt: skip
    # Splunk's own made-up names (in _internal) are not findings.
    assert not any(n == "supervisor-2" for _, n, _, _ in found)
