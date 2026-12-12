"""Scheduled search checks: alerts with no action, failed alert actions, time ranges that
overlap many times, duplicate searches, costly SPL, results nothing reads, disabled
searches others load, and results kept long by searches that run often."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.usage import extract_alert_action_failures
from delvecat_ingest.health import apply_usage, evaluate_health
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.spl import costly_patterns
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


def search(name, type_="savedSearch", **props):
    p = {"isScheduled": True, "cronSchedule": "*/15 * * * *", "earliestTime": "-15m",
         "latestTime": "now", "search": "index=web | stats count", **props}  # fmt: skip
    return ent(type_, name, properties=p)


def checks(e):
    return {
        (c["check"], c["status"]): c["message"] for c in (e.get("health") or {}).get("checks", [])
    }


def ids(e):
    return {c for c, _ in checks(e)}


# --- alerts nobody hears -------------------------------------------------------------------


def test_alert_with_no_action_and_not_tracked():
    silent = search("silent", kind="alert", actions=[], alertTrack=False)
    tracked = search("tracked", kind="alert", actions=[], alertTrack=True)
    emails = search("emails", kind="alert", actions=["email"], alertTrack=False)
    shown = search("shown", kind="alert", actions=[], alertTrack=False)
    old = search("old", kind="alert", actions=[])  # an older catalog: alert.track not kept
    report = search("report", kind="scheduledReport", actions=[])
    dash = ent("dashboard", "d")
    edges = [{"from": dash["id"], "to": shown["id"], "type": "reads"}]
    evaluate_health([silent, tracked, emails, shown, old, report, dash], AS_OF, None, edges)
    assert "nobody is told" in checks(silent)[("alertNoAction", "warning")]
    for e in (tracked, emails, shown, old, report):
        assert "alertNoAction" not in ids(e), e["name"]


def test_failed_alert_actions_by_search_and_action():
    class Rows:
        def search(self, name, spl, earliest="-24h", latest="now"):
            self.spl = spl
            return [
                {"alertAction": "webhook", "ssname": "Disk full", "ssapp": "ops", "failed": "4"},
                {"alertAction": "email", "ssname": "Disk full", "ssapp": "ops", "failed": "1"},
                {"alertAction": "webhook", "ssname": "", "ssapp": "", "failed": "2"},
            ]

    t = Rows()
    out = ExtractResult()
    assert extract_alert_action_failures(Ctx(t, "i"), out) == 2
    assert "component=sendmodalert" in t.spl and "exit code=" in t.spl
    disk = ent("savedSearch", "Disk full", app="ops", properties={"isScheduled": True})
    webhook, email = (
        ent("adaptiveResponseAction", "webhook"),
        ent("adaptiveResponseAction", "email"),
    )
    apply_usage([disk, webhook, email], out.usage, [])
    evaluate_health([disk, webhook, email], AS_OF)
    msg = checks(disk)[("alertActionFailed", "critical")]
    assert "webhook 4 times, email 1 time" in msg
    assert checks(webhook)[("alertActionFailed", "critical")].startswith(
        "Failed 6 times in the last 24 hours (1 search named in the log;"
    )
    assert ("alertActionFailed", "critical") in checks(email)


# --- time ranges, duplicates, results kept -------------------------------------------------


def test_time_range_many_times_the_interval():
    rolling = search("rolling", earliestTime="-24h")
    double = search("double", earliestTime="-30m")  # twice the interval: overlap allowed
    in_spl = search("in_spl", earliestTime="-24h", search="index=web earliest=-15m | stats count")
    evaluate_health([rolling, double, in_spl], AS_OF)
    msg = checks(rolling)[("windowOverlap", "warning")]
    assert "every 15 minutes but searches the last 24 hours" in msg and "about 96 times" in msg
    assert not checks(double) and not checks(in_spl)


def test_window_overlap_names_risk_incident_rules_and_summaries():
    rule = search("rule", earliestTime="-24h", rbaRole="incidentRule")
    summary = search("summ", earliestTime="-24h", actions=["summary_index"])
    collect = search("coll", earliestTime="-24h", search="index=web | collect index=s")
    evaluate_health([rule, summary, collect], AS_OF)
    assert "risk incident rule" in checks(rule)[("windowOverlap", "warning")]
    for e in (summary, collect):
        assert "summary holds duplicates" in checks(e)[("windowOverlap", "warning")]


def test_duplicate_scheduled_searches():
    a = search("a", search="index=web  | stats count ```why```")
    b = search("b", search="index=web | stats count", app="other")
    other_cron = search("c", search="index=web | stats count", cronSchedule="5 * * * *")
    other_range = search("d", search="index=web | stats count", earliestTime="-30m")
    off = search("e", search="index=web | stats count")
    off["disabled"] = True
    evaluate_health([a, b, other_cron, other_range, off], AS_OF)
    assert "same schedule and time range as b" in checks(a)[("duplicateScheduled", "warning")]
    assert "as a" in checks(b)[("duplicateScheduled", "warning")]
    assert "duplicateScheduled" not in ids(other_cron) | ids(other_range)


def test_results_kept_long_by_a_frequent_search():
    weekly = search("weekly", dispatchTtl="604800")
    periods = search("periods", dispatchTtl="200p")  # 200 runs of 15 minutes: 50 hours
    few = search("few", dispatchTtl="5p")
    daily = search("daily", cronSchedule="0 6 * * *", dispatchTtl="604800")
    evaluate_health([weekly, periods, few, daily], AS_OF)
    msg = checks(weekly)[("dispatchTtlLong", "warning")]
    assert "for 7 days (dispatch.ttl = 604800) and runs about 96 times a day" in msg
    assert "672 result sets" in msg
    assert ("dispatchTtlLong", "warning") in checks(periods)
    assert "dispatchTtlLong" not in ids(few) | ids(daily)


# --- costly SPL ------------------------------------------------------------------------------


def test_costly_spl_patterns():
    assert costly_patterns(
        "index=web *timeout* | search status=500 | dedup host | stats count"
    ) == [
        "a term starting with a wildcard in the base search (the index cannot help)",
        '"| search" right after the base search (put its terms in the base search)',
        "dedup before stats (work the aggregation does not need)",
    ]
    assert costly_patterns("index=a | join host [search index=b] | transaction host") == [
        "join with a subsearch (limited and run separately)",
        "transaction (holds events in memory: stats by the same fields is cheaper)",
    ]
    assert costly_patterns("index=a host=*web | sort 0 _time | timechart count")[1].startswith(
        "sort before timechart"
    )
    # Not costly: quoted wildcards, a bare *, search after stats, sort before streamstats,
    # and a subsearch's own terms.
    for fine in (
        'index=web "*timeout" sourcetype=*',
        "index=a | stats count | search count>3",
        "| tstats count where index=* by host | search count>5",
        "index=a | sort 0 _time | streamstats count",
        "index=a [search index=b *x | fields host]",
        "index=a ```*not a term``` | stats count",
    ):
        assert costly_patterns(fine) == [], fine


def test_costly_spl_on_scheduled_searches_and_detections():
    s = search("s", search="index=web | search status=500 | stats count")
    d = search("d", "correlationSearch", search="index=web | dedup src | stats count by src")
    unscheduled = ent("savedSearch", "u", properties={"search": "index=web | search x=1"})
    evaluate_health([s, d, unscheduled], AS_OF)
    assert ("costlySpl", "warning") in checks(s) and ("costlySpl", "warning") in checks(d)
    assert not checks(unscheduled)


# --- results nothing reads -------------------------------------------------------------------


def test_results_written_where_nothing_reads_them():
    rollup = search("rollup")
    summary = ent("index", "summary_x")
    to_lookup = search("to_lookup")
    file_ = ent("lookup", "hosts.csv")
    definition = ent("lookup", "hosts")
    reader = search("reader")
    read_lookup = search("read_lookup")
    read_file = ent("lookup", "seen.csv")
    self_reader = search("self")
    own = ent("lookup", "own.csv")
    notable = ent("index", "notable")
    to_notable = search("to_notable")
    edges = [
        {"from": rollup["id"], "to": summary["id"], "type": "writes"},
        {"from": to_lookup["id"], "to": file_["id"], "type": "writes"},
        {"from": definition["id"], "to": file_["id"], "type": "uses"},
        {"from": read_lookup["id"], "to": read_file["id"], "type": "writes"},
        {"from": reader["id"], "to": read_file["id"], "type": "uses"},
        {"from": self_reader["id"], "to": own["id"], "type": "writes"},
        {"from": self_reader["id"], "to": own["id"], "type": "reads"},
        {"from": to_notable["id"], "to": notable["id"], "type": "writes"},
    ]
    all_ = [rollup, summary, to_lookup, file_, definition, reader, read_lookup, read_file,
            self_reader, own, notable, to_notable]  # fmt: skip
    evaluate_health(all_, AS_OF, None, edges, SEARCHED)
    assert "index summary_x on every run" in checks(rollup)[("resultsUnread", "warning")]
    assert "lookup hosts.csv" in checks(to_lookup)[("resultsUnread", "warning")]
    assert "lookup own.csv" in checks(self_reader)[("resultsUnread", "warning")]
    for e in (read_lookup, to_notable):
        assert "resultsUnread" not in ids(e), e["name"]
    # The definition of a file is read: the file is read.
    edges.append({"from": reader["id"], "to": definition["id"], "type": "uses"})
    evaluate_health(all_, AS_OF, None, edges, SEARCHED)
    assert "resultsUnread" not in ids(to_lookup)
    # Without ad-hoc search counts, nobody can say they are unread.
    evaluate_health(all_, AS_OF, None, edges)
    assert "resultsUnread" not in ids(rollup)


# --- disabled searches others load -------------------------------------------------------------


def test_dashboards_and_searches_that_load_a_disabled_search():
    gone = ent("savedSearch", "gone", disabled=True)
    live = ent("savedSearch", "live")
    dash = ent("dashboard", "d")
    rollup = ent("savedSearch", "rollup", properties={"search": '| savedsearch "gone"'})
    old_dash = ent("dashboard", "old", disabled=True)
    edges = [
        {"from": dash["id"], "to": gone["id"], "type": "reads"},
        {"from": dash["id"], "to": live["id"], "type": "reads"},
        {"from": rollup["id"], "to": gone["id"], "type": "reads"},
        {"from": old_dash["id"], "to": gone["id"], "type": "reads"},
    ]
    evaluate_health([gone, live, dash, rollup, old_dash], AS_OF, None, edges)
    assert (
        "the saved search gone, which is disabled"
        in checks(dash)[("usesDisabledSearch", "warning")]
    )
    assert ("usesDisabledSearch", "warning") in checks(rollup)
    assert not checks(live) and not checks(gone)


# --- the demo ------------------------------------------------------------------------------------


def test_the_build_finds_the_demo_search_cases():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    found = {
        (e["type"], e["name"], c["check"])
        for e in bundle["entities"]
        for c in (e.get("health") or {}).get("checks", [])
    }
    assert {
        ("savedSearch", "Ops - Disk Full", "alertNoAction"),
        ("savedSearch", "Ops - Disk Full", "duplicateScheduled"),
        ("savedSearch", "Ops - Disk Full (copy)", "duplicateScheduled"),
        ("savedSearch", "Firewall - Denied Outbound to Rare Ports", "alertActionFailed"),
        ("adaptiveResponseAction", "sendtophantom", "alertActionFailed"),
        ("savedSearch", "Web - Slow Pages", "windowOverlap"),
        ("savedSearch", "Web - Slow Pages", "costlySpl"),
        ("savedSearch", "Web - Slow Pages", "resultsUnread"),
        ("savedSearch", "Web - Slow Pages", "dispatchTtlLong"),
        ("savedSearch", "Web - Errors Rollup", "usesDisabledSearch"),
    } <= found
    by = {e["name"]: e for e in bundle["entities"] if e["type"] == "savedSearch"}
    assert by["Ops - Disk Full"]["properties"]["alertTrack"] is False
    assert by["Web - Slow Pages"]["properties"]["dispatchTtl"] == "604800"
    assert "dispatchTtl" not in by["Web - Hourly Status Summary"]["properties"]  # the default


def test_detection_metadata_copy_slips():
    from delvecat_ingest.health import detection_metadata_checks

    def det(name, **kw):
        return {
            "id": f"i:correlationSearch:es/{name}",
            "type": "correlationSearch",
            "name": name,
            "instance": "i",
            "description": kw.pop("description", ""),
            "properties": kw,
        }

    desc = "Detects many failed logons followed by a success from one source."
    a = det("Brute Force Logons", description=desc, notableTitle="Brute Force Logons on $dest$")
    b = det("Password Spray", description=desc, notableTitle="Brute Force Logons by $src$")
    c = det("Other", description="Something else entirely, long enough to be compared here.")
    found = detection_metadata_checks([a, b, c])
    assert [x["check"] for x in found[b["id"]]] == ["notableTitleOther", "descriptionCopied"]
    assert [x["check"] for x in found[a["id"]]] == ["descriptionCopied"]
    assert c["id"] not in found


def test_onboarding_checks_unmapped_disk_and_outputs():
    from delvecat_ingest.health import _disk_ingest_checks, _output_checks, _unmapped_checks

    out: list = []
    _unmapped_checks({"name": "kube:container"}, {"eventCount": 50_000}, False, out)
    _unmapped_checks({"name": "kube:container"}, {"eventCount": 50_000}, True, out)
    _unmapped_checks({"name": "splunkd"}, {"eventCount": 50_000}, False, out)
    assert [c["check"] for c in out] == ["sourcetypeUnmapped"]

    obs = {
        "currentDBSizeMB": 200_000,
        "licenseMBPerDay": 100,
        "earliestEvent": "2026-10-01T00:00:00Z",
        "latestEvent": "2026-11-01T00:00:00Z",
    }
    out = []
    _disk_ingest_checks({}, obs, out)  # 31 days x 100 MB x 0.5 = 1.5 GB expected
    assert out and "times what" in out[0]["message"]
    out = []
    _disk_ingest_checks({}, {**obs, "currentDBSizeMB": 1500}, out)
    assert out == []

    out = []
    _output_checks({"properties": {"kind": "tcpout", "useAck": False, "ssl": True}}, out)
    _output_checks({"properties": {"kind": "tcpout"}}, out)  # not read: no verdict
    assert len(out) == 1 and "acknowledgement" in out[0]["message"]
    assert "TLS" not in out[0]["message"]
