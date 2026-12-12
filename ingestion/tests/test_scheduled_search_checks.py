"""Scheduled search health: lag, coverage gaps, late data, runtime against the interval,
skip reasons, busy minutes, real-time, all time, deferred runs, never finding anything and
remote dispatch errors."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.health import (
    evaluate_health,
    regular_interval,
    relative_secs,
    skip_cause,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import entity
from delvecat_ingest.transport import FixtureTransport

AS_OF = "2026-11-06T12:00:00Z"
FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
HOURLY = "acme:savedSearch:acme_web/Web - Hourly Status Summary"


def search(name, cron="*/15 * * * *", type_="savedSearch", instance="i", **props):
    sched = props.pop("scheduler", None)
    e = entity(
        id=f"{instance}:{type_}:a/{name}",
        type=type_,
        name=name,
        instance=instance,
        app="a",
        sharing="app",
        properties={"isScheduled": True, "cronSchedule": cron, **props},
    )
    if sched is not None:
        e["usage"] = {"scheduler": {"window": "-7d", **sched}}
    return e


def checks(e):
    return {
        (c["check"], c["status"]): c["message"] for c in (e.get("health") or {}).get("checks", [])
    }


def test_relative_times_and_intervals():
    assert relative_secs("-15m") == 900
    assert relative_secs("-1h@h") == 3600
    assert relative_secs("now") == relative_secs("@h") == relative_secs(None) == 0
    assert relative_secs("rt-5m") == 300
    assert relative_secs("1700000000") is None
    assert regular_interval("*/15 * * * *") == 900
    assert regular_interval("5 * * * *") == 3600
    assert regular_interval("0 9 * * 1-5") is None  # weekdays only: no single interval


def test_lag_warns_and_is_critical_past_the_next_run():
    ok = search("ok", scheduler={"total": 96, "success": 96, "avgLagSecs": 4, "maxLagSecs": 30})
    slow = search(
        "slow", scheduler={"total": 96, "success": 96, "avgLagSecs": 95, "maxLagSecs": 240}
    )
    late = search(
        "late", scheduler={"total": 96, "success": 96, "avgLagSecs": 50, "maxLagSecs": 1000}
    )
    evaluate_health([ok, slow, late], AS_OF)
    assert not any(k[0] == "lagged" for k in checks(ok))
    assert "2 minutes late on average, up to 4 minutes" in checks(slow)[("lagged", "warning")]
    assert "after the next run was due" in checks(late)[("lagged", "critical")]


def test_runtime_is_judged_against_the_interval():
    daily = search("daily", cron="0 2 * * *", scheduler={"total": 7, "maxRuntimeSecs": 1200})
    tight = search("tight", scheduler={"total": 96, "avgRuntimeSecs": 1000, "maxRuntimeSecs": 1100})
    evaluate_health([daily, tight], AS_OF)
    assert not any(k[0] == "runtime" for k in checks(daily))  # 20 minutes of 24 hours
    assert "the next run usually waits or is skipped" in checks(tight)[("runtime", "critical")]


def test_skip_reasons_are_counted_by_cause():
    s = search(
        "busy",
        scheduler={
            "total": 20,
            "skipped": 6,
            "skipReasons": {
                "The maximum number of concurrent running jobs for this historical scheduled "
                "search on this cluster has been reached": 4,
                "The maximum number of concurrent historical scheduled searches on this "
                "instance has been reached": 2,
            },
        },
    )
    evaluate_health([s], AS_OF)
    msg = checks(s)[("skipped", "warning")]
    assert "4 while its previous run was still going" in msg
    assert "2 at the stack's limit on scheduled searches at once" in msg
    assert skip_cause("something new") == "(something new)"


def test_coverage_gap_and_late_data():
    gap = search("gap", earliestTime="-5m", latestTime="now", search="index=fw")
    covered = search("covered", earliestTime="-20m", latestTime="now", search="index=fw")
    exact = search("exact", earliestTime="-15m", latestTime="now", search="index=fw")
    st = entity(
        id="i:sourcetype:fw",
        type="sourcetype",
        name="acme:fw",
        instance="i",
        properties={"observed": {"ingestDelaySecs": 600, "eventsByIndex": {"fw": 10}}},
    )
    ix = entity(id="i:index:fw", type="index", name="fw", instance="i")
    edges = [{"from": x["id"], "to": ix["id"], "type": "reads"} for x in (gap, covered, exact)]
    evaluate_health([gap, covered, exact, st, ix], AS_OF, None, edges)
    assert (
        "10 minutes in every 15 minutes is never searched"
        in checks(gap)[("coverageGap", "warning")]
    )
    # Looks back 20 minutes every 15: events up to 5 minutes late are still found, 10 are not.
    assert "acme:fw arrive up to 10 minutes late" in checks(covered)[("lateData", "warning")]
    assert ("lateData", "warning") in checks(exact)


def test_realtime_all_time_and_deferred():
    rt = search("rt", earliestTime="rt-5m", latestTime="rt", realtime=True, search="index=x")
    forever = search("forever", earliestTime=None, search="index=x | stats count")
    in_spl = search("in_spl", earliestTime=None, search="index=x earliest=-1h | stats count")
    lookup = search("lookup", earliestTime=None, search="| inputlookup assets.csv")
    put_off = search("put_off", scheduler={"total": 10, "success": 7, "continued": 3})
    evaluate_health([rt, forever, in_spl, lookup, put_off], AS_OF)
    assert ("realtimeScheduled", "warning") in checks(rt)
    assert ("allTime", "warning") in checks(forever)
    assert not any(k[0] == "allTime" for k in checks(in_spl) | checks(lookup))
    assert "3 of 10 runs were put off" in checks(put_off)[("deferred", "warning")]


def test_busy_minutes_skip_searches_the_scheduler_may_move():
    hourly = [search(f"h{i}", cron="0 * * * *") for i in range(12)]
    spread = [search(f"s{i}", cron=f"{i * 5 + 2} * * * *") for i in range(10)]
    windowed = search("w", cron="0 * * * *", scheduleWindow="auto")
    other_stack = search("o", cron="0 * * * *", instance="j")
    evaluate_health([*hourly, *spread, windowed, other_stack], AS_OF)
    assert (
        "Starts at :00 past the hour with 11 other" in checks(hourly[0])[("busyMinute", "warning")]
    )
    for e in (*spread, windowed, other_stack):
        assert not any(k[0] == "busyMinute" for k in checks(e))


def test_never_finds_only_for_alerts_and_detections():
    quiet = search(
        "quiet",
        type_="correlationSearch",
        scheduler={"total": 30, "success": 30, "withResults": 0},
    )
    report = search("report", scheduler={"total": 30, "success": 30, "withResults": 0})
    old = search("old", type_="correlationSearch", scheduler={"total": 30, "success": 30})
    remote = search("remote", scheduler={"total": 10, "success": 8, "remoteErrors": 2})
    evaluate_health([quiet, report, old, remote], AS_OF)
    assert (
        "Ran 30 times in the last 7 days and found nothing"
        in checks(quiet)[("neverFinds", "warning")]
    )
    assert not checks(report) and not checks(old)  # a report, and a recording without counts
    assert ("remoteDispatch", "warning") in checks(remote)


def test_the_build_reads_lag_results_and_skip_reasons():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    fw = next(e for e in bundle["entities"] if e["id"] == HOURLY)
    s = fw["usage"]["scheduler"]
    assert s["avgLagSecs"] > 0 and s["maxLagSecs"] >= s["avgLagSecs"]
    assert "withResults" in s
    assert s["skipReasons"]
    assert any(c["check"] == "lagged" for c in fw["health"]["checks"])
