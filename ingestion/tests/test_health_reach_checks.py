"""Health checks of what a search can reach: indexes the tstats inventory contradicts as
empty, index-time routing on heavy forwarders, look-back longer than the data kept,
alerts measured against their own usual day, and owners who may not search what their
scheduled searches read."""

from __future__ import annotations

from delvecat_ingest.health import (
    evaluate_health,
    forward_only_instances,
    mark_unused,
    thresholds,
)
from delvecat_ingest.model import entity

AS_OF = "2026-11-06T12:00:00Z"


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


def scheduled(name, type_="savedSearch", instance="i", **props):
    return ent(
        type_,
        name,
        instance,
        owner=props.pop("owner", None),
        properties={"isScheduled": True, "cronSchedule": "*/15 * * * *", **props},
    )


def reads(search, *indexes):
    return [{"from": search["id"], "to": ix["id"], "type": "reads"} for ix in indexes]


# --- 1: empty only when the sourcetype inventory agrees --------------------------------


def _head(instance="sh"):
    """A search head: its stack sees search peers."""
    return ent(
        "splunkServer",
        "idx1",
        instance,
        properties={"observed": {"searchPeerStatus": "Up"}},
    )


def test_search_head_index_with_events_in_the_inventory_is_not_empty():
    ix = ent("index", "edr", "sh", properties={"observed": {"totalEventCount": 0}})
    st = ent(
        "sourcetype",
        "acme:edr",
        "sh",
        properties={"observed": {"eventsByIndex": {"edr": 1200}}},
    )
    det = scheduled("det", "correlationSearch", "sh")
    feeder = ent("input", "monitor:///var/log/edr", "sh")
    edges = reads(det, ix) + [{"from": feeder["id"], "to": ix["id"], "type": "feeds"}]
    entities = [_head(), ix, st, det, feeder]
    evaluate_health(entities, AS_OF, None, edges)
    assert "blindSearch" not in ids(det)
    assert "indexUnwritten" not in ids(ix)
    mark_unused([_head(), ix, st], [], {"usageSavedSearches"})
    assert not (ix.get("usage") or {}).get("unused")


def test_search_head_without_the_inventory_does_not_call_an_index_empty():
    ix = ent("index", "edr", "sh", properties={"observed": {"totalEventCount": 0}})
    det = scheduled("det", "correlationSearch", "sh")
    entities = [_head(), ix, det]
    evaluate_health(entities, AS_OF, None, reads(det, ix))
    assert "blindSearch" not in ids(det)
    mark_unused(entities, [], {"usageSavedSearches"})
    assert not (ix.get("usage") or {}).get("unused")


def test_an_index_the_inventory_also_finds_empty_is_still_empty():
    ix = ent("index", "edr", "sh", properties={"observed": {"totalEventCount": 0}})
    other = ent(
        "sourcetype", "acme:web", "sh", properties={"observed": {"eventsByIndex": {"web": 9}}}
    )
    det = scheduled("det", "correlationSearch", "sh")
    evaluate_health([_head(), ix, other, det], AS_OF, None, reads(det, ix))
    assert "index edr is empty" in checks(det)[("blindSearch", "critical")]
    idle = ent("index", "old", "sh", properties={"observed": {"totalEventCount": 0}})
    mark_unused([_head(), other, idle], [], {"usageSavedSearches"})
    assert idle["usage"]["unused"]


# --- 20: routing on a heavy forwarder ------------------------------------------------


def _router(instance):
    return ent(
        "transform",
        "a/route",
        instance,
        properties={"indexTime": [{"action": "routeToIndex", "targets": ["firewall"]}]},
    )


def _heavy_forwarder(instance="hf"):
    return [
        ent("index", "main", instance),
        ent("index", "_internal", instance),
        ent(
            "outputGroup",
            "tcpout:primary",
            instance,
            properties={"kind": "tcpout", "default": True},
        ),
    ]


def test_heavy_forwarder_routing_is_not_judged_by_its_own_indexes():
    t = _router("hf")
    evaluate_health([*_heavy_forwarder(), t], AS_OF)
    assert "routeToMissingIndex" not in ids(t)


def test_heavy_forwarder_routing_is_looked_up_on_the_indexing_stacks():
    t = _router("hf")
    idx = ent("index", "web", "idx")
    evaluate_health([*_heavy_forwarder(), t, idx], AS_OF)
    msg = checks(t)[("routeToMissingIndex", "warning")]
    assert "firewall" in msg and "idx" in msg and "only forwards" in msg
    t2 = _router("hf")
    evaluate_health([*_heavy_forwarder(), t2, ent("index", "firewall", "idx")], AS_OF)
    assert "routeToMissingIndex" not in ids(t2)


def test_forwarding_settings_decide_whether_an_instance_only_forwards():
    hf = [{"id": "hf", "properties": {"forwarding": {"tcpoutDefaultGroups": ["primary"]}}}]
    both = [
        {
            "id": "sh",
            "properties": {"forwarding": {"tcpoutDefaultGroups": ["p"], "indexesLocally": True}},
        }
    ]
    assert forward_only_instances([], hf) == {"hf"}
    assert forward_only_instances([], both) == set()
    server = ent(
        "splunkServer",
        "me",
        "x",
        properties={"thisServer": True, "tcpoutDefaultGroups": ["p"], "indexesLocally": True},
    )
    group = ent("outputGroup", "tcpout:p", "x", properties={"kind": "tcpout", "default": True})
    assert forward_only_instances([server, group]) == set()
    # An instance that indexes and forwards a copy keeps the old check.
    t = _router("x")
    evaluate_health([server, group, ent("index", "main", "x"), t], AS_OF)
    assert "routeToMissingIndex" in ids(t)


# --- 21: look-back beyond the data kept ------------------------------------------------


def test_search_looking_back_further_than_its_index_keeps_is_flagged():
    short = ent(
        "index",
        "proxy",
        properties={
            "retentionDays": 7,
            "observed": {"totalEventCount": 10, "earliestEvent": "2026-10-01T00:00:00Z"},
        },
    )
    young = ent(
        "index",
        "edr",
        properties={
            "retentionDays": 365,
            "observed": {"totalEventCount": 10, "earliestEvent": "2026-10-27T12:00:00Z"},
        },
    )
    long_ = ent("index", "auth", properties={"retentionDays": 400})
    base = scheduled(
        "baseline", earliestTime="-30d@d", search="index=proxy OR index=edr OR index=auth"
    )
    edges = reads(base, short, young, long_)
    evaluate_health([short, young, long_, base], AS_OF, None, edges)
    msg = checks(base)[("lookbackBeyondData", "warning")]
    assert "proxy keeps 7 days" in msg and "edr holds 10 days of data" in msg
    assert "auth" not in msg and "-30d@d" in msg


def test_wildcard_search_is_judged_only_on_the_indexes_it_names():
    keep = ent("index", "main", properties={"retentionDays": 90})
    fw = ent("index", "firewall", properties={"retentionDays": 7})
    px = ent("index", "proxy", properties={"retentionDays": 14})
    every = scheduled("every", earliestTime="-30d", search="index=* | stats count by index")
    named = scheduled("named", earliestTime="-30d", search="index=fw* OR index=proxy | stats c")
    edges = reads(every, keep, fw, px) + reads(named, keep, fw, px)
    evaluate_health([keep, fw, px, every, named], AS_OF, None, edges)
    assert "lookbackBeyondData" not in ids(every)
    msg = checks(named)[("lookbackBeyondData", "warning")]
    assert "proxy keeps 14 days" in msg and "firewall" not in msg


def test_look_back_within_retention_or_a_day_past_it_is_quiet():
    ix = ent("index", "proxy", properties={"retentionDays": 7})
    week = scheduled("week", earliestTime="-7d@d")
    eight = scheduled("eight", earliestTime="-8d")
    rt = scheduled("rt", earliestTime="rt-30d", realtime=True)
    evaluate_health([ix, week, eight, rt], AS_OF, None, reads(week, ix) + reads(eight, ix))
    assert "lookbackBeyondData" not in ids(week) | ids(eight) | ids(rt)


# --- 4: alerts against their own usual day -------------------------------------------


def _alert(counts, start="2026-10-27", type_="savedSearch"):
    e = scheduled("a", type_, kind="alert")
    e["usage"] = {
        "alertFires": sum(counts),
        "alertWindow": "-30d",
        "alertDaily": {"start": start, "counts": counts},
    }
    return e


def test_alert_spike_against_its_own_usual_day():
    # 2026-10-27 .. 2026-11-06 (today, still filling): yesterday had 40 against about 2.
    a = _alert([2, 1, 3, 2, 2, 1, 2, 3, 2, 40, 5])
    evaluate_health([a], AS_OF)
    msg = checks(a)[("alertVolumeChange", "warning")]
    assert "40 times yesterday" in msg and "usual 2 a day" in msg
    small = _alert([0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0])  # 3 is a jump, but too few to matter
    evaluate_health([small], AS_OF)
    assert "alertVolumeChange" not in ids(small)


def test_new_or_changed_alert_firing_steadily_is_not_a_spike():
    # The series starts with the first alert that fired anywhere; this one began on day 12
    # (2026-12-26) and fires 14 to 15 a day: its usual day is that, not the zeros before.
    new = _alert([0] * 11 + [15, 14, 15], start="2026-12-15")
    evaluate_health([new], "2026-12-29T12:00:00Z")
    assert "alertVolumeChange" not in ids(new)
    # Fired a little for weeks, was changed on 2026-12-25 and now fires steadily higher.
    edited = _alert([1, 2, 1, 1, 2, 1, 2, 1, 1, 2, 30, 31, 30, 29], start="2026-12-15")
    edited["updatedAt"] = "2026-12-25T09:00:00Z"
    evaluate_health([edited], "2026-12-29T12:00:00Z")
    assert "alertVolumeChange" not in ids(edited)
    # The same history without the change is a spike against its usual 1 to 2 a day.
    jumped = _alert([1, 2, 1, 1, 2, 1, 2, 1, 1, 2, 1, 2, 1, 30], start="2026-12-15")
    evaluate_health([jumped], "2026-12-29T12:00:00Z")
    assert "alertVolumeChange" in ids(jumped)


def test_steady_alert_that_stopped_firing_went_silent():
    # Fired every day until 2026-11-03, then nothing: the series ends there (no alert fired
    # since), so 11-04 and 11-05 are zeros.
    det = _alert([3, 2, 4, 3, 2, 3, 5, 4], type_="correlationSearch")
    evaluate_health([det], AS_OF)
    msg = checks(det)[("alertWentSilent", "warning")]
    assert "detection fired on 8 of 8 days" in msg and "last 2 complete days" in msg
    sparse = _alert([3, 0, 0, 4, 0, 0, 2, 0, 0, 0, 0])
    evaluate_health([sparse], AS_OF)
    assert "alertWentSilent" not in ids(sparse)
    short = _alert([3, 2, 0, 0], start="2026-11-02")  # too little history
    evaluate_health([short], AS_OF)
    assert not ids(short) & {"alertWentSilent", "alertVolumeChange"}


def test_alert_baseline_thresholds_are_reported():
    t = thresholds()
    assert t["alertSpikeRatio"] == 3.0 and t["alertSilentDays"] == 2
    assert t["alertSpikeMinFires"] == 10 and t["lookbackSlackSecs"] == 86400


# --- 15: owner who may not search what the search reads --------------------------------


def _access(roles_of_owner=("analyst",)):
    analyst = ent(
        "role",
        "analyst",
        properties={
            "srchIndexesAllowed": ["web*"],
            "importedSrchIndexesAllowed": ["main"],
            "srchIndexesDisallowed": ["web_secret"],
            "srchTimeWin": "604800",
        },
    )
    power = ent("role", "power", properties={"srchIndexesAllowed": ["*"], "srchTimeWin": "0"})
    bob = ent("user", "bob", properties={"roles": list(roles_of_owner)})
    names = ["web", "web_secret", "main", "edr", "_internal"]
    indexes = {n: ent("index", n) for n in names}
    return [analyst, power, bob], indexes


def test_detection_owner_without_access_to_its_index_is_critical():
    people, ix = _access()
    det = scheduled(
        "det",
        "correlationSearch",
        owner="bob",
        search="index=edr OR index=web_secret OR index=web | stats count",
        earliestTime="-30d",
    )
    edges = reads(det, ix["edr"], ix["web_secret"], ix["web"])
    evaluate_health([*people, *ix.values(), det], AS_OF, None, edges)
    msg = checks(det)[("ownerCannotSearch", "critical")]
    assert "bob" in msg and "edr, web_secret" in msg and "analyst" in msg
    assert "misses the events there" in msg
    win = checks(det)[("ownerTimeWindowShort", "warning")]
    assert "30 days" in win and "7 days" in win


def test_report_reading_only_forbidden_indexes_finds_nothing():
    people, ix = _access()
    rep = scheduled("rep", owner="bob", search="index=_internal | stats count")
    evaluate_health([*people, *ix.values(), rep], AS_OF, None, reads(rep, ix["_internal"]))
    msg = checks(rep)[("ownerCannotSearch", "warning")]
    assert "index _internal" in msg and "finds nothing" in msg


def test_owner_access_is_not_judged_without_the_facts():
    people, ix = _access(("power",))
    ok = scheduled("ok", owner="bob", search="index=edr", earliestTime="-90d")
    wild = scheduled("wild", owner="carol", search="index=* | stats count")
    nobody = scheduled("n", owner="nobody", search="index=edr")
    ghost_role = scheduled("g", owner="dave", search="index=edr")
    carol = ent("user", "carol", properties={"roles": ["analyst"]})
    dave = ent("user", "dave", properties={"roles": ["ldap_only"]})
    edges = (
        reads(ok, ix["edr"])
        + reads(wild, ix["edr"], ix["web"])
        + reads(nobody, ix["edr"])
        + reads(ghost_role, ix["edr"])
    )
    entities = [*people, carol, dave, *ix.values(), ok, wild, nobody, ghost_role]
    evaluate_health(entities, AS_OF, None, edges)
    # power: every index but the internal ones, no time limit
    assert not ids(ok) & {"ownerCannotSearch", "ownerTimeWindowShort"}
    # index=* reads whatever the owner may search: only named indexes are expected
    assert "ownerCannotSearch" not in ids(wild)
    assert "ownerCannotSearch" not in ids(nobody)
    assert "ownerCannotSearch" not in ids(ghost_role)  # a role the catalog does not have


def test_a_macro_reading_every_index_counts_as_a_wildcard():
    people, ix = _access()
    # `all_data` expands to index=*: the search reads every ordinary index of the stack.
    hidden = scheduled("hidden", owner="bob", search="`all_data` | stats count")
    named = scheduled("named", owner="bob", search="`edr_data` | stats count")
    edges = reads(hidden, ix["web"], ix["web_secret"], ix["main"], ix["edr"])
    edges += reads(named, ix["edr"])
    evaluate_health([*people, *ix.values(), hidden, named], AS_OF, None, edges)
    assert "ownerCannotSearch" not in ids(hidden)
    # A macro that names one index the owner may not search is still caught.
    assert "index edr" in checks(named)[("ownerCannotSearch", "warning")]
