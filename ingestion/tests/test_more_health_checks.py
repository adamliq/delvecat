"""Detections that cannot see their data, summariesonly searches of unaccelerated data
models, Python 2 scripts, empty indexes something writes to or reads, idle users with
high-risk roles, events stamped in the future, splunkd's health report, the licence, the
KV store, acceleration summaries behind their data and lookup files too large to keep in
memory."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.knowledge import lookup_sizes
from delvecat_ingest.connectors.splunk.server import _features, extract_platform_health
from delvecat_ingest.health import evaluate_health
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.spl import analyze
from delvecat_ingest.transport import EndpointForbidden, FixtureTransport

AS_OF = "2026-11-06T12:00:00Z"
FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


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


# --- 1, 2: detections that cannot see their data -------------------------------------


def test_summaries_only_is_read_from_tstats_datamodel_and_macros():
    def macro(name):
        return ("summariesonly=t allow_old_summaries=true", []) if name == "summariesonly" else None

    assert analyze("| tstats summariesonly=true count from datamodel=Endpoint.Processes")
    assert analyze(
        "| tstats summariesonly=true count from datamodel=Endpoint.Processes"
    ).summaries_only == {"Endpoint"}
    assert analyze("| tstats `summariesonly` count from datamodel=Web", macro).summaries_only == {
        "Web"
    }
    assert analyze("| datamodel Web summariesonly | stats count").summaries_only == {"Web"}
    assert not analyze("| tstats summariesonly=false count from datamodel=Web").summaries_only
    assert not analyze("| tstats count from datamodel=Web").summaries_only


def search(name, type_="savedSearch", lineage=None):
    e = ent(type_, name, properties={"isScheduled": True, "cronSchedule": "*/15 * * * *"})
    if lineage:
        e["lineage"] = lineage
    return e


def test_blind_detection_names_what_it_cannot_see():
    det = search(
        "det",
        "correlationSearch",
        {"unresolved": ["dataModel:Endpoint", "macro:x"], "noData": ["acme:edr"]},
    )
    report = search("report", lineage={"unresolved": ["lookup:assets"]})
    fed = search("fed", lineage={"maybeFederated": ["remote_idx"]})
    empty_ix = ent("index", "edr", properties={"observed": {"totalEventCount": 0}})
    reader = search("reader")
    edges = [{"from": reader["id"], "to": empty_ix["id"], "type": "reads"}]
    evaluate_health([det, report, fed, empty_ix, reader], AS_OF, None, edges)
    msg = checks(det)[("blindSearch", "critical")]
    assert "data model Endpoint is not found" in msg and "macro x" in msg
    assert "sourcetype acme:edr has no data" in msg and "stay quiet" in msg
    assert ("blindSearch", "warning") in checks(report)
    assert not checks(fed)  # possibly on the remote deployment: not counted
    assert "index edr is empty" in checks(reader)[("blindSearch", "warning")]


def test_summaries_only_on_an_unaccelerated_model_finds_nothing():
    off = ent("dataModel", "Authentication", properties={"accelerated": False})
    on = ent("dataModel", "Web", properties={"accelerated": True})
    by_summary = ent("dataModel", "Network", properties={"accelerated": False})
    summary = ent("accelerationSummary", "DM_Network", properties={"dataModel": "Network"})
    s = search("s", "correlationSearch", {"summariesOnly": ["Authentication", "Web", "Network"]})
    evaluate_health([off, on, by_summary, summary, s], AS_OF)
    msg = checks(s)[("summariesOnlyUnaccelerated", "critical")]
    assert "of Authentication, which is not accelerated" in msg
    assert "Web" not in msg and "Network" not in msg


# --- 3: Python 2 ------------------------------------------------------------------------


def test_python2_scripts():
    inp = ent("input", "script://a.py", properties={"pythonVersion": "python2"})
    action = ent("adaptiveResponseAction", "old", properties={"pythonVersion": "python2"})
    cmd = ent("searchCommand", "c", properties={"pythonRequired": "2.7"})
    fine = ent("input", "script://b.py", properties={"pythonVersion": "python3"})
    latest = ent("searchCommand", "d", properties={"pythonRequired": "latest"})
    evaluate_health([inp, action, cmd, fine, latest], AS_OF)
    for e in (inp, action, cmd):
        assert ("python2", "warning") in checks(e)
    assert not checks(fine) and not checks(latest)


# --- 4: empty indexes something writes to or reads --------------------------------------


def test_empty_index_a_hec_token_indexed_into_says_the_counts_disagree():
    ix = ent("index", "aws", properties={"observed": {"totalEventCount": 0}})
    tok = ent("input", "http://firehose", properties={"kind": "http"})
    tok["usage"] = {"hecEvents": 7780480, "hecWindow": "-30d"}
    evaluate_health([ix, tok], AS_OF, None, [{"from": tok["id"], "to": ix["id"], "type": "feeds"}])
    msg = checks(ix)[("indexUnwritten", "warning")]
    assert msg.startswith("Counts no events, yet HTTP Event Collector token http://firehose")
    assert "7,780,480 events" in msg and "Empty" not in msg


def test_empty_index_fed_or_read():
    ix = ent("index", "aws", properties={"observed": {"totalEventCount": 0}})
    full = ent("index", "web", properties={"observed": {"totalEventCount": 10}})
    unknown = ent("index", "x")  # no counts: not judged
    a = ent("input", "aws://a")
    b = ent("input", "aws://b")
    off = ent("input", "aws://off", disabled=True)
    s = search("s")
    edges = [
        {"from": a["id"], "to": ix["id"], "type": "feeds"},
        {"from": b["id"], "to": ix["id"], "type": "feeds"},
        {"from": off["id"], "to": ix["id"], "type": "feeds"},
        {"from": a["id"], "to": full["id"], "type": "feeds"},
        {"from": a["id"], "to": unknown["id"], "type": "feeds"},
        {"from": s["id"], "to": ix["id"], "type": "reads"},
    ]
    evaluate_health([ix, full, unknown, a, b, off, s], AS_OF, None, edges)
    msg = checks(ix)[("indexUnwritten", "warning")]
    assert "2 inputs send to it (aws://a, aws://b)" in msg
    assert "1 scheduled search reads it (s) and finds nothing" in msg
    assert not checks(full) and not checks(unknown)


# --- 5: idle users with high-risk roles ------------------------------------------------


def test_idle_users_with_more_than_ordinary_rights():
    user_role = ent("role", "user", properties={"capabilities": ["run_dump", "search"]})
    deleter = ent("role", "can_delete", properties={"capabilities": ["delete_by_keyword"]})
    admin = ent("role", "admin2", properties={"importedCapabilities": ["edit_user", "run_dump"]})
    idle = ent("user", "idle", properties={"roles": ["user", "can_delete"]})
    idle["usage"] = {"unused": True}
    old = ent("user", "old", properties={"roles": ["admin2"]})
    old["usage"] = {"searches": 3, "lastUsed": "2026-06-01T00:00:00Z"}
    recent = ent("user", "recent", properties={"roles": ["admin2"]})
    recent["usage"] = {"searches": 3, "lastUsed": "2026-11-05T00:00:00Z"}
    ordinary = ent("user", "ordinary", properties={"roles": ["user"]})
    ordinary["usage"] = {"unused": True}
    locked = ent("user", "locked", properties={"roles": ["admin2"], "locked": True})
    locked["usage"] = {"unused": True}
    never = ent("user", "never", properties={"roles": ["can_delete"]})  # no usage record
    es = [user_role, deleter, admin, idle, old, recent, ordinary, locked, never]
    evaluate_health(es, AS_OF, None, [], {"usageSavedSearches"})
    assert (
        "through can_delete (delete_by_keyword)" in checks(idle)[("inactivePrivileged", "warning")]
    )
    msg = checks(old)[("inactivePrivileged", "warning")]
    assert msg.startswith("Last searched") and "edit_user" in msg and "run_dump" not in msg
    assert not checks(recent) and not checks(ordinary) and not checks(locked)
    assert ("inactivePrivileged", "warning") in checks(never)  # searches were counted
    evaluate_health(es, AS_OF)  # ... and not when they were not
    assert not checks(never)


def test_idle_user_finding_names_the_detections_it_owns():
    deleter = ent("role", "can_delete", properties={"capabilities": ["delete_by_keyword"]})
    idle = ent("user", "idle", properties={"roles": ["can_delete"]})
    idle["usage"] = {"unused": True}
    owned = [
        ent("correlationSearch", f"es/Rule {n}", owner="idle", properties={"isScheduled": True})
        for n in (1, 2, 3, 4)
    ]
    off = ent("correlationSearch", "es/Off", owner="idle", disabled=True)
    mitre = ent("savedSearch", "app/Mapped", owner="idle", properties={"mitreAttack": ["T1078"]})
    plain = ent("savedSearch", "app/Report", owner="idle", properties={"isScheduled": True})
    other = ent("correlationSearch", "es/Theirs", owner="someone")
    evaluate_health(
        [deleter, idle, *owned, off, mitre, plain, other], AS_OF, None, [], {"usageSavedSearches"}
    )
    msg = checks(idle)[("inactivePrivileged", "warning")]
    assert "it owns 5 enabled detections (Mapped, Rule 1, Rule 2 and 2 more)" in msg
    assert "stop running if the account is removed" in msg
    assert "Off" not in msg and "Report" not in msg and "Theirs" not in msg


# --- 6: events in the future ---------------------------------------------------------


def test_future_events():
    hours = ent("sourcetype", "a", properties={"observed": {"futureEvents": 9, "futureSecs": 7200}})
    days = ent(
        "sourcetype", "b", properties={"observed": {"futureEvents": 1, "futureSecs": 3 * 86400}}
    )
    evaluate_health([hours, days], AS_OF)
    assert (
        "9 events stamped up to 2 hours in the future" in checks(hours)[("futureEvents", "warning")]
    )
    assert ("futureEvents", "critical") in checks(days)


# --- 7, 8, 9: the platform --------------------------------------------------------------


def test_splunkd_features_keep_names_and_colours_only():
    tree = {
        "Index Processor": {
            "health": "red",
            "features": {
                "Disk Space": {"health": "red", "messages": {"1": {"message": "/opt/x full"}}},
                "Buckets": {"health": "green"},
            },
        },
        "HEC": {"health": "yellow", "features": {"x": {"health": "yellow", "disabled": True}}},
        "Search Scheduler": {"health": "yellow"},
    }
    assert _features(tree) == {
        "Index Processor / Disk Space": "red",
        "HEC": "yellow",
        "Search Scheduler": "yellow",
    }


def platform(**observed):
    return ent("instance", "i", properties={"observed": observed})


def test_platform_checks():
    sick = platform(
        splunkdFeatures={"Index Processor / Disk Space": "red", "Search Lag": "yellow"},
        licenseMessages={"ERROR pool_over_quota": 1, "WARN license_window": 2},
        kvStoreStatus="failed",
    )
    near = platform(licenseUsedMB=950, licenseQuotaMB=1000, kvStoreStatus="ready")
    off = platform(kvStoreStatus="disabled")
    off_used = ent(
        "instance", "j", instance="j", properties={"observed": {"kvStoreStatus": "disabled"}}
    )
    kv = ent("kvCollection", "c", instance="j")
    evaluate_health([sick], AS_OF)
    c = checks(sick)
    assert c[("splunkdHealth", "critical")] == (
        "splunkd's health report: red: Index Processor / Disk Space; yellow: Search Lag"
    )
    assert "1 pool over quota error, 2 license window warnings" in c[("license", "critical")]
    assert "KV store is failed, not ready" in c[("kvStore", "critical")]
    evaluate_health([near, off, off_used, kv], AS_OF)
    assert checks(near) == {("license", "warning"): "0.9 GB of the 1.0 GB daily quota used today"}
    assert not checks(off)  # disabled and nothing uses it
    assert "1 KV store collection is defined" in checks(off_used)[("kvStore", "warning")]


def test_platform_part_reads_what_it_may_and_skips_what_it_may_not():
    class Some(FixtureTransport):
        def get(self, path, params=None):
            if "licenser" in path:
                raise EndpointForbidden(path)  # Splunk Cloud
            return super().get(path, params)

    out = ExtractResult()
    assert extract_platform_health(Ctx(Some(FIXTURE), "acme"), out) == 1
    obs = out.entities[0]["properties"]["observed"]
    assert obs["kvStoreStatus"] == "ready"
    assert obs["splunkdFeatures"] == {"File Monitor Input / Ingestion Latency": "yellow"}
    assert "licenseMessages" not in obs and "licenseUsedMB" not in obs
    assert "tracker.log" not in json.dumps(out.entities)  # the report's messages are not kept


def test_the_build_records_the_platform():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    inst = next(e for e in bundle["entities"] if e["type"] == "instance")
    obs = inst["properties"]["observed"]
    # The active licence only (the forwarder pool is left out), its messages by category.
    assert obs["licenseQuotaMB"] == 5120.0 and obs["licenseMessages"] == {"WARN pool_over_quota": 2}
    assert ids(inst) == {
        "splunkdHealth",
        "license",
        "defaultCertificate",
        "scriptErrors",
        "fileErrors",
        "addOnErrors",
        "versionEndOfSupport",  # 9.4 ends 2026-12-16, within 180 days of the recording
    }
    assert obs["kvStoreEngine"] == "wiredTiger"
    assert inst["usage"]["defaultCertHosts"] == ["acme-idx01", "acme-sh01"]
    text = json.dumps(bundle)
    assert "exceeded its configured poolsize" not in text and "tracker.log" not in text


# --- 10: acceleration behind ----------------------------------------------------------


def test_summary_behind_its_data():
    model = ent("dataModel", "Web")
    ix = ent("index", "web", properties={"observed": {"latestEvent": "2026-11-06T11:00:00Z"}})
    quiet_ix = ent("index", "q", properties={"observed": {"latestEvent": "2026-11-01T00:00:00Z"}})
    quiet_model = ent("dataModel", "Quiet")

    def summary(name, of, **p):
        return ent("accelerationSummary", name, properties=p), {
            "from": f"i:accelerationSummary:{name}",
            "to": of["id"],
            "type": "accelerates",
        }

    behind, e1 = summary("behind", model, latest="2026-11-06T01:00:00Z", completePercent=100)
    quiet, e2 = summary("quiet", quiet_model, latest="2026-11-01T00:00:00Z", completePercent=100)
    partial, e3 = summary("partial", quiet_model, completePercent=60.0)
    building, e4 = summary("building", quiet_model, completePercent=60.0, inProgress=True)
    stopped, e5 = summary("stopped", quiet_model, suspended=True)
    edges = [
        e1, e2, e3, e4, e5,
        {"from": model["id"], "to": ix["id"], "type": "reads"},
        {"from": quiet_model["id"], "to": quiet_ix["id"], "type": "reads"},
    ]  # fmt: skip
    evaluate_health(
        [model, ix, quiet_ix, quiet_model, behind, quiet, partial, building, stopped],
        AS_OF,
        None,
        edges,
    )
    assert "10 hours older than the newest events" in checks(behind)[("summaryBehind", "warning")]
    assert not checks(quiet)  # no newer events: nothing to catch up on
    assert "Only 60% built" in checks(partial)[("summaryBehind", "warning")]
    assert not checks(building)
    assert checks(stopped)[("summaryBehind", "warning")].startswith("Suspended")


# --- 11: large lookups --------------------------------------------------------------


def test_lookup_sizes_come_from_the_file_browser_per_app_folder():
    calls = []

    class Counting(FixtureTransport):
        def get(self, path, params=None):
            calls.append(path)
            return super().get(path, params)

    sizes = lookup_sizes(
        Ctx(Counting(FIXTURE), "acme"),
        [
            "/opt/splunk/etc/apps/search/lookups/geo_attr_countries.csv",
            "/opt/splunk/etc/apps/search/lookups/geo_countries.kmz",
            "/opt/splunk/etc/users/jlee/search/lookups/mine.csv",  # a user's: not listed
        ],
    )
    assert sizes["/opt/splunk/etc/apps/search/lookups/geo_countries.kmz"] == 2624
    assert len(calls) == 1 and "file-explorer" in calls[0]

    class Refused(FixtureTransport):
        def get(self, path, params=None):
            raise EndpointForbidden(path)

    assert lookup_sizes(Ctx(Refused(FIXTURE), "acme"), ["/s/etc/apps/a/lookups/x.csv"]) == {}


def test_large_lookup_with_the_automatic_lookups_using_it():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by = {e["id"]: e for e in bundle["entities"]}
    big = by["acme:lookup:TA-acme-firewall/asset_owners.csv"]
    assert big["properties"]["observed"]["sizeMB"] == 41.0
    msg = checks(big)[("lookupLarge", "warning")]
    assert msg.startswith("41.0 MB") and "acme:fw" in msg
    small = by["acme:lookup:search/geo_countries.kmz"]
    assert small["properties"]["observed"]["sizeMB"] == 2.6 and not checks(small)


def test_the_build_finds_the_demo_cases():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    found = {
        (e["type"], e["name"], c["check"])
        for e in bundle["entities"]
        for c in (e.get("health") or {}).get("checks", [])
    }
    assert {
        ("correlationSearch", "ESCU - Suspicious PowerShell Execution", "blindSearch"),
        ("correlationSearch", "ESCU - Brute Force Access Behavior Detected",
         "summariesOnlyUnaccelerated"),
        ("input", "script:///opt/splunk/etc/apps/search/bin/quarantine_files.py", "python2"),
        ("index", "aws", "indexUnwritten"),
        ("user", "mpatel", "inactivePrivileged"),
        ("sourcetype", "acme:app", "futureEvents"),
    } <= found  # fmt: skip
    # A summary 2 hours behind its data is within the threshold.
    assert not any(c == "summaryBehind" for _, _, c in found)


TRANSFORMS = "/servicesNS/-/-/data/transforms/lookups"
PROPS = "/servicesNS/-/-/data/props/lookups"


def _broken_lookups(break_files=True):
    """The fixture with a KV store definition whose collection is missing, and either the
    definition asset_owners' file renamed away or the automatic lookup pointing at a
    definition not there."""
    import copy

    base = FixtureTransport(FIXTURE)
    transforms = copy.deepcopy(base.get(TRANSFORMS))
    props = copy.deepcopy(base.get(PROPS))
    csv = next(e for e in transforms["entry"] if e["name"] == "asset_owners")
    kv = copy.deepcopy(csv)
    kv["name"], kv["content"] = "gone_kv", {"external_type": "kvstore", "collection": "nope"}
    transforms["entry"].append(kv)
    if break_files:
        csv["content"]["filename"] = "renamed_away.csv"
    else:
        props["entry"][0]["content"]["transform"] = "no_such_definition"

    class Broken(FixtureTransport):
        def get(self, path, params=None):
            if path == TRANSFORMS:
                return copy.deepcopy(transforms)
            if path == PROPS:
                return copy.deepcopy(props)
            return super().get(path, params)

    bundle = build_here(Broken(FIXTURE), "acme")
    return csv["name"], {(e["type"], e["name"]): e for e in bundle["entities"]}


def test_a_lookup_definition_whose_file_or_collection_is_missing():
    name, by = _broken_lookups()
    definition = by[("lookup", name)]
    assert "lookup:renamed_away.csv" in definition["lineage"]["unresolved"]
    # The automatic lookup of acme:fw applies it: critical.
    message = checks(definition)[("lookupMissingFile", "critical")]
    assert message.startswith("lookup renamed_away.csv is not found: searches using this")
    assert "automatic lookups apply it to every search of acme:fw" in message
    kv = checks(by[("lookup", "gone_kv")])
    ((status, message),) = [(s, m) for (c, s), m in kv.items() if c == "lookupMissingFile"]
    assert status == "warning" and "nope is not found" in message


def test_an_automatic_lookup_whose_definition_is_missing():
    _, by = _broken_lookups(break_files=False)
    auto = next(e for (t, _), e in by.items() if t == "automaticLookup")
    message = checks(auto)[("automaticLookupMissing", "warning")]
    assert message.startswith("Applies the lookup no_such_definition, which is not found")
    assert "sourcetype acme:fw" in message


def test_lookup_parts_not_read_are_not_reported_missing():
    class NoFiles(FixtureTransport):
        def get(self, path, params=None):
            if path.endswith("/data/lookup-table-files"):
                raise EndpointForbidden(path)
            return super().get(path, params)

    bundle = build_here(NoFiles(FIXTURE), "acme")
    assert not [
        c
        for e in bundle["entities"]
        for c in (e.get("health") or {}).get("checks", [])
        if c["check"] in ("lookupMissingFile", "automaticLookupMissing")
    ]


def test_scheduled_runs_that_failed_on_lookups():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by = {(e["type"], e["name"]): e for e in bundle["entities"]}
    # Found by the hash its runs' sids name it by: the missing table, not "could not be
    # set up" as well.
    web = checks(by[("savedSearch", "Web - Error Owners")])[("lookupErrors", "warning")]
    assert web.startswith("Scheduled runs failed on lookups in the last 24 hours: lookup ")
    assert "error_owners does not exist or is not available (12 runs)" in web
    assert "could not be set up" not in web
    # Found by name; a detection: critical.
    escu = by[("correlationSearch", "ESCU - Suspicious PowerShell Execution")]
    message = checks(escu)[("lookupErrors", "critical")]
    assert "powershell_allowlist.csv is not there" in message and "(3 runs)" in message
    observed = escu["properties"]["observed"]
    assert observed["lookupErrors"] == [
        {
            "lookup": "powershell_allowlist.csv",
            "reason": "INPUT_CSV:INVALID_LOOKUP_TABLE_TYPE",
            "runs": 3,
            "last": "2025-11-25T03:06:40Z",
        }
    ]
    # Rows of no search here, or not Splunk's, are dropped; nothing stays on the instance.
    assert (
        sum(
            1
            for e in bundle["entities"]
            if checks(e).keys() & {("lookupErrors", "warning"), ("lookupErrors", "critical")}
        )
        == 2
    )
    assert not {k for k in bundle["instances"][0].get("properties") or {} if "lookupErrors" in k}


def test_a_message_never_reaches_the_catalog():
    from types import SimpleNamespace

    from delvecat_ingest.connectors.splunk.usage import extract_lookup_errors

    class One:
        def search(self, name, spl, earliest="-24h", latest="now"):
            assert "stats dc(sid) as runs" in spl and "message_key" in spl
            return [
                {"run": "a__b__RMD5" + "f" * 16, "message_key": "LOOKUP:INVALID_LOOKUP",
                 "lookup": "x'; secret=1", "runs": "2", "last": "1764040000",
                 "message": "contains secret"},
            ]  # fmt: skip

    out = ExtractResult()
    ctx = SimpleNamespace(transport=One(), options=SimpleNamespace(health_window="-7d"))
    assert extract_lookup_errors(ctx, out) == 1
    (row,) = out.instance_facts["properties"]["lookupErrors"]
    assert row == {"searchHash": "f" * 16, "lookup": None, "reason": "LOOKUP:INVALID_LOOKUP",
                   "runs": 2, "last": "2025-11-25T03:06:40Z"}  # fmt: skip


def test_scripts_and_files_inputs_could_not_run_or_read():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by = {(e["type"], e["name"]): e for e in bundle["entities"]}
    # A scripted input, by its app and script file name.
    script = checks(by[("input", "script:///opt/splunk/etc/apps/search/bin/quarantine_files.py")])
    assert script[("scriptErrors", "warning")] == (
        "Its script quarantine_files.py logged errors in the last 24 hours: 14 errors on 1 "
        "host. It may be sending less than it should, or nothing"
    )
    # A modular input, by its scheme; a script that could not start is critical.
    trail = checks(by[("input", "aws_cloudtrail://acme_prod_trail")])
    assert (
        "could not be started in the last 24 hours: 3 errors on 2 hosts"
        in (trail[("scriptErrors", "critical")])
    )
    # Files: on the most specific monitor input reading them.
    export = checks(by[("input", "monitor:///var/log/acme/batch/export.log")])
    assert export[("fileErrors", "critical")] == (
        "Files it reads could not all be read in the last 24 hours: 1 file Splunk may not "
        "read (permission denied) on 1 host. Their events are missing from its index"
    )
    batch = by[("input", "monitor:///var/log/acme/batch")]
    assert (
        "2 files left unread (they start like a file already read: set crcSalt"
        in (checks(batch)[("fileErrors", "warning")])
    )
    assert batch["properties"]["observed"]["fileErrors"] == {
        "checksum": {"files": 2, "times": 3, "hosts": 2, "last": "2025-11-25T04:30:00Z"}
    }
    # What no input matches goes on the instance, without file names; nothing stays on
    # the instance's own facts.
    (inst,) = [e for e in bundle["entities"] if e["type"] == "instance"]
    assert checks(inst)[("scriptErrors", "warning")] == (
        "Scripts no input in the catalog runs logged errors in the last 24 hours: "
        "TA-old/gone.sh (5 errors)"
    )
    assert "1 file had read errors" in checks(inst)[("fileErrors", "warning")]
    assert "secret-name" not in json.dumps(bundle)
    assert not {
        k
        for k in bundle["instances"][0].get("properties") or {}
        if k in ("scriptErrors", "fileErrors", "inputErrorsWindow")
    }


def test_script_errors_keep_names_and_counts_only():
    from types import SimpleNamespace

    from delvecat_ingest.connectors.splunk.usage import extract_script_errors

    class One:
        def search(self, name, spl, earliest="-24h", latest="now"):
            assert "component=ExecProcessor log_level=ERROR" in spl and "_raw" in spl
            assert 'rex field=cmd "apps[/\\\\\\\\](?<app>' in spl  # one backslash, to the regex
            return [
                {"app": "TA-x", "script": "poll.py", "errors": "2", "hosts": "3",
                 "started": "1", "last": "1764040000", "cmd": "poll.py --password=hunter2"},
                {"app": "", "script": "run me.sh", "errors": "1", "hosts": "1",
                 "started": "0", "last": "1764040000"},
                {"app": "../x", "script": "a.py", "errors": "1", "hosts": "1"},
            ]  # fmt: skip

    out = ExtractResult()
    ctx = SimpleNamespace(transport=One(), options=SimpleNamespace(health_window="-7d"))
    assert extract_script_errors(ctx, out) == 1
    assert out.instance_facts["properties"]["scriptErrors"] == [
        {"app": "TA-x", "script": "poll.py", "errors": 2, "hosts": 3, "notStarted": None,
         "last": "2025-11-25T03:06:40Z"}
    ]  # fmt: skip


def test_script_keys_of_inputs():
    from delvecat_ingest.health import _script_key

    def key(name, **props):
        return _script_key({"name": name, "app": "own", "properties": props})

    assert key("script://$SPLUNK_HOME/etc/apps/TA-x/bin/poll.py", kind="script") == (
        "TA-x",
        "poll.py",
    )
    assert key("script://./bin/run.sh --fast", kind="script") == ("own", "run.sh")
    assert key("x", kind="script", stanza="script://./bin/r.sh", deploymentApp="dep") == (
        "dep",
        "r.sh",
    )
    assert key("script://C:\\Program Files\\Splunk\\etc\\apps\\w\\bin\\a.bat", kind="script") == (
        "w",
        "a.bat",
    )
    assert key("aws_s3://one", kind="aws_s3", modular=True) == (None, "aws_s3")
    assert key("monitor:///var/log", kind="monitor") is None


def test_every_splunk_server_the_stack_reaches():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    servers = {e["name"]: e for e in bundle["entities"] if e["type"] == "splunkServer"}
    assert sorted(servers) == [
        "9306d2af8296",
        "acme-idx01",
        "acme-idx02",
        "hf-acme-01",
        "hf-acme-02",
    ]
    idx1 = servers["acme-idx01"]
    p = idx1["properties"]
    assert p["hostname"] == "acme-idx01.acme.example"
    assert p["roles"] == ["cluster_slave", "indexer", "search_peer"]
    assert (p["version"], p["cpuCores"], p["memoryMB"], p["clusterLabel"]) == (
        "9.4.17", 32, 64000, "acme_idx",
    )  # fmt: skip
    assert p["observed"] == {
        "startedAt": "2025-11-24T16:00:00Z",
        "health": "green",
        "cpuUsedPct": 37.5,
        "memUsedPct": 75.0,
        "load1m": 0.41,
        "searchPeerStatus": "Up",
        "licenseWarnings": 2,
    }
    assert servers["9306d2af8296"]["properties"]["thisServer"] is True
    # Down as a search peer, and a yellow health report.
    assert ids(idx1) == {"versionEndOfSupport"}  # only its release's support ending soon
    assert checks(servers["acme-idx02"])[("serverDown", "critical")].startswith(
        "Not working as the stack that reached it expects (as a search peer: Down)"
    )
    assert checks(servers["acme-idx02"])[("serverHealth", "warning")] == (
        "splunkd's health report: yellow: Index Processor / Disk Space"
    )
    assert servers["acme-idx02"]["properties"]["observed"]["healthFeatures"] == {
        "Index Processor / Disk Space": "yellow"
    }
    # No GUIDs, addresses or management URIs are kept.
    text = json.dumps([servers[n] for n in servers])
    for secret in ("11111111-2222", "10.0.0.11", "127.0.0.1", ":8089", "74B5B297"):
        assert secret not in text
    # The stack's own server is one machine with its host.
    host = next(
        e for e in bundle["entities"] if e["type"] == "host" and e["name"] == "9306d2af8296"
    )
    own = servers["9306d2af8296"]
    assert {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "sameMachine"} >= {
        (own["id"], host["id"])
    }


def test_server_health_from_the_report_flattened_by_rest():
    from delvecat_ingest.connectors.splunk.server import _flat_features

    row = {
        "splunk_server": "x",
        "health": "red",
        "features.Index Processor.health": "red",
        "features.Index Processor.features.Disk Space.health": "red",
        "features.Index Processor.features.Buckets.health": "green",
        "features.Search Scheduler.health": "yellow",
        "features.Workload Management.health": "red",
        "features.Workload Management.disabled": "1",
    }
    assert _flat_features(row) == {
        "Index Processor / Disk Space": "red",
        "Search Scheduler": "yellow",
    }
    s = ent("splunkServer", "x", properties={"observed": {"health": "red"}})
    evaluate_health([s], AS_OF)
    assert "Health report manager" in checks(s)[("serverHealth", "critical")]


def test_platform_overall_health_when_the_details_are_not_readable():
    class NoDetails(FixtureTransport):
        def get(self, path, params=None):
            if path.endswith("/health/splunkd/details"):
                raise EndpointForbidden(path)
            return super().get(path, params)

    out = ExtractResult()
    extract_platform_health(Ctx(NoDetails(FIXTURE), "acme"), out)
    obs = out.entities[0]["properties"]["observed"]
    assert obs["splunkdHealth"] == "yellow" and "splunkdFeatures" not in obs
    inst = platform(splunkdHealth="red")
    evaluate_health([inst], AS_OF)
    assert checks(inst)[("splunkdHealth", "critical")].startswith(
        "splunkd's health report is red: open its health report"
    )


# --- indexer cluster state on the manager -------------------------------------------------


def test_cluster_factors_not_met_and_peers_on_mixed_versions():
    mgr = ent(
        "splunkServer",
        "cm",
        properties={
            "version": "9.4.1",
            "observed": {
                "indexerCluster": {
                    "label": "idx",
                    "replicationFactor": 2,
                    "searchFactor": 2,
                    "replicationFactorMet": False,
                    "searchFactorMet": True,
                }
            },
        },
    )
    p1 = ent("splunkServer", "idx01", properties={"version": "9.4.1", "clusterLabel": "idx"})
    p2 = ent("splunkServer", "idx02", properties={"version": "9.3.2", "clusterLabel": "idx"})
    other = ent("splunkServer", "idx09", properties={"version": "9.2.0", "clusterLabel": "x"})
    evaluate_health([mgr, p1, p2, other], AS_OF, None, [])
    c = checks(mgr)
    assert c[("clusterFactorsNotMet", "critical")].startswith(
        "Indexer cluster idx: replication factor (2) not met:"
    )
    skew = c[("peerVersionSkew", "warning")]
    assert "idx01 9.4.1, idx02 9.3.2" in skew and "idx09" not in skew
    # All met and one version: nothing.
    mgr["properties"]["observed"]["indexerCluster"]["replicationFactorMet"] = True
    p2["properties"]["version"] = "9.4.1"
    for e in (mgr, p1, p2):
        e.pop("health", None)
    evaluate_health([mgr, p1, p2], AS_OF, None, [])
    assert not ({"clusterFactorsNotMet", "peerVersionSkew"} & ids(mgr))


def test_hec_token_to_an_index_its_stack_does_not_have():
    web = ent("index", "web")
    ok = ent("input", "http://ok", properties={"kind": "http", "index": "web"})
    lost = ent(
        "input",
        "http://firehose",
        properties={"kind": "http", "index": "aws", "allowedIndexes": ["web"]},
    )
    evaluate_health([web, ok, lost], AS_OF, None, [])
    assert "hecIndexMissing" not in ids(ok)
    msg = checks(lost)[("hecIndexMissing", "warning")]
    assert msg.startswith("Sends to an index this stack does not define (aws)")
