"""Fingerprints: the same settings give the same hash on any stack; values that change by
themselves, bookkeeping and what redaction never stores are left out."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.bundle import content_hash
from delvecat_ingest.fingerprint import VERSION, fingerprint
from delvecat_ingest.inapp import build_here
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"

SEARCH = {
    "search": "index=web status>=500 | stats count by uri",
    "cron_schedule": "*/5 * * * *",
    "is_scheduled": True,
    "alert_type": "number of events",
    "alert_comparator": "greater than",
    "alert_threshold": "10",
    "action.webhook": True,
    "action.webhook.param.url": "https://hooks.example.com/x",
    "dispatch.earliest_time": "-15m",
    "display.general.type": "statistics",
}


def test_the_same_settings_give_the_same_fingerprint_however_reported():
    here = fingerprint("savedSearch", SEARCH)
    there = fingerprint(
        "savedSearch",
        {
            **dict(reversed(list(SEARCH.items()))),  # another order
            "search": SEARCH["search"].replace("\n", "\r\n"),
            "eai:acl": {"owner": "bob"},  # bookkeeping
            "eai:appName": "search",
            "disabled": True,  # shown apart
            "next_scheduled_time": "2026-11-29 02:20:00 UTC",  # changes by itself
            "qualifiedSearch": "search " + SEARCH["search"],
            "action.email.to": "soc@example.com",  # never stored, so never hashed
            "action.webhook.param.password": "hunter2",
        },
    )
    assert here == there and here["v"] == VERSION and len(here["all"]) == 16


def test_saved_searches_say_which_part_differs():
    here = fingerprint("savedSearch", SEARCH)
    there = fingerprint("savedSearch", {**SEARCH, "alert_threshold": "100"})
    assert here["all"] != there["all"]
    differ = {g for g in here["groups"] if here["groups"][g] != there["groups"][g]}
    assert differ == {"alert"}
    assert set(here["groups"]) == {"search", "alert", "actions", "dispatch", "display"}
    display = fingerprint("savedSearch", {**SEARCH, "display.general.type": "events"})
    assert {g for g in here["groups"] if here["groups"][g] != display["groups"][g]} == {"display"}


def test_data_model_ids_made_on_each_install_are_left_out():
    model = {
        "objects": [
            {
                "objectName": "Auth",
                "tsidxNamespace": "a1",
                "calculations": [{"calculationID": "6F3A", "outputFields": [{"fieldName": "x"}]}],
            }
        ]
    }
    other = copy.deepcopy(model)
    other["objects"][0]["tsidxNamespace"] = "b2"
    other["objects"][0]["calculations"][0]["calculationID"] = "91CC"
    a = fingerprint("dataModel", {"description": json.dumps(model), "acceleration": False})
    b = fingerprint(
        "dataModel",
        {
            "description": json.dumps(other),
            "acceleration": False,
            "dataset.display.datasummary.latestTime": "1764000000",  # the pivot's own state
        },
    )
    assert a == b
    other["objects"][0]["calculations"][0]["outputFields"][0]["fieldName"] = "y"
    c = fingerprint("dataModel", {"description": json.dumps(other), "acceleration": False})
    assert c != a
    assert fingerprint("dataModel", {"description": json.dumps(model), "acceleration": True}) != a


def test_catalogs_of_the_same_splunk_have_the_same_fingerprints():
    a = build_here(FixtureTransport(FIXTURE), "a", "Stack A")
    b = build_here(FixtureTransport(FIXTURE), "b", "Stack B")

    def prints(bundle, inst):
        return {
            e["id"].split(":", 1)[1]: e["fingerprint"]
            for e in bundle["entities"]
            if e.get("fingerprint")
        }

    pa, pb = prints(a, "a"), prints(b, "b")
    assert len(pa) > 100 and pa == pb
    types = {e["type"] for e in a["entities"] if e.get("fingerprint")}
    assert {"savedSearch", "macro", "dashboard", "transform", "sourcetype"} <= types
    # A lookup file's REST entry is its path, not its rows: not fingerprinted.
    files = [e for e in a["entities"] if (e.get("properties") or {}).get("kind") == "file"]
    assert files and not any(e.get("fingerprint") for e in files)


def test_versions_do_not_count_fingerprints():
    a = build_here(FixtureTransport(FIXTURE), "a", "Stack A")
    e = next(e for e in a["entities"] if e.get("fingerprint"))
    bare = {k: v for k, v in e.items() if k != "fingerprint"}
    assert content_hash(e) == content_hash(bare)


def test_public_redaction_drops_fingerprints():
    bundle = build_here(FixtureTransport(FIXTURE), "a", "Stack A")
    internal = copy.deepcopy(bundle)
    redact_bundle(internal, load_profile("internal"))
    assert any(e.get("fingerprint") for e in internal["entities"])
    redact_bundle(bundle, load_profile("public"), salt="s")
    assert not any(e.get("fingerprint") for e in bundle["entities"])


def test_an_inputs_state_is_left_out():
    monitor = {"index": "main", "sourcetype": "syslog", "host": "$decideOnStartup"}
    here = fingerprint("input", {**monitor, "host_resolved": "sh1", "filecount": 0})
    there = fingerprint(
        "input", {**monitor, "host_resolved": "sh2", "filecount": 7, "filestatecount": 3}
    )
    assert here == there
    script = {"interval": "60", "index": "_internal"}
    ran = fingerprint("input", {**script, "starttime": "1795917946", "endtime": "1795917947"})
    assert ran == fingerprint("input", script)
    assert fingerprint("input", {**monitor, "index": "os"}) != here
