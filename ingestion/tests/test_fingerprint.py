"""Fingerprints: the same settings give the same hash on any stack; values that change by
themselves, bookkeeping and what redaction never stores are left out."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from delvecat_ingest.bundle import content_hash
from delvecat_ingest.connectors import splunk
from delvecat_ingest.fingerprint import VERSION, fingerprint
from delvecat_ingest.inapp import build_here
from delvecat_ingest.redact import redact
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
TRAIL = "/servicesNS/-/-/data/inputs/aws_cloudtrail"


class Patched(FixtureTransport):
    """The recorded Splunk, with some REST answers replaced."""

    def __init__(self, rest: dict[str, Any]):
        super().__init__(FIXTURE)
        self.rest = rest

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if path in self.rest:
            return copy.deepcopy(self.rest[path])
        return super().get(path, params)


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
            # never stored, so never hashed
            "action.email.auth_password": "hunter2",
            "action.webhook.param.password": "hunter2",
            "pass4SymmKey": "hunter2",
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


def test_an_inputs_host_name_is_left_out():
    # Inputs take their host from the server's own [default] host: a name per machine.
    monitor = {"index": "main", "sourcetype": "syslog", "source": "/var/log/messages"}
    here = fingerprint("input", {**monitor, "host": "sh1"})
    assert here == fingerprint("input", {**monitor, "host": "sh2"})
    assert here == fingerprint("input", {**monitor, "host": "$decideOnStartup"})


MAIL = {
    **SEARCH,
    "action.email": True,
    "action.email.to": "soc@example.com",
    "action.email.subject": "Errors",
    "action.email.format": "table",
}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("action.email", False),
        ("action.email.to", "noc@example.com"),
        ("action.email.cc", "boss@example.com"),
        ("action.email.bcc", "audit@example.com"),
        ("action.email.subject", "Web errors"),
        ("action.email.format", "csv"),
        ("action.email.sendpdf", True),
        ("action.email.papersize", "a4"),
    ],
)
def test_an_alerts_email_settings_are_compared(key, value):
    here = fingerprint("savedSearch", MAIL)
    there = fingerprint("savedSearch", {**MAIL, key: value})
    assert there["all"] != here["all"]
    assert {g for g in here["groups"] if here["groups"][g] != there["groups"][g]} == {"actions"}


def test_the_mail_servers_account_is_never_hashed():
    account = {
        "action.email.auth_username": "mailer",
        "action.email.auth_password": "hunter2",
        "action.email.pwd": "hunter2",
    }
    assert fingerprint("savedSearch", {**MAIL, **account}) == fingerprint("savedSearch", MAIL)


def test_a_scheduled_views_email_settings_are_compared():
    view = {"cron_schedule": "0 6 * * 1", "is_scheduled": True, "action.email.to": "a@x.com"}
    here = fingerprint("scheduledView", view)
    assert here != fingerprint("scheduledView", {**view, "action.email.to": "b@x.com"})
    assert here != fingerprint("scheduledView", {**view, "action.email.papersize": "a4"})
    assert here != fingerprint("scheduledView", {**view, "action.email.sendpdf": True})


@pytest.mark.parametrize(
    "key", ["pwd", "pass", "passphrase", "pass_phrase", "pass4SymmKey", "sslPassword"]
)
def test_secrets_under_any_name_are_never_stored_or_hashed(key):
    ordinary = {"index": "main", "passive": "1", "bypass": "0"}
    assert redact({**ordinary, key: "s"}) == ordinary
    assert fingerprint("input", {**ordinary, key: "s"}) == fingerprint("input", ordinary)
    # Keys that only look like one are kept, and compared.
    assert fingerprint("input", {**ordinary, "passive": "2"}) != fingerprint("input", ordinary)


def _trail(**content: Any) -> dict[str, Any]:
    """The recorded CloudTrail input (a modular input), with its settings changed."""
    body = json.loads((FIXTURE / (TRAIL.strip("/") + ".json")).read_text())
    body["entry"][0]["content"].update(content)
    result = splunk.extract(Patched({TRAIL: body}), "a", only={"modularInputs"})
    return next(e for e in result.entities if e["name"] == "aws_cloudtrail://acme_prod_trail")


def test_nothing_kept_out_of_the_catalog_is_hashed():
    """A modular input's own settings are listed by name only, so only their names are
    hashed: their values (queues, regions, keys) change nothing. The add-on account an
    input reads with is kept, so it is compared."""
    here = _trail()
    assert "aws_account" in here["properties"]["settingNames"]
    assert "acme-cloudtrail-queue" not in json.dumps(here)
    assert here["fingerprint"]["v"] == VERSION
    other = _trail(sqs_queue="q2", aws_region="us-east-1")
    assert other["fingerprint"] == here["fingerprint"]
    assert _trail(aws_account="acme-dev")["fingerprint"] != here["fingerprint"]
    # What the catalog does store is compared, and so are which settings it has.
    assert _trail(index="aws_other")["fingerprint"] != here["fingerprint"]
    assert _trail(interval="60")["fingerprint"] != here["fingerprint"]
    assert _trail(s3_bucket="b")["fingerprint"] != here["fingerprint"]


def test_values_the_catalog_lists_by_name_only_are_hashed_by_name_only():
    stored = {"index", "sourcetype"}
    c = {"index": "cloud", "sourcetype": "aws:s3", "bucket": "b1", "key_id": "AKIA1"}
    here = fingerprint("input", c, values=stored)
    assert here == fingerprint("input", {**c, "bucket": "b2", "key_id": "AKIA2"}, values=stored)
    assert here != fingerprint("input", {**c, "index": "aws"}, values=stored)
    assert here != fingerprint("input", {**c, "region": "eu-west-1"}, values=stored)
