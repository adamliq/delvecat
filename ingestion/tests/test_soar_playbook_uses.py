"""SOAR playbooks linked to the assets and apps their action blocks run on (export)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from delvecat_ingest.connectors import soar
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "soar-sample"


def _extract():
    out = soar.extract(FixtureTransport(FIXTURE), "soar")
    return (
        out,
        {e["id"]: e for e in out.entities},
        {(x["from"], x["to"], x["type"]) for x in out.edges},
    )


def test_playbooks_use_the_assets_and_apps_of_their_action_blocks():
    out, by_id, edges = _extract()
    brute = by_id["soar:soarPlaybook:local/brute_force_response"]  # editor JSON
    assert brute["properties"]["actions"] == ["block ip", "run query"]
    assert brute["properties"]["assets"] == ["edge_firewall", "es_search_head"]
    for to in ("soar:soarAsset:edge_firewall", "soar:soarAsset:es_search_head",
               "soar:soarApp:Palo Alto Networks Firewall", "soar:soarApp:Splunk"):  # fmt: skip
        assert (brute["id"], to, "uses") in edges
    triage = by_id["soar:soarPlaybook:community/malware_triage"]  # Python only: phantom.act(...)
    assert triage["properties"]["actions"] == ["get user attributes", "lookup domain"]
    assert (triage["id"], "soar:soarAsset:corp_ad", "uses") in edges
    assert (triage["id"], "soar:soarApp:Active Directory LDAP", "uses") in edges  # via the asset
    assert not any(e[1] == "soar:soarAsset:missing_asset" for e in edges)  # no such asset
    # Never the code or block parameters.
    text = json.dumps([e for e in out.entities])
    assert "never-store" not in text


class Unreadable(FixtureTransport):
    """One export missing (204, which needs none: its metadata says it all), one no tar file."""

    def get_bytes(self, path, params=None):
        if "/203/" in path:
            return b"not a tarball"
        if "/204/" in path:
            raise EndpointNotFound(path)
        return super().get_bytes(path, params)


def test_unreadable_exports_are_reported():
    out = soar.extract(Unreadable(FIXTURE), "soar")
    report = {r["connector"]: r for r in out.reports}["soar.playbooks"]
    assert (
        report["status"] == "partial" and "1 playbook export(s)" in report["message"]
    )  # 204 has metadata
    by_id = {e["id"]: e for e in out.entities}
    assert "actions" not in by_id["soar:soarPlaybook:local/enrich_everything"]["properties"]
    # The fixture's own exports all read: nothing partial.
    assert {r["status"] for r in _extract()[0].reports} == {"ok"}


def test_a_file_that_is_no_export_is_refused():
    with pytest.raises(ValueError):
        soar.playbook_uses(b"\x00garbage")


def test_assets_keep_where_they_connect_and_as_whom_never_secrets():
    out, by_id, _ = _extract()
    es = by_id["soar:soarAsset:es_search_head"]["properties"]
    assert (es["host"], es["account"]) == ("es.example.com", "soar_svc")
    assert by_id["soar:soarAsset:edge_firewall"]["properties"]["host"] == "fw.example.com"
    assert "account" not in by_id["soar:soarAsset:edge_firewall"]["properties"]
    assert "SHOULD-NEVER-APPEAR" not in json.dumps(out.entities)
    # Every other setting, under settings (the account stays apart, as account: every
    # property named username is left out of a bundle).
    assert es["settings"] == {"device": "es.example.com"}


def test_asset_settings_rules():
    from delvecat_ingest.connectors.soar import asset_settings

    cfg = {
        "base_url": "https://admin:pw@api.example.com/v1?token=x",
        "Client_Secret": "s",
        "privateKey": "k",
        "access_key": "k",
        "keyfile": "k",
        "monkey": "kept",
        "pin": "1234",
        "masked": "********",
        "owner": "a@b.example",
        "nested": {"session_id": "s", "region": "eu"},
        "empty": {},
        "ids": ["a", "*****"],
        "ca_bundle": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
        "webhook_code": "xK9fQ2mZ7pL4vR8tW1nB6cY3hJ5dG0sA",
        "client_id": "99999999-9999-9999-9999-999999999999",
        "label": "events_from_microsoft_defender_for_endpoint",
    }
    assert asset_settings(cfg, {"pin"}) == {
        "base_url": "https://api.example.com/v1",
        "monkey": "kept",
        "nested": {"region": "eu"},
        "ids": ["a"],
        "client_id": "99999999-9999-9999-9999-999999999999",
        "label": "events_from_microsoft_defender_for_endpoint",
    }


def test_asset_endpoint():
    a = soar.asset_endpoint
    assert a({"server": "fw01", "username": "svc", "password": "p"}) == {
        "host": "fw01",
        "account": "svc",
    }
    # A URL loses its credentials and query; an email address is not kept as the account.
    assert a({"base_url": "https://u:pw@api.example/v3?apikey=K", "Username": "jo@corp.com"}) == {
        "url": "https://api.example/v3",
        "host": "api.example",
    }
    assert (
        a({"server": "https://splunk.corp:8089", "user": "admin"})["url"]
        == "https://splunk.corp:8089"
    )
    assert a({"host": "u:p@10.0.0.5", "user": "********"}) == {"host": "10.0.0.5"}  # masked value
    assert a(None) == {} and a({"password": "x", "api_key": "y"}) == {}


class NoExports(FixtureTransport):
    def __init__(self, root):
        super().__init__(root)
        self.exports = []

    def get_bytes(self, path, params=None):
        self.exports.append(path)
        return super().get_bytes(path, params)


def test_playbook_metadata_is_used_before_the_export():
    t = NoExports(FIXTURE)
    out = soar.extract(t, "soar")
    by_id = {e["id"]: e for e in out.entities}
    edges = {(x["from"], x["to"], x["type"]) for x in out.edges}
    notify = by_id["soar:soarPlaybook:local/notify_owner"]
    assert not any("/204/" in x for x in t.exports)  # its metadata says it all
    assert notify["properties"]["actions"] == ["send email"]
    assert (notify["properties"]["trigger"], notify["properties"]["modern"]) == (
        "artifact_created",
        True,
    )
    for to in (
        "soar:soarAsset:corp_ad",
        "soar:soarApp:Active Directory LDAP",
        "soar:soarPlaybook:community/malware_triage",
    ):
        assert (notify["id"], to, "uses") in edges  # "local/malware_triage": a playbook it calls
    assert "joe.bloggs" not in json.dumps(out.entities)  # never who edited it
