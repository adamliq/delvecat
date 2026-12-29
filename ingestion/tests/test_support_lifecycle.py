"""Splunk's support lifecycle table, the versionEndOfSupport check, and the fleet check on
server classes that match no client."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from delvecat_ingest import support
from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import deployment_server
from delvecat_ingest.fleet import fleet_checks
from delvecat_ingest.health import thresholds
from delvecat_ingest.transport import EndpointNotFound

TABLE = {
    "asOf": "2026-12-01",
    "origin": "shipped",
    "enterprise": {"9.3": "2026-07-24", "9.4": "2026-12-16", "10.0": "2027-07-28"},
    "universalForwarder": {"9.2": "2026-01-31", "9.4": "2026-12-16"},
}
NOV = datetime(2026, 11, 6, tzinfo=timezone.utc)


def _found(entities, instances=None, as_of=NOV, days=180):
    return support.support_checks(entities, instances, as_of, days, TABLE)


def test_shipped_table_is_well_formed():
    t = support.load_table()
    assert t["origin"] == "shipped" and t["asOf"]
    assert t["enterprise"]["9.4"] == "2026-12-16"
    for p in support.PRODUCTS:
        assert t[p], p
        for v, d in t[p].items():
            assert support.major_minor(v) == v and len(d) == 10


def test_override_wins_version_by_version(tmp_path, monkeypatch):
    f = tmp_path / "site.json"
    f.write_text(
        json.dumps(
            {
                "asOf": "2027-03-01",
                "enterprise": {"9.4": "2027-01-31", "10.11": "2028-01-01", "bad": "x"},
                "universalForwarder": {"10.11": "not a date", "10.12": "2028-13-01"},
            }
        )
    )
    t = support.load_table(f)
    assert t["origin"] == "override" and t["asOf"] == "2027-03-01"
    assert t["enterprise"]["9.4"] == "2027-01-31" and t["enterprise"]["10.11"] == "2028-01-01"
    assert t["enterprise"]["9.3"]  # shipped entries stay
    assert "bad" not in t["enterprise"]
    assert "10.11" not in t["universalForwarder"] and "10.12" not in t["universalForwarder"]
    # The environment variable does the same.
    monkeypatch.setenv(support.ENV, str(f))
    assert support.load_table()["enterprise"]["10.11"] == "2028-01-01"
    # The report carries the dates, never where the site keeps its file.
    assert "site.json" not in json.dumps(support.report_table(t))


def test_unreadable_override_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="cannot be read"):
        support.load_table(tmp_path / "missing.json")
    bad = tmp_path / "list.json"
    bad.write_text("[]")
    with pytest.raises(ValueError, match="not a JSON object"):
        support.load_table(bad)


def test_past_is_critical_soon_is_a_warning_later_is_nothing():
    ents = [
        {"id": "a", "type": "splunkServer", "instance": "s", "properties": {"version": "9.3.2"}},
        {"id": "b", "type": "splunkServer", "instance": "s", "properties": {"version": "9.4.17"}},
        {"id": "c", "type": "splunkServer", "instance": "s", "properties": {"version": "10.0.1"}},
        {"id": "d", "type": "splunkServer", "instance": "s", "properties": {"version": "9.5.0"}},
    ]
    found = _found(ents)
    assert found["a"][0]["status"] == "critical" and "2026-07-24" in found["a"][0]["message"]
    assert found["b"][0]["status"] == "warning" and "in 40 days" in found["b"][0]["message"]
    assert "c" not in found  # supported for longer than the threshold
    assert "d" not in found  # between two listed releases, not listed: unknown, not flagged
    assert "support table as of 2026-12-01" in found["a"][0]["message"]
    # A shorter threshold drops the warning.
    assert "b" not in _found(ents, days=30)


def test_a_release_older_than_the_table_is_out_of_support():
    ents = [
        {"id": v, "type": "forwarder", "instance": "s",
         "properties": {"fwdType": "uf", "version": v}}
        for v in ("6.6.12", "7.0.3", "9.1.9", "9.3.0", "10.10.1")
    ]  # fmt: skip
    found = _found(ents)
    for v in ("6.6.12", "7.0.3", "9.1.9"):  # older than 9.2, the oldest forwarder release here
        assert found[v][0]["status"] == "critical", v
        assert "older than 9.2" in found[v][0]["message"] and "2026-01-31" in found[v][0]["message"]
    assert "9.3.0" not in found and "10.10.1" not in found  # not listed, not older: unknown
    # Numeric, not text order: 10.10 is newer than 9.2; 6.6 is older than 10.0.
    assert support.end_of_support(TABLE, "universalForwarder", "10.10.1") is None
    assert support.end_of_support(TABLE, "enterprise", "6.6.0") == "2026-07-24"
    # The shipped table: a 6.6 forwarder has its own date now.
    shipped = support.load_table()
    assert support.end_of_support(shipped, "universalForwarder", "6.6.1") == "2019-10-22"
    assert support.end_of_support(shipped, "enterprise", "5.0.2") == "2019-10-22"


def test_days_are_counted_in_calendar_days_at_the_boundaries():
    ent = [{"id": "x", "type": "splunkServer", "instance": "s", "properties": {"version": "9.4.1"}}]
    # Late on the day the support ends: still a warning, "in 0 days".
    late = datetime(2026, 12, 16, 23, 30, tzinfo=timezone.utc)
    assert _found(ent, as_of=late)["x"][0]["status"] == "warning"
    assert "in 0 days" in _found(ent, as_of=late)["x"][0]["message"]
    # The day after: critical.
    assert (
        _found(ent, as_of=datetime(2026, 12, 17, 0, 1, tzinfo=timezone.utc))["x"][0]["status"]
        == "critical"
    )
    # Exactly warning_days ahead: a warning; one day more: nothing (any time of day).
    assert "x" in _found(ent, as_of=datetime(2026, 11, 6, 23, 59, tzinfo=timezone.utc), days=40)
    assert "x" not in _found(ent, as_of=datetime(2026, 11, 5, 0, 1, tzinfo=timezone.utc), days=40)


def test_forwarders_and_clients_use_the_forwarder_table():
    ents = [
        {"id": "uf", "type": "forwarder", "instance": "s",
         "properties": {"fwdType": "uf", "version": "9.2.1"}},
        {"id": "hf", "type": "forwarder", "instance": "s",
         "properties": {"fwdType": "full", "version": "9.2.1"}},
        {"id": "dc", "type": "deploymentClient", "instance": "ds",
         "properties": {"package": "universal_forwarder", "splunkVersion": "9.2.4"}},
    ]  # fmt: skip
    found = _found(ents)
    assert found["uf"][0]["status"] == "critical"
    assert "Universal Forwarder 9.2" in found["uf"][0]["message"]
    # A heavy forwarder is Splunk Enterprise: 9.2 is not in that table here, but older than
    # its oldest release (9.3), so out of support too.
    assert found["hf"][0]["status"] == "critical" and "older than 9.3" in found["hf"][0]["message"]
    assert found["dc"][0]["status"] == "critical"


def test_splunk_cloud_platform_and_servers_are_left_out_but_not_their_forwarders():
    ents = [
        {"id": "p", "type": "instance", "instance": "cloud",
         "properties": {"observed": {"splunkVersion": "9.3.2"}}},
        {"id": "s", "type": "splunkServer", "instance": "cloud",
         "properties": {"version": "9.3.2"}},
        {"id": "f", "type": "forwarder", "instance": "cloud",
         "properties": {"fwdType": "uf", "version": "9.2.0"}},
        {"id": "own", "type": "instance", "instance": "onprem",
         "properties": {"observed": {"splunkVersion": "9.3.2"}}},
        {"id": "off", "type": "splunkServer", "instance": "onprem", "disabled": True,
         "properties": {"version": "9.3.2"}},
    ]  # fmt: skip
    found = _found(ents, [{"id": "cloud", "kind": "splunkCloud"}, {"id": "onprem"}])
    assert set(found) == {"f", "own"}


def test_the_threshold_is_in_the_health_report():
    t = thresholds()
    assert t["supportEndsWarningDays"] == 180
    assert t["deploymentServerMaxClients"] > 0


def test_empty_server_class_is_flagged_only_when_clients_were_counted():
    ents = [
        {"id": "x:serverClass:empty", "type": "serverClass", "instance": "x",
         "properties": {"clientCount": 0, "whitelist": ["win-*"]}},
        {"id": "x:serverClass:used", "type": "serverClass", "instance": "x",
         "properties": {"clientCount": 3}},
        {"id": "x:serverClass:unknown", "type": "serverClass", "instance": "x", "properties": {}},
    ]  # fmt: skip
    found = fleet_checks(ents)
    assert list(found) == ["x:serverClass:empty"]
    c = found["x:serverClass:empty"][0]
    assert c["check"] == "serverClassNoClients" and c["status"] == "warning"
    assert "win-*" not in c["message"] and "allow list of 1 rule)" in c["message"]


def test_the_empty_class_finding_never_names_the_hosts_of_its_allow_list():
    import copy

    from delvecat_ingest.redaction import load_profile, redact_bundle

    sc = "/servicesNS/nobody/system/configs/conf-serverclass"
    routes = {
        "/services/server/info": [("server-info", {"serverName": "ds", "version": "9.4.1"})],
        "/services/deployment/server/serverclasses": [
            ("pay", {"whitelist.0": "pay-db01.corp.example.com", "whitelist.1": "pay-web07"}),
        ],
        sc: [("serverClass:pay:app:base", {})],
        "/services/deployment/server/applications": [("base", {"serverclasses": ["pay"]})],
        "/services/deployment/server/clients": [],
    }
    r = deployment_server.extract(Mem(routes), "ds")
    b = assemble([{"id": "ds", "name": "ds", "kind": "splunkEnterprise"}], r, NOV)
    cls = next(e for e in b["entities"] if e["id"] == "ds:serverClass:pay")
    msg = cls["health"]["checks"][0]["message"]
    assert "allow list of 2 rules" in msg
    public = copy.deepcopy(b)
    redact_bundle(public, load_profile("public"), salt="s")
    findings = json.dumps([e.get("health") for e in public["entities"]])
    assert "pay-db01" not in findings and "pay-web07" not in findings


class Mem:
    def __init__(self, routes):
        self.routes = routes

    def get(self, path, params=None):
        if path not in self.routes:
            raise EndpointNotFound(path)
        return {"entry": [{"name": n, "content": c, "acl": {}} for n, c in self.routes[path]]}


def test_a_build_counts_class_members_and_flags_the_empty_class():
    sc = "/servicesNS/nobody/system/configs/conf-serverclass"
    routes = {
        "/services/server/info": [("server-info", {"serverName": "ds", "version": "9.4.1"})],
        "/services/deployment/server/serverclasses": [
            ("linux", {"whitelist.0": "lin*"}),
            ("windows", {"whitelist.0": "win*"}),
        ],
        sc: [("serverClass:linux:app:base", {}), ("serverClass:windows:app:base", {})],
        "/services/deployment/server/applications": [
            ("base", {"serverclasses": ["linux", "windows"]})
        ],
        "/services/deployment/server/clients": [
            (
                "G1",
                {
                    "hostname": "lin01",
                    "guid": "G1",
                    "package": "universal_forwarder",
                    "splunkVersion": "8.2.1",
                    "serverClasses": {"linux": {}},
                    "applications": {"base": {"result": "Ok"}},
                    "lastPhoneHomeTime": 1793950449,
                },
            )
        ],
    }
    r = deployment_server.extract(Mem(routes), "ds")
    b = assemble([{"id": "ds", "name": "ds", "kind": "splunkEnterprise"}], r, NOV)
    ents = {e["id"]: e for e in b["entities"]}
    assert ents["ds:serverClass:linux"]["properties"]["clientCount"] == 1
    empty = ents["ds:serverClass:windows"]
    assert empty["properties"]["clientCount"] == 0
    assert [c["check"] for c in empty["health"]["checks"]] == ["serverClassNoClients"]
    client = ents["ds:deploymentClient:G1"]
    checks = {c["check"]: c for c in client["health"]["checks"]}
    assert checks["versionEndOfSupport"]["status"] == "critical"
    # The health report (written when usage or health parts ran) carries the table.
    rt = support.report_table()
    assert rt["origin"] == "shipped" and list(rt["enterprise"])[-1] == "10.9"


def test_the_command_line_checks_an_env_var_table_before_reading_splunk(
    tmp_path, monkeypatch, capsys
):
    from delvecat_ingest.cli import main

    bad = tmp_path / "site.json"
    bad.write_text("{not json")
    monkeypatch.setenv(support.ENV, str(bad))
    out = tmp_path / "out.json"
    try:
        code = main(
            ["build", "--fixtures", str(tmp_path / "nowhere"), "--instance", "x", "--out", str(out)]
        )
    finally:
        support.configure(None)
    assert code == 2 and "support table" in capsys.readouterr().err and not out.exists()
