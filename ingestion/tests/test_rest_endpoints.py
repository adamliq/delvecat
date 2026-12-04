"""REST endpoints: | rest in searches, sensitive ones, and calls to splunkd's REST API."""

from __future__ import annotations

from pathlib import Path

import pytest

from delvecat_ingest.inapp import build_here
from delvecat_ingest.lineage import derive
from delvecat_ingest.rest_endpoints import client_kind, endpoint_key, sensitivity
from delvecat_ingest.spl import analyze
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


@pytest.mark.parametrize(
    ("path", "key"),
    [
        ("/services/authentication/users", "/services/authentication/users"),
        ("/services/authentication/users/alice", "/services/authentication/users"),  # no name
        ("/servicesNS/nobody/search/saved/searches/Web%20-%20Errors", "/services/saved/searches"),
        ('"/servicesNS/-/-/saved/searches?count=0"', "/services/saved/searches"),
        ("/services/data/inputs/monitor/%2Fvar%2Flog", "/services/data/inputs/monitor"),
        ("/services/search/jobs/1793943000.12/results", "/services/search/jobs"),
        ("/services/messages/restart_required", "/services/messages"),
        ("/services/storage/collections/data/assets", "/services/storage/collections/data"),
        ("https://sh1:8089/services/server/info", "/services/server/info"),
        ("server/info", "/services/server/info"),
        ("/services/$ep$", None),
        ("/en-US/app/search/search", None),  # Splunk Web, not splunkd's REST API
        ("", None),
    ],
)
def test_endpoint_key(path, key):
    assert endpoint_key(path) == key


def test_sensitivity_and_client_kind():
    assert sensitivity("/services/storage/passwords")[1] == "critical"
    assert (
        sensitivity("/services/configs/conf-authentication")[0]
        == "the settings in authentication.conf"
    )
    assert sensitivity("/services/data/inputs/http")[0] == "HTTP Event Collector tokens"
    assert sensitivity("/services/server/info") is None
    assert sensitivity("/services/configs/conf-props") is None
    kinds = [client_kind(a) for a in ("python-requests/2", "Mozilla/5.0", "Splunk/10.4", "-")]
    assert kinds == ["script", "browser", "splunk", "unknown"]


def test_rest_in_searches_and_subsearches():
    a = analyze("index=x | join host [| rest /services/server/info splunk_server=local]")
    assert a.rest_endpoints == {"/services/server/info"}
    assert ("reads", "restEndpoint", "/services/server/info", False) in a.refs
    assert analyze("| rest $ep$").dynamic and not analyze("| rest $ep$").rest_endpoints


def _search(name, spl, app="search"):
    return {
        "id": f"acme:savedSearch:{app}/{name}", "type": "savedSearch", "name": name,
        "app": app, "instance": "acme", "properties": {"search": spl},
    }  # fmt: skip


def test_lineage_catalogues_each_endpoint_once_per_stack():
    ents = [
        _search("Users", "| rest /services/authentication/users | table title roles"),
        _search("Users again", "| rest /servicesNS/-/-/authentication/users/bob"),
    ]
    refs = derive(ents)
    eps = [e for e in ents if e["type"] == "restEndpoint"]
    assert [e["id"] for e in eps] == ["acme:restEndpoint:/services/authentication/users"]
    assert eps[0]["properties"]["exposes"] == "user accounts and their roles"
    assert sum(r.target.type == "restEndpoint" for r in refs) == 2
    assert ents[0]["lineage"]["restEndpoints"] == ["/services/authentication/users"]


@pytest.fixture(scope="module")
def built():
    b = build_here(FixtureTransport(FIXTURE), "acme")
    return b, {e["id"]: e for e in b["entities"]}


def test_api_calls_counted_per_endpoint_without_names(built):
    b, by_id = built
    ss = by_id["acme:restEndpoint:/services/saved/searches"]
    assert ss["usage"]["apiCalls"] == 128 and ss["usage"]["apiClients"] == {
        "browser": 8,
        "script": 120,
    }
    assert ss["usage"]["apiFailures"] == 2 and ss["usage"]["lastUsed"].startswith("2026-")
    pw = by_id["acme:restEndpoint:/services/storage/passwords"]
    assert pw["properties"]["sensitivity"] == "critical" and pw["usage"]["apiWrites"] == 4
    jobs = by_id["acme:restEndpoint:/services/search/jobs"]
    assert jobs["usage"]["apiCalls"] == 500
    assert not any(
        "alice" in e["id"] or "Web - Errors" in e["id"]
        for e in b["entities"]
        if e["type"] == "restEndpoint"
    )
    report = {r["connector"]: r["status"] for r in b["ingestionReport"]}
    assert report["splunk.usageRestApi"] == "ok"


def test_searches_link_to_endpoints_they_read(built):
    b, by_id = built
    info = "acme:restEndpoint:/services/server/info"
    assert info in by_id  # the integrity dashboard calls it, and the API too
    readers = {e["from"] for e in b["edges"] if e["to"] == info and e["type"] == "reads"}
    assert any(":dashboard:" in r for r in readers)


def test_sensitive_endpoint_check():
    from delvecat_ingest.health import evaluate_health

    s = _search("Who", "| rest /services/storage/passwords | table title clear_password")
    t = _search("Roles", "| rest /services/authorization/roles", app="my_app")
    mc = _search("MC", "| rest /services/authentication/users", app="splunk_monitoring_console")
    mca = "splunk_monitoring_console"
    app = {"id": f"acme:app:{mca}", "type": "app", "name": mca, "instance": "acme",
           "properties": {"author": "Splunk"}}  # fmt: skip
    ents = [s, t, mc, app]
    derive(ents)
    evaluate_health(ents, "2026-12-04T00:00:00Z", None, [], set())

    def check(e):
        return {
            c["check"]: (c["status"], c["message"])
            for c in (e.get("health") or {}).get("checks", [])
        }

    assert check(s)["sensitiveRestEndpoint"][0] == "critical"
    assert "stored credentials" in check(s)["sensitiveRestEndpoint"][1]
    assert check(t)["sensitiveRestEndpoint"][0] == "warning"
    assert "sensitiveRestEndpoint" not in check(mc)  # Splunk's own app reads it by design


def test_adhoc_searches_count_as_use_of_the_endpoints_they_call():
    class Rows(FixtureTransport):
        def search(self, name, spl, earliest="-24h", latest="now"):
            if name == "usage_adhoc_searches":
                q = "| rest /services/server/info | table version"
                return [{"app": "search", "provenance": "UI:Search", "search": q, "runs": "6",
                         "users": "2", "last": "1793943191"}]  # fmt: skip
            return super().search(name, spl, earliest, latest)

    b = build_here(Rows(FIXTURE), "acme")
    info = next(e for e in b["entities"] if e["id"] == "acme:restEndpoint:/services/server/info")
    assert info["usage"]["adhocSearches"] == 6


def test_only_credential_admin_handlers_are_sensitive():
    assert sensitivity("/services/admin/summarization") is None
    assert sensitivity(endpoint_key("/services/admin/LDAP-groups/x")) is not None
