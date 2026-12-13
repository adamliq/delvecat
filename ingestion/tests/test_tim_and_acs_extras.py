"""TIM Cloud feeds in ES (counts only, never an indicator), and ACS outbound ports and
maintenance windows."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.connectors import splunk_cloud_acs
from delvecat_ingest.connectors.enterprise_security import TIM_SEARCH, extract_threat_matching
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport, SearchError

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "splunk-9.4-dev"


def test_tim_cloud_feeds_with_indicator_counts():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    feed = by_id["acme:threatIntelSource:tim_cloud_premium"]
    assert feed["product"] == "enterpriseSecurity" and feed["properties"]["source"] == "TIM Cloud"
    obs = feed["properties"]["observed"]
    assert obs == {
        "indicators": 1840,
        "uniqueIndicators": 1820,
        "indicatorTypes": {"domain": 640, "ip": 1200},
    }
    assert by_id["acme:threatIntelSource:tim_osint"]["properties"]["observed"]["indicators"] == 75
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timCloud"] == "ok"
    # Each feed feeds the tim_iocs lookup (DA-ESS-TIM's KV store lookup).
    edges = {(e["from"], e["type"], e["to"]) for e in bundle["edges"]}
    assert (feed["id"], "feeds", "acme:lookup:DA-ESS-TIM/tim_iocs") in edges
    # Only counts are asked for: the search returns no indicator.
    assert "stats count" in TIM_SEARCH and "table" not in TIM_SEARCH


def test_tim_subscriptions_on_their_sources():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    nist = by_id["acme:threatIntelSource:nist"]
    assert nist["app"] == "DA-ESS-TIM" and nist["properties"]["timSubscribed"] is True
    assert nist["properties"]["timSubscriptions"] == [
        {
            "name": "Subscription for nist",
            "id": "cc8696f1-f0eb-4df0-89d1-54007e2df527",
            "status": "SUBSCRIBED",
            "active": True,
            "enclaveIds": ["64f34108-c851-4c57-889f-080a35e30d1f"],
            "tenant": "tenant1",
            "createdAt": "2026-01-05T00:56:28Z",
            "updatedAt": "2026-07-23T07:38:36Z",
        }
    ]
    # A subscription meets its source's indicator counts from TIM Cloud.
    osint = by_id["acme:threatIntelSource:tim_osint"]["properties"]
    assert osint["observed"]["indicators"] == 75 and osint["timSubscribed"] is False
    assert osint["timSubscriptions"][0]["status"] == "UNSUBSCRIBED"
    assert len(osint["timSubscriptions"][0]["enclaveIds"]) == 2
    # Never read: credentials; not kept: who made or changed it.
    text = json.dumps(bundle)
    assert "never-read" not in text and "aa01674619c547f2f50012bb3858" not in text
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timSubscriptions"] == "ok"
    # Public: no TIM tenant, enclave or subscription id.
    from delvecat_ingest.redaction import load_profile, redact_bundle

    redact_bundle(bundle, load_profile("public"), salt="t")
    public = json.dumps([e for e in bundle["entities"] if e["type"] == "threatIntelSource"])
    for secret in ("tenant1", "64f34108-c851", "cc8696f1-f0eb"):
        assert secret not in public
    assert "SUBSCRIBED" in public


def test_intelligence_downloads_settings_and_relationships():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    edges = {(x["from"], x["type"], x["to"]) for x in bundle["edges"]}
    inp = "acme:input:SA-ThreatIntelligence/threatlist://"
    cred = "acme:addOnAccount:SA-ThreatIntelligence/acme_taxii"
    block = by_id[inp + "acme_blocklist"]["properties"]
    assert block["modularInputTitle"] == "Intelligence Downloads"
    assert block["threatlist"] == {
        "type": "taxii",
        "taxii2Version": "2.1",
        "isThreatIntel": True,
        "siteUser": "svc_taxii",
        "siteUserRealm": "acme_taxii",
    }
    # No query string, and no path segment that may be a key or an id.
    assert block["url"] == "https://taxii.example.com/api2/collections/…/objects/"
    phish = by_id[inp + "open_phish"]["properties"]["threatlist"]
    assert phish == {"type": "threatlist", "isThreatIntel": False, "siteUserRealm": "acme_taxii"}
    assert by_id[cred]["properties"]["accountKind"] == "Stored credential (realm)"
    for name in ("acme_blocklist", "open_phish"):
        assert (inp + name, "feeds", f"acme:threatIntelSource:{name}") in edges
        assert (inp + name, "uses", cred) in edges
    text = json.dumps(bundle)
    assert "s3cret" not in text and "analyst@corp.example" not in text
    from delvecat_ingest.redaction import load_profile, redact_bundle

    redact_bundle(bundle, load_profile("public"), salt="t")
    public = next(e for e in bundle["entities"] if e["name"] == "threatlist://acme_blocklist")
    assert "url" not in public["properties"]
    assert public["properties"]["threatlist"]["siteUser"] != "svc_taxii"


def test_review_fixes_threatlist_and_tim():
    from delvecat_ingest.connectors.enterprise_security import extract_tim_subscriptions
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.connectors.splunk.data import threatlist_input, threatlist_sources
    from delvecat_ingest.model import ExtractResult

    # A realm that is an email address is not kept.
    assert threatlist_input({"site_user_realm": "svc.taxii@acme.example"}) is None
    # The source link is made only where the build has the source.
    inp = {
        "id": "a:input:SA/threatlist://x",
        "type": "input",
        "name": "threatlist://x",
        "instance": "a",
        "properties": {"kind": "threatlist"},
    }
    assert threatlist_sources([inp]) == []
    src = {"id": "a:threatIntelSource:x", "type": "threatIntelSource", "name": "x", "instance": "a"}
    assert [(x["from"], x["to"], x["type"]) for x in threatlist_sources([inp, src])] == [
        (inp["id"], src["id"], "feeds")
    ]

    # A subscription naming no source makes no source of its own.
    class OneSub(FixtureTransport):
        def get(self, path, params=None):
            if "xapiproxy" in path:
                return [{"name": "Subscription for nist", "subscriptionStatus": "SUBSCRIBED"}]
            return super().get(path, params)

    out = ExtractResult()
    assert extract_tim_subscriptions(Ctx(OneSub(FIXTURE), "acme"), out) == 0
    assert out.entities == []


def test_threatlist_fingerprint_ignores_a_new_feed_key():
    import copy as _copy

    class Rotated(FixtureTransport):
        def get(self, path, params=None):
            body = super().get(path, params)
            if path.endswith("data/inputs/threatlist"):
                body = _copy.deepcopy(body)
                body["entry"][0]["content"]["url"] = body["entry"][0]["content"]["url"].replace(
                    "s3cret", "n3w-key"
                )
            return body

    def fp(transport):
        b = build_here(transport, "acme")
        return next(
            e["fingerprint"] for e in b["entities"] if e["name"] == "threatlist://acme_blocklist"
        )

    assert fp(FixtureTransport(FIXTURE)) == fp(Rotated(FIXTURE))


class NoTimSubscriptions(FixtureTransport):
    def get(self, path, params=None):
        if "xapiproxy" in path:
            from delvecat_ingest.transport import EndpointNotFound

            raise EndpointNotFound(path)
        return super().get(path, params)


def test_tim_subscriptions_skipped_without_tim():
    bundle = build_here(NoTimSubscriptions(FIXTURE), "acme")
    report = {r["connector"]: r for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timSubscriptions"]["status"] == "skipped"
    assert "acme:threatIntelSource:nist" not in {e["id"] for e in bundle["entities"]}


class NoTim(FixtureTransport):
    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "tim_iocs_summary":
            raise SearchError("The lookup table 'tim_iocs' does not exist")
        return super().search(name, spl, earliest, latest)


def test_skipped_without_tim_cloud():
    bundle = build_here(NoTim(FIXTURE), "acme")
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timCloud"] == "skipped"
    # No source holds indicator counts from the lookup (a TIM subscription can still name one).
    assert not any(
        (e.get("properties") or {}).get("lookup") == "tim_iocs"
        or "observed" in (e.get("properties") or {})
        for e in bundle["entities"]
        if e["type"] == "threatIntelSource" and e["name"].startswith("tim_")
    )


def test_acs_outbound_ports_and_maintenance_windows():
    out = splunk_cloud_acs.extract(FixtureTransport(HERE / "fixtures" / "acs-sample"), "c")
    facts = out.instance_facts["properties"]
    assert facts["outboundPorts"] == [
        {"port": 443, "description": "HTTPS outbound"},
        {"port": 8089, "description": "Splunk management"},
    ]
    assert facts["maintenanceSchedules"][0]["type"] == "upgrade"
    assert facts["maintenancePreferences"] == [
        {"dayOfWeek": "Saturday", "startHour": 2, "timeZone": "UTC"}
    ]
    assert json.dumps(facts)  # plain data


def test_tim_enclaves_and_the_sources_that_feed_them():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    nist = by_id["acme:timEnclave:nist"]
    assert nist["app"] == "DA-ESS-TIM" and nist["product"] == "enterpriseSecurity"
    assert nist["description"] == "Marketplace enclave for source nist"
    assert nist["properties"] == {
        "source": "TIM Cloud",
        "enclaveId": "64f34108-c851-4c57-889f-080a35e30d1f",
        "tenant": "sintmktplcsyd10",
        "contentType": "INDICATOR",
        "enclaveType": "MARKETPLACE",
    }
    assert not nist.get("disabled")
    test = by_id["acme:timEnclave:test"]["properties"]
    assert (
        test["enclaveType"] == "WORKFLOW_DESTINATION"
        and test["contentType"] == "PRIORITIZED_INDICATOR"
    )
    osint = by_id["acme:timEnclave:osint"]
    assert osint["disabled"] is True and "soc.lead@example.com" not in osint["description"]
    # Its icon is not kept.
    assert "iVBORw0KGgo" not in json.dumps(bundle)
    # A source feeds its subscriptions; a subscription feeds the enclaves its enclave ids name.
    feeds = {(e["from"], e["to"]) for e in bundle["edges"] if e["type"] == "feeds"}
    nist_sub = "acme:timSubscription:Subscription for nist"
    osint_sub = "acme:timSubscription:Subscription for OSINT"
    assert ("acme:threatIntelSource:nist", nist_sub) in feeds
    assert (nist_sub, "acme:timEnclave:nist") in feeds
    assert ("acme:threatIntelSource:tim_osint", osint_sub) in feeds
    assert (osint_sub, "acme:timEnclave:osint") in feeds
    # No subscription names the workflow destination (a workflow feeds it).
    assert not any(t == "acme:timEnclave:test" and "timSubscription" in f for f, t in feeds)
    sub = by_id[nist_sub]
    assert sub["app"] == "DA-ESS-TIM" and not sub.get("disabled")
    assert sub["properties"] == {
        "source": "TIM Cloud",
        "sourceName": "nist",
        "subscriptionId": "cc8696f1-f0eb-4df0-89d1-54007e2df527",
        "status": "SUBSCRIBED",
        "enclaveIds": ["64f34108-c851-4c57-889f-080a35e30d1f"],
        "tenant": "tenant1",
        "created": "2026-01-05T00:56:28Z",
    }
    assert by_id[osint_sub]["disabled"] is True  # UNSUBSCRIBED
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timEnclaves"] == "ok"
    # Public: no TIM tenant or enclave id.
    from delvecat_ingest.redaction import load_profile, redact_bundle

    redact_bundle(bundle, load_profile("public"), salt="t")
    public = json.dumps(
        [e for e in bundle["entities"] if e["type"] in ("timEnclave", "timSubscription")]
    )
    for secret in ("tenant1", "sintmktplcsyd10", "64f34108-c851", "b412d078", "cc8696f1"):
        assert secret not in public
    assert "MARKETPLACE" in public


def test_tim_enclaves_of_one_name_are_told_apart():
    from delvecat_ingest.connectors.enterprise_security import extract_tim_enclaves
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.model import ExtractResult

    class Two:
        def get(self, path, params=None):
            assert params == {"ignore_segments": "True"}
            return [
                {"id": "aaaaaaaa-1", "name": "intel", "tenant": "t1", "isActive": True},
                {"id": "bbbbbbbb-2", "name": "intel", "tenant": "t2", "isActive": True},
            ]

    out = ExtractResult()
    assert extract_tim_enclaves(Ctx(Two(), "acme"), out) == 2
    assert sorted(e["name"] for e in out.entities) == ["intel (aaaaaaaa)", "intel (bbbbbbbb)"]


def test_tim_enclaves_skipped_without_tim():
    class NoEnclaves(FixtureTransport):
        def get(self, path, params=None):
            if path.endswith("/v1alpha1/enclaves"):
                raise EndpointNotFound(path)
            return super().get(path, params)

    bundle = build_here(NoEnclaves(FIXTURE), "acme")
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timEnclaves"] == "skipped"
    assert report["enterpriseSecurity.timSubscriptions"] == "ok"


def test_tim_workflows_read_and_feed_enclaves():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    wf = by_id["acme:timWorkflow:test"]
    assert wf["app"] == "DA-ESS-TIM" and wf["updatedAt"].startswith("2026-")
    p = wf["properties"]
    assert p["workflowType"] == "INDICATOR_PRIORITIZATION"
    assert p["workflowId"] == "7426aa8e-3ba6-456c-bccc-3e206125151c"
    assert p["priorityScores"] == ["HIGH"] and len(p["observableTypes"]) == 13
    assert "EMAIL_ADDRESS" in p["observableTypes"] and p["safelists"] == 0
    assert p["created"].startswith("2026-01-05")
    assert p["sourceEnclaves"] == [
        {"enclave": "nist", "enclaveId": "64f34108-c851-4c57-889f-080a35e30d1f", "weight": 1}
    ]
    assert p["destinations"] == [
        {
            "enclave": "test",
            "enclaveId": "b412d078-c856-4dec-92bc-fcecc0672dcd",
            "destinationType": "SPLUNK_ES",
        }
    ]
    edges = {(e["from"], e["type"], e["to"]) for e in bundle["edges"]}
    assert ("acme:timWorkflow:test", "reads", "acme:timEnclave:nist") in edges
    assert ("acme:timWorkflow:test", "feeds", "acme:timEnclave:test") in edges
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timWorkflows"] == "ok"
    from delvecat_ingest.redaction import load_profile, redact_bundle

    redact_bundle(bundle, load_profile("public"), salt="t")
    public = json.dumps([e for e in bundle["entities"] if e["type"] == "timWorkflow"])
    for secret in ("7426aa8e", "64f34108", "b412d078"):
        assert secret not in public
    assert "SPLUNK_ES" in public and "nist" in public


def test_threat_matching_searches():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    cert = by_id["acme:threatMatch:certificate_common_name"]
    assert cert["product"] == "enterpriseSecurity" and cert["app"] == "DA-ESS-ThreatIntelligence"
    p = cert["properties"]
    assert p["interval"] == "0,30 * * * *" and p["earliestTime"] == "-40m@m"
    assert p["latestTime"] == "-10m@m" and p["maxAggregateValues"] == 10
    ds = p["datasets"][0]
    assert ds["dataModel"] == "Certificates" and ds["object"] == "SSL"
    assert ds["matchField"] and ds["keeps"] and isinstance(ds["summariesOnly"], bool)
    assert cert["permissions"]["read"]
    # It reads the data model it searches (resolved like any knowledge object).
    out = ExtractResult()
    extract_threat_matching(Ctx(FixtureTransport(FIXTURE), "acme"), out)
    reads = {(r.known, r.edge_type, r.target.type, r.target.name) for r in out.refs}
    assert {r for r in reads if r[0] == cert["id"]} == {
        (cert["id"], "reads", "dataModel", "Certificates")
    }
    src = by_id["acme:threatMatch:src"]
    assert {r for r in reads if r[0] == src["id"]} == {
        (src["id"], "reads", "dataModel", "Network_Traffic"),
        (src["id"], "reads", "dataModel", "Authentication"),
    }
    # A data model the stack has is linked; one it lacks (Certificates) is not.
    edges = {(e["from"], e["type"], e["to"]) for e in bundle["edges"]}
    assert (src["id"], "reads", "acme:dataModel:Splunk_SA_CIM/Network_Traffic") in edges
    assert not any(f == cert["id"] and t == "reads" for f, t, _ in edges)
    assert "host" not in p
    lookups = by_id["acme:threatMatch:_dispatch_lookup_generating_searches"]["properties"]
    assert lookups["interval"] == "600" and "datasets" not in lookups
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.threatMatching"] == "ok"


def test_soar_role_mapping():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    admin = by_id["acme:soarRole:Administrator"]
    assert admin["product"] == "soar" and admin["properties"]["soarRoleId"] == 4
    assert {e["name"] for e in bundle["entities"] if e["type"] == "soarRole"} == {
        "Soar_admin",
        "Administrator",
        "Soar_analyst",
        "Soar_operator",
    }
    maps = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "mapsTo"}
    assert ("acme:role:admin", "acme:soarRole:Administrator") in maps
    # Splunk roles not in this fixture stay references, resolved when the role is there.
    pending = {
        (r["target"]["name"], r["known"])
        for r in bundle["references"]
        if r["edgeType"] == "mapsTo" and r["known"].startswith("acme:soarRole:")
    }
    assert ("soar_admin", "acme:soarRole:Administrator") in pending
    assert ("soar_admin", "acme:soarRole:Soar_admin") in pending
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["soar.roleMapping"] == "ok"
