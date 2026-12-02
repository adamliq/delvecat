"""ES 8 response plans, and the Data Management metadata catalog."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _build(transport=None):
    bundle = build_here(transport or FixtureTransport(FIXTURE), "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    return bundle, {e["id"]: e for e in bundle["entities"]}, edges


def test_response_plans():
    _, by_id, _ = _build()
    plan = by_id["acme:responseTemplate:Phishing response"]
    assert plan["product"] == "enterpriseSecurity"
    assert plan["description"] == "Triage and contain reported phishing"
    p = plan["properties"]
    assert p["creator"] == "jlee" and p["updatedBy"] == "admin"
    assert p["status"] == "published" and p["templateId"] == "tpl-phish"
    assert p["created"].startswith("2026-") and plan["updatedAt"].startswith("2026-")  # ms epoch
    # ES 8.7 fields: version, default, used, phases, the plan it was made from.
    assert (p["version"], p["isDefault"], p["used"], p["phases"]) == (3, False, True, 3)
    assert (p["fromPlan"], p["fromPlanVersion"]) == ("Splunk phishing plan", 2)
    assert not plan.get("disabled")
    draft = by_id["acme:responseTemplate:Ransomware"]
    assert draft["properties"]["status"] == "draft" and not draft["properties"].get("templateId")
    assert draft["disabled"] is True and draft["properties"]["phases"] == 0  # not active


def test_response_plan_phases_and_what_their_tasks_suggest():
    bundle, by_id, edges = _build()
    plan = by_id["acme:responseTemplate:Phishing response"]
    p = plan["properties"]
    assert p["phaseNames"] == ["Triage", "Contain", "Recover"] and p["tasks"] == 3  # by order
    assert p["soarActions"] == ["block sender - Exchange"]
    errors = next(e["id"] for e in bundle["entities"] if e["name"] == "Errors Anywhere")
    assert (plan["id"], errors, "uses") in edges  # a saved search a task suggests
    # Playbooks are referenced by name (linked when the catalog holds the SOAR instance).
    text = json.dumps(bundle)
    assert "never-store-note" not in text and "never-store-summary" not in text
    # A plan the list gives without its phases: read on its own.
    insider = by_id["acme:responseTemplate:Insider threat"]["properties"]
    assert (insider["phaseNames"], insider["version"]) == (["Investigate"], 2)
    assert (by_id["acme:responseTemplate:Insider threat"]["id"], errors, "uses") in edges


def test_splunk_owned_response_plans():
    _, by_id, edges = _build()
    lib = by_id["acme:responseTemplate:splunk_insider_threat"]
    assert lib["properties"] == {"splunkOwned": True, "latestVersion": 2, "versions": 2}
    assert lib["updatedAt"].startswith("2026-")
    # A plan of the organisation made from it is linked to it.
    assert ("acme:responseTemplate:Insider threat", lib["id"], "uses") in edges
    # Same name as one of the organisation's plans: kept apart.
    assert by_id["acme:responseTemplate:Phishing response (Splunk)"]["properties"]["splunkOwned"]
    assert not by_id["acme:responseTemplate:Phishing response"]["properties"].get("splunkOwned")


class _Pages:
    """Answers response plans 100 at a time by skip/limit, as ES does."""

    def __init__(self, total):
        self.total, self.calls = total, []

    def get(self, path, params=None):
        self.calls.append(dict(params or {}))
        skip, limit = params["skip"], params["limit"]
        n = range(skip, min(skip + limit, self.total))
        return {"items": [{"id": f"rp-{i}", "name": f"Plan {i}", "phases": []} for i in n]}


def test_response_plans_read_page_by_page():
    from delvecat_ingest.connectors.enterprise_security import extract_response_plans
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.model import ExtractResult

    for total, calls in ((250, 3), (200, 3), (5, 1)):
        t, out = _Pages(total), ExtractResult()
        assert extract_response_plans(Ctx(t, "acme"), out) == total
        assert len(t.calls) == calls and "RESPONSE" not in str(t.calls)

    class Unpaged(_Pages):  # a server that ignores skip: the same page again ends it
        def get(self, path, params=None):
            return super().get(path, {**params, "skip": 0})

    t, out = Unpaged(150), ExtractResult()
    assert extract_response_plans(Ctx(t, "acme"), out) == 100 and len(t.calls) == 2


def _checks(e):
    return {c["check"]: c["message"] for c in (e.get("health") or {}).get("checks", [])}


def test_data_management_catalog_objects():
    bundle, by_id, edges = _build()
    web = by_id["acme:dmCatalogObject:indexes.web"]
    assert (
        web["properties"]["kind"] == "splunk_index" and web["properties"]["namespace"] == "indexes"
    )
    assert (web["id"], "acme:index:web", "mapsTo") in edges
    s3 = by_id["acme:dmCatalogObject:~.federated.acme_s3_prod"]
    p = s3["properties"]
    assert (p["kind"], p["objectType"], p["family"]) == ("aws_s3", "federated_datasets", "dataset")
    assert p["fields"]["EventCode"] == "integer" and p["fieldsFrom"] == "inferred"
    assert (p["dataFormat"], p["dataSource"], p["connection"]) == ("JSON", "AWS", "acme_s3_conn")
    assert (p["storage"], p["bucket"], p["prefix"]) == ("AWS_S3", "acme-logs", "Logs")
    assert p["partitionFields"] == ["day", "month", "sourcetype", "year"]
    assert (p["timeField"], p["timePartitions"]) == ("_time", "year,month,day")
    assert (p["discovery"], p["hasUsableData"], p["searchable"]) == ("HEALTHY", True, True)
    assert p["sharedWithRoles"] == {"search": ["soc_analyst"]} and p["sharedWithUsers"] == 1
    assert p["created"].startswith("2026-") and s3["updatedAt"].startswith("2026-")
    assert s3["description"] == "Windows logs archived to S3" and "health" not in s3
    # Never kept: email addresses, AWS account ids and ARNs, app client ids.
    assert "owner" not in s3 and "createdBy" not in p
    text = json.dumps(bundle)
    leaked = [
        x
        for x in (
            "@example.com",
            "never-store-arn",
            "never-store-queue",
            "111111111111",
            "313131313131",
            "424242424242",
            "aa0168d269b58324fa001260cc63",
        )
        if x in text
    ]
    assert leaked == []
    azure = by_id["acme:dmCatalogObject:~.federated.acme_azure_env1"]
    assert azure["owner"] == "jlee" and azure["properties"]["bucket"] == "sentinel"
    assert "FAILED" in _checks(azure)["catalogDatasetUnhealthy"]
    # The Splunk Cloud tenant, an object of its own (not its account ids).
    t = by_id["acme:splunkCloudTenant:acme"]
    assert t["properties"] == {
        "tenantHostname": "acme.api.scs.splunk.com",
        "ecRegion": "region-syd10",
        "tenant": "acme",
        "cloudStack": "acme",
        "build": "b07ce3b48d58",
        "version": "10.6.2.5",
    }
    assert "splunkCloudTenant" not in json.dumps(bundle["instances"])


class OlderCatalogPath(FixtureTransport):
    """Earlier Splunk Cloud releases: the catalog under splunk-data-management."""

    def get(self, path, params=None):
        if "/launcher/mdc/" in path:
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_data_management_catalog_older_path():
    _, by_id, _ = _build(OlderCatalogPath(FIXTURE))
    pipe = by_id["acme:dmCatalogObject:pipelines.fw_to_s3"]
    assert pipe["owner"] == "jlee" and pipe["properties"]["objectType"] == "pipeline"
    assert "acme:dmCatalogObject:destinations.archive_bucket" in by_id


class NoServices(FixtureTransport):
    """Splunk Enterprise (no metadata catalog service) and ES 7 (no response plans)."""

    def get(self, path, params=None):
        if "/mdc/" in path or "/missioncontrol/" in path:
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_skipped_where_not_available():
    bundle, _, _ = _build(NoServices(FIXTURE))
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["splunk.dataManagementCatalog"] == "skipped"
    assert report["enterpriseSecurity.responsePlans"] == "skipped"


class OlderMissionControl(FixtureTransport):
    """Mission Control before ES 8.7: response templates under /v1."""

    def get(self, path, params=None):
        if "/public/v2/responseplans" in path:
            raise EndpointNotFound(path)
        if path.endswith("/v1/responsetemplates"):
            path = path.replace("/v1/responsetemplates", "/public/v2/responseplans")
        return super().get(path, params)


def test_response_templates_of_older_mission_control():
    bundle, by_id, _ = _build(OlderMissionControl(FIXTURE))
    plan = by_id["acme:responseTemplate:Phishing response"]
    assert plan["properties"]["phaseNames"] == ["Triage", "Contain", "Recover"]
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.responsePlans"] == "ok"


class _Calls(FixtureTransport):
    """Notes every request; ``tenant`` replaces the tenant's answer, ``down`` makes the
    tenant's API host unreachable, ``refuse`` makes it refuse the credential."""

    def __init__(self, root, tenant_host=None, down=False, refuse=False):
        super().__init__(root)
        self.calls, self.tenant_host, self.down, self.refuse = [], tenant_host, down, refuse

    def get(self, path, params=None):
        self.calls.append(path)
        if path.startswith("https://"):
            if self.down:
                raise ConnectionError("no route to host")
            if self.refuse:
                from delvecat_ingest.transport import EndpointForbidden

                raise EndpointForbidden(path)
        body = super().get(path, params)
        if self.tenant_host and path.endswith("/scs/tenantinfo"):
            body = json.loads(json.dumps(body))
            body["entry"][0]["content"]["tenantHostname"] = self.tenant_host
        return body


def _report(bundle, part="splunk.dataManagementCatalog"):
    return next(r for r in bundle["ingestionReport"] if r["connector"] == part)


def test_catalog_read_from_the_tenant_api_host():
    t = _Calls(FIXTURE)
    bundle, by_id, _ = _build(t)
    assert "acme:dmCatalogObject:~.federated.acme_s3_prod" in by_id
    host = "https://acme.api.scs.splunk.com/servicesNS/admin/launcher/mdc/v1alpha2/catalog-objects"
    assert host in t.calls and f"{host}/6adaa44194ee5b9d435b4c03" in t.calls
    assert _report(bundle)["status"] == "ok"


def test_catalog_falls_back_to_the_management_port():
    for t in (_Calls(FIXTURE, down=True), _Calls(FIXTURE, refuse=True)):
        bundle, by_id, _ = _build(t)
        assert "acme:dmCatalogObject:pipelines.fw_to_s3" in by_id  # the older path's objects
        assert _report(bundle)["status"] == "ok"
        assert any(c.startswith("https://") for c in t.calls)  # tried first


def test_credential_goes_only_to_a_splunk_cloud_api_host():
    for bad in (
        "evil.example.com",
        "acme.api.scs.splunk.com.evil.example",
        "x@acme.api.scs.splunk.com",
    ):
        t = _Calls(FIXTURE, tenant_host=bad)
        _build(t)
        assert not [c for c in t.calls if c.startswith("https://")], bad


def test_catalog_request_as_splunk_web_asks_it():
    """tenantHostname for the host, the requesting user (an email-style name as it is)."""

    class AsUser(_Calls):
        def get(self, path, params=None):
            if path == "/services/authentication/current-context":
                return {"entry": [{"content": {"username": "first.last@domain.com"}}]}
            if path.startswith("https://") and "/catalog-objects" in path:
                self.asked = getattr(self, "asked", []) + [path]
                self.params = getattr(self, "params", []) + [dict(params or {})]
            return super().get(path.replace("first.last@domain.com", "admin"), params)

    t = AsUser(FIXTURE)
    _build(t)
    want = (
        "https://acme.api.scs.splunk.com/servicesNS/first.last@domain.com"
        "/launcher/mdc/v1alpha2/catalog-objects"
    )
    assert t.asked[0] == want and t.asked[1] == f"{want}/6adaa44194ee5b9d435b4c03"
    assert t.params[0] == {
        "fields": "id,name,resourceName,kind,type,namespace,createdBy,created",
        "sort": "created DESC",
        "count": 100,
        "offset": 0,
    }
    assert "first.last" not in json.dumps(_build(t)[0])  # the name is used, never kept


def test_catalog_pages_stop_at_the_total():
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.connectors.splunk.data_management import extract_catalog_objects
    from delvecat_ingest.model import ExtractResult

    class Pages:
        def __init__(self, total):
            self.total, self.offsets = total, []

        def get(self, path, params=None):
            if "/catalog-objects/" in path or "tenantinfo" in path or "current-context" in path:
                raise EndpointNotFound(path)
            off = params["offset"]
            self.offsets.append(off)
            n = range(off, min(off + params["count"], self.total))
            return {"data": [{"id": f"o{i}", "name": f"d{i}"} for i in n], "total": self.total}

    for total, offsets in ((200, [0, 100]), (150, [0, 100]), (100, [0]), (3, [0])):
        t = Pages(total)
        assert extract_catalog_objects(Ctx(t, "acme"), ExtractResult()) == total
        assert t.offsets == offsets, total
