"""ES 8 response plans, and the Data Management metadata catalog."""

from __future__ import annotations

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


class _Pages:
    """Answers response plans 100 at a time by skip/limit, as ES does."""

    def __init__(self, total):
        self.total, self.calls = total, []

    def get(self, path, params=None):
        self.calls.append(dict(params or {}))
        skip, limit = params["skip"], params["limit"]
        n = range(skip, min(skip + limit, self.total))
        return {"items": [{"id": f"rp-{i}", "name": f"Plan {i}"} for i in n]}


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


def test_data_management_catalog_objects():
    _, by_id, edges = _build()
    web = by_id["acme:dmCatalogObject:indexes.web"]
    assert (
        web["properties"]["kind"] == "splunk_index" and web["properties"]["namespace"] == "indexes"
    )
    assert (web["id"], "acme:index:web", "mapsTo") in edges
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
