"""Splunk's dataset and metrics catalogs: orchestrator listings that page by offset,
SPL2 views linked to their module, and the metric names and dimensions of metric indexes."""

from __future__ import annotations

import copy
from pathlib import Path

from delvecat_ingest.connectors.splunk import data
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
DATASETS = "/services/orchestrator/v1/datasets"


class Catalogs(FixtureTransport):
    """The recorded Splunk, with a dataset listing that pages by offset (two per page),
    a view defined in an SPL2 module, and a metrics catalog."""

    dimension_calls = 0

    def get(self, path, params=None):
        params = params or {}
        if path == DATASETS:
            rows = copy.deepcopy(super().get(path, params)["results"])
            rows.append(
                {
                    "name": "security_events",
                    "kind": "view",
                    "owner": "admin",
                    "namespace": "~.apps.acme_web",
                    "module": "web_errors",
                }
            )
            offset = int(params.get("offset") or 0)
            return {"results": rows[offset : offset + 2], "totalCount": len(rows)}
        if path.startswith("/services/catalog/metricstore/"):
            index = str(params.get("filter", "")).removeprefix("index=")
            if index != "infra_metrics":
                return {"entry": []}
            if path.endswith("/metrics"):
                names = [f"os.m{i}" for i in range(int(params["count"]) + 4)]  # over the cap
            else:
                assert params.get("metric_name"), "Splunk lists dimensions per metric only"
                self.dimension_calls += 1
                names = ["host", "region"]
            return {"entry": [{"name": n} for n in names]}
        return super().get(path, params)


def _build():
    bundle = build_here(Catalogs(FIXTURE), "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    return bundle, {e["id"]: e for e in bundle["entities"]}, edges


def test_listing_paged_by_offset_is_read_to_the_end():
    _, by_id, _ = _build()
    kinds = {
        e["name"]: e["properties"]["kind"] for e in by_id.values() if e["type"] == "spl2Dataset"
    }
    # Seven recorded datasets (four map to classic objects) and the view: all pages read.
    assert {"vpc_flow_s3", "signin_archive", "web_export", "security_events"} <= set(kinds)
    assert kinds["security_events"] == "view"


def test_a_view_is_contained_in_its_module():
    _, by_id, edges = _build()
    view = next(
        e for e in by_id.values() if e["type"] == "spl2Dataset" and e["name"] == "security_events"
    )
    module = next(
        e for e in by_id.values() if e["type"] == "spl2Module" and e["name"] == "web_errors"
    )
    assert (module["id"], view["id"], "contains") in edges


def test_metric_indexes_list_their_metrics_and_dimensions():
    _, by_id, _ = _build()
    obs = by_id["acme:index:infra_metrics"]["properties"]["observed"]
    assert len(obs["metricNames"]) == data.MAX_METRICS and obs["metricNamesPartial"] is True
    # Dimensions come from the first 25 metrics (Splunk lists them per metric): partial.
    assert obs["metricDimensions"] == ["host", "region"] and obs["metricDimensionsPartial"] is True
    # An empty catalog adds nothing; an event index is not asked.
    assert "metricNames" not in by_id["acme:index:_metrics"]["properties"].get("observed", {})
    assert "metricNames" not in by_id["acme:index:web"]["properties"].get("observed", {})


class DimensionsRefused(Catalogs):
    def get(self, path, params=None):
        if path.endswith("/dimensions"):
            raise RuntimeError("HTTP 400: The following required arguments are missing")
        return super().get(path, params)


def test_dimensions_refused_keeps_the_names_and_the_part():
    bundle = build_here(DimensionsRefused(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    obs = by_id["acme:index:infra_metrics"]["properties"]["observed"]
    assert len(obs["metricNames"]) == 1000 and "metricDimensions" not in obs
    assert {r["connector"]: r["status"] for r in bundle["ingestionReport"]}[
        "splunk.indexes"
    ] == "ok"


def test_no_metrics_catalog_is_no_problem():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")  # no catalog/metricstore: 404
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["splunk.indexes"] == "ok"
