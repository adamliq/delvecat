"""Splunk Cloud Data Management inventory (Edge and Ingest Processor), from responses in
the shape of Splunk's published examples; and federated index time fields."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
BASE = "/servicesNS/admin/dmx/v1/data"

DESTINATIONS = [
    {
        "id": "dest-abc123",
        "name": "main_indexer",
        "kind": "INDEXER",
        "description": "Primary Splunk indexer",
    },
    {"id": "dest-s3-456", "name": "s3_archive", "kind": "AWS_S3"},
]
RESPONSES = {
    f"{BASE}/destinations": {"items": DESTINATIONS},
    f"{BASE}/destinations?EDGE": {"items": DESTINATIONS},
    f"{BASE}/destinations?INGEST": {"items": DESTINATIONS[:1]},
    f"{BASE}/edge-processors": {
        "items": [
            {
                "id": "ep-789xyz",
                "name": "edge-processor-prod",
                "description": "Production Edge Processor",
                "defaultDestinationId": "dest-abc123",
            },
        ]
    },
    f"{BASE}/edge-processors/ep-789xyz": {
        "id": "ep-789xyz",
        "name": "edge-processor-prod",
        "description": "Production Edge Processor",
        "defaultDestinationId": "dest-abc123",
        "sourceConfigs": {
            "hec": {"enabled": True},
            "s2s": {"tlsOption": "NON_SECURE", "certificate": "-----BEGIN never-store-cert"},
        },
        "createdAt": "2026-11-15T10:00:00Z",
        "updatedAt": "2026-12-01T14:30:00Z",
    },
    f"{BASE}/pipelines": {
        "items": [
            {
                "id": "pipe-edge-001",
                "name": "edge-pipeline-filter",
                "runtime": "EDGE",
                "description": "Filter and enrich on Edge",
            },
            {
                "id": "pipe-ingest-001",
                "name": "ingest-pipeline-normalize",
                "runtime": "INGEST",
                "description": "Normalize on Ingest Processor",
            },
        ]
    },
    f"{BASE}/pipelines/pipe-edge-001": {
        "id": "pipe-edge-001",
        "name": "edge-pipeline-filter",
        "runtime": "EDGE",
        "body": '$pipeline = | from $source | where status!="debug" | into $destination',
        "sourceFilter": "sourcetype=access_*",
        "createdAt": "2026-11-20T09:00:00Z",
        "updatedAt": "2026-11-28T16:45:00Z",
    },
    f"{BASE}/pipelines/pipe-edge-001/status": {
        "pipelineId": "pipe-edge-001",
        "status": "APPLIED",
        "processors": [
            {"processorId": "ep-789xyz", "status": "RUNNING", "lastUpdated": "2026-12-01T12:00:00Z"}
        ],
    },
    f"{BASE}/pipelines/pipe-ingest-001": {
        "id": "pipe-ingest-001",
        "name": "ingest-pipeline-normalize",
        "runtime": "INGEST",
        "body": "$pipeline = | from $source | into $destination",
        "sourceFilter": "sourcetype=WinEventLog:Security",
        "destinationId": "dest-s3-456",
    },
    f"{BASE}/pipelines/pipe-ingest-001/status": {
        "pipelineId": "pipe-ingest-001",
        "status": "APPLIED",
        "processors": [
            {"processorId": "ep-789xyz", "status": "FAILED", "lastUpdated": "2026-12-01T12:00:00Z"}
        ],
    },
}


class Cloud(FixtureTransport):
    """The recorded Splunk, plus a Splunk Cloud Data Management service."""

    def get(self, path, params=None):
        if "/dmx/" in path:
            runtime = (params or {}).get("runtime")
            key = f"{path}?{runtime}" if runtime else path
            if key not in RESPONSES:
                raise EndpointNotFound(path)
            return RESPONSES[key]
        if path == "/services/authentication/current-context":
            return {"entry": [{"content": {"username": "admin", "roles": ["admin"]}}]}
        return super().get(path, params)


def _build(transport):
    bundle = build_here(transport, "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    return bundle, {e["id"]: e for e in bundle["entities"]}, edges


def test_destinations_processors_and_pipelines():
    bundle, by_id, edges = _build(Cloud(FIXTURE))
    dest = by_id["acme:dmDestination:main_indexer"]["properties"]
    assert (
        dest["kind"] == "INDEXER"
        and dest["leavesSplunk"] is False
        and dest["runtimes"] == ["EDGE", "INGEST"]
    )
    s3 = by_id["acme:dmDestination:s3_archive"]["properties"]
    assert s3["leavesSplunk"] is True and s3["runtimes"] == ["EDGE"]
    ep = by_id["acme:dmEdgeProcessor:edge-processor-prod"]
    assert (
        ep["properties"]["defaultDestination"] == "main_indexer"
        and ep["properties"]["hecEnabled"] is True
    )
    assert ep["properties"]["s2sTls"] == "NON_SECURE"
    assert (ep["id"], "acme:dmDestination:main_indexer", "feeds") in edges
    pipe = by_id["acme:dmPipeline:edge-pipeline-filter"]
    p = pipe["properties"]
    assert (
        p["runtime"] == "EDGE"
        and p["status"] == "APPLIED"
        and p["definition"].startswith("$pipeline")
    )
    assert p["processors"] == [
        {
            "processor": "edge-processor-prod",
            "status": "RUNNING",
            "lastUpdated": "2026-12-01T12:00:00Z",
        }
    ]
    assert (ep["id"], pipe["id"], "deploys") in edges
    # sourcetype=access_* links every sourcetype it matches.
    assert (pipe["id"], "acme:sourcetype:access_combined", "reads") in edges
    ingest = by_id["acme:dmPipeline:ingest-pipeline-normalize"]
    assert (ingest["id"], "acme:dmDestination:s3_archive", "feeds") in edges
    report = {r["connector"]: r for r in bundle["ingestionReport"]}
    assert report["splunk.dataManagement"]["status"] == "ok"
    # Nothing but names, kinds and status: no certificate from the processor's settings.
    assert "never-store-cert" not in json.dumps(bundle)


def test_a_pipeline_not_running_is_a_finding():
    _, by_id, _ = _build(Cloud(FIXTURE))
    checks = by_id["acme:dmPipeline:ingest-pipeline-normalize"]["health"]["checks"]
    assert [(c["check"], c["status"]) for c in checks] == [("pipelineNotRunning", "critical")]
    assert "edge-processor-prod" in checks[0]["message"]
    assert not by_id["acme:dmPipeline:edge-pipeline-filter"].get("health")


class Enterprise(FixtureTransport):
    """Splunk Enterprise: no Data Management service."""

    def get(self, path, params=None):
        if "/dmx/" in path:
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_skipped_on_splunk_enterprise():
    bundle, by_id, _ = _build(Enterprise(FIXTURE))
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["splunk.dataManagement"] == "skipped"
    assert not any(
        e["type"] in ("dmPipeline", "dmEdgeProcessor", "dmDestination") for e in by_id.values()
    )


class GlueTimeField(FixtureTransport):
    """A federated index on an AWS Glue table with its time field, as Splunk Cloud lists it."""

    def get(self, path, params=None):
        body = super().get(path, params)
        if path.endswith("/data/federated/index"):
            body = json.loads(json.dumps(body))
            for e in body["entry"]:
                if e["name"] == "federated:vpc_flow":
                    e["content"].update(
                        {"federated.timefield": "field_1", "federated.timeformat": "%s"}
                    )
        return body


def test_federated_index_time_field():
    _, by_id, _ = _build(GlueTimeField(FIXTURE))
    flow = next(
        e
        for e in by_id.values()
        if e["type"] == "federatedIndex" and e["name"] == "federated:vpc_flow"
    )
    assert (flow["properties"]["timeField"], flow["properties"]["timeFormat"]) == ("field_1", "%s")
    notables = next(
        e
        for e in by_id.values()
        if e["type"] == "federatedIndex" and e["name"] == "federated:soc_notables"
    )
    assert "timeField" not in notables["properties"]


def test_pipeline_source_filter_reads_hosts_sourcetypes_and_indexes():
    pipe = f"{BASE}/pipelines/pipe-ingest-001"
    patched = {
        **RESPONSES,
        pipe: {
            **RESPONSES[pipe],
            "sourceFilter": "index=main host=* sourcetype=WinEventLog:Security",
        },
    }

    class Filtered(Cloud):
        def get(self, path, params=None):
            if path == pipe:
                return patched[pipe]
            return super().get(path, params)

    _, by_id, edges = _build(Filtered(FIXTURE))
    pid = "acme:dmPipeline:ingest-pipeline-normalize"
    props = by_id[pid]["properties"]
    assert props["sourcetypes"] == ["WinEventLog:Security"]
    assert props["hosts"] == ["*"] and props["indexes"] == ["main"]
    reads = {to for f, to, t in edges if f == pid and t == "reads"}
    assert "acme:index:main" in reads and "acme:sourcetype:WinEventLog:Security" in reads
    assert any(to.startswith("acme:host:") for to in reads)
