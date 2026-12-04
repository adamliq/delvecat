"""ES 8 and Splunk 10.6: detection type and version, finding-based detections, links to
pages that are gone, the MCP Server app, the KV store's move and default certificates."""

import json

from delvecat_ingest.connectors.splunk.security import detection_version
from delvecat_ingest.es8 import evaluate_es8
from delvecat_ingest.health import _platform_checks, _splunk_version
from delvecat_ingest.rba import evaluate_rba


def test_detection_type_and_version():
    c = {
        "action.correlationsearch.detection_type": "ebd",
        "action.correlationsearch.metadata": json.dumps(
            {
                "detection_id": "d1",
                "version": "3.1",
                "parent_detection_version": "3.0",
                "version_hash": "h",
                "app_version": "8.4.0",
            }
        ),
    }
    assert detection_version(c) == {
        "detectionType": "eventBased",
        "detectionId": "d1",
        "detectionVersion": "3.1",
        "parentVersion": "3.0",
    }
    assert (
        detection_version({"action.correlationsearch.detection_type": "fbd"})["detectionType"]
        == "findingBased"
    )
    assert detection_version({}) == {
        "detectionType": None,
        "detectionId": None,
        "detectionVersion": None,
        "parentVersion": None,
    }


def _s(name, **props):
    return {
        "id": f"s:{name}",
        "type": "correlationSearch",
        "name": name,
        "instance": "i",
        "properties": {"isScheduled": True, **props},
    }


def test_finding_based_detection_reads_findings():
    notable = {"id": "ix:notable", "type": "index", "name": "notable", "instance": "i"}
    ebd = _s("E", detectionType="eventBased", createsNotable=True)
    inter = _s("R", detectionType="eventBased", createsRisk=True)
    fbd = _s("F", detectionType="findingBased", createsNotable=True)
    edges = [
        {"type": "writes", "from": ebd["id"], "to": notable["id"]},
        {"type": "writes", "from": fbd["id"], "to": notable["id"]},
        {"type": "reads", "from": fbd["id"], "to": notable["id"]},
    ]
    evaluate_rba([notable, ebd, inter, fbd], edges)
    assert ebd["properties"]["outputType"] == "finding"
    assert inter["properties"]["outputType"] == "intermediateFinding"
    assert fbd["properties"]["rbaRole"] == "incidentRule"
    assert fbd["properties"]["readsFindings"] is True
    assert ebd["properties"]["findingRules"] == [fbd["id"]]
    assert "findingRules" not in fbd["properties"]  # not its own reader


def test_links_to_missing_pages_and_mcp():
    ents = [
        {"id": "d", "type": "dashboard", "name": "here", "instance": "i"},
        {
            "id": "es",
            "type": "app",
            "name": "SplunkEnterpriseSecuritySuite",
            "instance": "i",
            "properties": {"version": "8.7.1"},
        },
        {
            "id": "mcp",
            "type": "app",
            "name": "Splunk_MCP_Server",
            "instance": "i",
            "displayName": "Splunk MCP Server",
            "properties": {"version": "1.3.0"},
        },
        {
            "id": "nav",
            "type": "navMenu",
            "name": "default",
            "instance": "i",
            "properties": {"views": ["here", "search", "investigation_workbench"]},
        },
        {
            "id": "wa",
            "type": "workflowAction",
            "name": "w",
            "instance": "i",
            "properties": {"linkUri": "/app/SplunkEnterpriseSecuritySuite/gone?x=$src$"},
        },
        {
            "id": "ext",
            "type": "workflowAction",
            "name": "x",
            "instance": "i",
            "properties": {"linkUri": "https://whois.example.com/app/other/thing"},
        },
    ]
    found = evaluate_es8(ents, [])
    assert "investigation_workbench" in found["nav"][0]["message"]
    assert "search" not in found["nav"][0]["message"].split(":")[1].split(".")[0]
    assert "SplunkEnterpriseSecuritySuite/gone" in found["wa"][0]["message"]
    assert "ext" not in found
    mcp = ents[2]["properties"]
    assert mcp["mcpServer"] is True and mcp["esTools"] is True
    ents[1]["properties"]["version"] = "8.6.0"
    evaluate_es8(ents, [])
    assert mcp["esTools"] is False


def test_versions_with_four_parts():
    assert _splunk_version("10.6.0.5") == (10, 6, 0, 5) >= (10, 6)
    assert _splunk_version("9.4.17") < (10, 6)
    assert _splunk_version(None) == ()


def _platform(obs, usage=None):
    checks = []
    _platform_checks({"usage": usage or {}}, obs, 0, checks)
    return {c["check"]: c["message"] for c in checks}


def test_kv_store_migration_and_default_certificates():
    old = {"kvStoreStatus": "ready", "kvStoreEngine": "wiredTiger"}
    assert "kvStoreNotMigrated" in _platform({**old, "splunkVersion": "10.6.0.5"})
    assert "kvStoreNotMigrated" not in _platform({**old, "splunkVersion": "10.4.1"})
    moved = {"kvStoreStatus": "ready", "kvStoreEngine": "postgresql", "splunkVersion": "10.6.1"}
    assert "kvStoreNotMigrated" not in _platform(moved)
    msg = _platform({}, {"defaultCertHostCount": 1, "defaultCertHosts": ["sh1"]})
    assert "1 Splunk instance (sh1) uses" in msg["defaultCertificate"]
    assert "defaultCertificate" not in _platform({}, {"defaultCertHostCount": 0})
