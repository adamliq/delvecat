"""The indexer cluster as its manager sees it, the search scheduler's limits.conf
settings, and the findings they lead to: a search head that also indexes, and a data
model summary left after acceleration was turned off."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.connectors.splunk.server import extract_server_info, extract_servers
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _entry(content: dict[str, Any]) -> dict[str, Any]:
    return {"entry": [{"name": "x", "content": content}]}


class Manager(FixtureTransport):
    """The demo fixtures, answering as a cluster manager on the older (master) paths."""

    EXTRA = {
        "/services/cluster/master/peers": {
            "entry": [
                {
                    "name": "p1",
                    "content": {
                        "label": "acme-idx01",
                        "status": "Up",
                        "is_searchable": "1",
                        "bucket_count": "412",
                        "site": "site1",
                    },
                },
                {
                    "name": "p2",
                    "content": {
                        "label": "acme-idx02",
                        "status": "Down",
                        "is_searchable": "0",
                        "bucket_count": "398",
                        "site": "site2",
                    },
                },
            ]
        },
        "/services/cluster/master/config": _entry(
            {
                "cluster_label": "acme_idx",
                "replication_factor": "3",
                "search_factor": "2",
                "pass4SymmKey": "********",
                "secret": "x",
            }
        ),
        "/services/cluster/master/generation": _entry(
            {"replication_factor_met": "0", "search_factor_met": "1", "generation_id": "7"}
        ),
        "/services/cluster/master/info": _entry(
            {"maintenance_mode": "0", "indexing_ready_flag": "1"}
        ),
    }

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if path in self.EXTRA:
            return self.EXTRA[path]
        return super().get(path, params)


def test_a_cluster_manager_reads_its_peers_and_the_cluster_state():
    out = ExtractResult()
    out.instance_facts["roles"] = ["cluster_master"]
    extract_servers(Ctx(Manager(FIXTURE), "acme"), out)
    state = out.instance_facts["properties"]["indexerCluster"]
    assert state == {
        "label": "acme_idx", "replicationFactor": 3, "searchFactor": 2,
        "replicationFactorMet": False, "searchFactorMet": True,
        "maintenanceMode": False, "indexingReady": True,
    }  # fmt: skip
    peers = {e["name"]: e["properties"] for e in out.entities if e["type"] == "splunkServer"}
    assert peers["acme-idx02"]["observed"]["clusterPeerStatus"] == "Down"
    assert peers["acme-idx01"]["observed"]["buckets"] == 412
    assert peers["acme-idx01"]["site"] == "site1"
    # Settings and states only: no secrets.
    assert "pass4SymmKey" not in json.dumps(out.instance_facts) and "****" not in json.dumps(
        out.instance_facts
    )


def test_a_search_head_does_not_read_the_cluster_state():
    out = ExtractResult()
    out.instance_facts["roles"] = ["search_head"]
    extract_servers(Ctx(Manager(FIXTURE), "acme"), out)
    assert "indexerCluster" not in (out.instance_facts.get("properties") or {})


def test_scheduler_limits_are_numbers_from_limits_conf():
    out = ExtractResult()
    extract_server_info(Ctx(FixtureTransport(FIXTURE), "acme"), out)
    assert out.instance_facts["properties"]["searchLimits"] == {
        "baseMaxSearches": 6, "maxSearchesPerCpu": 1, "maxSearchesPerc": 50, "autoSummaryPerc": 50,
    }  # fmt: skip


def test_search_head_indexing_and_summaries_left_behind():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    found = {
        (e["name"], c["check"])
        for e in bundle["entities"]
        for c in (e.get("health") or {}).get("checks", [])
    }
    assert ("9306d2af8296", "searchHeadIndexes") in found
    assert ("DM_Splunk_SA_CIM_Network_Traffic", "summaryLeftBehind") in found
    assert ("DM_acme_web_Acme_Web", "summaryLeftBehind") not in found  # still accelerated
    # The indexers it searches do not get it.
    assert ("acme-idx01", "searchHeadIndexes") not in found
