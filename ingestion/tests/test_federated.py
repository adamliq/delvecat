"""Federated search: transparent providers, provider health, links to the remote stack's
data when it is in the catalog, and redaction of AWS Glue names."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.federated import link_federated
from delvecat_ingest.inapp import build_here
from delvecat_ingest.lineage import record_unresolved
from delvecat_ingest.merge import merge_bundles
from delvecat_ingest.model import Ref, Target
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


class Providers(FixtureTransport):
    """The recorded Splunk, with its federated providers changed by ``change``."""

    def __init__(self, root, change):
        super().__init__(root)
        self.change = change

    def get(self, path, params=None):
        body = super().get(path, params)
        if path.endswith("/data/federated/provider") or path.endswith("/data/federated/index"):
            body = copy.deepcopy(body)
            self.change(path, body["entry"])
        return body


def _ent(id_, type_, name, **props):
    instance = id_.split(":")[0]
    return {"id": id_, "type": type_, "name": name, "instance": instance, "properties": props}


def test_transparent_provider_makes_a_missing_index_maybe_federated():
    search = _ent("sh:savedSearch:app/s", "savedSearch", "s")
    other = _ent("ix:savedSearch:app/s", "savedSearch", "s")
    provider = _ent(
        "sh:federatedProvider:remote", "federatedProvider", "remote", mode="transparent"
    )
    by_id = {e["id"]: e for e in (search, other, provider)}
    refs = [
        Ref(search["id"], Target("index", "remote_web", "app", False), "reads", origin="spl"),
        Ref(search["id"], Target("macro", "gone", "app", False), "uses", origin="spl"),
        Ref(other["id"], Target("index", "remote_web", "app", False), "reads", origin="spl"),
    ]
    broken = record_unresolved(by_id, refs)
    assert search["lineage"] == {"maybeFederated": ["remote_web"], "unresolved": ["macro:gone"]}
    # Another instance (no transparent provider): still a broken reference.
    assert other["lineage"] == {"unresolved": ["index:remote_web"]}
    assert broken == 2
    # A standard-mode or disabled provider changes nothing.
    provider["properties"]["mode"] = "standard"
    search.pop("lineage")
    record_unresolved(by_id, refs[:1])
    assert search["lineage"] == {"unresolved": ["index:remote_web"]}


def test_provider_not_reachable_and_index_without_provider_are_findings():
    def change(path, entries):
        if path.endswith("provider"):
            for e in entries:
                if e["name"] == "remote_soc":
                    e["content"]["connectivityStatus"] = "invalid"
        else:
            entries.append(
                {
                    "name": "federated:orphan",
                    "id": "x9",
                    "acl": {"app": "acme_secops", "owner": "nobody", "sharing": "app"},
                    "content": {
                        "disabled": False,
                        "federated.dataset": "index:x",
                        "federated.provider": "gone",
                    },
                }
            )

    bundle = build_here(Providers(FIXTURE, change), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    checks = by_id["acme:federatedProvider:remote_soc"]["health"]["checks"]
    assert [(c["check"], c["status"]) for c in checks] == [("federatedUnreachable", "critical")]
    orphan = by_id["acme:federatedIndex:acme_secops/federated:orphan"]["health"]["checks"]
    assert [c["check"] for c in orphan] == ["federatedNoProvider"] and "gone" in orphan[0][
        "message"
    ]
    # A reachable provider, and its indexes, have no finding.
    assert not by_id["acme:federatedIndex:acme_secops/federated:soc_notables"].get("health")


def test_federated_index_links_to_the_remote_stacks_index():
    entities = [
        _ent(
            "sh:federatedProvider:remote",
            "federatedProvider",
            "remote",
            providerType="splunk",
            hostPort="SOC-SH.acme.example:8089",
        ),
        _ent(
            "sh:federatedIndex:a/federated:n",
            "federatedIndex",
            "federated:n",
            provider="remote",
            datasetType="index",
            dataset="notable",
        ),
        _ent(
            "sh:federatedIndex:a/federated:dm",
            "federatedIndex",
            "federated:dm",
            provider="remote",
            datasetType="datamodel",
            dataset="Web",
        ),
        _ent(
            "sh:federatedIndex:a/federated:s3",
            "federatedIndex",
            "federated:s3",
            provider="remote",
            datasetType="aws_glue_table",
            dataset="t",
        ),
        _ent("soc:index:notable", "index", "notable"),
        _ent("soc:dataModel:SA/Web", "dataModel", "Web"),
        _ent("sh:index:notable", "index", "notable"),  # the search head's own: not it
    ]
    instances = [
        {"id": "sh", "properties": {"serverName": "sh01"}},
        {"id": "soc", "properties": {"serverName": "soc-sh"}},
    ]
    edges = {
        (e["from"], e["to"], e["type"], e["origin"]) for e in link_federated(entities, instances)
    }
    assert edges == {
        ("sh:federatedIndex:a/federated:n", "soc:index:notable", "reads", "inferred"),
        ("sh:federatedIndex:a/federated:dm", "soc:dataModel:SA/Web", "reads", "inferred"),
    }
    assert entities[1]["properties"]["remoteInstance"] == "soc"
    # Two instances with that short name: no guess.
    instances.append({"id": "soc2", "properties": {"serverName": "soc-sh.other.example"}})
    assert link_federated(entities, instances) == []
    assert "remoteInstance" not in entities[1]["properties"]


def test_merge_links_the_search_head_to_the_remote_stack():
    a = build_here(FixtureTransport(FIXTURE), "acme")
    b = build_here(FixtureTransport(FIXTURE), "soc")
    b["instances"][0].setdefault("properties", {})["serverName"] = "soc-sh.acme.example"
    a["instances"][0].setdefault("properties", {})["serverName"] = "acme-sh"
    m = merge_bundles([("a", a), ("b", b)])
    edges = {(e["from"], e["to"], e["type"]) for e in m["edges"]}
    assert (
        "acme:federatedIndex:acme_secops/federated:soc_notables",
        "soc:index:notable",
        "reads",
    ) in edges
    assert (
        sum(
            1
            for e in m["edges"]
            if e["from"] == "acme:federatedIndex:acme_secops/federated:soc_notables"
            and e["type"] == "reads"
        )
        == 1
    )


def test_public_redaction_drops_glue_names():
    from delvecat_ingest.redaction import load_profile, redact_bundle

    def change(path, entries):
        if path.endswith("provider"):
            for e in entries:
                if e["name"] == "s3_archive":
                    e["content"].update(
                        {"database": "corp_lake", "aws_glue_tables_allowlist": "flows,dns"}
                    )

    bundle = build_here(Providers(FIXTURE, change), "acme")
    s3 = next(e for e in bundle["entities"] if e["id"] == "acme:federatedProvider:s3_archive")
    assert s3["properties"]["glueDatabase"] == "corp_lake"
    redact_bundle(bundle, load_profile("public"), salt="t")
    s3 = next(
        e
        for e in bundle["entities"]
        if e["type"] == "federatedProvider" and e["properties"].get("providerType") == "aws_s3"
    )
    assert "glueDatabase" not in s3["properties"] and "glueTablesAllowed" not in s3["properties"]
    assert "corp_lake" not in json.dumps(bundle)
