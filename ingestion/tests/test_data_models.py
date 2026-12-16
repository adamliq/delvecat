"""Data models: field types and flags, calculations, acceleration limits, and the datasets
searches name."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.inapp import build_here
from delvecat_ingest.spl import analyze
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
MODELS = "/servicesNS/-/-/datamodel/model"


def _field(name, owner, type_="string", **flags):
    return {"fieldName": name, "owner": owner, "type": type_, "displayName": name, "comment": "",
            "required": False, "multivalue": False, "hidden": False, **flags}  # fmt: skip


MODEL = {
    "displayName": "Assets",
    "objects": [
        {
            "objectName": "Hosts",
            "displayName": "Hosts",
            "parentName": "BaseEvent",
            "lineage": "Hosts",
            "comment": "Every host event",
            "constraints": [{"search": "index=assets"}],
            "fields": [
                _field("_time", "BaseEvent", "timestamp"),
                _field("ip", "Hosts", required=True),
                _field("mac", "Hosts", multivalue=True, displayName="MAC address"),
            ],
            "calculations": [
                {
                    "calculationType": "Lookup",
                    "owner": "Hosts",
                    "lookupName": "asset_owners",
                    "lookupInputs": [{"inputField": "ip", "lookupField": "ip"}],
                    "outputFields": [
                        {**_field("owner", "Hosts"), "lookupOutputFieldName": "owner"}
                    ],
                },
                {
                    "calculationType": "Eval",
                    "owner": "Hosts",
                    "expression": "lower(ip)",
                    "outputFields": [_field("ip_lc", "Hosts")],
                },
            ],
        },  # fmt: skip
        {
            "objectName": "Servers",
            "displayName": "Servers",
            "parentName": "Hosts",
            "lineage": "Hosts.Servers",
            "constraints": [{"search": "role=server"}],
            "fields": [
                _field("_time", "BaseEvent", "timestamp"),
                _field("ip", "Hosts", required=True),
                _field("rack", "Hosts.Servers", "number"),
            ],
            "calculations": [
                {
                    "calculationType": "Eval",
                    "owner": "Hosts",
                    "expression": "lower(ip)",
                    "outputFields": [_field("ip_lc", "Hosts")],
                },
            ],
        },  # fmt: skip
    ],
}
ACCEL = {"enabled": True, "earliest_time": "-7d", "cron_schedule": "*/5 * * * *",
         "max_time": 3600, "max_concurrent": 3, "backfill_time": "-1d", "manual_rebuilds": True,
         "schedule_priority": "default", "allow_skew": "0"}  # fmt: skip


class Models(FixtureTransport):
    def get(self, path, params=None):
        body = super().get(path, params)
        if path == MODELS:
            entry = json.loads(json.dumps(body["entry"][0]))
            entry["name"] = "Assets"
            entry["content"].update(
                {
                    "eai:data": json.dumps(MODEL),
                    "acceleration": json.dumps(ACCEL),
                    "displayName": "Assets",
                    "tags_whitelist": "network,asset",
                }  # fmt: skip
            )
            body = {**body, "entry": [*body["entry"], entry]}
        return body


def _build():
    bundle = build_here(Models(FIXTURE), "acme")
    return bundle, {e["name"]: e for e in bundle["entities"] if e["type"] == "dataModel"}


def test_fields_have_types_flags_and_calculations_listed_once():
    _, models = _build()
    p = models["Assets"]["properties"]
    hosts, servers = p["datasets"]
    # Calculated fields count as fields of the dataset; inherited ones are listed by name.
    assert hosts["fields"] == ["_time", "ip", "mac", "owner", "ip_lc"]
    assert (
        servers["fields"] == ["_time", "ip", "rack", "ip_lc"] and servers["path"] == "Hosts.Servers"
    )
    info = {f["name"]: f for f in hosts["fieldInfo"]}
    assert info["ip"] == {"name": "ip", "type": "string", "required": True}
    assert info["mac"]["multivalue"] and info["mac"]["displayName"] == "MAC address"
    assert info["owner"]["calculation"] == "lookup" and "_time" not in info  # BaseEvent's
    # A child describes only what it adds: rack, not the parent's ip or ip_lc.
    assert [f["name"] for f in servers["fieldInfo"]] == ["rack"]
    assert "calculations" not in servers
    lookup, ev = hosts["calculations"]
    assert lookup["type"] == "lookup" and lookup["lookup"] == "asset_owners"
    assert lookup["outputs"] == ["owner"] and lookup["lookupInputs"] == {"ip": "ip"}
    assert lookup["lookupOutputs"] == {"owner": "owner"}
    assert ev == {"type": "eval", "expression": "lower(ip)", "outputs": ["ip_lc"]}
    assert hosts["comment"] == "Every host event"


def test_lookup_calculations_link_the_model_to_the_lookup():
    bundle, models = _build()
    uses = {x["to"] for x in bundle["edges"] if x["from"] == models["Assets"]["id"]}
    assert "acme:lookup:TA-acme-firewall/asset_owners" in uses


def test_acceleration_limits_leave_out_splunk_defaults():
    _, models = _build()
    p = models["Assets"]["properties"]
    assert p["accelerated"] and p["accelerationEarliest"] == "-7d"
    assert p["acceleration"] == {"backfillTime": "-1d", "manualRebuilds": True}
    assert p["tagsAllowlist"] == ["network", "asset"]
    assert p["accelerationAllowed"] is True


def test_searches_name_datasets():
    def ds(q):
        return sorted(analyze(q, lambda m: None).datasets)

    assert ds("| tstats count from datamodel=Network_Traffic.All_Traffic by All_Traffic.src") == [
        "Network_Traffic.All_Traffic"
    ]
    assert ds(
        "| tstats count from datamodel=Authentication where nodename=Authentication.Failed by x"
    ) == ["Authentication.Authentication.Failed"]
    assert ds("| datamodel Web Web search | stats count") == ["Web.Web"]
    assert ds("| datamodel Web search") == []  # a search mode, not a dataset
    assert ds('| from datamodel:"Authentication.Failed_Authentication"') == [
        "Authentication.Failed_Authentication"
    ]
    assert ds("| pivot Network_Traffic All_Traffic count(All_Traffic) AS c") == [
        "Network_Traffic.All_Traffic"
    ]
    assert ds("| tstats count from datamodel=$dm$") == []


def test_built_catalog_records_datasets_on_searches():
    bundle, _ = _build()
    by = {e["name"]: e for e in bundle["entities"]}
    lineage = by["Web - Requests by Status (Pivot)"]["lineage"]
    assert lineage["dataModelDatasets"] == ["Acme_Web.Requests"]


def test_each_dataset_is_an_object_of_its_own():
    bundle, models = _build()
    ds = {e["name"]: e for e in bundle["entities"] if e["type"] == "dataModelDataset"}
    hosts, servers = ds["Assets.Hosts"], ds["Assets.Hosts.Servers"]
    assert hosts["displayName"] == "Hosts" and hosts["description"] == "Every host event"
    assert hosts["app"] == models["Assets"]["app"]
    p = servers["properties"]
    assert p["dataModel"] == "Assets" and p["datasetName"] == "Servers"
    assert p["path"] == "Hosts.Servers" and p["parent"] == "Hosts"
    assert p["parentDataset"] == "Assets.Hosts"
    assert p["constraint"] == "role=server" and p["fieldCount"] == 4
    assert p["accelerated"] is True
    assert hosts["properties"]["baseObject"] == "BaseEvent"
    assert "parent" not in hosts["properties"]
    assert hosts["properties"]["calculatedFields"] == ["ip_lc", "owner"]
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    assert (models["Assets"]["id"], hosts["id"], "contains") in edges
    assert (models["Assets"]["id"], servers["id"], "contains") in edges
    assert (servers["id"], hosts["id"], "inherits") in edges


def test_searches_read_the_datasets_they_name():
    bundle, _ = _build()
    by = {e["name"]: e for e in bundle["entities"]}
    search = by["Web - Requests by Status (Pivot)"]
    dataset = next(
        e for e in bundle["entities"]
        if e["type"] == "dataModelDataset" and e["name"] == "Acme_Web.Requests"
    )  # fmt: skip
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    assert (search["id"], dataset["id"], "reads") in edges


def test_a_child_dataset_is_found_by_its_path_or_its_name_alone():
    from delvecat_ingest.model import Target
    from delvecat_ingest.resolve import Resolver

    child = {"id": "i:dataModelDataset:a/M.Root.Child", "type": "dataModelDataset",
             "name": "M.Root.Child", "app": "a", "sharing": "global",
             "properties": {"dataModel": "M", "datasetName": "Child"}}  # fmt: skip
    r = Resolver([child])
    for name in ("M.Root.Child", "m.root.child", "M.Child"):
        assert r.candidates(Target("dataModelDataset", name, "b", visible_only=True)) == [child]
    assert r.candidates(Target("dataModelDataset", "M.Other", "b", visible_only=True)) == []
