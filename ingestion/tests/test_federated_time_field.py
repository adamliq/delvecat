"""Federated indexes on AWS Glue tables: their time field and format."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _build(transport):
    bundle = build_here(transport, "acme")
    return bundle, {e["id"]: e for e in bundle["entities"]}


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
    _, by_id = _build(GlueTimeField(FIXTURE))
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


def test_a_removed_part_is_ignored():
    from delvecat_ingest.inapp import PARTS, resolve_parts

    assert "dataManagement" not in PARTS
    assert resolve_parts({"dataManagement", "indexes"}) == {"indexes"}
