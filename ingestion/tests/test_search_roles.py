"""Saved searches with a further role: table datasets, ES key indicators and swim lanes,
and searches that keep a lookup up to date with an alert action."""

from pathlib import Path

from delvecat_ingest.connectors.splunk.knowledge import key_indicator, swim_lanes, table_dataset
from delvecat_ingest.transport import FixtureTransport

from .test_alert_fires import build_here

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def test_table_dataset():
    assert table_dataset({"dataset.type": "table", "dataset.description": "Orders"}) == {
        "type": "table",
        "description": "Orders",
    }
    assert table_dataset({"search": "index=web"}) is None


def test_key_indicator_keeps_settings_not_the_drilldown():
    ki = key_indicator(
        {
            "action.keyindicator": "1",
            "action.keyindicator.title": "Total Access Attempts",
            "action.keyindicator.threshold": "10000",
            "action.keyindicator.invert": "0",
            "action.keyindicator.drilldown_uri": "https://example.invalid/x",
        }
    )
    assert ki == {"title": "Total Access Attempts", "threshold": "10000", "invert": False}
    assert key_indicator({"action.keyindicator": "0", "action.keyindicator.title": "x"}) is None


def test_swim_lanes_by_investigator():
    lanes = swim_lanes(
        {
            "display.page.identity_investigator.0.title": "Failed Authentications",
            "display.page.identity_investigator.0.color": "red",
            "display.page.identity_investigator.0.collection_name": "default",
            "display.page.asset_investigator.1.title": "Malware",
            "display.page.other.0.title": "ignored",
        }
    )
    assert lanes == [
        {"investigator": "asset", "title": "Malware"},
        {
            "investigator": "identity",
            "title": "Failed Authentications",
            "color": "red",
            "collection": "default",
        },
    ]
    assert swim_lanes({"search": "x"}) is None


def test_fixture_roles_and_lookup_action():
    dev_bundle = build_here(FixtureTransport(FIXTURE), "acme")
    searches = ("savedSearch", "correlationSearch")
    props = {
        e["name"]: e["properties"] for e in dev_bundle["entities"] if e["type"] in searches
    }
    ki = props["Access - Total Access Attempts"]["keyIndicator"]
    assert ki["title"] == "Total Access Attempts"
    lanes = props["Identity - Failed Authentications - Swimlane"]["swimLanes"]
    assert lanes[0]["investigator"] == "identity"
    assert props["Web - Purchases"]["dataset"]["type"] == "table"
    hosts = "acme:savedSearch:acme_ops/Ops - Hosts Seen Today"
    written = [e["to"] for e in dev_bundle["edges"] if e["from"] == hosts and e["type"] == "writes"]
    assert any(":lookup:" in t and t.endswith("hosts_seen.csv") for t in written), written
