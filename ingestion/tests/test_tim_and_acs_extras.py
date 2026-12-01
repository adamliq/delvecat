"""TIM Cloud feeds in ES (counts only, never an indicator), and ACS outbound ports and
maintenance windows."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.connectors import splunk_cloud_acs
from delvecat_ingest.connectors.enterprise_security import TIM_SEARCH
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport, SearchError

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "splunk-9.4-dev"


def test_tim_cloud_feeds_with_indicator_counts():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    feed = by_id["acme:threatIntelSource:tim_cloud_premium"]
    assert feed["product"] == "enterpriseSecurity" and feed["properties"]["source"] == "TIM Cloud"
    obs = feed["properties"]["observed"]
    assert obs == {
        "indicators": 1840,
        "uniqueIndicators": 1820,
        "indicatorTypes": {"domain": 640, "ip": 1200},
    }
    assert by_id["acme:threatIntelSource:tim_osint"]["properties"]["observed"]["indicators"] == 75
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timCloud"] == "ok"
    # Only counts are asked for: the search returns no indicator.
    assert "stats count" in TIM_SEARCH and "table" not in TIM_SEARCH


class NoTim(FixtureTransport):
    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "tim_iocs_summary":
            raise SearchError("The lookup table 'tim_iocs' does not exist")
        return super().search(name, spl, earliest, latest)


def test_skipped_without_tim_cloud():
    bundle = build_here(NoTim(FIXTURE), "acme")
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.timCloud"] == "skipped"
    assert not any(
        e["name"].startswith("tim_") for e in bundle["entities"] if e["type"] == "threatIntelSource"
    )


def test_acs_outbound_ports_and_maintenance_windows():
    out = splunk_cloud_acs.extract(FixtureTransport(HERE / "fixtures" / "acs-sample"), "c")
    facts = out.instance_facts["properties"]
    assert facts["outboundPorts"] == [
        {"port": 443, "description": "HTTPS outbound"},
        {"port": 8089, "description": "Splunk management"},
    ]
    assert facts["maintenanceSchedules"][0]["type"] == "upgrade"
    assert facts["maintenancePreferences"] == [
        {"dayOfWeek": "Saturday", "startHour": 2, "timeZone": "UTC"}
    ]
    assert json.dumps(facts)  # plain data
