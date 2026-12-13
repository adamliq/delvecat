"""Exposure Analytics data sources (the app's Data sources search, in its context)."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors import exposure_analytics
from delvecat_ingest.inapp import PARTS, build_here
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _checks(e):
    return {c["check"]: c["message"] for c in (e.get("health") or {}).get("checks", [])}


def test_sources_with_inventories_priorities_and_health():
    b = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in b["entities"]}
    cs = by_id["acme:ariSource:crowdstrike_hosts"]
    p = cs["properties"]
    assert (
        cs["product"] == "assetRiskIntelligence" and cs["displayName"] == "CrowdStrike Falcon hosts"
    )
    assert (p["sourceType"], p["vendor"], p["active"], p["status"]) == (
        "asset",
        "CrowdStrike",
        True,
        "Active",
    )
    assert p["feeds"] == ["ip", "mac", "network", "software"]
    assert p["inventories"]["ip"] == {"feeds": True, "priority": "10"}
    assert "user" not in p["inventories"]  # no ea_user tag: not set for it
    assert (p["fieldPriorities"], p["complianceWindowSecs"], p["healthVerdict"]) == (
        3,
        86400,
        "Pass",
    )
    assert p["lastSeen"].startswith("2026-") and "health" not in cs
    # It uses its eventtype (ea_source_<id>, in the app).
    edges = {(e["from"], e["type"], e["to"]) for e in b["edges"]}
    assert (
        cs["id"],
        "uses",
        "acme:eventtype:exposure-analytics/ea_source_crowdstrike_hosts",
    ) in edges
    ad = by_id["acme:ariSource:ad_users"]
    assert ad["disabled"] is True and ad["properties"]["feeds"] == ["user"]
    assert "healthVerdict" not in ad["properties"]  # "--": never seen
    ten = by_id["acme:ariSource:tenable_vulns"]
    assert not ten.get("disabled") and ten["properties"]["active"] is False  # passive
    assert "2-day compliance window" in _checks(ten)["eaSourceStale"]
    report = {r["connector"]: r["status"] for r in b["ingestionReport"]}
    assert report["exposureAnalytics.sources"] == "ok"
    assert "exposureAnalytics" in PARTS


def test_runs_in_the_app_and_is_skipped_without_it():
    seen = {}

    class NoApp(FixtureTransport):
        def search_in_app(self, app, name, spl, earliest="-24h", latest="now"):
            seen["app"], seen["spl"] = app, spl
            raise EndpointNotFound(f"/servicesNS/-/{app}/search/jobs")

    out = exposure_analytics.extract(NoApp(FIXTURE), "acme")
    assert seen["app"] == "exposure-analytics" and seen["spl"].startswith(
        "| inputlookup ea_priority"
    )
    assert out.reports[0]["status"] == "skipped" and not out.entities


def test_a_source_as_the_app_returns_it():
    """A row as Exposure Analytics returned it: ``enabled`` tags, nickname and label, category,
    and empty joined columns for inventories without a tag."""
    b = build_here(FixtureTransport(FIXTURE), "acme")
    e = {x["id"]: x for x in b["entities"]}["acme:ariSource:01"]
    p = e["properties"]
    assert e["displayName"] == "Identities_EntraID" and "label" not in p  # same as nickname
    assert (p["sourceType"], p["category"], p["vendor"]) == (
        "scheduled",
        "identity_management",
        "Microsoft",
    )
    assert p["inventories"] == {"user": {"feeds": True, "priority": "4"}} and p["feeds"] == ["user"]
    assert (p["active"], p["status"], p["healthVerdict"], p["appMaxSources"]) == (
        True,
        "Active",
        "Pass",
        50,
    )
    assert p["complianceWindowSecs"] == 172800 and not e.get("disabled")


def test_tags_and_priorities_read_when_the_joined_column_is_empty():
    from delvecat_ingest.connectors.exposure_analytics import _inventory

    row = {"asset": "", "ea_network": "enabled", "ea_priority_nw": "7", "ip": "disabled|default"}
    assert _inventory(row, "asset", "ea_network", "ea_priority_nw") == {
        "feeds": True,
        "priority": "7",
    }
    assert _inventory(row, "ip", "ea_ip", "ea_priority_ip") == {
        "feeds": False,
        "priority": "default",
    }
    assert _inventory(row, "mac", "ea_mac", "ea_priority_mac") is None
