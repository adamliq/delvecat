"""Splunkbase versions from the Splunkbase Version Catalog app: matching installed apps,
comparing versions, compatibility with this Splunk, archived apps, a catalogue that stopped
refreshing, paging, and the app not being installed."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import splunk, splunkbase
from delvecat_ingest.inapp import resolve_parts
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
CHECKED = int(datetime(2026, 11, 25, 3, 15, tzinfo=timezone.utc).timestamp())


def rec(uid, appid, latest, **kw):
    return {
        "_key": str(uid),
        "app_uid": uid,
        "appid": appid,
        "title": appid,
        "latest_version": latest,
        "release_date": "2026-10-01T09:00:00Z",
        "splunk_versions": "9.3,9.4,10.0",
        "is_archived": False,
        "archive_status": "live",
        "cloud_compatible": True,
        "support": "splunk",
        "app_url": f"https://splunkbase.splunk.com/app/{uid}/",
        "last_checked": CHECKED,
        **kw,
    }


RECORDS = [
    rec(1621, "Splunk_SA_CIM", "6.2.0"),  # installed 5.3.1: newer on Splunkbase
    rec(2686, "splunk_app_db_connect", "4.0.0"),  # installed 4.0: the same version
    rec(1809, "splunk_app_stream", "8.1.10"),  # installed 8.1.9: 10 is more than 9
    rec(3110, "Splunk_TA_microsoft-cloudservices", "5.4.0", is_archived="true"),
    rec(4055, "splunk_ta_o365", "4.6.0", splunk_versions="8.2,9.0", cloud_compatible="0"),
    rec(1876, "Splunk_TA_aws", "7.9.0"),  # not installed here
    rec(9001, "ta-acme", "2.0"),  # installed as TA-acme: matched ignoring case
    rec(1, "dup_app", "1.9", archive_status="archived"),  # an old listing ...
    rec(2, "dup_app", "2.0"),  # ... republished: the live one counts
    rec(3, "beta_app", "1.0.0"),  # installed 1.1.0-beta: newer than Splunkbase's
]
APPS = [
    ("Splunk_SA_CIM", "5.3.1"),
    ("splunk_app_db_connect", "4.0"),
    ("splunk_app_stream", "8.1.9"),
    ("Splunk_TA_microsoft-cloudservices", "5.4.0"),
    ("splunk_ta_o365", "4.5.1"),
    ("TA-acme", "1.0"),
    ("dup_app", "1.5"),
    ("beta_app", "1.1.0-beta"),
    ("search", "9.4.2"),
    ("splunkbase_version_catalog", "2.7.0"),
]


class Mem:
    def __init__(self, records=RECORDS, installed=True):
        self.records = records
        self.installed = installed
        self.pages = 0

    def get(self, path, params=None):
        params = params or {}
        if path == splunkbase.DATA:
            if not self.installed:
                raise EndpointNotFound(path)
            self.pages += 1
            skip = int(params.get("skip", 0))
            return self.records[skip : skip + int(params.get("limit", 10**9))]
        if path == "/services/apps/local":
            entries = [
                {"name": n, "content": {"version": v, "label": n.replace("_", " ")}}
                for n, v in APPS
            ]
            return {"entry": entries, "paging": {"total": len(entries)}}
        if path == "/services/server/info":
            return {"entry": [{"content": {"version": "9.4.2", "serverName": "sh1"}}]}
        raise EndpointNotFound(path)

    def search(self, name, spl, earliest="-24h", latest="now"):
        return []


def build(transport, platform=False):
    result = ExtractResult()
    if platform:  # the platform's own app objects, as a full build makes them
        result.extend(splunk.extract(transport, "s", only={"apps"}))
    result.extend(splunkbase.extract(transport, "s"))
    b = assemble([{"id": "s", "name": "s", "kind": "splunkEnterprise"}], result, NOW)
    apps = {e["name"]: e for e in b["entities"] if e["type"] == "app"}
    return apps, b


def sb(apps, name):
    return apps[name]["properties"]["splunkbase"]


def checks(e):
    return {c["check"]: c["message"] for c in (e.get("health") or {}).get("checks", [])}


def test_matches_installed_apps_and_compares_versions():
    apps, _ = build(Mem())
    assert sb(apps, "Splunk_SA_CIM") == {
        "appId": "Splunk_SA_CIM",
        "uid": 1621,
        "title": "Splunk_SA_CIM",
        "latestVersion": "6.2.0",
        "releaseDate": "2026-10-01T09:00:00Z",
        "updateAvailable": True,
        "archived": False,
        "splunkVersions": ["9.3", "9.4", "10.0"],
        "splunkVersion": "9.4",
        "compatible": True,
        "cloudCompatible": True,
        "support": "splunk",
        "url": "https://splunkbase.splunk.com/app/1621/",
        "lastChecked": "2026-11-25T03:15:00Z",
    }
    assert sb(apps, "splunk_app_db_connect")["updateAvailable"] is False  # 4.0 is 4.0.0
    assert sb(apps, "splunk_app_stream")["updateAvailable"] is True  # 8.1.10 > 8.1.9
    assert sb(apps, "beta_app")["updateAvailable"] is False  # installed is newer
    o365 = sb(apps, "splunk_ta_o365")
    assert (o365["compatible"], o365["cloudCompatible"]) == (False, False)
    assert sb(apps, "TA-acme")["appId"] == "ta-acme"
    assert sb(apps, "dup_app")["latestVersion"] == "2.0"
    assert "Splunk_TA_aws" not in apps  # in the catalogue, not installed
    assert "search" not in apps  # not on Splunkbase: left alone


def test_findings_for_newer_and_archived_apps():
    apps, _ = build(Mem())
    assert checks(apps["Splunk_SA_CIM"]) == {
        "appUpdate": "Splunkbase has version 6.2.0 (released 2026-10-01); this is 5.3.1"
    }
    assert checks(apps["Splunk_TA_microsoft-cloudservices"]) == {
        "appArchived": "Archived on Splunkbase: no longer maintained, so no fixes or security "
        "updates; its last release is 5.4.0"
    }
    assert checks(apps["splunk_app_db_connect"]) == {}
    assert checks(apps["beta_app"]) == {}
    catalog = apps["splunkbase_version_catalog"]
    assert catalog["properties"]["splunkbaseCatalog"] == {
        "apps": len(RECORDS),
        "installedHere": 8,
        "updatesAvailable": 5,
        "archived": 1,
        "lastChecked": "2026-11-25T03:15:00Z",
    }
    assert checks(catalog) == {}  # refreshed this morning


def test_a_catalogue_no_longer_refreshed_is_a_finding():
    old = CHECKED - 5 * 86400
    apps, _ = build(Mem([{**r, "last_checked": old} for r in RECORDS]))
    assert checks(apps["splunkbase_version_catalog"]) == {
        "splunkbaseStale": "Its Splunkbase catalogue was last refreshed 5.4 days ago (it refreshes "
        "daily): newer versions published since are not known"
    }


def test_adds_to_the_platforms_app_objects():
    apps, b = build(Mem(), platform=True)
    cim = apps["Splunk_SA_CIM"]
    assert cim["displayName"] == "Splunk SA CIM"
    assert cim["properties"]["version"] == "5.3.1"
    assert cim["properties"]["splunkbase"]["latestVersion"] == "6.2.0"
    assert len([e for e in b["entities"] if e["id"] == cim["id"]]) == 1
    assert "splunkbase" not in apps["search"]["properties"]  # not on Splunkbase: left alone
    report = {r["connector"]: r for r in b["ingestionReport"]}["splunkbase.versions"]
    assert (report["status"], report["counts"]) == ("ok", {"entities": 8})


def test_reads_the_catalogue_a_page_at_a_time(monkeypatch):
    monkeypatch.setattr(splunkbase, "PAGE", 3)
    t = Mem()
    apps, _ = build(t)
    assert t.pages == 4  # 3 + 3 + 3 + 1 records
    assert sb(apps, "beta_app")["latestVersion"] == "1.0.0"


def test_not_installed_or_an_empty_catalogue_is_skipped():
    _, b = build(Mem(installed=False))
    report = {r["connector"]: r for r in b["ingestionReport"]}["splunkbase.versions"]
    assert report["status"] == "skipped" and "not available" in report["message"]
    assert not [e for e in b["entities"] if (e.get("properties") or {}).get("splunkbase")]

    apps, b = build(Mem(records=[]))
    report = {r["connector"]: r for r in b["ingestionReport"]}["splunkbase.versions"]
    assert report["status"] == "skipped" and "catalogue is empty" in report["message"]
    assert apps["splunkbase_version_catalog"]["properties"]["splunkbaseCatalog"] == {
        "apps": 0,
        "installedHere": 0,
        "updatesAvailable": 0,
        "archived": 0,
    }


@pytest.mark.parametrize(
    ("latest", "installed", "newer"),
    [
        ("1.10", "1.9", True),
        ("2.0", "2.0.0", False),
        ("3.1.0", "3.2", False),
        ("5.0.1", "5.0.0b2", True),
        ("", "1.0", None),
        ("1.0", None, None),
    ],
)
def test_version_comparison(latest, installed, newer):
    assert splunkbase.is_newer(latest, installed) is newer


def test_a_build_part():
    assert "splunkbase" in resolve_parts({"splunkbase"})


# --- the stacks imported here, and deployment apps ------------------------------------------


def _other_stack():
    """A stack imported here, built without a Splunkbase catalogue of its own."""

    def ent(type_, name, **props):
        return {
            "id": f"far:{type_}:{name}",
            "type": type_,
            "name": name,
            "instance": "far",
            "properties": props,
        }

    return {
        "instances": [{"id": "far", "name": "far", "kind": "splunkEnterprise"}],
        "entities": [
            ent("instance", "far", observed={"splunkVersion": "8.2.12"}),
            ent("app", "Splunk_SA_CIM", version="5.3.1"),
            ent("app", "splunk_ta_o365", version="4.6.0"),
            ent("app", "Splunk_TA_microsoft-cloudservices", version="5.4.0"),
            ent("app", "not_on_splunkbase", version="1.0"),
            ent("deploymentApp", "Splunk_TA_aws", version="7.1.0"),
            ent("deploymentApp", "acme_outputs"),  # no version read: left alone
        ],
        "edges": [],
    }


def test_the_stacks_imported_here_are_compared_with_this_catalogue():
    other = _other_stack()
    counts = splunkbase.recheck_catalog(other, splunkbase.read_catalogue(Mem()))
    assert counts == {"apps": 3, "deploymentApps": 1, "updatesAvailable": 2, "archived": 1}
    by = {e["name"]: e for e in other["entities"]}
    cim = by["Splunk_SA_CIM"]
    assert cim["properties"]["splunkbase"]["updateAvailable"] is True
    assert set(checks(cim)) == {"appUpdate"} and cim["health"]["status"] == "warning"
    # Compatibility against that stack's own Splunk (8.2), not this one's (9.4).
    o365 = by["splunk_ta_o365"]["properties"]["splunkbase"]
    assert o365["splunkVersion"] == "8.2" and o365["compatible"] is True
    assert "appArchived" in checks(by["Splunk_TA_microsoft-cloudservices"])
    aws = by["Splunk_TA_aws"]["properties"]["splunkbase"]
    assert aws["updateAvailable"] is True and "compatible" not in aws
    assert "appUpdate" in checks(by["Splunk_TA_aws"])
    assert "splunkbase" not in by["not_on_splunkbase"]["properties"]
    assert "health" not in by["acme_outputs"]
    # Again, once the app is up to date: the finding goes, its first-seen time with it.
    by["Splunk_SA_CIM"]["properties"]["version"] = "6.2.0"
    by["Splunk_SA_CIM"]["health"]["checks"][0]["since"] = "2026-11-01T00:00:00Z"
    splunkbase.recheck_catalog(other, splunkbase.read_catalogue(Mem()))
    assert checks(cim) == {} and cim["health"]["status"] == "ok"


def test_a_finding_keeps_when_it_was_first_seen():
    other = _other_stack()
    cat = splunkbase.read_catalogue(Mem())
    splunkbase.recheck_catalog(other, cat)
    cim = next(e for e in other["entities"] if e["name"] == "Splunk_SA_CIM")
    cim["health"]["checks"][0]["since"] = "2026-11-01T00:00:00Z"
    splunkbase.recheck_catalog(other, cat)
    assert cim["health"]["checks"][0]["since"] == "2026-11-01T00:00:00Z"


def test_an_import_compares_the_other_stacks_apps_here():
    from delvecat_ingest.transfer import check_versions, versions_report

    other = _other_stack()
    assert check_versions(Mem(installed=False), other) is None  # no catalogue here
    assert versions_report(None)["status"] == "skipped"
    counts = check_versions(Mem(), other)
    assert counts["apps"] == 3 and "2 with a newer version" in versions_report(counts)["message"]


def test_deployment_apps_of_this_build_are_compared_too():
    entities = _other_stack()["entities"]
    splunkbase.annotate_build(Mem(), entities)
    by = {e["name"]: e for e in entities}
    assert by["Splunk_TA_aws"]["properties"]["splunkbase"]["latestVersion"] == "7.9.0"
    assert "splunkbase" not in by["Splunk_SA_CIM"]["properties"]  # apps: the part does them


def test_an_app_no_app_id_fits_is_matched_by_its_label():
    records = [
        rec(5001, "Splunk_TA_nix", "10.1.0", title="Splunk Add-on for Unix and Linux"),
        rec(5002, "a_one", "1.0", title="Same Title"),
        rec(5003, "a_two", "1.0", title="Same Title"),  # two listings: not told apart
    ]
    cat = splunkbase.Catalogue(records)
    # Its folder is renamed; its label is the Splunkbase title (exactly, then any case).
    assert (
        cat.facts("nix_renamed", "10.0.0", None, "Splunk Add-on for Unix and Linux")["appId"]
        == "Splunk_TA_nix"
    )
    assert (
        cat.facts("nix_renamed", "10.0.0", None, "splunk add-on for unix and linux")[
            "updateAvailable"
        ]
        is True
    )
    assert cat.facts("other", "1.0", None, "Same Title") is None
    assert cat.facts("other", "1.0", None, None) is None
    assert cat.facts("other", "1.0", None, "  ") is None
    # The app id still comes first.
    assert cat.facts("a_one", "1.0", None, "Splunk Add-on for Unix and Linux")["appId"] == "a_one"

    # An installed app: its label (apps/local), in a build and when compared again.
    class Renamed(Mem):
        def get(self, path, params=None):
            if path == "/services/apps/local":
                e = [
                    {
                        "name": "nix_renamed",
                        "content": {
                            "version": "10.0.0",
                            "label": "Splunk Add-on for Unix and Linux",
                        },
                    }
                ]
                return {"entry": e, "paging": {"total": 1}}
            return super().get(path, params)

    apps, b = build(Renamed(records))
    assert sb(apps, "nix_renamed")["appId"] == "Splunk_TA_nix"
    for e in b["entities"]:
        if e["type"] == "app":
            e["properties"].pop("splunkbase", None)
    counts = splunkbase.recheck_catalog(b, cat)
    assert (
        counts["apps"] >= 1
        and sb({e["name"]: e for e in b["entities"] if e["type"] == "app"}, "nix_renamed")["appId"]
        == "Splunk_TA_nix"
    )

    # A deployment app: properties.label when neither its package id nor its folder fits.
    dep = {
        "type": "deploymentApp",
        "name": "acme_nix",
        "properties": {"version": "10.1.0", "label": "Splunk Add-on for Unix and Linux"},
    }
    assert splunkbase.annotate_deployment_apps([dep], cat) == 1
    assert dep["properties"]["splunkbase"]["appId"] == "Splunk_TA_nix"
    assert dep["properties"]["splunkbase"]["updateAvailable"] is False
