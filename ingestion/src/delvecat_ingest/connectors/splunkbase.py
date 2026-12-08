"""Splunkbase versions of the installed apps, from the Splunkbase Version Catalog app.

The app ``splunkbase_version_catalog`` refreshes a KV store collection,
``splunkbase_catalog``, once a day with the latest Splunkbase release of the apps it
tracks: version, release date, the Splunk versions it lists as compatible, Cloud
compatibility and whether the app is archived on Splunkbase (no longer maintained). One
record per Splunkbase app, keyed by its numeric id.

This reads that collection (read-only, through the generic KV store REST API, with the
builder's permissions) and matches it to the apps installed here the way that app does:
an installed app's folder name is the Splunkbase app id (``appid``), compared exactly and
then ignoring case. An app (or deployment app) that no app id fits is matched by its label
(``properties.label``; an installed app's label is its display name) to the Splunkbase
title, again exactly and then ignoring case, when only one title fits. Apps that match
nothing are left alone.

A matched app gains ``properties.splunkbase``: the release facts, whether Splunkbase has
a newer version (compared number by number: 1.10 is newer than 1.9, 2.0 is 2.0.0) and
whether this Splunk's version is among the compatible ones. The Splunkbase Version
Catalog app itself records how many apps its catalogue holds, how many are installed
here and when it last refreshed. The health checks turn these into findings: a newer
version on Splunkbase, an app archived on Splunkbase, a catalogue no longer refreshed.
"""

from __future__ import annotations

import re
from typing import Any

from ..model import ExtractResult
from ..splunk_rest import as_bool, iter_entries
from ..transport import EndpointNotFound
from .splunk import run_extractors
from .splunk.common import Ctx, add_global, content, epoch_to_iso, to_int

APP = "splunkbase_version_catalog"
COLLECTION = "splunkbase_catalog"
DATA = f"/servicesNS/nobody/{APP}/storage/collections/data/{COLLECTION}"
PAGE = 10000  # records per request (the KV store returns at most 50,000 by default)
MAX_RECORDS = 200_000  # far beyond Splunkbase's listing: a guard against a loop


def _records(ctx: Ctx) -> list[dict[str, Any]]:
    """Every record of the catalogue, a page at a time."""
    out: list[dict[str, Any]] = []
    while len(out) < MAX_RECORDS:
        body = ctx.transport.get(DATA, {"limit": PAGE, "skip": len(out)})
        batch = [d for d in body if isinstance(d, dict)] if isinstance(body, list) else []
        out.extend(batch)
        if len(batch) < PAGE:
            break
    return out


def version_key(version: Any) -> list[int] | None:
    """The numbers in a version ("1.10.2" -> [1, 10, 2]); None without any."""
    nums = re.findall(r"\d+", str(version or ""))
    return [int(n) for n in nums] if nums else None


def is_newer(latest: Any, installed: Any) -> bool | None:
    """Whether ``latest`` is a later version than ``installed`` (None: cannot tell)."""
    a, b = version_key(latest), version_key(installed)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    return a + [0] * (n - len(a)) > b + [0] * (n - len(b))


def major_minor(version: Any) -> str | None:
    m = re.match(r"\s*(\d+)\.(\d+)", str(version or ""))
    return f"{m[1]}.{m[2]}" if m else None


def _archived(rec: dict[str, Any]) -> bool:
    return as_bool(rec.get("is_archived")) or str(rec.get("archive_status") or "").lower() == (
        "archived"
    )


def _pick(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Of several records with one app id (a listing republished under a new number), the
    live one with the latest release."""
    return max(
        records,
        key=lambda r: (
            not _archived(r),
            str(r.get("release_date") or ""),
            to_int(r.get("app_uid")) or 0,
        ),
    )


def _facts(rec: dict[str, Any], installed: str | None, splunk: str | None) -> dict[str, Any]:
    latest = str(rec.get("latest_version") or "") or None
    listed = [v.strip() for v in str(rec.get("splunk_versions") or "").split(",") if v.strip()]
    this = major_minor(splunk)
    compatible = this in {major_minor(v) or v for v in listed} if listed and this else None
    facts = {
        "appId": rec.get("appid") or None,
        "uid": to_int(rec.get("app_uid")) or to_int(rec.get("_key")),
        "title": rec.get("title") or None,
        "latestVersion": latest,
        "releaseDate": rec.get("release_date") or None,
        "updateAvailable": is_newer(latest, installed) if latest else None,
        "archived": _archived(rec),
        "splunkVersions": listed or None,
        "splunkVersion": this if listed else None,
        "compatible": compatible,
        "cloudCompatible": as_bool(rec.get("cloud_compatible")),
        "support": rec.get("support") or None,
        "url": rec.get("app_url") or None,
        "lastChecked": epoch_to_iso(rec.get("last_checked")),
    }
    return {k: v for k, v in facts.items() if v is not None}


class Catalogue:
    """The catalogue's records by Splunkbase app id, matched to app folder names the way the
    Splunkbase Version Catalog app does: exactly, then ignoring case when only one fits."""

    def __init__(self, records: list[dict[str, Any]]):
        self.records = records
        self.by_id: dict[str, list[dict[str, Any]]] = {}
        for r in records:
            if r.get("appid"):
                self.by_id.setdefault(str(r["appid"]), []).append(r)
        self.by_lower: dict[str, list[str]] = {}
        for appid in self.by_id:
            self.by_lower.setdefault(appid.lower(), []).append(appid)
        # Titles, for apps whose folder is not named by a Splunkbase app id.
        self.by_title: dict[str, set[str]] = {}
        self.by_title_lower: dict[str, set[str]] = {}
        for r in records:
            title = str(r.get("title") or "").strip()
            if title and r.get("appid"):
                self.by_title.setdefault(title, set()).add(str(r["appid"]))
                self.by_title_lower.setdefault(title.lower(), set()).add(str(r["appid"]))

    def record(self, name: str) -> dict[str, Any] | None:
        appid = name if name in self.by_id else None
        if appid is None and len(same := self.by_lower.get(name.lower(), [])) == 1:
            appid = same[0]
        return _pick(self.by_id[appid]) if appid is not None else None

    def record_by_label(self, label: Any) -> dict[str, Any] | None:
        """The record whose Splunkbase title is ``label``: exactly, then ignoring case, and
        only when one app fits (two listings with one title are not told apart)."""
        text = str(label or "").strip()
        if not text:
            return None
        ids = self.by_title.get(text)
        if not ids or len(ids) != 1:
            ids = self.by_title_lower.get(text.lower())
        if not ids or len(ids) != 1:
            return None
        return _pick(self.by_id[next(iter(ids))])

    def facts(
        self, name: str, installed: Any, splunk: str | None, label: Any = None
    ) -> dict[str, Any] | None:
        """By app id (``name``), else by label (the Splunkbase title)."""
        rec = self.record(name)
        if rec is None:
            rec = self.record_by_label(label)
        return _facts(rec, installed, splunk) if rec is not None else None


def read_catalogue(transport: Any) -> Catalogue:
    """The catalogue on this stack (EndpointNotFound when the app is not installed)."""
    return Catalogue(_records(Ctx(transport, "")))


def _instance_versions(entities: list[dict[str, Any]]) -> dict[Any, str]:
    """Each stack's Splunk version, where its catalog has it (its platform part)."""
    out = {}
    for e in entities:
        if e["type"] == "instance":
            v = ((e.get("properties") or {}).get("observed") or {}).get("splunkVersion")
            if v:
                out[e.get("instance")] = str(v)
    return out


def label_of(e: dict[str, Any]) -> Any:
    """An app's label: ``properties.label`` (a deployment app's), else its display name
    (an installed app's label)."""
    return (e.get("properties") or {}).get("label") or e.get("displayName")


def _deployed_facts(catalogue: Catalogue, e: dict[str, Any], splunk: str | None):
    """A deployment app matched by its Splunkbase package id (app.conf [package] id),
    when its folder is named otherwise, else by its folder name, else by its label."""
    p = e.get("properties") or {}
    pid = p.get("packageId")
    found = catalogue.facts(str(pid), p.get("version"), splunk) if pid else None
    return found or catalogue.facts(e["name"], p.get("version"), splunk, label_of(e))


def annotate_deployment_apps(entities: list[dict[str, Any]], catalogue: Catalogue) -> int:
    """Deployment apps whose version was read (their folder on the deployment server) gain
    ``properties.splunkbase``, as installed apps do. What forwarders run is not a Splunk
    version Splunkbase lists, so whether it is compatible is not said."""
    n = 0
    for e in entities:
        p = e.get("properties") or {}
        if e["type"] != "deploymentApp" or not p.get("version"):
            continue
        facts = _deployed_facts(catalogue, e, None)
        if facts:
            p["splunkbase"] = facts
            n += 1
    return n


def annotate_build(transport: Any, entities: list[dict[str, Any]]) -> None:
    """After a build's parts: its deployment apps compared with the catalogue too (read
    again only when there are deployment apps with a version)."""
    if not any(
        e["type"] == "deploymentApp" and (e.get("properties") or {}).get("version")
        for e in entities
    ):
        return
    try:
        catalogue = read_catalogue(transport)
    except Exception:  # noqa: BLE001 - the versions part reports why it could not read it
        return
    annotate_deployment_apps(entities, catalogue)


APP_CHECKS = ("appArchived", "appUpdate")


def recheck_catalog(bundle: dict[str, Any], catalogue: Catalogue) -> dict[str, int]:
    """Compare the apps and deployment apps of every stack in ``bundle`` (imported ones
    too) with this stack's catalogue: their Splunkbase facts are replaced by this
    catalogue's (compatibility judged against each stack's own Splunk version, where its
    catalog has it, else the one its own catalogue used) and their findings for a newer
    version or an app archived on Splunkbase follow. Apps the catalogue does not have keep
    what their own stack found. Returns counts for the build report."""
    from ..health import SEVERITY, splunkbase_app_checks

    splunk = _instance_versions(bundle.get("entities", []))
    counts = {"apps": 0, "deploymentApps": 0, "updatesAvailable": 0, "archived": 0}
    for e in bundle.get("entities", []):
        if e["type"] not in ("app", "deploymentApp"):
            continue
        p = e.setdefault("properties", {})
        if e["type"] == "deploymentApp" and not p.get("version"):
            continue
        if e["name"] == APP:
            continue
        had = p.get("splunkbase") or {}
        here = (
            None
            if e["type"] == "deploymentApp"
            else (splunk.get(e.get("instance")) or had.get("splunkVersion"))
        )
        facts = (
            _deployed_facts(catalogue, e, None)
            if e["type"] == "deploymentApp"
            else catalogue.facts(e["name"], p.get("version"), here, label_of(e))
        )
        if not facts:
            continue
        p["splunkbase"] = facts
        counts["apps" if e["type"] == "app" else "deploymentApps"] += 1
        counts["updatesAvailable"] += bool(facts.get("updateAvailable"))
        counts["archived"] += bool(facts.get("archived"))
        health = e.get("health") or {"status": "ok", "checks": []}
        old = {c["check"]: c for c in health.get("checks", []) if c["check"] in APP_CHECKS}
        checks = [c for c in health.get("checks", []) if c["check"] not in APP_CHECKS]
        for c in splunkbase_app_checks(e):
            if c["check"] in old and old[c["check"]].get("since"):
                c["since"] = old[c["check"]]["since"]  # the merge carries it on otherwise
            checks.append(c)
        if checks or e.get("health"):
            status = max((c["status"] for c in checks), key=SEVERITY.get, default="ok")
            e["health"] = {**health, "status": status, "checks": checks}
    return counts


def extract_versions(ctx: Ctx, out: ExtractResult) -> int:
    records = _records(ctx)  # not installed: the collection is not there (skipped)
    catalogue = Catalogue(records)
    info = ctx.transport.get("/services/server/info")
    splunk = (
        content((info.get("entry") or [{}])[0]).get("version") if isinstance(info, dict) else None
    )

    matched = updates = archived = 0
    catalog_app: dict[str, Any] | None = None
    for e in iter_entries(ctx.transport, "/services/apps/local"):
        c = content(e)
        name = e["name"]
        if name == APP:
            catalog_app = c
        facts = catalogue.facts(name, c.get("version"), splunk, c.get("label"))
        if facts is None:
            continue
        add_global(
            ctx,
            out,
            "app",
            name,
            displayName=c.get("label"),
            properties={"version": c.get("version"), "splunkbase": facts},
        )
        matched += 1
        updates += bool(facts.get("updateAvailable"))
        archived += bool(facts.get("archived"))

    # The catalogue's own summary, on the Splunkbase Version Catalog app.
    checked = max((to_int(r.get("last_checked")) or 0 for r in records), default=0)
    summary = {
        "apps": len(records),
        "installedHere": matched,
        "updatesAvailable": updates,
        "archived": archived,
        "lastChecked": epoch_to_iso(checked) if checked else None,
    }
    if catalog_app is not None:
        add_global(
            ctx,
            out,
            "app",
            APP,
            displayName=catalog_app.get("label"),
            properties={
                "version": catalog_app.get("version"),
                "splunkbaseCatalog": {k: v for k, v in summary.items() if v is not None},
            },
        )
    if not records:  # installed, but its input has not run: nothing to compare with
        raise EndpointNotFound(
            "the Splunkbase Version Catalog app's catalogue is empty (enable its input)"
        )
    return matched


EXTRACTORS = {"versions": extract_versions}


def extract(transport, instance: str) -> ExtractResult:
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), EXTRACTORS, "splunkbase", out)
    return out
