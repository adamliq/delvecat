"""Collecting REST definitions and Splunk Web exposure from a stack: pagination and coverage,
web.conf filtered to expose rules, catalog objects and links, and the previous snapshot
kept when a source fails."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.connectors.splunk.rest_exposure import SOURCES, collect
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import EndpointForbidden, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
PARTS = {"restExposure"}


def entry(name: str, app: str = "a", **content):
    return {
        "name": name,
        "acl": {"app": app, "owner": "nobody", "sharing": "app"},
        "content": content,
    }


class Pages:
    """A transport answering one endpoint from a list of pages (by offset)."""

    def __init__(self, pages, total, messages=None):
        self.pages, self.total, self.messages, self.calls = pages, total, messages or [], []

    def get(self, path, params=None):
        self.calls.append((path, dict(params or {})))
        n = sum(1 for c in self.calls if c[0] == path) - 1
        page = self.pages[min(n, len(self.pages) - 1)]
        return {
            "entry": page,
            "paging": {"total": self.total, "offset": params.get("offset")},
            "messages": self.messages,
        }


def test_collect_follows_pages_with_explicit_offsets():
    t = Pages([[entry("a")], [entry("b")], [entry("c")]], total=3)
    rows, cov = collect(t, "/x")
    assert [r["name"] for r in rows] == ["a", "b", "c"]
    assert [c[1]["offset"] for c in t.calls] == [0, 1, 2]
    assert all(c[1]["output_mode"] == "json" and c[1]["count"] for c in t.calls)
    assert cov["status"] == "complete" and cov["rows"] == 3 and cov["pages"] == 3


def test_repeated_or_short_pages_are_partial():
    rows, cov = collect(Pages([[entry("a")], [entry("a")]], total=5), "/x")
    assert cov["status"] == "partial" and [r["name"] for r in rows] == ["a"]
    assert "repeats an earlier page" in cov["warnings"][0]
    rows, cov = collect(Pages([[entry("a")], []], total=5), "/x")
    assert cov["status"] == "partial" and "empty page" in cov["warnings"][0]


def test_warnings_are_kept_and_errors_make_it_partial():
    _, cov = collect(
        Pages([[entry("a")]], total=1, messages=[{"type": "WARN", "text": "some app unreadable"}]),
        "/x",
    )
    assert cov["status"] == "complete" and cov["warnings"] == ["WARN: some app unreadable"]
    _, cov = collect(
        Pages([[entry("a")]], total=1, messages=[{"type": "ERROR", "text": "bad"}]), "/x"
    )
    assert cov["status"] == "partial"


def test_denied_unavailable_failed_and_empty():
    class Deny:
        def get(self, path, params=None):
            raise EndpointForbidden(path)

    class Boom:
        def get(self, path, params=None):
            raise RuntimeError("connection reset")

    assert collect(Deny(), "/x")[1]["status"] == "denied"
    assert collect(Boom(), "/x")[1]["status"] == "failed"
    assert (
        collect(FixtureTransport(FIXTURE), "/servicesNS/-/-/configs/conf-nothing")[1]["status"]
        == "unavailable"
    )
    assert collect(Pages([[]], total=0), "/x")[1]["status"] == "empty"


def _objects(bundle, type_):
    return {e["name"]: e for e in bundle["entities"] if e["type"] == type_}


def test_build_makes_definitions_rules_and_links():
    bundle = build_here(FixtureTransport(FIXTURE), "acme", parts=PARTS)
    rest = _objects(bundle, "restDefinition")
    web = _objects(bundle, "webExposeRule")
    assert set(web) == {
        "expose:asset_collection",
        "expose:asset_detail",
        "expose:status_any_app",
        "expose:builtin_messages",
    }
    # Nothing but expose rules, and only their pattern, methods and disabled, is kept of web.conf.
    raw = json.dumps(bundle)
    assert "secret-value" not in raw and "httpport" not in raw and "pluginsPath" not in raw
    admin = rest["admin:catalogue"]
    assert admin["properties"]["routes"][0]["path"] == "example/assets"
    assert admin["properties"]["routes"][0]["handler"]["id"] == rest["admin_external:assets"]["id"]
    assert [
        (r["webStanza"], r["status"], r["methods"]) for r in admin["properties"]["exposure"]
    ] == [("expose:asset_collection", "exact", ["GET"])]
    status = rest["script:catalogue_status"]
    assert status["properties"]["capability.post"] == "edit_settings"
    assert [
        (r["webStanza"], r["status"], r["crossApp"]) for r in status["properties"]["exposure"]
    ] == [("expose:status_any_app", "wildcard", True)]
    assert web["expose:status_any_app"]["properties"]["methodsNormalised"] == ["GET", "POST"]
    assert (
        web["expose:builtin_messages"]["properties"]["exposure"][0]["status"] == "noRestDefinition"
    )
    assert rest["eai:conf-web"]["properties"]["exposure"][0]["status"] == "indeterminate"
    assert rest["eai:conf-web"]["properties"]["classified"] is False
    edges = {(e["from"], e["to"], e["type"]) for e in bundle["edges"]}
    assert (web["expose:asset_collection"]["id"], admin["id"], "grantsAccess") in edges
    assert (admin["id"], rest["admin_external:assets"]["id"], "uses") in edges
    cov = bundle["instances"][0]["properties"]["restExposure"]
    assert (
        cov["sources"]["restmap"]["status"] == "complete"
        and cov["sources"]["web"]["status"] == "complete"
    )
    assert cov["sources"]["web"]["rows"] == 4  # expose stanzas only
    assert cov["sources"]["restmap"]["respondedBy"]
    assert cov["snapshotId"].startswith("acme@")


def test_no_request_goes_to_a_discovered_route():
    class Noting(FixtureTransport):
        seen: list[str] = []

        def get(self, path, params=None):
            self.seen.append(path)
            return super().get(path, params)

    t = Noting(FIXTURE)
    build_here(t, "acme", parts=PARTS)
    assert set(t.seen) <= {*SOURCES.values(), "/services/server/info"}


class DenyWeb(FixtureTransport):
    def get(self, path, params=None):
        if path == SOURCES["web"]:
            raise EndpointForbidden(path)
        return super().get(path, params)


def test_denied_web_reads_make_absences_indeterminate():
    bundle = build_here(DenyWeb(FIXTURE), "acme", parts=PARTS)
    rest = _objects(bundle, "restDefinition")
    assert _objects(bundle, "webExposeRule") == {}
    assert {r["status"] for r in rest["admin:catalogue"]["properties"]["exposure"]} == {
        "indeterminate"
    }
    cov = bundle["instances"][0]["properties"]["restExposure"]["sources"]
    assert cov["web"]["status"] == "denied" and "403" in cov["web"]["error"]
    report = next(r for r in bundle["ingestionReport"] if r["connector"] == "splunk.restExposure")
    assert report["status"] == "partial" and "web.conf denied" in report["message"]


def test_failed_refresh_keeps_the_previous_successful_snapshot():
    good = build_here(FixtureTransport(FIXTURE), "acme", parts=PARTS)
    then = good["instances"][0]["properties"]["restExposure"]["observedAt"]
    again = build_here(DenyWeb(FIXTURE), "acme", parts=PARTS, previous=copy.deepcopy(good))
    assert set(_objects(again, "webExposeRule")) == set(_objects(good, "webExposeRule"))
    shown = again["instances"][0]["properties"]["restExposure"]
    assert shown["carried"] is True and shown["observedAt"] == then
    assert shown["lastAttempt"]["failed"] == ["web"]
    assert shown["lastAttempt"]["sources"]["web"]["status"] == "denied"
    assert any(e["type"] == "grantsAccess" for e in again["edges"])
    # A failure with nothing successful before shows what was read, marked indeterminate.
    alone = build_here(DenyWeb(FIXTURE), "acme", parts=PARTS)
    assert "carried" not in alone["instances"][0]["properties"]["restExposure"]


def test_the_same_stanzas_on_two_stacks_stay_apart():
    a = build_here(FixtureTransport(FIXTURE), "es", parts=PARTS)
    b = build_here(FixtureTransport(FIXTURE), "adhoc", parts=PARTS)
    ida = {e["id"] for e in a["entities"] if e["type"] == "restDefinition"}
    idb = {e["id"] for e in b["entities"] if e["type"] == "restDefinition"}
    assert ida and not ida & idb
    for bundle, inst in ((a, "es"), (b, "adhoc")):
        for e in bundle["entities"]:
            for row in (e.get("properties") or {}).get("exposure") or []:
                for key in ("restId", "webId"):
                    assert key not in row or row[key].startswith(f"{inst}:")
