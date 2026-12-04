"""Ad-hoc searches as catalog objects: the most-run searches people typed, with their SPL."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.bundle import apply_versions
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.connectors.splunk.usage import (
    adhoc_name,
    adhoc_title,
    extract_adhoc_searches,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
WEB = "search index=web sourcetype=access_combined status>=500 | stats count by uri_path"


def row(search, app="search", prov="UI:Search", runs=3, users=2, last="1793943191"):
    return {"app": app, "provenance": prov, "search": f"'{search}'", "runs": str(runs),
            "users": str(users), "last": last}  # fmt: skip


class Rows(FixtureTransport):
    def __init__(self, rows):
        super().__init__(FIXTURE)
        self.rows = rows

    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "usage_adhoc_searches":
            return self.rows
        return super().search(name, spl, earliest, latest)


def _adhoc(rows):
    bundle = build_here(Rows(rows), "acme")
    return bundle, {e["id"]: e for e in bundle["entities"] if e["type"] == "adhocSearch"}


def test_searches_become_objects_with_spl_runs_users_and_lineage():
    bundle, objs = _adhoc(
        [
            row(WEB, runs=7, users=3, last="1793943191"),
            row(WEB, prov="rest", runs=2, users=1, last="1793000000"),  # same text, same app
            row("| inputlookup x.csv", prov="UI:Dashboard:web_overview", runs=40),
            row("search index=* error"),
            row("summarize action=probe id=x", prov="summary_director", runs=99),
            row("| delvecatbuild dryrun=true", prov="rest:jobs", runs=99),
        ]
    )
    oid = f"acme:adhocSearch:{adhoc_name('search', WEB)}"
    o = objs[oid]
    assert o["properties"]["search"] == WEB
    assert o["displayName"] == adhoc_title(WEB)
    assert o["usage"]["runs"] == 9 and o["usage"]["users"] == 3
    assert o["usage"]["lastUsed"].startswith("2026-11")
    assert o["properties"]["runFrom"] == ["REST API", "Search"]
    # Splunk's own searches and this app's build command are not objects.
    assert len(objs) == 2
    assert o["app"] == "search"
    # Dashboard panels belong to their dashboards, not ad-hoc objects.
    assert not any("inputlookup" in e["properties"]["search"] for e in objs.values())
    reads = {x["to"] for x in bundle["edges"] if x["from"] == oid and x["type"] == "reads"}
    assert "acme:index:web" in reads and "acme:sourcetype:access_combined" in reads
    # "index=*" typed at the search bar is not a read of every index.
    star = next(i for i, e in objs.items() if "error" in e["properties"]["search"])
    assert not [x for x in bundle["edges"] if x["from"] == star and ":index:" in x["to"]]


def test_names_are_stable_and_whitespace_insensitive():
    assert adhoc_name("search", "index=web  | stats count") == adhoc_name(
        "search", "index=web\n| stats count"
    )
    assert adhoc_name("search", WEB) != adhoc_name("other", WEB)
    assert adhoc_title("a" * 200).endswith("…") and len(adhoc_title("a" * 200)) == 90


def test_searches_differing_only_in_whitespace_are_one_object():
    """Named by the text with its whitespace collapsed, so counted that way too."""
    spaced = "search index=web  sourcetype=access_combined status>=500\n| stats count by uri_path"
    out = ExtractResult()
    rows = [
        row(spaced, runs=40, users=2, last="1793000000"),
        row(WEB, prov="rest", runs=25, users=3, last="1793943191"),
        row(WEB, app="other", runs=1),  # another app: another object
    ]
    extract_adhoc_searches(Ctx(Rows(rows), "acme", Options()), out)
    found = [e for e in out.entities if e["type"] == "adhocSearch"]
    objs = {e["id"]: e for e in found}
    assert len(found) == len(objs) == 2  # no two objects share an id
    o = objs[f"acme:adhocSearch:{adhoc_name('search', WEB)}"]
    assert o["usage"] == {"runs": 65, "users": 3, "lastUsed": "2026-11-06T05:33:11Z"}
    assert o["properties"]["search"] == spaced  # as most often typed
    assert o["properties"]["runFrom"] == ["REST API", "Search"]


def test_only_the_most_run_are_kept():
    rows = [row(f"index=web {i}", runs=i) for i in range(1, 6)]
    out = ExtractResult()
    extract_adhoc_searches(Ctx(Rows(rows), "acme", Options(adhoc_objects=2)), out)
    assert sorted(e["usage"]["runs"] for e in out.entities if e["type"] == "adhocSearch") == [4, 5]
    assert len(out.adhoc_searches) == 5  # all still count towards the objects they use
    out = ExtractResult()
    extract_adhoc_searches(Ctx(Rows(rows), "acme", Options(adhoc_objects=0)), out)
    assert not out.entities


def test_ad_hoc_searches_are_not_reported_as_changes():
    bundle, objs = _adhoc([row(WEB)])
    previous = {**bundle, "entities": [e for e in bundle["entities"] if e["id"] not in objs]}
    old = {"id": "acme:adhocSearch:old", "type": "adhocSearch", "name": "old"}
    previous["entities"].append(old)
    changes = apply_versions(bundle["entities"], "2026-11-24T00:00:00Z", previous)
    assert not set(changes["added"]) & set(objs)
    assert not [r for r in changes["removed"] if r["type"] == "adhocSearch"]


def test_types_collected_for_the_first_time_are_not_changes():
    bundle, _ = _adhoc([row(WEB)])
    previous = {**bundle, "entities": [e for e in bundle["entities"] if e["type"] != "timeRange"]}
    previous["entities"] = [e for e in previous["entities"] if e["name"] != "acme_web"]
    changes = apply_versions(bundle["entities"], "2026-11-24T00:00:00Z", previous)
    added = {i.split(":")[1] for i in changes["added"]}
    assert "timeRange" not in added and "app" in added  # a known type still counts


def test_public_profile_drops_the_typed_text():
    bundle, objs = _adhoc([row(WEB)])
    counts = redact_bundle(bundle, load_profile("public"), salt="s")
    o = next(e for e in bundle["entities"] if e["type"] == "adhocSearch")
    assert "search" not in o.get("properties", {})
    assert o["displayName"] == "Ad-hoc search in search"
    assert counts["adhocSearches"] == 1
    assert any(x["from"] == o["id"] for x in bundle["edges"])  # what it reads stays

    bundle, _ = _adhoc([row(WEB)])
    redact_bundle(bundle, load_profile("internal"))
    o = next(e for e in bundle["entities"] if e["type"] == "adhocSearch")
    assert o["properties"]["search"] == WEB


def test_splunk_apps_searches_count_but_are_not_objects_unless_asked():
    rows = [row("| rest /services/server/info", app="splunk_monitoring_console", runs=50), row(WEB)]
    out = ExtractResult()
    extract_adhoc_searches(Ctx(Rows(rows), "acme", Options()), out)
    assert [e["app"] for e in out.entities if e["type"] == "adhocSearch"] == ["search"]
    assert len(out.adhoc_searches) == 2  # both still count for usage
    out = ExtractResult()
    extract_adhoc_searches(Ctx(Rows(rows), "acme", Options(adhoc_splunk_apps=True)), out)
    assert len([e for e in out.entities if e["type"] == "adhocSearch"]) == 2


def test_modified_objects_record_what_changed():
    from delvecat_ingest.bundle import property_diff

    props = {"search": "index=a", "cron": "0 * * * *", "observed": {"n": 1}}
    old = {"id": "x", "type": "savedSearch", "name": "s", "owner": "ann", "version": 1,
           "properties": props}  # fmt: skip
    new = {"id": "x", "type": "savedSearch", "name": "s", "owner": "bob", "version": 2,
           "properties": {"search": "index=b " + "x" * 400, "observed": {"n": 2}}}  # fmt: skip
    rows = {r["key"]: r for r in property_diff(old, new)}
    assert set(rows) == {"owner", "properties.search", "properties.cron"}
    assert rows["owner"] == {"key": "owner", "before": "ann", "after": "bob"}
    assert rows["properties.cron"]["after"] is None
    assert len(rows["properties.search"]["after"]) == 300

    bundle, _ = _adhoc([row(WEB)])
    previous = json.loads(json.dumps(bundle))
    target = next(e for e in previous["entities"] if e["type"] == "macro")
    target.setdefault("properties", {})["definition"] = "index=old"
    target.pop("contentHash", None)
    changes = apply_versions(bundle["entities"], "2026-11-24T00:00:00Z", previous)
    assert target["id"] in changes["modified"]
    assert changes["details"][target["id"]][0]["before"] == "index=old"
    bundle["changes"] = changes
    redact_bundle(bundle, load_profile("internal"))
    assert "details" not in bundle["changes"]


def test_long_searches_are_kept_whole_for_lineage():
    # What a search writes is often at its end: past 10,000 characters it used to be cut off.
    long = WEB + ' | eval note="' + "x" * 12000 + '" | outputlookup web_errors.csv'
    bundle, objs = _adhoc([row(long)])
    oid = f"acme:adhocSearch:{adhoc_name('search', long)}"
    props = objs[oid]["properties"]
    assert props["search"] == long and not props.get("truncated")
    writes = {x["to"] for x in bundle["edges"] if x["from"] == oid and x["type"] == "writes"}
    assert any("web_errors.csv" in w for w in writes), writes


class Spl(Rows):
    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "usage_adhoc_searches":
            self.spl = spl
        return super().search(name, spl, earliest, latest)


def test_text_is_read_from_the_audit_event_and_the_cap_is_reported():
    """Splunk's search field is cut at a quote inside the search and past 10,240 characters;
    the text is taken from the event itself, as a real _audit event writes it."""
    import re

    from delvecat_ingest.connectors.splunk.usage import _AUDIT_TEXT_RE

    t = Spl([row(WEB), row("search index=main")])
    n = extract_adhoc_searches(Ctx(t, "acme", Options(max_adhoc_searches=2)), ExtractResult())
    assert "replace(_raw," in t.spl and 'where NOT like(search, "%delvecat-ingest%")' in t.spl
    assert n[0] == 2 and "2 most-run" in n[1]  # partial: there may be more
    assert extract_adhoc_searches(Ctx(t, "acme", Options()), ExtractResult()) == 2
    text = "search index=main user=\"o'brien\" msg='x' | eval a=\"it's\" | stats count"
    raw = (
        "Audit:[timestamp=12-04-2026 04:03:26.698, user=admin, action=search, info=completed, "
        f"roles='admin+power+user', search='{text}', is_federated_search=0, "
        "is_fsh_remote_search=0]"
    )
    pattern = _AUDIT_TEXT_RE.replace("(?s)", "")
    assert re.match(pattern, raw, re.S).group(1) == text
    older = f"Audit:[user=admin, action=search, info=completed, search='{text}']"
    assert re.match(pattern, older, re.S).group(1) == text
