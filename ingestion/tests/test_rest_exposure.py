"""REST definitions and the Splunk Web rules that expose them: route resolution, pattern
matching, methods, and the relationship rows (the handover's worked example first)."""

from __future__ import annotations

from delvecat_ingest.confparse import parse_conf
from delvecat_ingest.rest_exposure import (
    check_pattern,
    evaluate,
    normalise_methods,
    pattern_matches,
    relative_path,
    resolve_routes,
)

RESTMAP = """
[admin:catalogue]
match = /example
members = assets

[admin_external:assets]
handlerfile = assets.py
handleractions = list, edit
"""
WEB = """
[expose:asset_collection]
pattern = example/assets

[expose:asset_detail]
pattern = example/assets/*
methods = GET,POST
"""


def rest_records(text: str, app: str = "catalogue_app") -> list[dict]:
    conf = parse_conf(text)
    return [
        {"app": app, "owner": "nobody", "stanza": k, "settings": v}
        for k, v in conf.items()
        if k != "default"
    ]


def web_records(text: str, app: str = "catalogue_app") -> list[dict]:
    conf = parse_conf(text)
    return [
        {
            "app": app,
            "owner": "nobody",
            "stanza": k,
            "pattern": v.get("pattern"),
            "methods": v.get("methods"),
        }
        for k, v in conf.items()
        if k.startswith("expose:")
    ]


def match_of(rules: list[dict], path: str) -> list[tuple[str, list[str]]]:
    out = []
    for w in rules:
        methods, _, _ = normalise_methods(w.get("methods"))
        if pattern_matches(w["pattern"], path):
            out.append((w["stanza"].split(":", 1)[1], methods))
    return out


def test_worked_example_member_expansion_and_handler():
    defs = resolve_routes(rest_records(RESTMAP))
    admin = next(d for d in defs if d["stanza"] == "admin:catalogue")
    assert [r["path"] for r in admin["routes"]] == ["example/assets"]
    assert admin["routes"][0]["handler"] == {
        "app": "catalogue_app",
        "stanza": "admin_external:assets",
    }
    handler = next(d for d in defs if d["stanza"] == "admin_external:assets")
    assert handler["kind"] == "admin_external" and handler["routes"] == []  # no URL of its own


def test_worked_example_candidate_paths():
    rules = web_records(WEB)
    assert match_of(rules, "example/assets") == [("asset_collection", ["GET"])]
    assert match_of(rules, "example/assets/42") == [("asset_detail", ["GET", "POST"])]
    assert match_of(rules, "example/assets/42/history") == []
    assert match_of(rules, "example/assets2") == []


def test_worked_example_relationships_do_not_invent_child_routes():
    out = evaluate(rest_records(RESTMAP), web_records(WEB))
    rows = [(r.get("path"), r.get("webStanza"), r["status"], r.get("methods")) for r in out["rows"]]
    assert rows == [
        ("example/assets", "expose:asset_collection", "exact", ["GET"]),
        # The detail rule matches no observed route: a wildcard is no deployed child route.
        (None, "expose:asset_detail", "noRestDefinition", ["GET", "POST"]),
    ]
    collection = out["rows"][0]
    assert (
        collection["methodSource"] == "default"
        and collection["handler"]["stanza"] == "admin_external:assets"
    )


def test_double_star_matches_zero_and_many_levels():
    assert pattern_matches("example/**", "example")
    assert pattern_matches("example/**", "example/a")
    assert pattern_matches("example/**", "example/a/b/c")
    assert pattern_matches("example/**/history", "example/history")
    assert pattern_matches("example/**/history", "example/a/b/history")
    assert not pattern_matches("example/**/history", "example/a/b")
    assert not pattern_matches("example/**", "other/a")


def test_single_star_prefix_and_literals():
    assert pattern_matches("a/*/c", "a/b/c")
    assert not pattern_matches("a/*/c", "a/c")
    assert not pattern_matches("a/*/c", "a/b/x/c")
    assert pattern_matches("a/asset*", "a/assets")
    assert pattern_matches("a/asset*", "a/asset")
    assert not pattern_matches("a/asset*", "a/xasset")
    # Literal characters are not regular expression syntax; case is kept.
    assert not pattern_matches("a/b.c", "a/bxc")
    assert pattern_matches("a/b.c", "a/b.c")
    assert not pattern_matches("Example/assets", "example/assets")


def test_overlapping_rules_are_all_kept():
    web = web_records(
        """
[expose:exact]
pattern = example/assets
[expose:any]
pattern = example/*
methods = post , get,GET
[expose:deep]
pattern = **
"""
    )
    out = evaluate(rest_records(RESTMAP), web)
    hits = [(r["webStanza"], r["status"], r["methods"]) for r in out["rows"] if r.get("path")]
    assert hits == [
        ("expose:exact", "exact", ["GET"]),
        ("expose:any", "wildcard", ["POST", "GET"]),
        ("expose:deep", "wildcard", ["GET"]),
    ]


def test_unresolved_members_and_dynamic_expressions():
    rest = rest_records(
        """
[admin:group]
match = /things
members = known, missing
[admin_external:known]
handlerfile = known.py
[script:dynamic]
match = /things/<name>/history
[script:nomatch]
handler = x.Handler
[eai:something]
match = /eai
"""
    )
    out = evaluate(rest, [])
    group = next(d for d in out["definitions"] if d["stanza"] == "admin:group")
    assert group["unresolvedMembers"] == ["missing"]
    assert [r["path"] for r in group["routes"]] == ["things/known", "things/missing"]
    statuses = {(r["restStanza"], r.get("path")): (r["status"], r["reason"]) for r in out["rows"]}
    assert statuses[("admin:group", "things/known")][0] == "noWebMatch"
    assert statuses[("admin:group", "things/missing")][0] == "noWebMatch"
    assert group["routes"][1]["warnings"] == ["no [admin_external:missing] handler observed"]
    assert statuses[("script:dynamic", "things/<name>/history")][0] == "indeterminate"
    assert statuses[("script:nomatch", None)] == ("indeterminate", "no match: the route is unknown")
    assert statuses[("eai:something", None)][0] == "indeterminate"


def test_admin_handler_in_another_app_is_found_and_cross_app_rules_flagged():
    rest = rest_records("[admin:g]\nmatch=/g\nmembers=m\n", app="a1") + rest_records(
        "[admin_external:m]\nhandlerfile=m.py\n", app="a2"
    )
    out = evaluate(rest, web_records("[expose:m]\npattern = g/m\n", app="a3"))
    row = out["rows"][0]
    assert row["handler"] == {"app": "a2", "stanza": "admin_external:m"}
    assert row["crossApp"] is True and row["restApp"] == "a1" and row["webApp"] == "a3"
    assert "another app" in row["reason"]


def test_coverage_turns_absence_into_indeterminate():
    out = evaluate(rest_records(RESTMAP), web_records(WEB), web_coverage="denied")
    route = next(r for r in out["rows"] if r.get("path") == "example/assets")
    assert route["status"] == "exact"  # an observed match stays a match
    rest_only = evaluate(rest_records("[script:x]\nmatch=/x\n"), [], web_coverage="denied")
    assert rest_only["rows"][0]["status"] == "indeterminate"
    assert "denied" in rest_only["rows"][0]["reason"]
    web_only = evaluate([], web_records(WEB), rest_coverage="partial")
    assert {r["status"] for r in web_only["rows"]} == {"indeterminate"}


def test_paths_relative_to_services_keep_namespace_evidence():
    assert relative_path("/example") == ("example", None)
    assert relative_path("/services/example/assets") == ("example/assets", None)
    assert relative_path("/servicesNS/nobody/myapp/example") == (
        "example",
        {"owner": "nobody", "app": "myapp"},
    )
    assert relative_path("/Example/Path/") == ("Example/Path", None)


def test_invalid_patterns_are_flagged_and_not_matched():
    assert check_pattern("/example/assets") == ["leading slash: patterns are relative to /services"]
    assert check_pattern("example/assets/") == ["trailing slash"]
    assert check_pattern("example/a*b") == ["unsupported wildcard in segment 'a*b'"]
    assert check_pattern("") == ["no pattern"]
    out = evaluate(rest_records(RESTMAP), web_records("[expose:bad]\npattern = /example/assets\n"))
    statuses = sorted((r.get("webStanza") or "", r["status"]) for r in out["rows"])
    assert statuses == [("", "noWebMatch"), ("expose:bad", "indeterminate")]


def test_methods_normalised_with_source_and_warnings():
    assert normalise_methods(None) == (["GET"], "default", [])
    assert normalise_methods(" get, Post ,GET") == (["GET", "POST"], "configured", [])
    assert normalise_methods("GET,,DEL ETE") == (
        ["GET"],
        "configured",
        ["empty method in the list", "malformed method 'DEL ETE'"],
    )
    assert normalise_methods("1") == ([], "configured", ["malformed method '1'", "no valid method"])
