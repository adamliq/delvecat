from delvecat_ingest.model import Ref, Target
from delvecat_ingest.resolve import Resolver, splunk_wildcard_match


def ent(type_, name, app=None, sharing=None):
    e = {"id": f"i:{type_}:{app + '/' if app else ''}{name}", "type": type_, "name": name}
    if app:
        e["app"] = app
    if sharing:
        e["sharing"] = sharing
    return e


def test_wildcards_follow_splunk_internal_index_rules():
    assert splunk_wildcard_match("*", "web")
    assert not splunk_wildcard_match("*", "_internal")
    assert splunk_wildcard_match("_*", "_audit")
    assert splunk_wildcard_match("web*", "web_prod")
    assert not splunk_wildcard_match("web*", "summary_web")


def test_pattern_refs_expand_to_every_match():
    r = Resolver([ent("index", n) for n in ("web", "web_prod", "_internal", "fw")])
    edges, unresolved = r.resolve(
        [Ref("i:role:a", Target("index", "web*", pattern=True), "grantsAccess")]
    )
    assert sorted(e["to"] for e in edges) == ["i:index:web", "i:index:web_prod"]
    assert unresolved == []


def test_knowledge_objects_prefer_same_app_then_global():
    entities = [
        ent("transform", "kv", "app_a", "app"),
        ent("transform", "kv", "ta", "global"),
        ent("transform", "kv", "app_c", "app"),
    ]
    r = Resolver(entities)
    assert [e["app"] for e in r.candidates(Target("transform", "kv", "app_a"))] == ["app_a"]
    assert [e["app"] for e in r.candidates(Target("transform", "kv", "other"))] == ["ta"]


def test_reverse_refs_and_unresolved():
    r = Resolver([ent("sourcetype", "acme:fw")])
    edges, unresolved = r.resolve(
        [
            Ref("i:fieldAlias:x", Target("sourcetype", "acme:fw"), "uses", known_is_from=False),
            Ref("i:input:y", Target("index", "missing"), "feeds"),
        ]
    )
    assert edges == [
        {"from": "i:sourcetype:acme:fw", "to": "i:fieldAlias:x", "type": "uses", "origin": "config"}
    ]
    assert [u.target.name for u in unresolved] == ["missing"]


def test_index_and_sourcetype_names_match_in_any_case():
    # Splunk compares index=, sourcetype=, source= and host= values without case.
    r = Resolver(
        [ent("index", "web"), ent("sourcetype", "access_combined"), ent("index", "_internal")]
    )
    assert [e["name"] for e in r.candidates(Target("index", "Web"))] == ["web"]
    assert [e["name"] for e in r.candidates(Target("sourcetype", "Access_Combined"))] == [
        "access_combined"
    ]
    # Wildcards too, and "*" still does not reach internal indexes.
    assert [e["name"] for e in r.candidates(Target("index", "WE*", pattern=True))] == ["web"]
    assert [e["name"] for e in r.candidates(Target("index", "*", pattern=True))] == ["web"]
    assert [e["name"] for e in r.candidates(Target("index", "_INT*", pattern=True))] == [
        "_internal"
    ]
    # The exact name wins when both spellings exist.
    r = Resolver([ent("index", "web"), ent("index", "Web")])
    assert [e["name"] for e in r.candidates(Target("index", "Web"))] == ["Web"]
    # Other types keep their case: a lookup named Hosts is not hosts.
    r = Resolver([ent("transform", "hosts")])
    assert r.candidates(Target("transform", "Hosts")) == []


def test_case_insensitive_wildcard_helper():
    assert not splunk_wildcard_match("WEB*", "web_prod")
    assert splunk_wildcard_match("WEB*", "web_prod", ignore_case=True)
    assert not splunk_wildcard_match("*", "_audit", ignore_case=True)


def test_private_object_of_the_owner_wins_over_the_app_one():
    def ko(sharing, owner):
        e = ent("lookup", "hosts", "app_a", sharing)
        e["id"] += f"/{sharing}"
        e["owner"] = owner
        return e

    # The app-shared one listed first: Splunk still runs the owner's private one.
    entities = [ko("global", "nobody"), ko("app", "nobody"), ko("user", "jo")]
    r = Resolver(entities)

    def pick(owner):
        t = Target("lookup", "hosts", "app_a", visible_only=True, owner=owner)
        return [e["sharing"] for e in r.candidates(t)]

    assert pick("jo") == ["user"]
    assert pick("someone") == ["app"]  # not jo's private one
    r = Resolver([ko("global", "nobody"), ko("user", "jo")])
    assert [
        e["sharing"]
        for e in r.candidates(Target("lookup", "hosts", "app_a", visible_only=True, owner="x"))
    ] == ["global"]
