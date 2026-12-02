"""A Splunk user owns the knowledge objects whose owner it is (``owns``)."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.bundle import owner_edges
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def ent(id_, **kw):
    instance, type_, name = id_.split(":", 2)
    return {"id": id_, "type": type_, "name": name, "instance": instance, **kw}


def test_owner_edges():
    entities = [
        ent("sh:user:jlee"),
        ent("sh:user:admin"),
        ent("sh:savedSearch:search/Daily", app="search", owner="jlee"),
        ent("sh:macro:search/m", app="search", owner="nobody"),  # not a person
        ent("sh:dashboard:search/d", app="search", owner="gone"),  # no such user
        ent("emea:lookup:search/l", app="search", owner="jlee"),  # another stack's jlee
        ent("sh:index:main", owner="admin"),  # not a knowledge object (no app)
        ent("sh:user:x", app="search", owner="admin"),
    ]
    assert owner_edges(entities) == [
        {
            "from": "sh:user:jlee",
            "to": "sh:savedSearch:search/Daily",
            "type": "owns",
            "origin": "config",
        }
    ]


def test_build_links_owners_to_what_they_own():
    b = build_here(FixtureTransport(FIXTURE), "acme")
    owns = {(e["from"], e["to"]) for e in b["edges"] if e["type"] == "owns"}
    by_id = {e["id"]: e for e in b["entities"]}
    assert owns and all(by_id[t].get("owner") == by_id[f]["name"] for f, t in owns)
    assert {f for f, _ in owns} >= {"acme:user:admin", "acme:user:jlee"}
