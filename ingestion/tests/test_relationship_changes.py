"""A build's changes list the relationships gained and lost (R-17)."""

from __future__ import annotations

from delvecat_ingest.bundle import relationship_changes


def ent(i, t):
    return {"id": i, "type": t, "name": i}


def test_gained_and_lost_relationships_are_counted_and_listed():
    ents = [
        ent("r", "role"),
        ent("web", "index"),
        ent("pci", "index"),
        ent("q", "adhocSearch"),
        ent("s", "savedSearch"),
    ]
    previous = {
        "entities": ents,
        "edges": [
            {"from": "r", "type": "grantsAccess", "to": "web"},
            {"from": "q", "type": "reads", "to": "web"},
        ],
    }
    edges = [
        {"from": "r", "type": "grantsAccess", "to": "pci"},  # the role can now search pci
        {"from": "q", "type": "reads", "to": "pci"},  # an ad-hoc search: not a change
        {"from": "s", "type": "readsField", "to": "web"},  # field level: quiet
    ]
    changes: dict = {}
    relationship_changes(changes, ents, edges, previous)
    rel = changes["relationships"]
    assert rel["counts"] == {"grantsAccess": {"added": 1, "removed": 1}}
    assert rel["added"] == [{"from": "r", "type": "grantsAccess", "to": "pci"}]
    assert rel["removed"] == [{"from": "r", "type": "grantsAccess", "to": "web"}]


def test_nothing_changed_adds_nothing():
    changes: dict = {}
    relationship_changes(changes, [], [], {"entities": [], "edges": []})
    assert changes == {}


def test_a_previous_catalog_read_as_tables_compares_the_same(tmp_path):
    """The catalog a build replaces is read with its relationships left as compact tables
    (EdgeView): the changes come out the same as with every relationship as a dict."""
    import random

    from delvecat_ingest.bundle import EdgeView, load_bundle, write_bundle

    rnd = random.Random(3)
    ents = [ent(f"r{i}", "role") for i in range(40)] + [ent(f"i{i}", "index") for i in range(60)]
    edges = sorted(
        {(f"r{rnd.randrange(40)}", "grantsAccess", f"i{rnd.randrange(60)}") for _ in range(900)}
    )
    old = [{"from": f, "type": t, "to": to, "origin": "config"} for f, t, to in edges[:700]]
    new = [{"from": f, "type": t, "to": to, "origin": "config"} for f, t, to in edges[200:]]
    prev = {
        "schemaVersion": "0.1.2",
        "generatedAt": "2026-12-01T00:00:00Z",
        "instances": [],
        "entities": ents,
        "edges": old,
        "ingestionReport": [],
    }
    write_bundle(prev, tmp_path / "prev", shard=True)
    viewed = load_bundle(tmp_path / "prev", edge_view=True)
    assert isinstance(viewed["edges"], EdgeView) and len(viewed["edges"]) == 700
    assert list(viewed["edges"]) == load_bundle(tmp_path / "prev")["edges"]
    a: dict = {}
    b: dict = {}
    relationship_changes(a, ents, new, viewed)
    relationship_changes(b, ents, new, {**prev, "edges": old})
    counts = {"grantsAccess": {"added": len(edges) - 700, "removed": 200}}
    assert a == b and a["relationships"]["counts"] == counts
