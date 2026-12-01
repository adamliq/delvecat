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
