"""Index access: denied indexes win, inherited grants are marked (R-18)."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk.access import drop_disallowed
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.resolve import Resolver


def ent(i, t, name, **props):
    return {"id": i, "type": t, "name": name, "properties": props}


def test_denied_indexes_win_over_allowed_patterns():
    ents = [
        ent(
            "r",
            "role",
            "analyst",
            srchIndexesDisallowed=["pci*"],
            importedSrchIndexesDisallowed=["hr"],
        ),
        ent("web", "index", "web"),
        ent("pci", "index", "pci_cards"),
        ent("hr", "index", "HR"),
    ]
    edges = [{"from": "r", "type": "grantsAccess", "to": t} for t in ("web", "pci", "hr")]
    assert [e["to"] for e in drop_disallowed(ents, edges)] == ["web"]


def test_grants_only_through_imported_roles_are_marked_inherited():
    from delvecat_ingest.connectors.splunk import access
    from delvecat_ingest.connectors.splunk.common import Ctx

    class T:
        def get(self, path, params=None):
            return {
                "entry": [
                    {
                        "name": "analyst",
                        "content": {
                            "srchIndexesAllowed": "web",
                            "imported_srchIndexesAllowed": "web;os",
                            "srchIndexesDisallowed": "pci*",
                            "imported_roles": "user",
                        },
                        "acl": {},
                    }
                ]
            }

    out = ExtractResult()
    access.extract_roles(Ctx(T(), "x"), out)
    origins = {r.target.name: r.origin for r in out.refs if r.edge_type == "grantsAccess"}
    assert origins == {"web": "config", "os": "inherited"}
    role = next(e for e in out.entities if e["type"] == "role")
    assert role["properties"]["srchIndexesDisallowed"] == ["pci*"]
    edges, _ = Resolver(
        [*out.entities, ent("x:index:web", "index", "web"), ent("x:index:os", "index", "os")]
    ).resolve(out.refs)
    assert {e["origin"] for e in edges if e["type"] == "grantsAccess"} == {"config", "inherited"}
