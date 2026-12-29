"""Lineage resolution as Splunk does it: the owner's private macro before the app's, eval
macros evaluated, and the action.summary_index flag."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk import knowledge
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.lineage import MacroLibrary, derive
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.transport import EndpointNotFound


def _macro(app, name, sharing, owner="nobody", definition=None, **props):
    return entity(
        id=f"i:macro:{app}/{name}/{sharing}",
        type="macro",
        name=name,
        instance="i",
        app=app,
        sharing=sharing,
        owner=owner,
        properties={"definition": definition or f"index={sharing}", **props},
    )


def test_private_macro_of_the_owner_comes_before_the_app_one():
    lib = MacroLibrary(
        [_macro("a", "m", "global"), _macro("a", "m", "app"), _macro("a", "m", "user", "jo")]
    )
    assert lib.visible("m", "a", owner="jo")["sharing"] == "user"
    assert lib.visible("m", "a", owner="kim")["sharing"] == "app"
    assert lib.visible("m", "a")["sharing"] == "app"
    assert lib.visible("m", "z")["sharing"] == "global"


def test_private_search_expands_its_owners_macro():
    search = entity(
        id="i:savedSearch:a/s",
        type="savedSearch",
        name="s",
        instance="i",
        app="a",
        sharing="user",
        owner="jo",
        properties={"search": "`m` | stats count"},
    )
    macros = [_macro("a", "m", "app"), _macro("a", "m", "user", "jo")]
    refs = derive([*macros, search])
    reads = {r.target.name for r in refs if r.known == search["id"] and r.edge_type == "reads"}
    assert reads == {"user"}


def test_eval_macro_body_lineage_reads_its_result():
    m = _macro("a", "web_idx", "app", definition='"index=web"', isEval=True)
    search = entity(
        id="i:savedSearch:a/s",
        type="savedSearch",
        name="s",
        instance="i",
        app="a",
        sharing="app",
        owner="nobody",
        properties={"search": "`web_idx` | stats count"},
    )
    refs = derive([m, search])
    assert ("index", "web") in {
        (r.target.type, r.target.name) for r in refs if r.known == search["id"]
    }
    assert "implicitIndex" not in (search.get("lineage") or {})
    # The macro itself reads what its result names.
    assert ("index", "web") in {(r.target.type, r.target.name) for r in refs if r.known == m["id"]}


ROUTES = {
    "/servicesNS/-/-/saved/searches": [
        {
            "name": "Hourly rollup",
            "acl": {"app": "search", "owner": "nobody", "sharing": "app"},
            "content": {
                "search": "index=web | stats count by host",
                # Flag set, but "actions" does not list the action (as in a conf file).
                "actions": "",
                "action.summary_index": "1",
                "action.summary_index._name": "rollups",
            },
        }
    ]
}


class Mem:
    def get(self, path, params=None):
        if path not in ROUTES:
            raise EndpointNotFound(path)
        return {"entry": ROUTES[path]}


def test_summary_index_flag_alone_writes_the_summary_index():
    out = ExtractResult()
    knowledge.extract_saved_searches(Ctx(Mem(), "sh"), out)
    writes = [(r.target.type, r.target.name) for r in out.refs if r.edge_type == "writes"]
    assert writes == [("index", "rollups")]
