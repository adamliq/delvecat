"""evaluate_health is a shared context (worked out once per catalog) and per-object checks.
These tests hold the split in place: the pieces give what the whole gives, other modules'
checks come after this module's own, and the entry point stays small."""

import ast
import copy
import inspect
from pathlib import Path

from delvecat_ingest import health
from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import splunk
from delvecat_ingest.health import (
    _disabled_health,
    _edge_maps,
    _entity_checks,
    _health_context,
    evaluate_health,
)
from delvecat_ingest.model import entity
from delvecat_ingest.transport import FixtureTransport

RECORDED = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _recorded():
    result = splunk.extract(FixtureTransport(RECORDED), "dev")
    b = assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}], result)
    return b["entities"], b["edges"], result.as_of


def test_pieces_give_what_evaluate_health_gives():
    entities, edges, as_of = _recorded()
    whole = copy.deepcopy(entities)
    evaluate_health(whole, as_of, None, edges, {"usageSavedSearches"}, [])
    parts = copy.deepcopy(entities)
    ctx = _health_context(parts, as_of, None, edges, {"usageSavedSearches"}, [])
    for e in parts:
        if e.get("disabled"):
            _disabled_health(e)
            continue
        got = _entity_checks(e, ctx)
        if got:
            worst = max(got, key=lambda c: health.SEVERITY[c["status"]])["status"]
            e["health"] = {"status": worst, "checks": got}
        else:
            e.pop("health", None)
    assert [e.get("health") for e in parts] == [e.get("health") for e in whole]
    assert sum(1 for e in whole if e.get("health")) > 10


def test_other_modules_checks_come_after_own():
    role = entity(
        id="i:role:power2",
        type="role",
        name="power2",
        instance="i",
        properties={"capabilities": ["edit_roles_grantable", "admin_all_objects"]},
    )
    ctx = _health_context([role], "2026-11-06T12:00:00Z", None, [], None, None)
    # What another module (RBA, ES 8, ...) found for it is added after the role's own.
    ctx.found = ({role["id"]: [{"check": "fromElsewhere", "status": "info", "message": "x"}]},)
    got = [c["check"] for c in _entity_checks(role, ctx)]
    assert got[-1] == "fromElsewhere"
    assert "riskyCapability" in got[:-1]


def test_disabled_token_still_sent_to_is_flagged():
    tok = entity(id="i:input:t", type="input", name="t", instance="i", disabled=True)
    tok["usage"] = {"hecRequestsToDisabled": 1200}
    tok["health"] = {"status": "critical", "checks": []}
    _disabled_health(tok)
    assert tok["health"]["checks"][0]["check"] == "hecDisabledInUse"
    assert "1,200 requests" in tok["health"]["checks"][0]["message"]
    quiet = entity(id="i:index:x", type="index", name="x", instance="i", disabled=True)
    quiet["health"] = {"status": "warning", "checks": []}
    _disabled_health(quiet)
    assert "health" not in quiet


def test_edge_maps_one_pass():
    by_id = {
        "s": entity(
            id="s", type="savedSearch", name="s", instance="i", properties={"isScheduled": True}
        ),
        "ix": entity(id="ix", type="index", name="web", instance="i"),
        "lk": entity(id="lk", type="lookup", name="l.csv", instance="i"),
        "st": entity(id="st", type="sourcetype", name="access", instance="i"),
    }
    edges = [
        {"from": "s", "to": "ix", "type": "reads"},
        {"from": "s", "to": "lk", "type": "uses"},
    ]
    em = _edge_maps(edges, by_id, {("i", "web"): ["st"]})
    assert em.reads["s"] == {"st"}
    assert em.index_reads["s"] == ["ix"]
    assert em.readers["ix"] == [by_id["s"]]
    assert em.uses["lk"] == ["s"]


def test_entry_point_stays_small():
    """New checks go in their own functions, called from _entity_checks; new shared lookups
    in _HealthContext. A long evaluate_health again is hard to review and test."""
    tree = ast.parse(inspect.getsource(health))
    size = {
        n.name: n.end_lineno - n.lineno + 1 for n in tree.body if isinstance(n, ast.FunctionDef)
    }
    assert size["evaluate_health"] <= 40
    assert size["_entity_checks"] <= 160
