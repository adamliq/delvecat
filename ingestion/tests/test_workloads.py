"""Workload management: pools, rules and their links (connectors/splunk/workloads.py), the
checks (workload_health.py) and public redaction of the users rules name."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors.splunk import extract
from delvecat_ingest.connectors.splunk.workloads import parse_predicate
from delvecat_ingest.health import evaluate_health
from delvecat_ingest.model import entity
from delvecat_ingest.redaction import PROFILES, redact_bundle
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport
from delvecat_ingest.workload_health import workload_checks

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
PARTS = {"savedSearches", "roles", "dataModels", "workloads"}


def build():
    return extract(FixtureTransport(FIXTURE), "acme", only=PARTS)


def of(result, type_):
    return {e["name"]: e for e in result.entities if e["type"] == type_}


def test_pools_rules_and_settings_from_the_fixtures():
    out = build()
    pools, rules = of(out, "workloadPool"), of(out, "workloadRule")
    assert set(pools) == {"standard_perf", "high_perf", "limited_perf", "ingest_pool", "misc_pool"}
    sp = pools["standard_perf"]["properties"]
    assert sp["category"] == "search" and sp["cpuWeight"] == 70 and sp["memWeight"] == 70
    assert sp["defaultPool"] is True and sp["defaultCategoryPool"] is True
    assert sp["managementEnabled"] is True and sp["status"] == {
        "cpu_percent": 41.5,
        "mem_percent": 36.2,
        "searches": 9,
    }
    assert pools["ingest_pool"]["properties"]["ingestPool"] is True
    assert pools["misc_pool"]["properties"]["category"] == "misc"
    # The rules' order entry is not a rule.
    assert "workload_rules_order" not in rules and len(rules) == 7
    soc = rules["soc_detections"]["properties"]
    assert soc["pool"] == "high_perf" and soc["order"] == 1 and soc["schedule"] == "always_on"
    assert soc["apps"] == ["SplunkEnterpriseSecuritySuite", "DA-ESS-ContentUpdate"]
    day = rules["web_analysts_daytime"]["properties"]
    assert day["startTime"] == "08:00" and day["everyWeekDays"] == "1,2,3,4,5"
    assert rules["abort_long_adhoc_escu"]["properties"]["action"] == "abort"
    assert rules["move_slow_power"]["properties"]["action"] == "move"
    wm = out.instance_facts["properties"]["workloadManagement"]
    assert wm["enabled"] is True and wm["defaultPool"] == "standard_perf"
    assert wm["categories"]["ingest"] == {"cpuWeight": 20, "memWeight": 20}
    assert wm["pools"] == 5 and wm["rules"] == 7
    # Only numbers from status: no message, no path.
    assert wm["status"] == {"enabled": 1, "total_cpu_cores": 8, "total_mem_mb": 32000}
    report = next(r for r in out.reports if r["connector"] == "splunk.workloads")
    assert report["status"] == "ok"


def test_no_email_address_or_user_message_is_kept():
    out = build()
    text = repr([e for e in out.entities if e["type"].startswith("workload")])
    text += repr(out.instance_facts)
    assert "@" not in text and "jane.doe" not in text
    assert "Ask" not in text and "user_message" not in text and "cgroup" not in text
    rule = of(out, "workloadRule")["reports_service_accounts"]["properties"]
    assert rule["predicate"] == "user=svc_reports OR user=<user>"
    assert rule["users"] == ["svc_reports", "<user>"]


def test_links_rules_searches_and_roles_to_what_they_name():
    out = build()
    links = {
        (
            r.known.split(":")[1],
            r.known.rsplit(":", 1)[-1].split("/")[-1],
            r.target.type,
            r.target.name,
        )
        for r in out.refs
        if r.target.type == "workloadPool" or ":workloadRule:" in r.known
    }
    assert ("workloadRule", "soc_detections", "app", "DA-ESS-ContentUpdate") in links
    assert ("workloadRule", "soc_detections", "role", "acme_soc") in links
    assert ("workloadRule", "soc_detections", "workloadPool", "high_perf") in links
    assert ("workloadRule", "web_analysts_daytime", "index", "web") in links
    assert ("role", "acme_soc", "workloadPool", "high_perf") in links
    assert (
        "savedSearch",
        "Firewall - Denied Outbound to Rare Ports",
        "workloadPool",
        "high_perf",
    ) in links
    # NOT index=_internal is an exclusion: listed, not linked.
    assert not any(x[2:] == ("index", "_internal") for x in links)
    alert = of(out, "workloadRule")["alert_long_historical"]["properties"]
    assert alert["excludes"] == ["index=_internal"] and "indexes" not in alert


def test_parse_predicate():
    p = parse_predicate(
        'role="power" AND user=bob@example.com AND (index=web* OR app=search) '
        "AND search_type=scheduled AND runtime>=5m AND NOT role=can_delete AND index!=main"
    )
    assert p["roles"] == ["power"] and p["users"] == ["<user>"]
    assert p["indexes"] == ["web*"] and p["apps"] == ["search"]
    assert p["searchTypes"] == ["scheduled"] and p["runtime"] == ">=5m"
    assert p["excludes"] == ["role=can_delete", "index=main"]
    assert parse_predicate(None) == {}


def test_parse_predicate_bracketed_not_and_quotes():
    p = parse_predicate("NOT (role=a OR role=b) AND index=x")
    assert p["excludes"] == ["role=a", "role=b"] and p["indexes"] == ["x"] and "roles" not in p
    p = parse_predicate("index=a AND NOT(user=bob)")
    assert p["excludes"] == ["user=bob"] and "users" not in p
    p = parse_predicate('app="My App" AND NOT (index="a)b" OR role=c) AND role=d')
    assert p["apps"] == ["My App"] and p["roles"] == ["d"]
    assert p["excludes"] == ["index=a)b", "role=c"]
    # Two negations cancel; an unclosed bracket runs to the end.
    assert parse_predicate("NOT (index!=y)") == {"indexes": ["y"]}
    assert parse_predicate("NOT (app=z")["excludes"] == ["app=z"]
    # An abort rule excluding an app does not abort it.
    rule = parse_predicate("NOT (app=DA-ESS-ContentUpdate) AND runtime>1h")
    found = workload_checks(
        [
            ent("workloadPool", "p"),
            ent("workloadRule", "r", properties={"action": "abort", **rule}),
            ent("correlationSearch", "DA-ESS-ContentUpdate/D", app="DA-ESS-ContentUpdate"),
        ]
    )
    assert not found


def test_unknown_action_and_stanza_pool_names():
    class _T(FixtureTransport):
        def get(self, path, params=None):
            body = super().get(path, params)
            if path.endswith("/workloads/rules"):
                for e in body["entry"]:
                    if e["name"] == "move_slow_power":
                        e["content"]["action"] = "throttle"
            return body

    rule = of(extract(_T(FIXTURE), "acme", only=PARTS), "workloadRule")["move_slow_power"]
    assert "action" not in rule["properties"] and rule["properties"]["unknownAction"] is True
    s = ent("savedSearch", "a/S", properties={"workloadPool": "workload_pool:p"})
    assert not workload_checks([ent("workloadPool", "p"), s])


class _Missing:
    as_of = None

    def __init__(self, error):
        self.error = error

    def get(self, path, params=None):
        if "/workloads/" in path:
            raise self.error(path)
        return {"entry": []}


def test_skipped_quietly_where_workload_management_is_not_there():
    for error, words in ((EndpointNotFound, "not available"), (EndpointForbidden, "permission")):
        out = extract(_Missing(error), "cloud", only={"workloads"})
        (r,) = [r for r in out.reports if r["connector"] == "splunk.workloads"]
        assert r["status"] == "skipped" and words in r["message"]
        assert not out.entities and "workloadManagement" not in str(out.instance_facts)


class _Partial:
    """Pools answer; rules, categories, config and status do not (a missing permission)."""

    as_of = None

    def __init__(self, error):
        self.error = error
        self.fixture = FixtureTransport(FIXTURE)

    def get(self, path, params=None):
        if "/workloads/" in path and not path.endswith("/workloads/pools"):
            raise self.error(path)
        if path.endswith("/workloads/pools"):
            return self.fixture.get(path, params)
        return {"entry": []}


def test_pools_kept_when_the_other_endpoints_answer_404_or_403():
    for error in (EndpointNotFound, EndpointForbidden):
        out = extract(_Partial(error), "acme", only={"workloads"})
        (r,) = [r for r in out.reports if r["connector"] == "splunk.workloads"]
        assert r["status"] == "ok"
        assert len(of(out, "workloadPool")) == 5 and not of(out, "workloadRule")
        wm = out.instance_facts["properties"]["workloadManagement"]
        assert wm["pools"] == 5 and wm["rules"] == 0 and "enabled" not in wm


def test_findings_of_the_fixture_build():
    out = build()
    full = extract(FixtureTransport(FIXTURE), "acme", only=PARTS | {"enterpriseSecurity"})
    ents = out.entities + [e for e in full.entities if e["type"] == "correlationSearch"]
    ents = list({e["id"]: e for e in ents}.values())
    evaluate_health(ents, "2026-12-28T00:00:00Z")
    by = {
        e["id"].split(":", 2)[2]: [
            c["check"] for c in e["health"]["checks"] if c["check"].startswith("workload")
        ]
        for e in ents
        if any(
            str(c["check"]).startswith("workload")
            for c in (e.get("health") or {}).get("checks", [])
        )
    }
    assert by["acme_web/Web - Hourly Status Summary"] == ["workloadPoolMissing"]
    assert by["reports_service_accounts"] == ["workloadRulePoolMissing"]
    assert by["acme_web_analyst"] == ["workloadPoolMissing"]
    assert by["abort_runaway_escu"] == ["workloadAbortsDetections"]
    # search_type=adhoc: it cannot stop scheduled detections.
    assert "abort_long_adhoc_escu" not in by
    # The soc rule and Firewall search name pools that exist: no finding.
    assert "soc_detections" not in by


def ent(type_, name, inst="acme", **kw):
    return entity(id=f"{inst}:{type_}:{name}", type=type_, name=name, instance=inst, **kw)


def test_checks():
    entities = [
        ent("workloadPool", "standard_perf", properties={"managementEnabled": True}),
        ent("savedSearch", "web/Report", app="web", properties={"workloadPool": "gone_pool"}),
        ent("savedSearch", "web/Fine", app="web", properties={"workloadPool": "standard_perf"}),
        ent("role", "analyst", properties={"workloadPool": "nope"}),
        ent("dataModel", "web/Web", properties={"acceleration": {"workloadPool": "dm_pool"}}),
        ent("workloadRule", "r1", properties={"pool": "missing", "action": "move"}),
        ent("workloadRule", "r2", properties={"pool": "standard_perf"}),
        ent("workloadRule", "r3", properties={"action": "abort", "apps": ["SA-ES", "other"]}),
        # Ad-hoc searches only: detections are scheduled, so it cannot stop them.
        ent(
            "workloadRule",
            "r5",
            properties={"action": "abort", "apps": ["SA-ES"], "searchTypes": ["adhoc"]},
        ),
        # No app term: it matches every app's detections; a wildcard app matches too.
        ent("workloadRule", "r6", properties={"action": "abort", "runtime": ">1h"}),
        ent("workloadRule", "r7", properties={"action": "abort", "apps": ["SA-*"]}),
        # Excludes the detections' app, or scheduled searches.
        ent("workloadRule", "r8", properties={"action": "abort", "excludes": ["app=SA-ES"]}),
        ent(
            "workloadRule",
            "r9",
            properties={"action": "abort", "excludes": ["search_type=scheduled"]},
        ),
        # An action this build does not know is not a placement.
        ent("workloadRule", "r10", properties={"pool": "missing", "unknownAction": True}),
        ent("workloadRule", "r4", properties={"action": "alert", "apps": ["SA-ES"]}),
        ent("correlationSearch", "SA-ES/Det A", app="SA-ES"),
        ent("correlationSearch", "SA-ES/Det B", app="SA-ES"),
        ent("correlationSearch", "SA-ES/Off", app="SA-ES", disabled=True),
        # A stack with no pools collected: nothing is judged there.
        ent("savedSearch", "x/Y", inst="other", properties={"workloadPool": "whatever"}),
    ]
    found = workload_checks(entities)
    ids = {k: [c["check"] for c in v] for k, v in found.items()}
    assert ids == {
        "acme:savedSearch:web/Report": ["workloadPoolMissing"],
        "acme:role:analyst": ["workloadPoolMissing"],
        "acme:dataModel:web/Web": ["workloadPoolMissing"],
        "acme:workloadRule:r1": ["workloadRulePoolMissing"],
        "acme:workloadRule:r3": ["workloadAbortsDetections"],
        "acme:workloadRule:r6": ["workloadAbortsDetections"],
        "acme:workloadRule:r7": ["workloadAbortsDetections"],
    }
    assert "in any app" in found["acme:workloadRule:r6"][0]["message"]
    assert "2 enabled correlation searches" in found["acme:workloadRule:r3"][0]["message"]
    assert (
        "moves matching searches into the workload pool missing"
        in (found["acme:workloadRule:r1"][0]["message"])
    )


def test_management_off_while_pools_are_named():
    entities = [
        ent("workloadPool", "p", properties={"managementEnabled": False}),
        ent("workloadPool", "unused", properties={"managementEnabled": False}),
        ent("savedSearch", "a/S", properties={"workloadPool": "p"}),
        ent("workloadRule", "r", properties={"pool": "p"}),
    ]
    evaluate_health(entities, "2026-12-28T00:00:00Z")
    by = {e["name"]: e for e in entities}
    (c,) = by["p"]["health"]["checks"]
    assert c["check"] == "workloadManagementOff" and c["status"] == "warning"
    assert "2 objects name this pool (rule r, search S)" in c["message"]
    assert "health" not in by["unused"]


def test_public_redaction_of_the_fixture_rule():
    out = build()
    bundle = {"entities": out.entities, "edges": [], "instances": []}
    redact_bundle(bundle, PROFILES["public"], salt="s")
    rule = next(e for e in bundle["entities"] if e["name"] == "reports_service_accounts")
    p = rule["properties"]
    assert "svc_reports" not in repr(p) and "jane" not in repr(p)
    assert p["users"][1] == "<user>" and p["users"][0].startswith("user-")
    assert f"user={p['users'][0]}" in p["predicate"]


def test_public_redaction_pseudonymises_users_in_rules():
    rule = ent(
        "workloadRule",
        "svc",
        properties={
            "predicate": 'user=svc_reports OR user="alice" OR user=<user> AND NOT user=bob',
            "users": ["svc_reports", "alice", "<user>"],
            "excludes": ["user=bob", "index=main"],
        },
    )
    alice = ent("user", "alice")
    bundle = {"entities": [rule, alice], "edges": [], "instances": []}
    redact_bundle(bundle, PROFILES["public"], salt="s")
    p = rule["properties"]
    assert "alice" not in repr(p) and "svc_reports" not in repr(p) and "bob" not in repr(p)
    assert p["users"][1] == alice["name"] and p["users"][2] == "<user>"
    assert f"user={alice['name']}" in p["predicate"] and "user=<user>" in p["predicate"]
    assert p["excludes"][1] == "index=main" and p["excludes"][0].startswith("user=user-")


def test_demo_costs_keep_fixture_pools_and_link_the_pools_they_add():
    import importlib.util

    from delvecat_ingest.inapp import build_here

    spec = importlib.util.spec_from_file_location(
        "demo_variants", Path(__file__).parent.parent / "tools" / "demo_variants.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    pools = {e["id"] for e in bundle["entities"] if e["type"] == "workloadPool"}
    assert pools
    mod.costs(bundle)
    by = {e["id"]: e for e in bundle["entities"]}
    assert (
        by["acme:savedSearch:acme_web/Web - Hourly Status Summary"]["properties"]["workloadPool"]
        == "reports_pool"
    )
    uses = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "uses"}
    named = [
        (e["id"], f"acme:workloadPool:{e['properties']['workloadPool']}")
        for e in bundle["entities"]
        if e["type"] in ("savedSearch", "correlationSearch")
        and (e.get("properties") or {}).get("workloadPool")
    ]
    assert len(named) > 2
    assert all(link in uses for link in named if link[1] in pools)
