import json
from pathlib import Path

import pytest

from delvecat_ingest.connectors import splunk
from delvecat_ingest.connectors.splunk import metric_alerts
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.connectors.splunk.metric_alerts import (
    action_names,
    extract_metric_alerts,
    settings,
    trigger,
)
from delvecat_ingest.health import evaluate_health
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
AS_OF = "2026-11-06T08:00:00Z"


def run(transport):
    out = ExtractResult()
    n = extract_metric_alerts(Ctx(transport, "acme", Options()), out)
    return n, out


def test_reads_the_alerts_with_their_settings_and_links():
    n, out = run(FixtureTransport(FIXTURE))
    assert n == 4
    by_name = {e["name"]: e for e in out.entities}
    cpu = by_name["Search head CPU busy"]
    assert cpu["type"] == "metricAlert" and cpu["app"] == "search" and cpu["sharing"] == "app"
    p = cpu["properties"]
    assert p["metricIndexes"] == ["_metrics"]
    assert p["filter"] == "group=pipeline"
    assert p["groupby"] == ["host", "name"]
    assert p["condition"] == "'avg(spl.mlog.thruput.cpu_seconds)' > 0.9"
    assert p["trigger"] == {
        "thresholdCount": 3,
        "thresholdPeriod": "5m",
        "suppress": "15m",
        "expires": "24h",
        "maxTracked": 20,
        "evaluationPerGroup": True,
        "actionPerGroup": True,
    }
    assert p["actions"] == ["email", "webhook"]
    assert by_name["Legacy memory alert"]["disabled"] is True
    assert by_name["Kubernetes pod restarts"]["properties"]["actions"] == []
    links = {(r.known, r.target.type, r.target.name, r.edge_type) for r in out.refs}
    assert (cpu["id"], "index", "_metrics", "reads") in links
    assert (cpu["id"], "adaptiveResponseAction", "email", "triggers") in links
    assert (cpu["id"], "adaptiveResponseAction", "webhook", "triggers") in links


def test_never_keeps_action_settings():
    _, out = run(FixtureTransport(FIXTURE))
    text = json.dumps(out.entities)
    for secret in (
        "noc-oncall@acme.example",
        "old-team@acme.example",
        "hooks.acme.example",
        "FAKEwebhook",
        "soar.acme.example",
        "amber",
        "CPU busy on",
    ):
        assert secret not in text
    # Not hashed either: two alerts differing only in an action's settings match.
    a = {"condition": "x > 1", "action.email": "1", "action.email.to": "a@x.example"}
    b = {**a, "action.email.to": "b@y.example"}
    assert metric_alerts._hashed(a) == metric_alerts._hashed(b)


def test_action_names_from_the_list_and_the_flags():
    c = {
        "actions": "email, webhook",
        "action.sendtophantom": "1",
        "action.slack": "0",
        "action.webhook.param.url": "https://example.invalid/x",
        "action.bad name": "1",
    }
    assert action_names(c) == ["email", "sendtophantom", "webhook"]


def test_trigger_settings():
    assert trigger({"trigger.threshold": "2"}) == {"thresholdCount": 2}
    assert trigger({"trigger.threshold": "always"}) == {"thresholdMode": "always"}
    assert trigger({"trigger.threshold": "4 in 10m", "trigger.suppress": "0"}) == {
        "thresholdCount": 4,
        "thresholdPeriod": "10m",
    }
    assert trigger({"trigger.threshold": "nonsense; rm"}) == {}
    assert trigger({"trigger.suppress": "https://x"}) == {}


def test_long_or_hidden_text_is_cut_or_left_out():
    s = settings({"condition": "x > 1 " * 2000, "filter": "host=a" + chr(0x200B) + "b"})
    assert len(s["condition"]) == metric_alerts._MAX_TEXT and s["truncated"] == ["condition"]
    assert "filter" not in s


class _Raises:
    def __init__(self, exc):
        self.exc = exc

    def get(self, path, params=None):
        assert path == metric_alerts.ENDPOINT
        raise self.exc


@pytest.mark.parametrize("exc", [EndpointNotFound("404"), EndpointForbidden("403")])
def test_missing_or_forbidden_endpoint_is_a_quiet_skip(exc):
    out = ExtractResult()
    splunk.run_extractors(
        Ctx(_Raises(exc), "acme", Options()),
        {"metricAlerts": extract_metric_alerts},
        "splunk",
        out,
    )
    (r,) = out.reports
    assert r["connector"] == "splunk.metricAlerts" and r["status"] == "skipped"
    assert out.entities == []


def _index(name, datatype="metric", total=100, latest="2026-11-06T07:30:00+0000", disabled=False):
    return {
        "id": f"acme:index:{name}",
        "type": "index",
        "name": name,
        "instance": "acme",
        "disabled": disabled,
        "properties": {
            "datatype": datatype,
            "observed": {"totalEventCount": total, "latestEvent": latest},
        },
    }


def _alert(name, indexes, actions=("email",), disabled=False):
    return {
        "id": f"acme:metricAlert:search/{name}",
        "type": "metricAlert",
        "name": name,
        "instance": "acme",
        "app": "search",
        "disabled": disabled,
        "properties": {"metricIndexes": list(indexes), "actions": list(actions)},
    }


def _checks(e):
    return {c["check"]: c["status"] for c in (e.get("health") or {}).get("checks", [])}


def test_health_checks():
    ok = _alert("ok", ["m_ok"])
    missing = _alert("missing", ["gone", "events"])
    empty = _alert("empty", ["m_empty"])
    stale = _alert("stale", ["m_stale"])
    silent = _alert("silent", ["m_ok"], actions=())
    off = _alert("off", ["gone"], actions=(), disabled=True)
    entities = [
        _index("m_ok"),
        _index("events", datatype="event"),
        _index("m_empty", total=0, latest=None),
        _index("m_stale", latest="2026-10-01T00:00:00+0000"),
        ok,
        missing,
        empty,
        stale,
        silent,
        off,
    ]
    evaluate_health(entities, AS_OF)
    assert _checks(ok) == {}
    assert _checks(missing) == {"metricAlertIndexMissing": "critical"}
    msg = missing["health"]["checks"][0]["message"]
    assert "gone (not on this stack)" in msg and "events (an event index" in msg
    assert _checks(empty) == {"metricAlertNoData": "warning"}
    assert _checks(stale) == {"metricAlertNoData": "critical"}
    assert _checks(silent) == {"metricAlertNoAction": "warning"}
    # A disabled alert: that alone, whatever else is wrong with it.
    assert _checks(off) == {"metricAlertDisabled": "warning"}


def test_no_index_checks_where_indexes_were_not_collected():
    a = _alert("x", ["anything"])
    evaluate_health([a], AS_OF)
    assert _checks(a) == {}


def test_public_redaction_drops_the_filter_and_quoted_values():
    alert = _alert("cpu", ["m_ok"])
    alert["owner"] = "jsmith"
    alert["properties"].update(
        filter='host="web-01.acme.example"',
        groupby=["host"],
        condition="'avg(cpu)' > 90 AND host=\"db-02\"",
    )
    b = {
        "schemaVersion": "0.2.0",
        "instances": [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        "entities": [alert],
        "edges": [],
    }
    redact_bundle(b, load_profile("public"), salt="s")
    (e,) = b["entities"]
    p = e["properties"]
    assert "filter" not in p
    assert p["condition"] == "'avg(cpu)' > 90 AND host=\"<value>\""
    assert p["groupby"] == ["host"] and p["actions"] == ["email"]
    assert "web-01" not in json.dumps(b) and "db-02" not in json.dumps(b)
    assert "jsmith" not in json.dumps(b)


def test_index_names_wildcards_and_unread_values():
    s = settings({"metric_indexes": "Infra_Metrics, metrics_*, bad name!, ok:x"})
    assert s["metricIndexes"] == ["Infra_Metrics", "metrics_*", "ok:x"]
    assert s["unreadIndexes"] == 1
    assert "unreadIndexes" not in settings({"metric_indexes": "_metrics"})


def test_wildcard_index_is_a_pattern_ref():
    class _One:
        def get(self, path, params=None):
            return {
                "entry": [
                    {
                        "name": "wild",
                        "acl": {"app": "search", "owner": "nobody", "sharing": "app"},
                        "content": {"metric_indexes": "metrics_*, _metrics", "condition": "x>1"},
                    }
                ]
            }

    _, out = run(_One())
    refs = {(r.target.name, r.target.pattern) for r in out.refs if r.target.type == "index"}
    assert refs == {("metrics_*", True), ("_metrics", False)}


def test_index_names_are_matched_without_case():
    a = _alert("mixed", ["M_OK"])
    evaluate_health([_index("m_ok"), a], AS_OF)
    assert _checks(a) == {}
    stale = _alert("mixed_stale", ["M_Stale"])
    evaluate_health([_index("m_stale", latest="2026-10-01T00:00:00+0000"), stale], AS_OF)
    assert _checks(stale) == {"metricAlertNoData": "critical"}


def test_wildcards_are_checked_against_the_stack_indexes():
    hit = _alert("hit", ["M_*"])
    miss = _alert("miss", ["nothing_*"])
    evaluate_health([_index("m_ok"), hit, miss], AS_OF)
    assert _checks(hit) == {}
    assert _checks(miss) == {"metricAlertIndexMissing": "critical"}
    assert "matches no index" in miss["health"]["checks"][0]["message"]


def test_an_alert_with_no_index_is_flagged_even_without_index_collection():
    none = _alert("none", [])
    unread = _alert("unread", [])
    unread["properties"]["unreadIndexes"] = 2
    off = _alert("off", [], disabled=True)
    evaluate_health([none, unread, off], AS_OF)
    assert _checks(none) == {"metricAlertIndexMissing": "critical"}
    assert "2 value(s)" in unread["health"]["checks"][0]["message"]
    assert _checks(off) == {"metricAlertDisabled": "warning"}


BUILD_PARTS = {"indexes", "alertActions", "metricAlerts"}


def _build(profile=None):
    from datetime import datetime, timezone

    from delvecat_ingest.bundle import assemble, expand_edges
    from delvecat_ingest.connectors.splunk import extract

    out = extract(FixtureTransport(FIXTURE), "acme", Options(usage=False), only=BUILD_PARTS)
    b = assemble(
        [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        out,
        datetime(2026, 11, 6, 8, 0, tzinfo=timezone.utc),
    )
    if profile:
        redact_bundle(b, load_profile(profile), salt="s")
    return out, b, (b.get("edges") or expand_edges(b["edgeTable"]))


def test_fixture_build_links_indexes_and_actions_and_reports_ok():
    out, b, edges = _build()
    report = next(r for r in out.reports if r["connector"] == "splunk.metricAlerts")
    assert report["status"] == "ok"
    by_id = {e["id"]: e for e in b["entities"]}
    cpu = next(e for e in b["entities"] if e["name"] == "Search head CPU busy")
    linked = {
        (x["type"], by_id[x["to"]]["type"], by_id[x["to"]]["name"])
        for x in edges
        if x["from"] == cpu["id"]
    }
    assert ("reads", "index", "_metrics") in linked
    assert ("triggers", "adaptiveResponseAction", "email") in linked
    # webhook is not an alert action on this stack: no edge, and not a broken reference
    assert not any(t == "adaptiveResponseAction" and n == "webhook" for _, t, n in linked)
    assert "unresolved" not in (cpu.get("lineage") or {})
    assert "brokenReference" not in {
        c["check"] for c in (cpu.get("health") or {}).get("checks", [])
    }


def test_fixture_public_redaction_drops_filters_and_owners():
    _, b, _ = _build("public")
    alerts = [e for e in b["entities"] if e["type"] == "metricAlert"]
    assert len(alerts) == 4
    text = json.dumps(alerts)
    assert all("filter" not in e["properties"] for e in alerts)
    assert "group=pipeline" not in text and "mount=/opt" not in text
    assert "admin" not in {e.get("owner") for e in alerts}
