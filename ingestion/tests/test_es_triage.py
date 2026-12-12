"""Enterprise Security triage configuration: review statuses, suppressions, and ES 8
Mission Control finding aggregation/suppression rules, automation rules, queues and
configured SOAR apps."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.connectors.enterprise_security import (
    _keyed,
    _mc_get,
    _mc_items,
    suppression_scope,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
BRUTE = "acme:correlationSearch:DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"


def _build(transport=None):
    bundle = build_here(transport or FixtureTransport(FIXTURE), "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    return bundle, {e["id"]: e for e in bundle["entities"]}, edges


def _checks(e):
    return {c["check"]: c["message"] for c in (e.get("health") or {}).get("checks", [])}


def test_review_statuses():
    _, by_id, _ = _build()
    closed = by_id["acme:esReviewStatus:5"]
    assert closed["displayName"] == "Closed" and closed["product"] == "enterpriseSecurity"
    assert closed["properties"] == {
        "statusType": "notable",
        "default": False,
        "closes": True,
        "hidden": False,
    }
    assert by_id["acme:esReviewStatus:1"]["properties"]["default"] is True
    assert by_id["acme:esReviewStatus:6"]["disabled"] is True


def test_suppression_scope():
    s = suppression_scope('source="A - Rule" src=1.2.3.4 _time>=1790000000 _time<1790086400')
    assert s["detections"] == ["A - Rule"] and s["conditions"] is True
    assert s["start"].startswith("2026-") and s["end"].startswith("2026-")
    assert suppression_scope('source="A - Rule"')["conditions"] is False


def test_suppressions_linked_and_checked():
    _, by_id, edges = _build()
    scanner = by_id["acme:esSuppression:Scanner noise"]
    assert scanner["properties"]["wholeDetection"] is False and "health" not in scanner
    rule = (
        "acme:correlationSearch:SplunkEnterpriseSecuritySuite/"
        "Access - Excessive Failed Logins - Rule"
    )
    assert (scanner["id"], rule, "uses") in edges
    mute = by_id["acme:esSuppression:Mute brute force"]
    assert (
        "Suppresses every finding of ESCU - Brute Force"
        in _checks(mute)["suppressesWholeDetection"]
    )
    assert (mute["id"], BRUTE, "uses") in edges
    window = by_id["acme:esSuppression:Change window"]
    assert "suppresses nothing now" in _checks(window)["suppressionExpired"]
    assert window["usage"]["unused"] is True


def test_aggregation_and_finding_suppression_rules():
    bundle, by_id, edges = _build()
    agg = by_id["acme:esAggregationRule:Group by user"]
    assert agg["properties"]["ruleType"] == "aggregation"
    assert agg["properties"]["group_by"] == "user" and agg["properties"]["time_window"] == "1d"
    assert (agg["id"], BRUTE, "uses") in edges
    sup = by_id["acme:esSuppression:Known pentest"]  # an ES 8 finding suppression rule
    assert sup["properties"]["kind"] == "findingRule"
    assert sup["properties"]["condition"] == "src_ip=10.9.9.9"
    # Read twice (all rules, then suppression rules): catalogued once.
    assert sum(1 for e in bundle["entities"] if e["name"] == "Known pentest") == 1


def test_automation_rules_queues_and_soar_apps_without_secrets():
    bundle, by_id, edges = _build()
    auto = by_id["acme:esAutomationRule:Enrich brute force"]
    assert auto["properties"]["trigger"] == "finding_created"
    assert (auto["id"], BRUTE, "uses") in edges
    queue = by_id["acme:esQueue:Tier 1"]  # ES 8.7: title, role_permissions, is_active
    assert queue["permissions"] == {"read": ["ess_admin", "ess_analyst"], "write": ["ess_admin"]}
    q = queue["properties"]
    assert (q["priority"], q["assignmentRules"], q["retention_value"]) == (1, 1, 30)
    assert queue["updatedAt"].startswith("2023-02-15") and q["created"].startswith("2023-02-15")
    assert not queue.get("disabled") and "role_permissions" not in q
    retired = by_id["acme:esQueue:Retired queue"]
    assert retired["disabled"] is True
    assert retired["permissions"] == {"read": ["*"], "write": ["*"]}  # wildcard_role_access
    app = by_id["acme:soarApp:VirusTotal v3"]
    a = app["properties"]
    assert a["configuredInES"] is True and a["app_version"] == "2.3.1"
    assert (a["vendor"], a["publisher"], a["assets"]) == ("VirusTotal", "Splunk", 1)
    assert a["newestKnownVersion"] == "2.4.0" and a["updateAvailable"] is True
    assert a["actions"] == ["file reputation", "ip reputation", "test connectivity"]
    assert "directory" not in a and "configuration" not in a and "logo" not in a
    text = json.dumps(bundle)
    assert "never-store-me" not in text and "never-this-either" not in text


def test_automation_rules_keyed_by_name():
    """ES 8 answers automation rules as {"data": {"<rule>": {...}}}: each names its
    detections, playbooks (with their repository), aggregation rules and SOAR assets."""
    _, by_id, edges = _build()
    auto = by_id["acme:esAutomationRule:Enrich brute force"]
    p = auto["properties"]
    assert (p["status"], p["detections"], p["playbooks"]) == ("on", 1, ["local/enrich_identity"])
    assert not auto.get("disabled")
    old = by_id["acme:esAutomationRule:Old failed logins"]
    assert old["disabled"] is True and old["properties"]["soarAssets"] == ["vt-prod"]
    rule = (
        "acme:correlationSearch:SplunkEnterpriseSecuritySuite/"
        "Access - Excessive Failed Logins - Rule"
    )
    for to in (
        rule,
        "acme:soarPlaybook:local/block_email_sender",
        "acme:soarAsset:vt-prod",
        "acme:esAggregationRule:Group by user",
    ):
        assert (old["id"], to, "uses") in edges


def test_response_shapes():
    assert _mc_items([{"a": 1}]) == [{"a": 1}]
    assert _mc_items({"items": [{"a": 1}], "total": 1}) == [{"a": 1}]
    assert _mc_items({"whatever": [{"a": 1}], "count": 1}) == [{"a": 1}]
    assert _mc_items({"message": "x"}) == []
    # Objects keyed by name: automation rules only (another endpoint's single object
    # under "data" is not a list of them).
    assert _keyed({"data": {"R1": {"status": "on"}}}) == [{"name": "R1", "status": "on"}]
    assert _keyed([{"name": "R1"}]) == [{"name": "R1"}]
    assert _mc_items({"data": {"R1": {"status": "on"}}}) == []


def test_mission_control_paging_ignored_by_the_server():
    from delvecat_ingest.connectors.splunk.common import Ctx

    class SamePage:
        calls = 0

        def get(self, path, params=None):
            self.calls += 1
            return [{"id": i} for i in range(100)]

    t = SamePage()
    assert len(_mc_get(Ctx(t, "acme"), "v1/soar/asset")) == 100 and t.calls == 2


class Es7(FixtureTransport):
    """ES 7: no Mission Control."""

    def get(self, path, params=None):
        if "/missioncontrol/" in path:
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_es7_skips_mission_control():
    bundle, by_id, _ = _build(Es7(FIXTURE))
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["enterpriseSecurity.automationRules"] == "skipped"
    assert report["enterpriseSecurity.suppressions"] == "ok"
    assert "acme:esSuppression:Mute brute force" in by_id


class EarlyEs8(FixtureTransport):
    """ES 8 before 8.7: no documented queues endpoint."""

    def get(self, path, params=None):
        if path.endswith("/public/v2/queues"):
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_queues_of_earlier_es8_releases():
    _, by_id, _ = _build(EarlyEs8(FIXTURE))
    queue = by_id["acme:esQueue:Tier 1"]
    assert queue["permissions"] == {"read": ["ess_admin", "ess_analyst"], "write": ["ess_admin"]}
    assert "acme:esQueue:Retired queue" not in by_id


def test_soar_assets_and_playbooks_through_mission_control():
    bundle, by_id, edges = _build()
    vt = by_id["acme:soarAsset:vt-prod"]
    assert vt["properties"]["app"] == "VirusTotal v3" and vt["properties"]["configured"] is True
    assert vt["properties"]["viaMissionControl"] is True and vt["product"] == "soar"
    assert (vt["id"], "acme:soarApp:VirusTotal v3", "uses") in edges
    old = by_id["acme:soarAsset:exchange-old"]
    assert old["disabled"] is True
    # Its app is not configured for ES: named as Mission Control shows it, not linked.
    assert old["properties"]["app"] == "Microsoft 365 Defender"
    assert not any(f == old["id"] and t.startswith("acme:soarApp:") for f, t, _ in edges)
    v = vt["properties"]
    assert (v["runsAs"], v["automationBroker"], v["concurrencyLimit"]) == (
        "automation",
        "soar_internal_ab",
        50,
    )
    assert v["webhook"] == {"enabled": True, "requiresAuth": False, "openToAll": True, "port": 3500}
    assert "Its webhook is on" in _checks(vt)["soarWebhookOpen"]
    assert "soarWebhookOpen" not in _checks(old)
    text = json.dumps(bundle)
    assert "never-store-asset-key" not in text  # the key never; where it connects, yes
    assert "never-store-webhook" not in text  # the tenant id is a setting: kept
    assert vt["properties"]["host"] == "vt.internal.example"
    pb = by_id["acme:soarPlaybook:local/block_email_sender"]
    assert pb["properties"]["labels"] == ["phishing"] and pb["updatedAt"].startswith("2026-")
    assert (
        by_id["acme:soarPlaybook:community/suspicious_email_domain_enrichment"]["disabled"] is True
    )
    # Automation rules and response plans now link to the playbooks they run.
    assert (
        "acme:esAutomationRule:Enrich brute force",
        "acme:soarPlaybook:local/enrich_identity",
        "uses",
    ) in edges
    plan = "acme:responseTemplate:Phishing response"
    assert (plan, "acme:soarPlaybook:local/block_email_sender", "uses") in edges


def test_mission_control_playbooks_use_what_their_metadata_names():
    bundle, by_id, edges = _build()
    pb = by_id["acme:soarPlaybook:community/playbook test"]
    p = pb["properties"]
    assert p["actions"] == ["get email", "move email", "run query", "send email"]
    assert (p["apps"], p["assets"], p["calls"]) == (
        ["VirusTotal v3"],
        ["vt-prod"],
        ["local/block_email_sender"],
    )
    assert (p["trigger"], p["modern"]) == ("artifact_created", True)
    for to in (
        "acme:soarAsset:vt-prod",
        "acme:soarApp:VirusTotal v3",
        "acme:soarPlaybook:local/block_email_sender",
    ):
        assert (pb["id"], to, "uses") in edges
    assert "joe.bloggs" not in json.dumps(bundle)


def test_playbook_type_trigger_repository_docstring_and_editors():
    bundle, by_id, _ = _build()
    p = by_id["acme:soarPlaybook:community/playbook test"]["properties"]
    assert (p["playbookType"], p["trigger"], p["repository"]) == (
        "automation",
        "artifact_created",
        "community",
    )
    assert p["docstring"].startswith("Triage phishing emails")
    # Its editor and committer are email addresses only: not kept.
    assert "committedBy" not in p and "lastEditedBy" not in p
    b = by_id["acme:soarPlaybook:local/block_email_sender"]["properties"]
    assert (b["repository"], b["committedBy"], b["lastEditedBy"]) == ("local", "Jo Lee", "jlee")
    text = json.dumps(bundle)
    assert "joe.bloggs" not in text and "jo.lee@" not in text


def test_asset_settings_without_secrets():
    bundle, by_id, _ = _build()
    s = by_id["acme:soarAsset:vt-prod"]["properties"]["settings"]
    assert s == {
        "server": "vt.internal.example",
        "rate_limit": 4,
        "ingest": {"container_label": "noop", "poll_every": 60},
        "verify_cert": True,
        "proxy": "https://proxy.example:8080/x",
    }
    old = by_id["acme:soarAsset:exchange-old"]["properties"]["settings"]
    assert old["client_id"] == "99999999-9999-9999-9999-999999999999"
    assert old["tenant_id"] == "22222222-2222-2222-2222-222222222222"
    assert (old["max_incidents_per_poll"], old["timeout"]) == (1000, 30)
    assert "client_secret" not in old
    text = json.dumps(bundle)
    leaked = [
        x
        for x in ("never-store-asset-key", "never-store-passcode", "never-store-proxy", "soc@")
        if x in text
    ]
    assert leaked == []


def test_public_profile_drops_asset_settings_and_names_editors_by_pseudonym():
    from delvecat_ingest.redaction import load_profile, redact_bundle

    bundle, _, _ = _build()
    redact_bundle(bundle, load_profile("public"), salt="s")
    by_name = {e["name"]: e for e in bundle["entities"]}
    assert "settings" not in json.dumps([e for e in bundle["entities"] if e["type"] == "soarAsset"])
    pb = next(
        e
        for e in bundle["entities"]
        if e["type"] == "soarPlaybook" and e["properties"].get("lastEditedBy")
    )
    assert pb["properties"]["lastEditedBy"] != "jlee"
    assert by_name  # sanity


def test_soar_is_a_part_of_its_own():
    from delvecat_ingest.inapp import PARTS

    assert "soar" in PARTS
    bundle = build_here(FixtureTransport(FIXTURE), "acme", parts={"enterpriseSecurity"})
    types = {e["type"] for e in bundle["entities"]}
    assert "esAutomationRule" in types and not types & {"soarApp", "soarAsset", "soarPlaybook"}
    bundle = build_here(FixtureTransport(FIXTURE), "acme", parts={"soar"})
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert (report["soar.apps"], report["soar.assets"], report["soar.playbooks"]) == ("ok",) * 3
    assert not any(k.startswith("enterpriseSecurity.") for k in report)
    names = {e["name"] for e in bundle["entities"] if e["type"] == "soarAsset"}
    assert names == {"vt-prod", "exchange-old"}
