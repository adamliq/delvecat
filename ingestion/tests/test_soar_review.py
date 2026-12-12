"""SOAR: secrets in asset settings, playbook identity by repository, Send to SOAR servers,
labels, run history, connectivity, polling, sub-playbook calls, and the SOAR findings."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import enterprise_security, soar, splunk
from delvecat_ingest.connectors.soar import asset_settings, playbook_uses, scrub_doc
from delvecat_ingest.connectors.splunk.security import soar_servers
from delvecat_ingest.merge import merge_bundles
from delvecat_ingest.model import ExtractResult, Ref, Target, edge, entity
from delvecat_ingest.resolve import Resolver
from delvecat_ingest.soar_health import evaluate_soar
from delvecat_ingest.soar_links import fold_mission_control, soar_instance_for
from delvecat_ingest.transport import FixtureTransport

HERE = Path(__file__).parent
SOAR = HERE / "fixtures" / "soar-sample"
SPLUNK = HERE / "fixtures" / "splunk-9.4-dev"
P = "soar:soarPlaybook:"


@pytest.fixture(scope="module")
def soar_out():
    return soar.extract(FixtureTransport(SOAR), "soar")


@pytest.fixture(scope="module")
def by_id(soar_out):
    return {e["id"]: e for e in soar_out.entities}


@pytest.fixture(scope="module")
def edges(soar_out):
    return {(x["from"], x["to"], x["type"]) for x in soar_out.edges}


@pytest.fixture(scope="module")
def bundle():
    t = FixtureTransport(SPLUNK)
    r = splunk.extract(t, "dev")
    r.extend(enterprise_security.extract(t, "dev"))
    s = soar.extract(FixtureTransport(SOAR), "soar")
    s.instance_facts = {}
    r.extend(s)
    return assemble(
        [
            {"id": "dev", "name": "dev", "kind": "splunkEnterprise"},
            {"id": "soar", "name": "SOAR (soar)", "kind": "soar"},
        ],
        r,
    )


def _checks(e):
    out: dict[str, list[str]] = {}
    for c in (e.get("health") or {}).get("checks", []):
        out.setdefault(c["check"], []).append(c["message"])
    return out


# --- 1. asset settings ----------------------------------------------------------------


def test_asset_settings_allowlist_by_schema():
    schema = {
        "base_url": "string",
        "timeout": "numeric",
        "verify": "boolean",
        "token": "password",
        "notes": "string",
        "file": "file",
    }
    cfg = {
        "base_url": "https://u:p@api.example.com/v1?token=x",
        "timeout": 30,
        "verify": True,
        "token": "t",
        "notes": "Owner: Alice <alice@corp.com>",
        "file": "kept? no",
        "not_in_schema": "dropped",
    }
    assert asset_settings(cfg, schema=schema) == {
        "base_url": "https://api.example.com/v1",
        "timeout": 30,
        "verify": True,
        "notes": "Owner: Alice <user>",
    }


@pytest.mark.parametrize(
    "name,value",
    [
        ("pass", "Summer2024!"),
        ("pw", "hunter2"),
        ("x-api-key", "abc"),
        ("community_string", "public"),
        ("pin", "1234"),
        ("headers", '{"Authorization": "Bearer abc"}'),
        ("extra", '{"Authorization": "Bearer abc"}'),
        ("dsn", "Server=db;Password=pw"),
        ("connection", "Server=db;User Id=a;Pwd=pw"),
        ("chat", "https://hooks.slack.com/services/T0/B0/XYZ"),
        ("teams", "https://acme.webhook.office.com/webhookb2/x"),
        ("teams_old", "https://outlook.office.com/webhook/x"),
        ("discord", "https://discord.com/api/webhooks/1/x"),
        ("note", "use apikey=abc to call it"),
        ("note2", "token=abc"),
        ("recipients", "a@corp.example, b@corp.example"),
        ("owner", "a@corp.example"),
        ("webhook_url", "https://example.com/x"),
        ("db_connection_string", "x"),
    ],
)
def test_asset_settings_drop_secrets(name, value):
    assert asset_settings({name: value}) == {}


def test_asset_settings_without_schema_keep_plain_values():
    assert asset_settings(
        {"region": "eu", "notify": "Alice <alice@corp.com>", "verify_cert": True, "pages": 3}
    ) == {"region": "eu", "notify": "Alice <user>", "verify_cert": True, "pages": 3}


def test_fixture_assets_never_hold_secrets(soar_out, by_id):
    text = json.dumps(soar_out.entities)
    for leak in ("SHOULD-NEVER", "Summer2024", "hunter2", "4321", "alice@", "bob@", "hooks.slack"):
        assert leak not in text, leak
    s = by_id["soar:soarAsset:old_ticketing"]["properties"]["settings"]
    assert s == {
        "base_url": "https://tickets.example.com/api",
        "timeout": 30,
        "notify_to": "Alice <user>",
        "region": "eu-west",
    }


# --- 2. docstrings ---------------------------------------------------------------------


def test_playbook_docstrings_are_scrubbed(by_id):
    doc = by_id[P + "local/brute_force_response"]["properties"]["docstring"]
    assert "https://wiki.example.com/soc/brute" in doc
    assert "SHOULD-NEVER" not in doc and "<user>" in doc and "api_key=<redacted>)" in doc
    assert scrub_doc("see https://u:p@x.example/a?key=1 and token=abc") == (
        "see https://x.example/a and token=<redacted>"
    )
    cf = by_id["soar:soarCustomFunction:local/legacy_parse"]
    assert cf["description"].endswith("Ask <user>.")


# --- 3/4. identity by repository ---------------------------------------------------------


def test_same_name_in_two_repositories(by_id, edges):
    community, local = by_id[P + "community/triage"], by_id[P + "local/triage"]
    assert community["name"] == local["name"] == "triage"
    assert local["displayName"] == "local/triage"
    assert community["disabled"] is True and local["disabled"] is False
    assert (P + "local/enrich_indicator", local["id"], "uses") in edges  # local/triage
    assert ("soar:soarLabel:triage", community["id"], "triggers") in edges  # inactive: kept


def test_references_prefer_repo_then_active():
    def pb(name, repo, active, inst="soar"):
        return entity(
            id=f"{inst}:soarPlaybook:{repo}/{name}",
            type="soarPlaybook",
            name=name,
            instance=inst,
            disabled=not active,
            properties={"repository": repo, "active": active},
        )

    r = Resolver([pb("triage", "community", False), pb("triage", "local", True)])
    t = lambda n: Target("soarPlaybook", n)  # noqa: E731
    assert [e["id"] for e in r.candidates(t("community/triage"))] == [
        "soar:soarPlaybook:community/triage"
    ]
    assert [e["id"] for e in r.candidates(t("triage"))] == ["soar:soarPlaybook:local/triage"]
    assert [e["id"] for e in r.candidates(t("other/triage"))] == ["soar:soarPlaybook:local/triage"]


# --- 5/18. Send to SOAR servers ----------------------------------------------------------


def test_send_to_soar_server_is_read():
    c = {
        "action.sendtophantom.param.label": "x",
        "action.sendtophantom.param.phantom_server": "soar-prod",
        "action.runplaybook.param._cam": json.dumps({"phantom_server": "soar-dr"}),
        "action.email.param.server": "smtp",
    }
    assert soar_servers(c, ["sendtophantom", "runplaybook", "email"]) == ["soar-prod", "soar-dr"]


def test_soar_instance_for():
    insts = [
        {"id": "soar", "name": "SOAR (soar)", "kind": "soar"},
        {"id": "dr", "name": "DR", "kind": "soar", "webUrl": "https://soar-dr.corp.example"},
        {"id": "sh", "name": "soar-x", "kind": "splunkEnterprise"},
    ]
    assert soar_instance_for("soar", insts) == "soar"
    assert soar_instance_for("soar-dr", insts) == "dr"
    assert soar_instance_for("https://soar-dr.corp.example:8443", insts) == "dr"
    assert soar_instance_for("soar-x", insts) is None and soar_instance_for("", insts) is None


def test_label_links_only_on_the_soar_it_sends_to():
    out = ExtractResult()
    det = entity(
        id="sh:correlationSearch:es/D",
        type="correlationSearch",
        name="D",
        instance="sh",
        properties={"soarLabels": ["malware"], "soarServer": "soar-b"},
    )
    out.entities.append(det)
    for inst in ("soar-a", "soar-b"):
        out.entities.append(
            entity(id=f"{inst}:soarLabel:malware", type="soarLabel", name="malware", instance=inst)
        )
    out.refs.append(Ref(det["id"], Target("soarLabel", "malware"), "triggers"))
    b = assemble(
        [
            {"id": "sh", "name": "sh", "kind": "splunkEnterprise"},
            {"id": "soar-a", "name": "A", "kind": "soar"},
            {"id": "soar-b", "name": "B", "kind": "soar"},
        ],
        out,
    )
    to = [x["to"] for x in b["edges"] if x["from"] == det["id"]]
    assert to == ["soar-b:soarLabel:malware"]
    d = next(e for e in b["entities"] if e["id"] == det["id"])
    assert d["properties"]["soarInstance"] == "soar-b"


def test_detection_records_its_soar(bundle):
    by_id = {e["id"]: e for e in bundle["entities"]}
    d = by_id[
        "dev:correlationSearch:DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"
    ]
    assert (d["properties"]["soarServer"], d["properties"]["soarInstance"]) == ("soar", "soar")


def test_mission_control_copy_folds_into_rest():
    def pb(inst, mc):
        return entity(
            id=f"{inst}:soarPlaybook:local/x",
            type="soarPlaybook",
            name="x",
            instance=inst,
            properties={
                "id": 7,
                "repository": "local",
                **({"viaMissionControl": True, "category": "MC"} if mc else {"version": 3}),
            },
        )

    rule = entity(id="sh:esAutomationRule:r", type="esAutomationRule", name="r", instance="sh")
    ents = [pb("sh", True), pb("soar", False), rule]
    es = [edge(rule["id"], "sh:soarPlaybook:local/x", "uses")]
    insts = [
        {"id": "sh", "name": "sh", "kind": "splunkEnterprise"},
        {"id": "soar", "name": "s", "kind": "soar"},
    ]
    ents, es, ids, pairs = fold_mission_control(ents, es, insts)
    assert pairs == {"sh": "soar"} and ids == {
        "sh:soarPlaybook:local/x": "soar:soarPlaybook:local/x"
    }
    assert [e["id"] for e in ents if e["type"] == "soarPlaybook"] == ["soar:soarPlaybook:local/x"]
    props = ents[0]["properties"]
    assert (props["version"], props["category"], props["alsoInMissionControl"]) == (3, "MC", "sh")
    assert "viaMissionControl" not in props
    assert (es[0]["from"], es[0]["to"]) == (rule["id"], "soar:soarPlaybook:local/x")


# --- 6/7. labels and active state ---------------------------------------------------------


def test_every_label_soar_knows(by_id, edges):
    insider = by_id["soar:soarLabel:insider"]
    assert insider["properties"]["listed"] is True
    star = by_id[P + "local/enrich_everything"]
    assert star["properties"]["runsOnAllLabels"] is True and star["properties"]["labels"] == []
    assert not any(e[1] == star["id"] and e[2] == "triggers" for e in edges)


def test_active_state():
    from delvecat_ingest.connectors.soar import playbook_state

    assert playbook_state({}) == (None, None)
    assert playbook_state({"active": False}) == (False, True)
    assert playbook_state({"active": False, "playbook_type": "input"}) == (False, False)


def test_mission_control_playbooks_get_label_edges():
    t = FixtureTransport(SPLUNK)
    out = enterprise_security.extract_soar(t, "acme")
    es = {(x["from"], x["to"], x["type"]) for x in out.edges}
    assert (
        "acme:soarLabel:phishing",
        "acme:soarPlaybook:local/block_email_sender",
        "triggers",
    ) in es
    by_id = {e["id"]: e for e in out.entities}
    star = by_id["acme:soarPlaybook:community/suspicious_email_domain_enrichment"]
    assert star["properties"]["runsOnAllLabels"] is True
    assert by_id["acme:soarApp:VirusTotal v3"]["product"] == "soar"  # 15
    assert by_id["acme:soarApp:VirusTotal v3"]["properties"]["latestVersion"] == "2.4.0"


# --- 9. calls from exports -------------------------------------------------------------


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_sub_playbook_and_custom_function_calls():
    py = (
        "import phantom.rules as phantom\n"
        "def f(c):\n"
        "    phantom.playbook(playbook='local/x', container=c)\n"
        "    phantom.playbook('community/y')\n"
        "    phantom.custom_function(custom_function='community/regex_extract')\n"
    )
    editor = {"n": {"type": "playbook", "playbookName": "z", "playbookRepoName": "local"},
              "m": {"customFunction": {"name": "cf", "repoName": "local"}}}  # fmt: skip
    uses = playbook_uses(_tar({"a.py": py, "a.json": json.dumps(editor)}))
    assert uses["playbooks"] == ["community/y", "local/x", "local/z"]
    assert uses["customFunctions"] == ["community/regex_extract", "local/cf"]
    deep = "x = " + "(" * 200000 + ")" * 200000
    assert playbook_uses(_tar({"deep.py": deep, "deep.json": "[" * 100000}))["actions"] == []


# --- 20-25: runs, connectivity, polling, volume, versions, automation users -----------------


def test_runs_connectivity_polling_volume(soar_out, by_id, edges):
    u = by_id[P + "local/triage"]["usage"]
    assert (u["playbookRuns"], u["playbookRunsFailed"], u["runWindow"]) == (6, 3, "-30d")
    assert u["lastRun"] == "2026-11-25T10:00:00Z"
    assert by_id[P + "local/phishing_response"]["usage"]["playbookRuns"] == 0  # old run left out
    fw = by_id["soar:soarAsset:edge_firewall"]["properties"]["observed"]
    assert fw == {"connectivity": "failed", "connectivityCheckedAt": "2026-11-29T08:00:00Z"}
    poller = by_id["soar:soarAsset:mail_poller"]["properties"]
    assert (poller["polls"], poller["pollLabel"], poller["pollIntervalMinutes"]) == (
        True,
        "phishing",
        5,
    )
    assert ("soar:soarAsset:mail_poller", "soar:soarLabel:phishing", "feeds") in edges
    assert by_id["soar:soarLabel:phishing"]["usage"]["containers30d"] == 4
    assert by_id["soar:soarLabel:triage"]["usage"]["containers30d"] == 0
    pan = by_id["soar:soarApp:Palo Alto Networks Firewall"]["properties"]
    assert (pan["latestVersion"], pan["updateAvailable"]) == ("3.2.0", True)
    assert soar_out.instance_facts["properties"]["soarAutomationUsers"] == [
        "automation_svc",
        "mail_ingest",
    ]
    assert by_id["soar:soarAsset:es_search_head"]["properties"]["runsAs"] == "automation_svc"
    ind = by_id[P + "local/enrich_indicator"]["properties"]
    assert ind["inputs"] == [{"name": "indicator", "dataTypes": ["ip", "domain"]}]
    assert by_id[P + "local/enrich_indicator"]["disabled"] is False  # input: never "disabled"


def test_missing_endpoints_are_skipped_not_fatal(tmp_path):
    import shutil

    root = tmp_path / "soar"
    shutil.copytree(SOAR, root)
    for name in ("playbook_run", "container", "app_run", "system_settings", "ph_user"):
        (root / "rest" / f"{name}.json").unlink()
    (root / "rest" / "container.json").write_text('{"__status__": 403}')
    out = soar.extract(FixtureTransport(root), "soar")
    status = {r["connector"]: r["status"] for r in out.reports}
    assert status["soar.playbooks"] == "ok" and status["soar.labelVolume"] == "skipped"
    assert status["soar.playbookRuns"] == "skipped" and status["soar.labels"] == "skipped"
    assert all("usage" not in e for e in out.entities if e["type"] == "soarPlaybook")


def test_runs_are_bounded(monkeypatch):
    monkeypatch.setattr(soar, "RUNS_MAX", 5)
    out = soar.extract(FixtureTransport(SOAR), "soar")
    report = {r["connector"]: r for r in out.reports}["soar.playbookRuns"]
    assert report["status"] == "partial" and "more than 5 runs" in report["message"]


# --- 10/11/17/19/20/21/22: findings --------------------------------------------------------


def test_soar_findings(bundle):
    by_id = {e["id"]: e for e in bundle["entities"]}
    c = lambda i: _checks(by_id[i])  # noqa: E731
    malware = "dev:correlationSearch:DA-ESS-ContentUpdate/ESCU - Suspicious PowerShell Execution"
    assert "insider" in c(malware)["soarLabelNoPlaybook"][0]
    brute = "dev:correlationSearch:DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"
    assert "soarLabelNoPlaybook" not in c(brute)
    assert "asset threat_intel" in c(P + "local/enrich_indicator")["soarMissingRef"][0]
    assert "asset missing_asset" in c(P + "community/malware_triage")["soarMissingRef"][0]
    assert "Threat Intel is not installed" in c(P + "local/enrich_indicator")["soarAppMissing"][0]
    assert "Slack is disabled" in c(P + "local/phishing_response")["soarAppMissing"][0]
    assert "edge_firewall failed" in c(P + "local/brute_force_response")["soarAssetDisabled"][0]
    assert "corp_ad is disabled" in c(P + "community/malware_triage")["soarAssetDisabled"][0]
    assert "soarAssetUnused" in c("soar:soarAsset:old_ticketing")
    assert "soarAssetUnused" not in c("soar:soarAsset:mail_poller")  # polls
    assert "soarPython2" in c("soar:soarCustomFunction:local/legacy_parse")
    assert "soarPlaybookContradiction" in c(P + "local/notify_owner")
    assert "soarPlaybookIdle" in c(P + "local/phishing_response")
    assert "soarPlaybookIdle" not in c(P + "local/enrich_everything")  # inactive
    assert "3 of its 6 runs" in c(P + "local/triage")["soarPlaybookFailing"][0]
    assert "soarPlaybookFailing" not in c(P + "local/brute_force_response")  # 1 of 13
    assert "soarLabelIdle" in c("soar:soarLabel:triage")
    assert "soarLabelIdle" not in c("soar:soarLabel:insider")  # no playbook on it
    assert "may be any address" in c("soar:soarAsset:old_ticketing")["soarWebhookOpen"][0]
    assert "soarWebhookOpen" not in c("soar:soarAsset:es_search_head_dr")


def test_star_playbook_covers_every_label():
    lab = entity(id="s:soarLabel:x", type="soarLabel", name="x", instance="s")
    star = entity(
        id="s:soarPlaybook:local/all",
        type="soarPlaybook",
        name="all",
        instance="s",
        properties={"runsOnAllLabels": True, "active": True},
    )
    det = entity(id="h:correlationSearch:a/d", type="correlationSearch", name="d", instance="h")
    es = [edge(det["id"], lab["id"], "triggers")]
    assert "soarLabelNoPlaybook" not in str(evaluate_soar([lab, star, det], es).get(det["id"]))
    star["properties"]["active"] = False
    assert evaluate_soar([lab, star, det], es)[det["id"]][0]["check"] == "soarLabelNoPlaybook"


def test_findings_across_a_merge(tmp_path):
    """The detection is on a search head, the label on SOAR: a merge works it out."""
    t = FixtureTransport(SPLUNK)
    r = splunk.extract(t, "dev")
    sh = assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}], r)
    s = soar.extract(FixtureTransport(SOAR), "soar")
    s.instance_facts = {}
    sb = assemble([{"id": "soar", "name": "SOAR (soar)", "kind": "soar"}], s)
    merged = merge_bundles([("sh", sh), ("soar", sb)])
    by_id = {e["id"]: e for e in merged["entities"]}
    d = by_id["dev:correlationSearch:DA-ESS-ContentUpdate/ESCU - Suspicious PowerShell Execution"]
    assert d["properties"]["soarInstance"] == "soar"
    assert "insider" in _checks(d)["soarLabelNoPlaybook"][0]
    assert ("dev:" + d["id"][4:], "soar:soarLabel:malware", "triggers") in {
        (x["from"], x["to"], x["type"]) for x in merged["edges"]
    }


def test_public_profile_hides_new_soar_fields(bundle):
    import copy

    from delvecat_ingest.redaction import load_profile, redact_bundle

    b = copy.deepcopy(bundle)
    b["instances"][1]["properties"] = {"soarAutomationUsers": ["automation_svc"]}
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    assert "automation_svc" not in text and "wiki.example.com" not in text
    assert '"soarServer": "soar"' not in text


# --- coordinator additions: risk through triggers, automation rule detections ----------


def test_triggers_risk_rules():
    from delvecat_ingest.risk import RULES_VERSION, risk_table

    def ent(i, t, name, **kw):
        return {"id": i, "type": t, "name": name, "instance": "x", **kw}

    bad = {"status": "warning", "checks": [{"check": "c", "status": "warning", "message": "m"}]}
    ents = [
        ent("x:d", "correlationSearch", "d"),
        ent("x:up", "savedSearch", "up"),  # loads d's results
        ent("x:email", "adaptiveResponseAction", "email", health=bad),
        ent("x:notable", "adaptiveResponseAction", "notable", health=bad),
        ent("x:label", "soarLabel", "l", health=bad),
    ]
    es = [
        {"from": "x:d", "to": "x:email", "type": "triggers"},
        {"from": "x:d", "to": "x:label", "type": "triggers"},
        {"from": "x:up", "to": "x:d", "type": "uses"},
    ]
    t = risk_table({"entities": ents, "edges": es})
    assert t["version"] == RULES_VERSION == 2
    rows, ids = t["rows"], t["ids"]
    roots: dict[str, set[str]] = {}
    i = 0
    while i < len(rows):
        obj, n = ids[rows[i]], rows[i + 2]
        roots[obj] = {ids[rows[i + 3 + 4 * j]] for j in range(n)}
        i += 3 + 4 * n
    assert roots == {"x:d": {"x:email"}}  # stops at d; never from the SOAR label
    es[0]["to"] = "x:notable"
    t = risk_table({"entities": ents, "edges": es})
    assert "x:up" in t["ids"]  # notable: risk goes on through the detection


def test_automation_rules_name_their_detections():
    out = enterprise_security.extract(FixtureTransport(SPLUNK), "acme")
    rule = next(e for e in out.entities if e["id"] == "acme:esAutomationRule:Enrich brute force")
    names = rule["properties"]["detectionNames"]
    assert rule["properties"]["detections"] == len(names) == 1 and names[0]["name"]
