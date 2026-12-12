"""Enterprise Security (live recording), SOAR and UEBA (documented API shapes) together."""

import json
from collections import defaultdict
from pathlib import Path

import pytest

from delvecat_ingest.bundle import assemble, validate
from delvecat_ingest.connectors import enterprise_security, soar, splunk, ueba
from delvecat_ingest.connectors.splunk.security import detection_properties, soar_targets
from delvecat_ingest.transport import FixtureTransport

HERE = Path(__file__).parent
DET = "dev:correlationSearch:"
BRUTE = DET + "DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"


@pytest.fixture(scope="module")
def bundle():
    t = FixtureTransport(HERE / "fixtures" / "splunk-9.4-dev")
    r = splunk.extract(t, "dev")
    r.extend(enterprise_security.extract(t, "dev"))
    s = soar.extract(FixtureTransport(HERE / "fixtures" / "soar-sample"), "soar")
    u = ueba.extract(FixtureTransport(HERE / "fixtures" / "ueba-sample"), "uba")
    s.instance_facts = u.instance_facts = {}
    r.extend(s)
    r.extend(u)
    return assemble(
        [
            {"id": "dev", "name": "dev", "kind": "splunkEnterprise"},
            {"id": "soar", "name": "soar", "kind": "soar"},
            {"id": "uba", "name": "uba", "kind": "uba"},
        ],
        r,
    )


@pytest.fixture(scope="module")
def by_id(bundle):
    return {e["id"]: e for e in bundle["entities"]}


def out(bundle, frm, type_=None):
    return sorted(
        (e["type"], e["to"])
        for e in bundle["edges"]
        if e["from"] == frm and (type_ is None or e["type"] == type_)
    )


def downstream(bundle, node, depth=6):
    fwd = {"feeds", "writes", "triggers", "deploys"}
    rev = {"reads", "uses", "mapsTo"}
    down = defaultdict(set)
    for e in bundle["edges"]:
        if e["type"] in fwd:
            down[e["from"]].add(e["to"])
        elif e["type"] in rev:
            down[e["to"]].add(e["from"])
    seen, frontier = {node}, [node]
    for _ in range(depth):
        frontier = [d for n in frontier for d in down[n] if d not in seen and not seen.add(d)]
    seen.discard(node)
    return seen


def test_valid(bundle):
    assert validate(bundle) == []
    statuses = {
        r["connector"]: r["status"]
        for r in bundle["ingestionReport"]
        if r["connector"].split(".")[0] in ("enterpriseSecurity", "soar", "ueba")
    }
    assert set(statuses.values()) == {"ok"}, statuses


def test_detections_carry_es_metadata(by_id):
    d = by_id[BRUTE]
    assert d["type"] == "correlationSearch" and d["product"] == "enterpriseSecurity"
    p = d["properties"]
    assert p["mitreAttack"] == ["T1110", "T1110.001"]
    assert p["analyticStories"] == ["Credential Access via Brute Force"]
    assert p["securityDomain"] == "access" and p["severity"] == "high"
    assert p["createsNotable"] and p["createsRisk"]
    assert p["riskObjects"] == [
        {"field": "src", "type": "system", "score": 40},
        {"field": "user", "type": "user", "score": 0},
    ]
    assert p["threatObjects"] == [{"field": "dest_ip", "type": "ip_address"}]
    assert p["riskMessage"] == "Brute force from $src$ against $user$"
    assert p["soarLabels"] == ["brute_force"]
    disabled = by_id[DET + "SplunkEnterpriseSecuritySuite/Access - Excessive Failed Logins - Rule"]
    assert disabled["disabled"] is True


def test_detection_lineage_and_actions(bundle):
    edges = out(bundle, BRUTE)
    assert ("reads", "dev:dataModel:Splunk_SA_CIM/Authentication") in edges
    assert ("writes", "dev:index:notable") in edges and ("writes", "dev:index:risk") in edges
    assert ("triggers", "dev:adaptiveResponseAction:sendtophantom") in edges
    assert ("contains", BRUTE) in out(bundle, "dev:analyticStory:Credential Access via Brute Force")


def test_detection_to_soar_playbook_chain(bundle, by_id):
    """Phase 5 exit criterion: detection → SOAR label → playbook."""
    assert ("triggers", "soar:soarLabel:brute_force") in out(bundle, BRUTE)
    assert out(bundle, "soar:soarLabel:brute_force") == [
        ("triggers", "soar:soarPlaybook:local/brute_force_response")
    ]
    assert "soar:soarPlaybook:local/brute_force_response" in downstream(bundle, BRUTE)
    # the malware detection reaches its playbook too, even though it is blind
    blind = DET + "DA-ESS-ContentUpdate/ESCU - Suspicious PowerShell Execution"
    assert "soar:soarPlaybook:community/malware_triage" in downstream(bundle, blind)
    assert by_id[blind]["lineage"]["unresolved"] == ["dataModel:Endpoint"]


def test_soar_objects_without_secrets(bundle, by_id):
    assert by_id["soar:soarPlaybook:local/enrich_everything"]["disabled"] is True
    assert out(bundle, "soar:soarAsset:edge_firewall") == [
        ("uses", "soar:soarApp:Palo Alto Networks Firewall")
    ]
    assert by_id["soar:soarAsset:es_search_head"]["properties"]["configured"] is True
    assert not any(
        e["to"].startswith("soar:soarPlaybook:local/enrich_everything") for e in bundle["edges"]
    )
    text = json.dumps(bundle)
    assert "SHOULD-NEVER-APPEAR" not in text  # passwords and keys never
    # Where an asset connects and as whom are kept (host, account); nothing else.
    es = by_id["soar:soarAsset:es_search_head"]["properties"]
    assert (es["host"], es["account"]) == ("es.example.com", "soar_svc")


def test_ueba_chain_from_index_to_es(bundle, by_id):
    chain = downstream(bundle, "dev:index:wineventlog")
    assert {
        "uba:uebaDataSource:Windows Security (Splunk Direct)",
        "uba:uebaModel:Unusual Logon Activity",
        "uba:uebaAnomalyType:Excessive Failed Logins",
        "uba:uebaThreatRule:Compromised Account",
        "uba:uebaOutputConnector:Enterprise Security",
        "dev:index:notable",
    } <= chain
    assert by_id["uba:uebaDataSource:Legacy Proxy"]["disabled"] is True


def test_product_attribution(by_id):
    assert by_id["dev:app:SA-ThreatIntelligence"]["product"] == "enterpriseSecurity"
    assert by_id["dev:adaptiveResponseAction:notable"]["product"] == "enterpriseSecurity"
    assert by_id["dev:adaptiveResponseAction:sendtophantom"]["product"] == "soar"
    assert by_id["dev:dataModel:Splunk_SA_CIM/Authentication"]["product"] == "splunk"  # CIM


def test_threat_intel_and_identity_sources(bundle, by_id):
    phish = by_id["dev:threatIntelSource:open_phish"]
    assert phish["disabled"] is True
    assert phish["properties"]["url"] == "https://feeds.example.org/phish.csv"  # creds stripped
    assert out(bundle, "dev:assetIdentitySource:acme_assets") == [
        ("reads", "dev:lookup:TA-acme-firewall/asset_owners")
    ]


def test_threat_list_url_keeps_no_credentials_or_addresses():
    """A feed's API key and account often sit in the URL's query string."""
    inputs = "/servicesNS/-/-/configs/conf-inputs"

    class Feeds(FixtureTransport):
        def get(self, path, params=None):
            if path != inputs:
                return super().get(path, params)
            url = (
                "https://soc%40acme.example:Pw-9@api.threatstream.com/api/v2/intelligence/"
                "?username=soc@acme.example&api_key=ts-KEY-123&type=ip#token=frag-SECRET"
            )
            return {
                "entry": [
                    {
                        "name": "threatlist://threatstream",
                        "acl": {"app": "SA-ThreatIntelligence"},
                        "content": {"url": url, "type": "threatlist"},
                    },
                    {
                        "name": "identity_manager://cmdb",
                        "acl": {"app": "SA-IdentityManagement"},
                        "content": {"url": "https://cmdb.acme.example/export.csv?token=cm-TOK"},
                    },
                ]
            }

    t = Feeds(HERE / "fixtures" / "splunk-9.4-dev")
    b = assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}],
                 enterprise_security.extract(t, "dev"))  # fmt: skip
    ents = {e["id"]: e for e in b["entities"]}
    url = ents["dev:threatIntelSource:threatstream"]["properties"]["url"]
    assert url == "https://api.threatstream.com/api/v2/intelligence/"
    cmdb = ents["dev:assetIdentitySource:cmdb"]["properties"]["url"]
    assert cmdb == "https://cmdb.acme.example/export.csv"
    text = json.dumps(b)
    secrets = ("ts-KEY-123", "soc@", "soc%40", "Pw-9", "frag-SECRET", "cm-TOK")
    assert not [s for s in secrets if s in text]


def test_threat_feed_url_drops_keys_in_the_path():
    url = enterprise_security.source_url
    # Emerging Threats Pro puts the oinkcode in the path
    et = "https://rules.emergingthreatspro.com"
    assert url(f"{et}/0a1b2c3d4e5f6a7b/reputation/iprepdata.txt") == (
        f"{et}/…/reputation/iprepdata.txt"
    )
    assert url("https://feeds.example/v1/apikey=abc/list") == "https://feeds.example/v1/…/list"
    assert url("https://feeds.example/d/0b9e6c2a-1f3e-4c5d-9a7b-123456789abc/x.csv") == (
        "https://feeds.example/d/…/x.csv"
    )
    assert url("https://feeds.example/k/Zx81QmT0vLr2Pq7Ys/ips") == "https://feeds.example/k/…/ips"
    # ordinary paths are kept
    for kept in (
        "https://feeds.example/feeds/v1/iplist.txt",
        "https://iplists.firehol.org/files/firehol_level1.netset",
        "https://feeds.example/lists/malware_domains_2024.txt",
    ):
        assert url(kept) == kept


def test_annotations_given_as_strings_are_one_value():
    props = detection_properties(
        {
            "action.correlationsearch.enabled": "1",
            "action.correlationsearch.annotations": json.dumps(
                {"analytic_story": "Brute Force", "mitre_attack": "T1110", "nist": 5}
            ),
            "action.escu.analytic_story": "Credential Access",
            "action.escu.data_models": "Authentication",
        }
    )
    assert props["analyticStories"] == ["Brute Force", "Credential Access"]
    assert props["mitreAttack"] == ["T1110"]
    assert props["nist"] == []
    assert props["dataModels"] == ["Authentication"]


def test_escu_style_keys_and_soar_params():
    props = detection_properties(
        {
            "action.escu.mappings": json.dumps({"mitre_attack": ["t1003.001", "not-an-id"]}),
            "action.escu.analytic_story": json.dumps(["Credential Dumping"]),
            "action.escu.data_models": json.dumps(["Endpoint"]),
            "action.risk.param._risk_object": "dest",
            "action.risk.param._risk_score": "60",
        }
    )
    assert props["mitreAttack"] == ["T1003.001"]
    assert props["analyticStories"] == ["Credential Dumping"]
    assert props["dataModels"] == ["Endpoint"]
    assert props["riskObjects"][0]["field"] == "dest"
    labels, playbooks = soar_targets(
        {
            "action.sendtophantom.param.label": "a, b",
            "action.runplaybook.param.playbook_name": "p1",
            "action.email.param.label": "ignored",
        },
        ["sendtophantom", "runplaybook", "email"],
    )
    assert labels == ["a", "b"] and playbooks == ["p1"]


def test_risk_factors_are_read_with_the_fields_they_test(by_id):
    rf = "dev:riskFactor:"
    priv = by_id[rf + "privileged_user"]
    assert priv["product"] == "enterpriseSecurity" and not priv.get("disabled")
    assert priv["properties"]["operation"] == "multiply"
    assert priv["properties"]["factor"] == 1.5
    assert priv["properties"]["riskObjectType"] == "user"
    assert priv["properties"]["conditionFields"] == ["user_category"]
    crit = by_id[rf + "critical_asset"]["properties"]
    assert crit["operation"] == "add" and crit["factor"] == 20
    assert crit["conditionFields"] == ["dest_bunit", "dest_priority"]
    test = by_id[rf + "test_accounts"]
    assert test["disabled"] is True
    assert "@" not in test["properties"]["conditions"]  # addresses are not kept


def test_risk_checks():
    from delvecat_ingest.health import _risk_checks

    def run(props):
        found: list = []
        _risk_checks({"properties": props}, found)
        return [c["check"] for c in found]

    assert run({"createsRisk": False}) == []
    assert run({"createsRisk": True, "riskObjects": []}) == ["riskNoObject"]
    assert run({"createsRisk": True, "riskObjects": [{"field": "src", "score": 0}]}) == [
        "riskNoScore"
    ]
    assert run({"createsRisk": True, "riskObjects": [{"field": "src", "score": None}]}) == [
        "riskNoScore"
    ]
    assert run({"createsRisk": True, "riskObjects": [{"field": "src", "score": 40}]}) == []


def test_risk_properties_on_any_search():
    from delvecat_ingest.connectors.splunk.security import risk_properties

    old = risk_properties(
        {
            "action.risk": "1",
            "action.risk.param._risk_object": "user",
            "action.risk.param._risk_object_type": "user",
            "action.risk.param._risk_score": "60",
        }
    )
    assert old["riskObjects"] == [{"field": "user", "type": "user", "score": 60}]
    assert risk_properties({}, ["risk"])["createsRisk"] is True
    assert risk_properties({"action.risk.param._risk_message": "x"})["riskMessage"] is None
