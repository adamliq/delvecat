"""Risk-based alerting across a stack (rba.py)."""

from delvecat_ingest.rba import evaluate_rba, fields_not_output, incident_thresholds


def _search(name, **props):
    disabled = props.pop("disabled", False)
    outputs = props.pop("outputs", None)
    usage = props.pop("usage", None)
    e = {
        "id": f"s:{name}",
        "type": "savedSearch",
        "name": name,
        "instance": "dev",
        "disabled": disabled,
        "properties": {"isScheduled": True, **props},
    }
    if outputs is not None:
        e["lineage"] = {"fields": {"outputs": [{"name": o} for o in outputs]}}
    if usage is not None:
        e["usage"] = usage
    return e


def _obj(type_, name, **props):
    return {
        "id": f"{type_}:{name}",
        "type": type_,
        "name": name,
        "instance": "dev",
        "properties": props,
    }


def _checks(found, id_):
    return [c["check"] for c in found.get(id_, [])]


def test_incident_thresholds():
    spl = "| tstats ... | where risk_score > 100 AND source_count >= 2 AND count > 5 | where x > 1"
    assert incident_thresholds(spl) == ["risk_score > 100", "source_count >= 2", "count > 5"]
    assert incident_thresholds(None) == []


def test_fields_not_output_uses_suffix_and_skips_unknown():
    e = _search(
        "r",
        riskObjects=[{"field": "src", "type": "system", "score": 10}],
        threatObjects=[{"field": "dest_ip", "type": "ip"}],
        riskMessage="$user$ from $src$ scored $risk_score$",
        outputs=["Authentication.src"],
    )
    assert fields_not_output(e) == ["dest_ip", "user"]
    del e["lineage"]
    assert fields_not_output(e) == []


def test_roles_chain_and_not_surfaced():
    risk_ix = _obj("index", "risk", retentionDays=1)
    rule = _search(
        "Risk Threshold",
        createsNotable=True,
        search="| tstats count from datamodel=Risk where risk_score > 100",
        earliestTime="-7d",
    )
    model = _obj("dataModel", "Risk", accelerated=False)
    risky = _search("Risky", createsRisk=True, riskObjects=[{"field": "user", "type": "user"}])
    both = _search("Both", createsRisk=True, createsNotable=True)
    edges = [
        {"type": "writes", "from": risky["id"], "to": risk_ix["id"]},
        {"type": "reads", "from": rule["id"], "to": model["id"]},
    ]
    found = evaluate_rba([risk_ix, rule, model, risky, both], edges)
    assert rule["properties"]["rbaRole"] == "incidentRule"
    assert rule["properties"]["incidentThresholds"] == ["risk_score > 100"]
    assert rule["properties"]["incidentWindow"] == "-7d"
    assert rule["properties"]["riskRuleCount"] == 2
    assert risky["properties"]["rbaRole"] == "riskOnly"
    assert both["properties"]["rbaRole"] == "riskAndFinding"
    assert risky["properties"]["incidentRules"] == [rule["id"]]
    assert _checks(found, model["id"]) == ["riskModelUnaccelerated"]
    assert _checks(found, risk_ix["id"]) == ["riskRetentionShort"]

    # With the incident rule disabled, the risk index the rule writes is flagged.
    rule["disabled"] = True
    found = evaluate_rba([risk_ix, rule, model, risky, both], edges)
    assert _checks(found, risk_ix["id"]) == ["riskNotSurfaced"]
    assert "Risky" in found[risk_ix["id"]][0]["message"]
    assert _checks(found, both["id"]) == ["riskNotSurfaced"]  # writes nowhere known


def test_silent_and_noisy_need_the_usage_part():
    quiet = _search(
        "Quiet", createsRisk=True, usage={"scheduler": {"total": 96}, "riskWindow": "-7d"}
    )
    loud = _search("Loud", createsRisk=True, usage={"riskEvents": 45000, "riskWindow": "-7d"})
    without = evaluate_rba([quiet, loud], [])
    assert {c for i in without for c in _checks(without, i)} == {"riskNotSurfaced"}
    found = evaluate_rba([quiet, loud], [], {"usageRisk"})
    assert "riskRuleSilent" in _checks(found, quiet["id"])
    assert "riskRuleNoisy" not in _checks(found, quiet["id"])
    assert "riskRuleNoisy" in _checks(found, loud["id"])
    assert quiet["usage"]["riskEvents"] == 0


def test_factor_checks():
    src = _search("S", createsRisk=True, riskObjects=[{"field": "user", "type": "user"}])
    f1 = _obj("riskFactor", "priv", riskObjectType="user", conditionFields=["user_category"])
    f2 = _obj("riskFactor", "priv2", riskObjectType="user", conditionFields=["user_category"])
    f3 = _obj("riskFactor", "crit", riskObjectType="system", conditionFields=["dest_priority"])
    found = evaluate_rba([src, f1, f2, f3], [])
    assert set(_checks(found, f1["id"])) == {"riskFactorNoSource", "riskFactorOverlap"}
    assert "priv2" in next(
        c["message"] for c in found[f1["id"]] if c["check"] == "riskFactorOverlap"
    )
    assert set(_checks(found, f3["id"])) == {"riskFactorNoSource", "riskFactorTypeUnused"}

    ident = _obj("assetIdentitySource", "ad", target="identity")
    found = evaluate_rba([src, f1, ident], [])
    assert _checks(found, f1["id"]) == []
