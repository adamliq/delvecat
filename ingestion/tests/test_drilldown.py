"""ES drilldown searches, next steps and investigation profiles (drilldown.py)."""

import json
from pathlib import Path

import pytest

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import enterprise_security, splunk
from delvecat_ingest.connectors.splunk.security import drilldown_properties
from delvecat_ingest.drilldown import drilldown_tokens, evaluate_drilldowns
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.transport import FixtureTransport

HERE = Path(__file__).parent
DET = "dev:correlationSearch:"
BRUTE = DET + "DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"
RULE = DET + "SA-ThreatIntelligence/Risk - 24 Hour Risk Threshold Exceeded - Rule"
P = "action.notable.param."


def test_drilldown_properties_both_forms():
    c = {
        P + "drilldown_searches": json.dumps(
            [
                {"name": "A", "search": "index=a", "earliest_offset": "86400"},
                {"name": "empty", "search": "  "},
            ]
        ),
        P + "drilldown_name": "Old",
        P + "drilldown_search": "index=b src=$src$",
        P + "drilldown_earliest_offset": "$info_min_time$",
        P + "next_steps": json.dumps(
            {"version": 1, "data": "1. [[action|ping]] 2. [[action|ping]] text"}
        ),
        P + "investigation_profiles": json.dumps({"profile://abc": {}, "profile://def": {}}),
    }
    p = drilldown_properties(c)
    assert p["drilldowns"] == [
        {"name": "A", "search": "index=a", "earliestOffset": "86400", "latestOffset": None},
        {
            "name": "Old",
            "search": "index=b src=$src$",
            "earliestOffset": "$info_min_time$",
            "latestOffset": None,
        },
    ]
    assert p["nextStepActions"] == ["ping"]
    assert p["nextSteps"] == "1. [[action|ping]] 2. [[action|ping]] text"
    assert p["investigationProfiles"] == ["abc", "def"]
    assert drilldown_properties({}) == {
        "drilldowns": [],
        "nextStepActions": [],
        "investigationProfiles": [],
        "artifactFields": {},
        "nextSteps": None,
    }


def test_next_steps_text_is_kept_without_addresses_or_credentials():
    data = (
        "Recommended following steps:\n\n1. [[action|ping]]: Ping the host\n"
        '2. Email soc@corp.example, password=hunter2 token: "abc def"\n'
        "3. curl -H 'Authorization: Bearer abcdef123456789'"
    )
    p = drilldown_properties({P + "next_steps": json.dumps({"version": 1, "data": data})})
    assert p["nextSteps"] == (
        "Recommended following steps:\n\n1. [[action|ping]]: Ping the host\n"
        '2. Email <email>, password=<redacted> token: "<redacted>"\n'
        "3. curl -H 'Authorization: Bearer <redacted>'"
    )
    assert p["nextStepActions"] == ["ping"]
    # Older ES: plain text; reset the password (no value) stays as written.
    plain = drilldown_properties({P + "next_steps": "Reset the user's password"})
    assert plain["nextSteps"] == "Reset the user's password"
    assert drilldown_properties({P + "next_steps": ""})["nextSteps"] is None
    long = drilldown_properties({P + "next_steps": "x" * 5000})["nextSteps"]
    assert len(long) == 4002 and long.endswith(" …")


def test_review_fixes_next_steps_scrubbing_and_numbering():
    # Plain next steps that start with an action link.
    p = drilldown_properties({P + "next_steps": "[[action|ping]] then escalate"})
    assert p["nextSteps"] == "[[action|ping]] then escalate" and p["nextStepActions"] == ["ping"]
    from delvecat_ingest.connectors.splunk.security import scrub_text

    # Comparisons and prose are left alone; assignments and secret-looking values are not.
    for text, want in [
        ('where properties.secret == "abc"', 'where properties.secret == "abc"'),
        ('token =~ "x" and token != "y"', 'token =~ "x" and token != "y"'),
        ("Reset the password: ask the helpdesk.", "Reset the password: ask the helpdesk."),
        ("password=hunter", "password=<redacted>"),
        ("api_key: AKIAABCDEFGHIJKLMNOP", "api_key: <redacted>"),
        ("secret='s3'", "secret='<redacted>'"),
    ]:
        assert scrub_text(text) == want, text
    # A message numbers a drilldown as the page does, disabled ones counted.
    e = _search(
        drilldowns=[
            {"search": "index=a", "disabled": True},
            {"search": "index=b dest=$dest$", "earliestOffset": "1h"},
        ]
    )
    checks = {c["check"]: c["message"] for c in evaluate_drilldowns([e], [])["s"]}
    assert "drilldown 2 needs dest" in checks["drilldownTokenNotOutput"]


def test_artifact_check_only_when_no_field_of_a_kind_is_output():
    es_default = {"asset": ["src", "dest", "dvc", "orig_host"], "identity": ["src_user", "user"]}
    e = _search(artifactFields=es_default)
    e["lineage"]["fields"]["outputs"] = [{"name": "src"}, {"name": "user"}]
    assert not evaluate_drilldowns([e], [])  # ES extracts what a finding has
    e["lineage"]["fields"]["outputs"] = [{"name": "src"}]
    msg = {c["check"]: c["message"] for c in evaluate_drilldowns([e], [])["s"]}
    assert set(msg) == {"artifactFieldNotOutput"}
    assert "identity (src_user, user)" in msg["artifactFieldNotOutput"]
    assert "asset" not in msg["artifactFieldNotOutput"]
    # Finding fields alone are not judged.
    e["properties"]["artifactFields"] = {"asset": ["orig_host"]}
    assert not evaluate_drilldowns([e], [])


def test_tokens_leave_out_finding_fields():
    d = {"name": "For $user|s$", "search": "src=$src$ $info_min_time$ $@field_value$ $orig_sid$"}
    assert drilldown_tokens(d) == ["user", "src"]


def _search(**props):
    return {
        "id": "s",
        "type": "correlationSearch",
        "name": "s",
        "instance": "dev",
        "properties": {"createsNotable": True, **props},
        "lineage": {"fields": {"outputs": [{"name": "Authentication.src"}]}},
    }


def test_checks():
    e = _search(
        drilldowns=[
            {"name": "x", "search": "index=a src=$src$ user=$user$", "earliestOffset": "1h"},
            {"name": "y", "search": "index=a earliest=-1d", "earliestOffset": None},
            {"name": "z", "search": "index=a", "earliestOffset": None},
        ]
    )
    off = {"id": "ix", "type": "index", "name": "a", "instance": "dev", "disabled": True}
    found = evaluate_drilldowns([e, off], [{"from": "s", "to": "ix", "type": "drillsInto"}])
    checks = {c["check"]: c["message"] for c in found["s"]}
    assert set(checks) == {"drilldownTokenNotOutput", "drilldownBroken", "drilldownNoTime"}
    assert '"x" needs user' in checks["drilldownTokenNotOutput"]
    assert "index:a (disabled)" in checks["drilldownBroken"]
    assert '"z"' in checks["drilldownNoTime"] and '"y"' not in checks["drilldownNoTime"]
    # Not judged: disabled searches, and searches that make no findings.
    e["disabled"] = True
    assert not evaluate_drilldowns([e], [])
    e["disabled"] = False
    e["properties"]["createsNotable"] = False
    assert not evaluate_drilldowns([e], [])


def test_disabled_drilldowns_and_artifact_fields():
    """The ES example: a list with per-drilldown ``disabled``, and extract_artifacts."""
    listed = [
        {
            "earliest_offset": "$info_min_time$",
            "latest_offset": "$info_max_time$",
            "name": "Device LDAP Search",
            "search": "| savedsearch device_ldap_drilldown host=$host$ device=$device$",
        },
        {
            "disabled": False,
            "earliest_offset": "$info_min_time$",
            "name": "Source Device Details",
            "search": '| inputlookup SplunkAssets.csv\n| search DNSHostName="$src$*"',
        },
        {"disabled": True, "name": "Old", "search": "index=gone user=$nobody$"},
    ]
    p = drilldown_properties(
        {
            "action.notable.param.drilldown_searches": json.dumps(listed),
            "action.notable.param.extract_artifacts": json.dumps(
                {"asset": [], "identity": ["src_user", "src_user"], "bad kind": ["x"], "file": 3}
            ),
            "action.notable.param.next_steps": "",
        }
    )
    assert [d.get("disabled") for d in p["drilldowns"]] == [None, None, True]
    assert p["artifactFields"] == {"identity": ["src_user"]}
    assert drilldown_properties({})["artifactFields"] == {}

    e = _search(drilldowns=p["drilldowns"])
    e["lineage"]["fields"]["outputs"] = [{"name": n} for n in ("host", "device", "src")]
    e["properties"]["artifactFields"] = {"identity": ["src_user"], "asset": ["src"]}
    found = {c["check"]: c["message"] for c in evaluate_drilldowns([e], [])["s"]}
    # The disabled drilldown's missing token is not judged; the artifact field is.
    assert set(found) == {"artifactFieldNotOutput"}
    assert "identity (src_user)" in found["artifactFieldNotOutput"]
    assert "asset" not in found["artifactFieldNotOutput"]  # src is output


def test_drilldown_relationships_to_a_saved_search_and_a_lookup():
    listed = [
        {"name": "Device LDAP Search", "search": "| savedsearch device_ldap_drilldown host=$host$"},
        {"name": "Source Device Details", "search": "| inputlookup SplunkAssets.csv"},
        {"name": "Old", "disabled": True, "search": "| inputlookup gone.csv"},
    ]
    props = {
        "createsNotable": True,
        "search": "index=main | stats count by host",
        **drilldown_properties({P + "drilldown_searches": json.dumps(listed)}),
    }

    def build(with_lookup: bool) -> dict:
        r = ExtractResult()
        common = {"instance": "d", "app": "SA", "owner": "nobody", "sharing": "global"}
        r.entities = [
            entity(
                id="d:correlationSearch:SA/Rule",
                type="correlationSearch",
                name="Rule",
                properties=props,
                **common,
            ),
            entity(
                id="d:savedSearch:SA/device_ldap_drilldown",
                type="savedSearch",
                name="device_ldap_drilldown",
                properties={"search": "index=ldap"},
                **common,
            ),
        ]
        if with_lookup:
            r.entities.append(
                entity(
                    id="d:lookup:SA/SplunkAssets.csv",
                    type="lookup",
                    name="SplunkAssets.csv",
                    properties={"kind": "file"},
                    **common,
                )
            )
        return assemble([{"id": "d", "name": "d", "kind": "splunkEnterprise"}], r)

    b = build(True)
    rule_id = "d:correlationSearch:SA/Rule"
    drills = sorted(
        x["to"] for x in b["edges"] if x["type"] == "drillsInto" and x["from"] == rule_id
    )
    # The disabled drilldown's lookup is not a relationship.
    assert drills == ["d:lookup:SA/SplunkAssets.csv", "d:savedSearch:SA/device_ldap_drilldown"]
    rule = next(e for e in build(False)["entities"] if e["name"] == "Rule")
    assert rule["lineage"]["drilldownUnresolved"] == ["lookup:SplunkAssets.csv"]
    # Each drilldown is an object the detection contains, drilling into what its own SPL
    # reads; a disabled one is there, disabled, and drills into nothing.
    objs = {e["id"]: e for e in b["entities"] if e["type"] == "drilldownSearch"}
    assert sorted(objs) == [f"d:drilldownSearch:SA/Rule/{n}" for n in (1, 2, 3)]
    first, second, old = (objs[f"d:drilldownSearch:SA/Rule/{n}"] for n in (1, 2, 3))
    assert first["name"] == "Device LDAP Search" and first["properties"]["tokens"] == ["host"]
    assert second["name"] == "Source Device Details" and second["app"] == "SA"
    assert second["properties"]["detection"] == "Rule"
    assert second["properties"]["search"] == "| inputlookup SplunkAssets.csv"
    assert old["disabled"] is True and old["properties"]["drilldownDisabled"] is True
    contains = {x["to"] for x in b["edges"] if x["type"] == "contains" and x["from"] == rule_id}
    assert set(objs) <= contains
    own = {(x["from"], x["to"]) for x in b["edges"] if x["type"] == "drillsInto"}
    assert (second["id"], "d:lookup:SA/SplunkAssets.csv") in own
    assert (first["id"], "d:savedSearch:SA/device_ldap_drilldown") in own
    assert not any(f == old["id"] for f, _ in own)


@pytest.fixture(scope="module")
def bundle():
    t = FixtureTransport(HERE / "fixtures" / "splunk-9.4-dev")
    r = splunk.extract(t, "dev")
    r.extend(enterprise_security.extract(t, "dev"))
    return assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}], r)


def test_fixture_drilldowns_lineage_and_checks(bundle):
    by_id = {e["id"]: e for e in bundle["entities"]}
    b = by_id[BRUTE]
    assert [d["name"] for d in b["properties"]["drilldowns"]] == [
        "View failed logins from $src$",
        "Accounts targeted by $src$",
    ]
    assert b["properties"]["nextStepActions"] == ["ping", "nbtstat"]
    drills = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "drillsInto"}
    assert (BRUTE, "dev:index:wineventlog") in drills
    assert (RULE, "dev:dataModel:SA-ThreatIntelligence/Risk") in drills
    # What a drilldown reads is not what the detection reads.
    reads = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "reads"}
    assert (BRUTE, "dev:index:wineventlog") not in reads
    rule = by_id[RULE]
    assert rule["lineage"]["drilldownUnresolved"] == ["macro:risk_drilldown_details"]
    assert "macro:risk_drilldown_details" not in rule["lineage"].get("unresolved", [])
    checks = {c["check"] for c in b["health"]["checks"]}
    assert {"drilldownTokenNotOutput", "drilldownNoTime"} <= checks
    assert "drilldownBroken" in {c["check"] for c in rule["health"]["checks"]}
