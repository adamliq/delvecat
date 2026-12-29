"""ESCU filter-macro tuning (tuning.py), the ESCU notes and throttling kept on detections
(security.py), and the public profile's handling of the notes."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk.security import detection_properties, escu_notes, throttle_of
from delvecat_ingest.health import evaluate_health
from delvecat_ingest.model import entity
from delvecat_ingest.redaction import PROFILES, redact_bundle
from delvecat_ingest.tuning import (
    DEFAULT,
    DROPS_ALL,
    MISSING,
    TUNED,
    annotate_filter_macros,
    classify_filter,
    pick_filter,
    snake_name,
)

AS_OF = "2026-11-06T12:00:00Z"


def ent(type_, name, instance="i", **kw):
    props = kw.pop("properties", {})
    return entity(
        id=f"{instance}:{type_}:{name}", type=type_, name=name, instance=instance,
        properties=props, **kw,
    )  # fmt: skip


def det(name, *, disabled=False, fires=None, unresolved=None, **props):
    e = ent(
        "correlationSearch", name, disabled=disabled,
        properties={"mitreAttack": ["T1110"], "search": "index=a", **props},
    )  # fmt: skip
    if fires is not None:
        e["usage"] = {"alertFires": fires, "alertWindow": "-7d"}
    if unresolved:
        e["lineage"] = {"unresolved": unresolved}
    return e


def macro(name, definition):
    return ent("macro", name, properties={"definition": definition})


def uses(a, b):
    return {"from": a["id"], "to": b["id"], "type": "uses"}


def checks(e):
    return {c["check"]: c for c in (e.get("health") or {}).get("checks", [])}


def test_classify_filter():
    for d in ("search *", "", "  search   * ", "*", "| search *", "where true()"):
        assert classify_filter(d) == DEFAULT, d
    for d in ("search NOT *", "NOT *", "where false()", "| where false()", "search 1=0",
              "where 1==0", "search 0=1", "head 0", "SEARCH NOT  *"):  # fmt: skip
        assert classify_filter(d) == DROPS_ALL, d
    for d in ("search NOT user=svc_scan", "search NOT [| inputlookup ok.csv | fields src]",
              "where count > 5", "search * NOT src=10.0.0.1"):  # fmt: skip
        assert classify_filter(d) == TUNED, d
    assert classify_filter(None) == DEFAULT


def test_filter_macro_named_after_the_detection():
    assert snake_name("ESCU - Brute Force Access Behavior Detected") == (
        "brute_force_access_behavior_detected"
    )
    assert snake_name("Access - Excessive Failed Logins - Rule") == "access_excessive_failed_logins"
    assert snake_name("Windows Event For Service Disabled") == "windows_event_for_service_disabled"
    name = "ESCU - Brute Force Access Behavior Detected"
    own = "brute_force_access_behavior_detected_filter"
    assert pick_filter(name, ["security_content_summariesonly", own]) == own
    # Not the ESCU name, but the only filter macro, and its stem is in the name.
    assert pick_filter(name, ["brute_force_filter"]) == "brute_force_filter"
    # A filter macro of another kind is not this detection's.
    assert pick_filter(name, ["secops_only_filter"]) is None
    assert pick_filter(name, ["drop_dm_object_name(1)"]) is None


def test_annotate_filter_macros_states():
    dflt, tuned = macro("a_filter", "search *"), macro("b_filter", "search NOT user=svc")
    a, b = det("A"), det("B")
    c = det("C", unresolved=["macro:c_filter"])
    plain = det("Plain")
    found = annotate_filter_macros([dflt, tuned, a, b, c, plain], [uses(a, dflt), uses(b, tuned)])
    assert a["properties"]["filterMacro"] == {"name": "a_filter", "state": DEFAULT}
    assert b["properties"]["filterMacro"]["state"] == TUNED
    assert c["properties"]["filterMacro"] == {"name": "c_filter", "state": MISSING}
    assert "filterMacro" not in plain["properties"]
    assert set(found) == {a["id"], b["id"], c["id"]}


def test_health_checks_noisy_untuned_and_drops_all():
    noisy_default = det("Noisy", fires=7 * 100)
    noisy_tuned = det("Tuned", fires=7 * 100)
    quiet_default = det("Quiet", fires=3)
    dropper = det("Dropper")
    off_dropper = det("Off", disabled=True)
    m = {
        "noisy": macro("noisy_filter", "search *"),
        "tuned": macro("tuned_filter", "search NOT src=scanner"),
        "quiet": macro("quiet_filter", "search *"),
        "dropper": macro("dropper_filter", "where false()"),
        "off": macro("off_filter", "search NOT *"),
    }
    dets = [noisy_default, noisy_tuned, quiet_default, dropper, off_dropper]
    edges = [uses(d, m[d["name"].lower()]) for d in dets]
    evaluate_health([*m.values(), *dets], AS_OF, edges=edges)
    assert "noisyUntuned" in checks(noisy_default)
    assert checks(noisy_default)["noisyUntuned"]["status"] == "warning"
    assert "noisy_filter" in checks(noisy_default)["noisyUntuned"]["message"]
    assert "noisyUntuned" not in checks(noisy_tuned)
    assert "alertNoisy" in checks(noisy_tuned)
    assert "noisyUntuned" not in checks(quiet_default)
    assert checks(dropper)["filterDropsAll"]["status"] == "critical"
    # A disabled detection gets no checks, but its filter macro is still known.
    assert not off_dropper.get("health")
    assert off_dropper["properties"]["filterMacro"]["state"] == DROPS_ALL


def test_escu_notes_scrubbed_and_kept():
    c = {
        "action.escu.how_to_implement": "Ingest  Windows\nSecurity logs; ask bob@example.com",
        "action.escu.known_false_positives": "Admins using password=Hunter2! during tests",
        "action.escu.confidence": "80",
        "action.escu.impact": "70",
        "action.escu.providing_technologies": '["Microsoft Windows", "Microsoft Windows"]',
    }
    out = escu_notes(c)
    assert out["howToImplement"] == "Ingest Windows Security logs; ask <email>"
    assert "Hunter2" not in out["knownFalsePositives"]
    assert out["escuConfidence"] == 80 and out["escuImpact"] == 70
    assert out["providingTechnologies"] == ["Microsoft Windows"]
    # The same keys in the ES annotations, when ESCU's own are not there.
    ann = {"how_to_implement": "Turn on Sysmon", "known_false_positives": "None known"}
    assert escu_notes({}, ann) == {
        "howToImplement": "Turn on Sysmon", "knownFalsePositives": "None known",
    }  # fmt: skip
    assert escu_notes({}) == {}
    long = escu_notes({"action.escu.how_to_implement": "x" * 5000})["howToImplement"]
    assert len(long) < 2010 and long.endswith("…")
    props = detection_properties({"action.correlationsearch.enabled": "1", **c})
    assert props["howToImplement"].startswith("Ingest")


def test_throttle():
    assert throttle_of({}) is None
    assert throttle_of({"alert.suppress": "0", "alert.suppress.period": "1h"}) is None
    assert throttle_of(
        {
            "alert.suppress": "1",
            "alert.suppress.period": "86400s",
            "alert.suppress.fields": "src,user",
        }
    ) == {"period": "86400s", "fields": ["src", "user"]}


def test_public_profile_drops_urls_in_escu_notes():
    e = det(
        "Notes",
        howToImplement="See https://wiki.example.internal/escu for the steps",
        knownFalsePositives="Scanners at http://scan.example.internal/list",
    )
    bundle = {"entities": [e], "edges": [], "instances": [{"id": "i", "name": "i"}]}
    redact_bundle(bundle, PROFILES["public"], salt="s")
    p = bundle["entities"][0]["properties"]
    assert "wiki.example.internal" not in p["howToImplement"]
    assert "<url>" in p["howToImplement"] and "<url>" in p["knownFalsePositives"]


def test_fixture_detection_is_throttled():
    """The demo's Brute Force detection throttles (alert.suppress), so the Tuning block's
    Throttling row has something to show."""
    import json
    from pathlib import Path

    path = Path(__file__).parent / "fixtures/splunk-9.4-dev/servicesNS/-/-/saved/searches.json"
    entries = json.loads(path.read_text())["entry"]
    brute = next(e for e in entries if e["name"] == "ESCU - Brute Force Access Behavior Detected")
    assert throttle_of(brute["content"]) == {"period": "1h", "fields": ["src", "user"]}
