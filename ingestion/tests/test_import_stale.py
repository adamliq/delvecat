"""The health finding on imported stacks whose copy is old (importStale)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from delvecat_ingest.health import IMPORT_STALE_DAYS, imported_stack_checks, thresholds
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transfer import combine, mark_imported, rebuild
from delvecat_ingest.transport import FixtureTransport

from .test_transfer import FIXTURE, build

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def stamp(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def catalog(mark: dict | None, health: dict | None = None) -> dict:
    platform = {"id": "sh2:instance:sh2", "type": "instance", "name": "sh2", "instance": "sh2"}
    if health:
        platform["health"] = health
    inst = {"id": "sh2", "name": "Search head 2", "kind": "splunkEnterprise"}
    if mark is not None:
        inst["imported"] = mark
    return {"instances": [inst], "entities": [platform], "edges": []}


def findings(bundle: dict) -> list[dict]:
    return (bundle["entities"][0].get("health") or {}).get("checks", [])


def test_an_index_copy_older_than_the_threshold_names_its_host_and_index():
    sent = NOW - timedelta(days=IMPORT_STALE_DAYS + 2)
    mark = {
        "from": "index delvecat_exchange",
        "at": stamp(NOW - timedelta(hours=1)),  # refreshed with the same old copy
        "index": "delvecat_exchange",
        "host": "es-sh01",
        "sentAt": stamp(sent),
    }
    b = catalog(mark)
    assert imported_stack_checks(b, NOW) == 1
    [c] = findings(b)
    assert c["check"] == "importStale" and c["status"] == "warning"
    assert "es-sh01" in c["message"] and "delvecat_exchange" in c["message"]
    assert "9.0 days" in c["message"]
    assert b["entities"][0]["health"]["status"] == "warning"


def test_a_file_import_is_measured_from_when_it_was_imported():
    old = {"from": "file sh2.json.gz", "at": stamp(NOW - timedelta(days=30)), "by": "alice"}
    b = catalog(old)
    assert imported_stack_checks(b, NOW) == 1
    assert "Import it again" in findings(b)[0]["message"]
    assert "sh2.json.gz" in findings(b)[0]["message"]
    recent = catalog({**old, "at": stamp(NOW - timedelta(days=IMPORT_STALE_DAYS - 1))})
    assert imported_stack_checks(recent, NOW) == 0 and "health" not in recent["entities"][0]


def test_a_refreshed_copy_clears_it_and_keeps_the_senders_own_findings():
    own = {"check": "license", "status": "critical", "message": "over quota"}
    stale = {"check": "importStale", "status": "warning", "message": "old", "since": "x"}
    b = catalog(
        {"at": stamp(NOW), "index": "ix", "host": "h", "sentAt": stamp(NOW)},
        {"status": "critical", "checks": [own, stale]},
    )
    assert imported_stack_checks(b, NOW) == 0
    assert findings(b) == [own] and b["entities"][0]["health"]["status"] == "critical"
    only = catalog({"at": stamp(NOW)}, {"status": "warning", "checks": [stale]})
    imported_stack_checks(only, NOW)
    assert "health" not in only["entities"][0]


def test_first_seen_is_kept_and_own_stacks_and_bare_times_are_handled():
    old = {"at": "2026-11-01T00:00:00", "from": "stack x"}  # no zone: taken as UTC
    b = catalog(
        old,
        {
            "status": "warning",
            "checks": [
                {
                    "check": "importStale",
                    "status": "warning",
                    "message": "m",
                    "since": "2026-11-09T00:00:00Z",
                }
            ],
        },
    )
    imported_stack_checks(b, NOW)
    assert findings(b)[0]["since"] == "2026-11-09T00:00:00Z"
    mine = catalog(None)
    assert imported_stack_checks(mine, NOW) == 0 and "health" not in mine["entities"][0]
    # No platform object for the stack: nothing to put it on.
    assert imported_stack_checks({**b, "entities": []}, NOW) == 0
    assert thresholds()["importStaleDays"] == IMPORT_STALE_DAYS


def test_a_build_flags_an_imported_stack_kept_for_longer_than_the_threshold():
    hub = build(None)
    sh2 = build_here(FixtureTransport(FIXTURE), "sh2", "Search head 2")
    marked = mark_imported(sh2, "file sh2.json.gz", "alice")
    for i in marked["instances"]:
        i["imported"]["at"] = stamp(NOW - timedelta(days=20))
    combined, _ = combine(hub, marked, now=NOW - timedelta(days=20))
    fresh = build_here(FixtureTransport(FIXTURE), "hub", "hub", previous=combined, generated_at=NOW)
    after, _ = rebuild(combined, fresh, {"sh2"}, now=NOW)
    platform = next(
        e for e in after["entities"] if e["type"] == "instance" and e["instance"] == "sh2"
    )
    assert any(c["check"] == "importStale" for c in platform["health"]["checks"])
    # This stack's own platform object is never flagged.
    mine = [e for e in after["entities"] if e["type"] == "instance" and e["instance"] == "hub"]
    assert all(
        c["check"] != "importStale" for e in mine for c in (e.get("health") or {}).get("checks", [])
    )


def _stale(bundle: dict, stack: str = "sh2") -> list[dict]:
    p = next(e for e in bundle["entities"] if e["type"] == "instance" and e["instance"] == stack)
    return [c for c in (p.get("health") or {}).get("checks", []) if c["check"] == "importStale"]


def test_a_build_leaves_the_catalog_it_starts_from_as_it_was():
    hub = build(None)
    sh2 = build_here(FixtureTransport(FIXTURE), "sh2", "Search head 2")
    marked = mark_imported(sh2, "file sh2.json.gz", "alice")
    for i in marked["instances"]:
        i["imported"]["at"] = stamp(NOW - timedelta(days=20))
    combined, _ = combine(hub, marked, now=NOW - timedelta(days=20))
    fresh = build_here(FixtureTransport(FIXTURE), "hub", "hub", previous=combined, generated_at=NOW)
    after, _ = rebuild(combined, fresh, {"sh2"}, now=NOW)
    # The previous catalog is not changed, so the new finding dates from this build.
    assert _stale(combined) == []
    [raised] = _stale(after)
    assert raised["since"] == after["generatedAt"] == stamp(NOW)
    # Refreshed: the finding clears, and is listed as resolved.
    later = NOW + timedelta(days=1)
    refreshed = {
        **after,
        "instances": [
            {**i, "imported": {**i["imported"], "at": stamp(later)}} if i.get("imported") else i
            for i in after["instances"]
        ],
    }
    again = build_here(
        FixtureTransport(FIXTURE), "hub", "hub", previous=refreshed, generated_at=later
    )
    cleared, _ = rebuild(refreshed, again, {"sh2"}, now=later)
    assert _stale(cleared) == [] and _stale(refreshed) != []
    resolved = [r for r in cleared.get("resolvedFindings", []) if r.get("check") == "importStale"]
    assert resolved
