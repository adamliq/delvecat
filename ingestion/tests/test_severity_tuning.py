"""Severities as an admin would triage them (the all-pages review)."""

from datetime import datetime, timezone

from delvecat_ingest.health import (
    _fmt_age,
    _parsing_checks,
    _retention_checks,
    _scheduler_checks,
)

AS_OF = datetime(2026, 11, 6, 8, 0, tzinfo=timezone.utc)


def _sev(checks, check):
    return [c["status"] for c in checks if c["check"] == check]


def test_truncated_is_a_warning_for_a_few_events_and_critical_for_many():
    few: list = []
    _parsing_checks({"parsingKinds": {"truncated": 1}, "eventCount": 10_000}, few)
    assert _sev(few, "truncated") == ["warning"]
    assert "0.0% of its events" in few[0]["message"]
    many: list = []
    _parsing_checks({"parsingKinds": {"truncated": 200}, "eventCount": 10_000}, many)
    assert _sev(many, "truncated") == ["critical"]
    unknown: list = []
    _parsing_checks({"parsingKinds": {"truncated": 1}}, unknown)
    assert _sev(unknown, "truncated") == ["critical"]


def test_retention_by_size_is_critical_when_it_keeps_a_sliver():
    e = {"properties": {"maxTotalDataSizeMB": 1000, "retentionDays": 365}}
    short: list = []
    obs = {"currentDBSizeMB": 990, "earliestEvent": "2026-11-06T07:00:00Z"}
    _retention_checks(e, obs, AS_OF, short)
    assert _sev(short, "retentionBySize") == ["critical"]
    long: list = []
    obs = {"currentDBSizeMB": 990, "earliestEvent": "2026-06-01T00:00:00Z"}
    _retention_checks(e, obs, AS_OF, long)
    assert _sev(long, "retentionBySize") == ["warning"]


def test_skipped_counts_more_for_high_priority_searches():
    usage = {"scheduler": {"total": 100, "skipped": 5}}
    plain: list = []
    _scheduler_checks({"type": "savedSearch", "properties": {}}, usage, plain)
    assert _sev(plain, "skipped") == []
    high: list = []
    prio = {"type": "savedSearch", "properties": {"schedulePriority": "higher"}}
    _scheduler_checks(prio, usage, high)
    assert _sev(high, "skipped") == ["warning"]
    assert "high-priority" in high[0]["message"]
    es: list = []
    many = {"scheduler": {"total": 100, "skipped": 20}}
    _scheduler_checks({"type": "correlationSearch", "properties": {}}, many, es)
    assert _sev(es, "skipped") == ["critical"]


def test_ages_under_an_hour_are_in_minutes():
    assert _fmt_age(0.3) == "18 minutes"
    assert _fmt_age(5) == "5 hours"
