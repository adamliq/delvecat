"""Usage attribution, health checks and the cleanup (unused objects) report.

Runs at assembly time, after merging and lineage. Writes two derived fields that
never change an entity's catalog version:

- ``entity["usage"]``: how people and the scheduler use the object (runs, views,
  ad-hoc references, last use, scheduler outcomes) and, for the cleanup report,
  ``unused`` with a ``reason``.
- ``entity["health"]``: ``{"status": "ok"|"warning"|"critical", "checks": [...]}``.

Health is judged "as of" the time the data was captured (live runs: now;
replayed fixtures: their recording time), so old recordings do not look stale.
Thresholds are the constants below.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from statistics import median
from typing import Any

from .compat import parse_iso
from .connectors.splunk.capabilities import risk_of
from .cron import runs_per_day
from .lineage import (
    KNOWLEDGE_TYPES,
    MacroLibrary,
    add_command_refs,
    command_names,
    federated_refs,
)
from .model import Target
from .resolve import Resolver
from .spl import analyze

STALE_WARNING_HOURS = 24
STALE_CRITICAL_HOURS = 24 * 7
VOLUME_MIN_HISTORY_DAYS = 5
VOLUME_LOW_RATIO = 0.3
VOLUME_HIGH_RATIO = 3.0
DELAY_WARNING_SECS = 600
DELAY_CRITICAL_SECS = 3600
SKIP_WARNING_RATIO = 0.10
SKIP_CRITICAL_RATIO = 0.50
RUNTIME_WARNING_SECS = 300  # searches with no regular schedule; others: their interval
LAG_WARNING_SECS = 60  # average start this late after the scheduled time
LAG_MAX_WARNING_SECS = 300  # or one run this late
DEFERRED_WARNING_RATIO = 0.10  # runs put off ("continued") by the scheduler
BUSY_MINUTE_MIN = 10  # searches due in one minute of the hour before it is crowded
BUSY_MINUTE_FACTOR = 3  # ... and this many times the stack's average minute
NEVER_FINDS_MIN_RUNS = 7  # runs with no results before an alert is called quiet
LATE_DATA_MIN_SECS = 60  # ingest delay below this is not worth a finding
FORWARDER_SILENT_HOURS = 1
HEALTH_WINDOW_DAYS = 7
TOKEN_EXPIRY_WARNING_DAYS = 14  # a token expiring this soon breaks whatever uses it
TOKEN_STALE_DAYS = 90  # not used for this long: probably not needed
SUMMARY_UNUSED_DAYS = 30  # an acceleration summary no search used for this long
RETENTION_SIZE_RATIO = 0.9  # an index this full freezes data by size, not by age
ALERT_NOISY_PER_DAY = 24  # an alert firing more than hourly on average is hard to act on
SPLUNKBASE_STALE_DAYS = 3  # the Splunkbase catalogue refreshes daily: older means it stopped
SUMMARY_SOURCETYPES = ("stash", "stash_new", "stash_hec")  # summary data: delay by design
INACTIVE_USER_DAYS = 90  # a user with high-risk capabilities not seen for this long
FUTURE_CRITICAL_SECS = 86400  # events stamped this far ahead: a wrong time zone or clock
SUMMARY_BEHIND_HOURS = 6  # an acceleration summary whose newest data is this old
SUMMARY_COMPLETE_WARNING = 95  # ... or that covers less than this percent of its range
LOOKUP_LARGE_MB = 25  # Splunk's default max_memtable_bytes: larger files are indexed on disk
LICENSE_WARNING_RATIO = 0.9  # of the licence quota used today

HISTORY_POINTS = 60  # builds kept in the health trend


def thresholds() -> dict[str, float]:
    """The thresholds the checks use, for the health report (the page shows them)."""
    return {
        "staleWarningHours": STALE_WARNING_HOURS,
        "staleCriticalHours": STALE_CRITICAL_HOURS,
        "volumeLowRatio": VOLUME_LOW_RATIO,
        "volumeHighRatio": VOLUME_HIGH_RATIO,
        "delayWarningSecs": DELAY_WARNING_SECS,
        "delayCriticalSecs": DELAY_CRITICAL_SECS,
        "skipWarningRatio": SKIP_WARNING_RATIO,
        "skipCriticalRatio": SKIP_CRITICAL_RATIO,
        "runtimeWarningSecs": RUNTIME_WARNING_SECS,
        "lagWarningSecs": LAG_WARNING_SECS,
        "lagMaxWarningSecs": LAG_MAX_WARNING_SECS,
        "deferredWarningRatio": DEFERRED_WARNING_RATIO,
        "busyMinuteMin": BUSY_MINUTE_MIN,
        "neverFindsMinRuns": NEVER_FINDS_MIN_RUNS,
        "forwarderSilentHours": FORWARDER_SILENT_HOURS,
        "tokenExpiryWarningDays": TOKEN_EXPIRY_WARNING_DAYS,
        "tokenStaleDays": TOKEN_STALE_DAYS,
        "summaryUnusedDays": SUMMARY_UNUSED_DAYS,
        "retentionSizeRatio": RETENTION_SIZE_RATIO,
        "alertNoisyPerDay": ALERT_NOISY_PER_DAY,
        "splunkbaseStaleDays": SPLUNKBASE_STALE_DAYS,
        "inactiveUserDays": INACTIVE_USER_DAYS,
        "futureCriticalSecs": FUTURE_CRITICAL_SECS,
        "summaryBehindHours": SUMMARY_BEHIND_HOURS,
        "summaryCompleteWarning": SUMMARY_COMPLETE_WARNING,
        "lookupLargeMB": LOOKUP_LARGE_MB,
        "licenseWarningRatio": LICENSE_WARNING_RATIO,
    }


KO_TYPES = (
    "macro",
    "lookup",
    "eventtype",
    "dataModel",
    "kvCollection",
    "tag",
    "searchCommand",
)
CONSUMER_EDGES = ("uses", "reads")
SEVERITY = {"ok": 0, "warning": 1, "critical": 2}


def _parse(ts: Any) -> datetime | None:
    if not ts:
        return None
    try:
        return parse_iso(str(ts))  # Splunk's "+0000" too, on Python 3.9
    except ValueError:
        return None


def _later(a: str | None, b: str | None) -> str | None:
    da, db = _parse(a), _parse(b)
    if da and db:
        return a if da >= db else b
    return a or b


def _merge_usage(target: dict[str, Any], new: dict[str, Any]) -> None:
    for k, v in new.items():
        if v is None:
            continue
        if k in ("lastUsed", "lastFired"):
            target[k] = _later(target.get(k), v)
        elif isinstance(v, (int, float)) and isinstance(target.get(k), (int, float)):
            target[k] += v
        else:
            target[k] = v


# --- usage ----------------------------------------------------------------------------


def apply_usage(
    entities: list[dict[str, Any]], records: list[dict[str, Any]], adhoc: list[dict[str, Any]]
) -> None:
    by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        by_name[e["name"]].append(e)

    for rec in records:
        if not rec.get("name"):
            continue
        candidates = [e for e in by_name.get(rec["name"], []) if e["type"] in rec["types"]]
        if rec.get("app"):
            same_app = [e for e in candidates if e.get("app") == rec["app"]]
            candidates = same_app or [
                e for e in candidates if e.get("sharing") in ("global", "system")
            ]
        if rec.get("owner") and len(candidates) > 1:
            owned = [e for e in candidates if e.get("owner") == rec["owner"]]
            candidates = owned or candidates
        for e in candidates[:1]:
            _merge_usage(e.setdefault("usage", {}), rec["usage"])

    if not adhoc:
        return
    macros = MacroLibrary(entities)
    commands = command_names(entities)
    resolver = Resolver(entities)
    dashboards = {(e.get("app"), e["name"]): e for e in entities if e["type"] == "dashboard"}
    for row in adhoc:
        runs, last, app = row["runs"], row.get("lastUsed"), row.get("app")
        if row.get("dashboard") and (d := dashboards.get((app, row["dashboard"]))):
            _merge_usage(d.setdefault("usage", {}), {"panelSearchRuns": runs, "lastUsed": last})
        a = analyze(row["search"], macros.resolver(app, None))
        add_command_refs(a, commands)
        for _, target_type, name, pattern in federated_refs(a.refs):
            if pattern and name.strip("_") in ("*", ""):
                continue  # "index=*" says nothing about which indexes matter
            target = Target(
                target_type,
                name,
                app,
                pattern,
                visible_only=target_type in KNOWLEDGE_TYPES,
            )
            for e in resolver.candidates(target):
                _merge_usage(e.setdefault("usage", {}), {"adhocSearches": runs, "lastUsed": last})


def is_alert(e: dict[str, Any]) -> bool:
    """A scheduled alert with a trigger condition, or a detection (not a report that
    acts on every run)."""
    p = e.get("properties") or {}
    if e.get("disabled") or not p.get("isScheduled", True):
        return False
    # A detection always alerts: its notables are its firings.
    return e["type"] == "correlationSearch" or (
        e["type"] == "savedSearch" and p.get("kind") == "alert"
    )


def fill_alert_fires(entities: list[dict[str, Any]], window: str | None) -> int:
    """After the fired-alerts part ran: alerts with no record fired zero times."""
    n = 0
    for e in entities:
        if is_alert(e) and "alertFires" not in (e.get("usage") or {}):
            u = e.setdefault("usage", {})
            u["alertFires"] = 0
            u["alertsSuppressed"] = 0
            if window:
                u["alertWindow"] = window
            n += 1
    return n


def _days(window: str | None) -> float | None:
    import re

    m = re.fullmatch(r"-(\d+)(d|h)", window or "")
    if not m:
        return None
    return int(m.group(1)) / (24 if m.group(2) == "h" else 1)


def _alert_checks(e: dict[str, Any], u: dict[str, Any], checks: list[dict[str, str]]) -> None:
    fires, days = u.get("alertFires"), _days(u.get("alertWindow"))
    if not fires or not days or not is_alert(e):
        return
    per_day = fires / days
    if per_day > ALERT_NOISY_PER_DAY:
        _check(
            checks,
            "alertNoisy",
            "warning",
            f"Fired {fires:,} times in {_window(u['alertWindow'])} (about {per_day:,.0f} a day): "
            "too often for each one to be acted on",
        )


# --- health ---------------------------------------------------------------------------


def _check(checks: list[dict[str, str]], id_: str, status: str, message: str) -> None:
    checks.append({"check": id_, "status": status, "message": message})


def _age_hours(as_of: datetime, ts: Any) -> float | None:
    t = _parse(ts)
    return (as_of - t).total_seconds() / 3600 if t else None


def _fmt_age(hours: float) -> str:
    if hours >= 48:
        return f"{hours / 24:.1f} days"
    n = round(hours)
    return f"{n} hour{'' if n == 1 else 's'}"


def _data_checks(
    e: dict[str, Any], obs: dict[str, Any], as_of: datetime, checks: list[dict[str, str]]
) -> None:
    last = obs.get("lastSeen") or obs.get("latestEvent")
    age = _age_hours(as_of, last)
    total = obs.get("totalEventCount") if e["type"] == "index" else obs.get("eventCount")
    if age is not None and (total or 0) > 0:
        if age > STALE_CRITICAL_HOURS:
            _check(checks, "freshness", "critical", f"No new events for {_fmt_age(age)}")
        elif age > STALE_WARNING_HOURS:
            _check(checks, "freshness", "warning", f"No new events for {_fmt_age(age)}")
    daily = (obs.get("dailyEvents") or {}).get("counts") or []
    history = [c for c in daily[:-1] if c > 0]  # the last bucket is today, still filling
    if len(history) >= VOLUME_MIN_HISTORY_DAYS and len(daily) >= 2:
        base = median(history)
        latest = daily[-2]  # last complete day
        if base > 0 and latest < base * VOLUME_LOW_RATIO:
            _check(
                checks,
                "volume",
                "warning",
                f"Yesterday's volume ({latest:,}) is far below the usual {base:,.0f}/day",
            )
        elif base > 0 and latest > base * VOLUME_HIGH_RATIO:
            _check(
                checks,
                "volume",
                "warning",
                f"Yesterday's volume ({latest:,}) is far above the usual {base:,.0f}/day",
            )
    delay = obs.get("ingestDelaySecs")
    if isinstance(delay, (int, float)) and e["name"] not in SUMMARY_SOURCETYPES:
        if delay > DELAY_CRITICAL_SECS:
            _check(
                checks,
                "ingestDelay",
                "critical",
                f"Newest events are {delay / 60:.0f} minutes behind indexing",
            )
        elif delay > DELAY_WARNING_SECS:
            _check(
                checks,
                "ingestDelay",
                "warning",
                f"Newest events are {delay / 60:.0f} minutes behind indexing",
            )
    warnings = obs.get("parsingWarnings") or {}
    if sum(warnings.values()):
        detail = ", ".join(f"{k} {v}" for k, v in sorted(warnings.items()))
        _check(checks, "parsing", "warning", f"Parsing warnings: {detail}")


def _scheduler_checks(
    e: dict[str, Any],
    usage: dict[str, Any],
    checks: list[dict[str, str]],
    interval: float | None = None,
) -> None:
    """What the scheduler log says about a search's runs. ``interval``: seconds between its
    runs, when it runs on a regular schedule."""
    s = usage.get("scheduler") or {}
    total = s.get("total") or 0
    if not total:
        return
    skipped = s.get("skipped") or 0
    ratio = skipped / total
    if s.get("skipReasons"):
        reason = ": " + ", ".join(
            f"{n:,} {skip_cause(r)}"
            for r, n in sorted(s["skipReasons"].items(), key=lambda x: -x[1])
        )
    else:
        reason = f" (last reason: {s['lastSkipReason']})" if s.get("lastSkipReason") else ""
    if ratio > SKIP_CRITICAL_RATIO:
        _check(checks, "skipped", "critical", f"Skipped {skipped} of {total} runs{reason}")
    elif ratio > SKIP_WARNING_RATIO:
        _check(checks, "skipped", "warning", f"Skipped {skipped} of {total} runs{reason}")
    if s.get("failed"):
        _check(checks, "failed", "warning", f"{s['failed']} failed runs")
    # Runtime: against the time between runs where there is one (a run that outlasts it
    # makes the next wait or be skipped), else against a fixed limit.
    mx, avg = s.get("maxRuntimeSecs") or 0, s.get("avgRuntimeSecs") or 0
    if interval:
        if avg > interval:
            _check(
                checks,
                "runtime",
                "critical",
                f"Runs take {_dur(avg)} on average, longer than the {_dur(interval)} between "
                "runs: most runs overlap the next",
            )
        elif mx > interval:
            _check(
                checks,
                "runtime",
                "warning",
                f"Longest run took {_dur(mx)}, longer than the {_dur(interval)} between runs",
            )
    elif mx > RUNTIME_WARNING_SECS:
        _check(checks, "runtime", "warning", f"Longest run took {mx / 60:.1f} minutes")
    # Lag: how long after its scheduled time a run starts.
    lag, max_lag = s.get("avgLagSecs"), s.get("maxLagSecs")
    if lag is not None:
        if interval and (max_lag or 0) >= interval:
            _check(
                checks,
                "lagged",
                "critical",
                f"A run started {_dur(max_lag)} late, after the next run was due "
                f"(average {_dur(lag)} late)",
            )
        elif lag > LAG_WARNING_SECS or (max_lag or 0) > LAG_MAX_WARNING_SECS:
            _check(
                checks,
                "lagged",
                "warning",
                f"Runs start {_dur(lag)} late on average, up to {_dur(max_lag or lag)}",
            )
    continued = s.get("continued") or 0
    if continued and continued / total > DEFERRED_WARNING_RATIO:
        _check(
            checks,
            "deferred",
            "warning",
            f"{continued:,} of {total:,} runs were put off by the scheduler",
        )
    if s.get("remoteErrors"):
        _check(
            checks,
            "remoteDispatch",
            "warning",
            f"{s['remoteErrors']:,} runs handed to another cluster member failed there",
        )
    # An alert or detection that never finds anything: maybe broken, maybe nothing to find.
    found, ran = s.get("withResults"), s.get("success") or 0
    if (
        found == 0
        and ran >= NEVER_FINDS_MIN_RUNS
        and (e["type"] == "correlationSearch" or is_alert(e))
    ):
        _check(
            checks,
            "neverFinds",
            "warning",
            f"Ran {ran:,} times in the last {_window_words(s.get('window'))} and found nothing "
            "each time",
        )


# Skip reasons as the scheduler writes them, by the limit they name.
_SKIP_CAUSES = (
    (
        "concurrent running jobs for this historical scheduled search",
        "while its previous run was still going",
    ),
    (
        "concurrent running jobs for this real-time scheduled search",
        "while its previous run was still going",
    ),
    (
        "concurrent historical scheduled searches on this",
        "at the stack's limit on scheduled searches at once",
    ),
    (
        "concurrent real-time scheduled searches on this",
        "at the stack's limit on real-time searches",
    ),
    ("concurrent historical searches on this", "at the stack's limit on searches at once"),
    ("role-based", "at the owner's role limit on searches at once"),
    ("quota", "at the owner's role quota"),
    ("disk usage", "at the owner's disk quota for search results"),
    ("delegated", "when no other cluster member could run it"),
)


def skip_cause(reason: str) -> str:
    """A skip reason in words, by the limit it names (or as written, shortened)."""
    low = reason.lower()
    for needle, words in _SKIP_CAUSES:
        if needle in low:
            return words
    return f"({reason[:80]})"


def _dur(secs: float | None) -> str:
    """Seconds in words: 45 seconds, 12 minutes, 2.5 hours, 3 days."""
    v = float(secs or 0)
    if v < 90:
        return f"{v:.0f} seconds"
    if v < 5400:
        return f"{v / 60:.0f} minutes"
    if v < 172800:
        return f"{v / 3600:.1f} hours".replace(".0 hours", " hours")
    return f"{v / 86400:.0f} days"


def _window_words(window: str | None) -> str:
    w = _window(window).removeprefix("the last ")
    return w


_UNIT = {
    "s": 1,
    "sec": 1,
    "secs": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "mins": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "d": 86400,
    "day": 86400,
    "days": 86400,
    "w": 604800,
    "week": 604800,
    "weeks": 604800,
    "mon": 2592000,
    "month": 2592000,
    "months": 2592000,
    "y": 31536000,
    "year": 31536000,
    "years": 31536000,
}


def relative_secs(t: Any) -> float | None:
    """How far before now a relative time is, in seconds ("-15m@m" 900, "now" and "@h" 0,
    "rt-5m" 300); None for absolute or unknown times. A snap (@h) is taken as no offset."""
    import re

    v = str(t or "").strip().lower()
    if v.startswith("rt"):
        v = v[2:]
    if v in ("", "now") or v.startswith("@"):
        return 0.0
    m = re.match(r"^([+-])(\d*)([a-z]+)(@\w+)?$", v)
    if not m or m.group(3) not in _UNIT:
        return None
    n = int(m.group(2) or 1) * _UNIT[m.group(3)]
    return float(n if m.group(1) == "-" else -n)


def regular_interval(cron: str | None) -> float | None:
    """Seconds between runs of a schedule that runs every day (day, month and weekday all
    "*"), else None: a weekday-only or monthly schedule has no single interval."""
    parts = (cron or "").split()
    if len(parts) != 5 or parts[2:] != ["*", "*", "*"]:
        return None
    rate = runs_per_day(cron)
    return 86400 / rate if rate else None


def cron_minutes(cron: str | None) -> set[int]:
    """The minutes of the hour a schedule starts in (empty when not understood)."""
    from .cron import _field

    parts = (cron or "").split()
    if len(parts) != 5:
        return set()
    try:
        return _field(parts[0], 0, 59)
    except ValueError:
        return set()


def _search_reads_events(spl: str) -> bool:
    """Whether a search reads indexed events (not only lookups, REST or generated rows)."""
    t = (spl or "").lstrip().lower()
    if not t.startswith("|"):
        return True
    first = t[1:].lstrip().split(" ", 1)[0]
    return first in ("tstats", "datamodel", "from", "pivot", "mstats", "search", "multisearch")


def _schedule_checks(
    e: dict[str, Any],
    interval: float | None,
    delays: list[tuple[str, float]],
    busy: dict[int, int],
    checks: list[dict[str, str]],
) -> None:
    """What a scheduled search's own settings say: real-time, all time, gaps in what it
    covers, late events it never sees, and starting in a crowded minute."""
    import re

    p = e.get("properties") or {}
    spl = p.get("search") or ""
    if p.get("realtime"):
        _check(
            checks,
            "realtimeScheduled",
            "warning",
            "A real-time scheduled search: it holds a search slot all the time",
        )
        return
    earliest, latest = p.get("earliestTime"), p.get("latestTime")
    in_spl = re.search(r"\bearliest\s*=", spl, re.I)
    if (
        spl.strip()
        and str(earliest or "").strip() in ("", "0")
        and not in_spl
        and _search_reads_events(spl)
    ):
        _check(
            checks,
            "allTime",
            "warning",
            "Searches all time on every run: no earliest time is set",
        )
    lo, hi = relative_secs(earliest), relative_secs(latest)
    if interval and lo is not None and hi is not None and not in_spl and lo > hi:
        window = lo - hi
        if window < 0.9 * interval:
            _check(
                checks,
                "coverageGap",
                "warning",
                f"Runs every {_dur(interval)} but searches only {_dur(window)}: about "
                f"{_dur(interval - window)} in every {_dur(interval)} is never searched",
            )
        else:
            # Events that arrive later than the time range allows for are never searched:
            # an event is safe only if it arrives within (latest offset + window - interval).
            margin = hi + window - interval
            late = [(n, d) for n, d in delays if d > max(LATE_DATA_MIN_SECS, margin)]
            if late:
                name, d = max(late, key=lambda x: x[1])
                _check(
                    checks,
                    "lateData",
                    "warning",
                    f"Events of {name} arrive up to {_dur(d)} late, but each run looks back "
                    f"only {_dur(window)}"
                    + (" up to now" if hi == 0 else f" ending {_dur(hi)} ago")
                    + ": events that late are never searched",
                )
    if busy and not (p.get("scheduleWindow") or p.get("allowSkew")):
        crowded = sorted(m for m in cron_minutes(p.get("cronSchedule")) if m in busy)
        if crowded:
            m = max(crowded, key=lambda x: busy[x])
            _check(
                checks,
                "busyMinute",
                "warning",
                f"Starts at :{m:02d} past the hour with {busy[m] - 1:,} other scheduled searches "
                "on this stack",
            )


def busy_minutes(entities: list[dict[str, Any]]) -> dict[Any, dict[int, int]]:
    """Per stack, the minutes of the hour that many more scheduled searches start in than
    the rest: minute → how many start then (searches with a schedule window or skew are
    moved by the scheduler, so not counted)."""
    per: dict[Any, list[int]] = defaultdict(lambda: [0] * 60)
    for e in entities:
        p = e.get("properties") or {}
        if (
            e["type"] not in ("savedSearch", "correlationSearch", "scheduledView")
            or e.get("disabled")
            or not p.get("isScheduled")
            or p.get("scheduleWindow")
            or p.get("allowSkew")
        ):
            continue
        for m in cron_minutes(p.get("cronSchedule")):
            per[e.get("instance")][m] += 1
    out: dict[Any, dict[int, int]] = {}
    for inst, counts in per.items():
        mean = sum(counts) / 60
        busy = {
            m: n
            for m, n in enumerate(counts)
            if n >= BUSY_MINUTE_MIN and n >= BUSY_MINUTE_FACTOR * mean
        }
        if busy:
            out[inst] = busy
    return out


def _window(spl: str | None) -> str:
    """Splunk's relative time ("-7d") in words ("the last 7 days")."""
    import re

    m = re.fullmatch(r"-(\d+)(d|h|m)", spl or "")
    if not m:
        return spl or ""
    n, unit = int(m.group(1)), {"d": "day", "h": "hour", "m": "minute"}[m.group(2)]
    return f"the last {n} {unit}{'s' if n != 1 else ''}"


def _hec_checks(e: dict[str, Any], u: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """An HTTP Event Collector token: HEC switched off, rejected requests, requests sent
    to it while disabled (disabled tokens are not evaluated otherwise)."""
    if (e.get("properties") or {}).get("hecEnabled") is False:
        _check(
            checks,
            "hecOff",
            "critical",
            "HTTP Event Collector is turned off on this instance: the token receives nothing",
        )
    rejected = u.get("hecRejections") or []
    if rejected:
        total = sum(r.get("count") or 0 for r in rejected)
        why = "; ".join(
            f"{r['reason']}" + (f" ({r['index']})" if r.get("index") else "") + f" ×{r['count']}"
            for r in rejected[:3]
        )
        window = u.get("hecRejectionWindow")
        _check(
            checks,
            "hecRejected",
            "warning",
            f"{total:,} requests rejected{f' in {_window(window)}' if window else ''}: {why}",
        )
    elif u.get("hecErrors"):
        _check(checks, "hecErrors", "warning", f"{u['hecErrors']:,} requests failed")


def _retention_checks(
    e: dict[str, Any], obs: dict[str, Any], as_of: datetime, checks: list[dict[str, str]]
) -> None:
    """An index near its size limit freezes (deletes or archives) its oldest data by
    size, so it keeps less than its retention period says."""
    p = e.get("properties") or {}
    limit = p.get("maxGlobalDataSizeMB") or p.get("maxTotalDataSizeMB")
    size = obs.get("currentDBSizeMB")
    if not limit or size is None or size < RETENTION_SIZE_RATIO * limit:
        return
    kept = ""
    if (age := _age_hours(as_of, obs.get("earliestEvent"))) is not None:
        kept = f"; its oldest data is {_fmt_age(age)} old"
    days = p.get("retentionDays")
    _check(
        checks,
        "retentionBySize",
        "warning",
        f"Uses {size:,} MB of its {limit:,} MB limit: the oldest data is frozen by size"
        + (f" before its {days:g}-day retention" if days else "")
        + kept,
    )


def _routing_checks(
    e: dict[str, Any], index_names: set[tuple[Any, str]], checks: list[dict[str, str]]
) -> None:
    """An index-time transform that routes events to an index this instance does not
    have. Where the events are indexed, a missing index means they are discarded (or
    land in lastChanceIndex, if one is set)."""
    p = e.get("properties") or {}
    missing = sorted(
        {
            t
            for a in p.get("indexTime") or []
            if a.get("action") == "routeToIndex"
            for t in a.get("targets") or []
            if (e.get("instance"), t) not in index_names
        }
    )
    if missing:
        _check(
            checks,
            "routeToMissingIndex",
            "warning",
            f"Routes events to {', '.join(missing)}, not an index on this instance: where "
            "the events are indexed, a missing index means they are discarded "
            "(or go to lastChanceIndex)",
        )


def _summary_checks(
    e: dict[str, Any],
    as_of: datetime,
    checks: list[dict[str, str]],
    newest_data: datetime | None = None,
) -> None:
    """An acceleration summary whose last build failed, that is suspended or behind its
    data, or that no search has used for a while (it still costs disk and the CPU to keep
    it built). ``newest_data``: the newest events in what its data model reads."""
    p = e.get("properties") or {}
    if p.get("lastError"):
        _check(checks, "summaryError", "warning", f"Last build failed: {p['lastError']}")
    latest = _parse(p.get("latest"))
    done = p.get("completePercent")
    # A summary stops moving when no new events come: it is behind only if newer events are.
    behind = (
        (newest_data - latest).total_seconds() / 3600
        if latest is not None and newest_data is not None
        else None
    )
    if p.get("suspended"):
        _check(
            checks,
            "summaryBehind",
            "warning",
            "Suspended: Splunk stopped building it, so searches of newer data read raw events "
            "(and summariesonly searches miss it)",
        )
    elif behind is not None and behind > SUMMARY_BEHIND_HOURS:
        _check(
            checks,
            "summaryBehind",
            "warning",
            f"Its newest data is {_fmt_age(behind)} older than the newest events it "
            "summarises: searches of the time since read raw events (slower), and "
            "summariesonly searches miss it",
        )
    elif (
        isinstance(done, (int, float))
        and done < SUMMARY_COMPLETE_WARNING
        and not p.get("inProgress")
    ):
        _check(
            checks,
            "summaryBehind",
            "warning",
            f"Only {done:g}% built and not building now: part of its time range is "
            "searched from raw events, or missed by summariesonly searches",
        )
    size = f" ({p['sizeMB']:,} MB)" if p.get("sizeMB") else ""
    last = _age_hours(as_of, p.get("lastAccess"))
    built = _age_hours(as_of, p.get("lastBuilt"))
    if last is not None and last > SUMMARY_UNUSED_DAYS * 24:
        _check(
            checks,
            "summaryUnused",
            "warning",
            f"No search has used it for {_fmt_age(last)}{size}: it costs disk and CPU to keep "
            "built; consider turning acceleration off",
        )
    elif last is None and built is not None and built > SUMMARY_UNUSED_DAYS * 24:
        _check(
            checks,
            "summaryUnused",
            "warning",
            f"No search has ever used it{size}: it costs disk and CPU to keep built; "
            "consider turning acceleration off",
        )


def _suppression_checks(e: dict[str, Any], as_of: datetime, checks: list[dict[str, str]]) -> None:
    """An ES suppression that has ended (suppresses nothing) or that hides every finding
    of a detection (nothing narrows it but the detection's name)."""
    p = e.get("properties") or {}
    end = _parse(p.get("end"))
    if end is not None and end <= as_of:
        _check(
            checks,
            "suppressionExpired",
            "warning",
            f"Ended {_fmt_age((as_of - end).total_seconds() / 3600)} ago: it suppresses "
            "nothing now; delete it",
        )
    elif p.get("wholeDetection"):
        _check(
            checks,
            "suppressesWholeDetection",
            "warning",
            "Suppresses every finding of "
            + ", ".join(p.get("detections") or [])
            + ": nothing else narrows it",
        )


def _token_checks(
    e: dict[str, Any], as_of: datetime, users: set[tuple[str, str]] | None, checks: list
) -> None:
    """An authentication token: expired or about to, never expiring, unused for a long
    time, or belonging to a user Splunk no longer has."""
    p = e.get("properties") or {}
    expires = _parse(p.get("expiresAt"))
    if expires is not None:
        days_left = (expires - as_of).total_seconds() / 86400
        if days_left <= 0:
            _check(
                checks,
                "tokenExpired",
                "warning",
                f"Expired {_fmt_age(-days_left * 24)} ago: it no longer works; delete it",
            )
        elif days_left <= TOKEN_EXPIRY_WARNING_DAYS:
            _check(
                checks,
                "tokenExpiring",
                "warning",
                f"Expires in {_fmt_age(days_left * 24)}: whatever uses it stops working then",
            )
    elif p.get("neverExpires"):
        _check(checks, "tokenNoExpiry", "warning", "Never expires")
    if expires is None or expires > as_of:
        last = _age_hours(as_of, p.get("lastUsed"))
        issued = _age_hours(as_of, p.get("issuedAt"))
        if last is not None and last > TOKEN_STALE_DAYS * 24:
            _check(checks, "tokenStale", "warning", f"Not used for {_fmt_age(last)}")
        elif last is None and issued is not None and issued > TOKEN_STALE_DAYS * 24:
            _check(
                checks,
                "tokenStale",
                "warning",
                f"Never used since it was issued {_fmt_age(issued)} ago",
            )
    user = p.get("user")
    if users is not None and (not user or (e.get("instance"), user) not in users):
        _check(
            checks,
            "tokenNoOwner",
            "critical",
            "Its user no longer exists in Splunk" if user else "No user",
        )


# Roles Splunk ships, whose capabilities are by design (custom roles are checked).
SPLUNK_ROLES = frozenset(
    {"admin", "sc_admin", "splunk-system-role", "can_delete", "power", "user", "apps",
     "tokens_auth", "splunk_system_upgrader", "list_users_roles", "internal_ops_admin",
     "data_management_admin", "data_management_user", "securegateway", "securegateway_admin"}
)  # fmt: skip

# Commands that delete data, run programs or searches per result, or send data out of
# Splunk: Splunk's own list of risky commands, less the ones that only write to a lookup
# or index (those show as writes in lineage).
RISKY_COMMANDS = {
    "delete": "deletes events (they can no longer be searched)",
    "run": "runs a script on the search head",
    "runshellscript": "runs a shell script on the search head",
    "script": "runs a script on the search head",
    "map": "runs a search for every result",
    "sendemail": "sends results by email",
    "sendalert": "runs an alert action",
    "dump": "writes raw events to files on the search head",
    "crawl": "crawls the file system",
    "input": "adds inputs",
    "outputcsv": "writes a CSV file on the search head",
}


# Objects whose owner is a Splunk user (authentication tokens have their own check).
_NOT_OWNED = frozenset({"authToken", "user", "role", "app", "index", "instance", "capability"})
_SYSTEM_OWNERS = frozenset({"nobody", "admin", "splunk-system-user", "system", ""})


def _orphan_checks(
    e: dict[str, Any], users: set[tuple[Any, str]] | None, checks: list[dict[str, str]]
) -> None:
    """A knowledge object whose owner no longer exists. Scheduled searches owned by a
    removed user stop running; other objects can no longer be managed by their owner."""
    owner = e.get("owner")
    if users is None or not owner or owner in _SYSTEM_OWNERS or e["type"] in _NOT_OWNED:
        return
    if (e.get("instance"), owner) in users:
        return
    p = e.get("properties") or {}
    scheduled = e["type"] in ("savedSearch", "correlationSearch", "scheduledView") and p.get(
        "isScheduled"
    )
    if scheduled:
        msg = f"Owner {owner} no longer exists: Splunk does not run this scheduled search"
        _check(checks, "orphaned", "critical", msg)
    else:
        private = (
            " (private, so nobody else can see or change it)" if e.get("sharing") == "user" else ""
        )
        _check(checks, "orphaned", "warning", f"Owner {owner} no longer exists{private}")


def _command_checks(
    e: dict[str, Any],
    risky_custom: dict[tuple[Any, str], str],
    checks: list[dict[str, str]],
) -> None:
    """Searches running commands that delete data, run programs or send data out."""
    commands = (e.get("lineage") or {}).get("commands") or []
    found = [f"{c} ({RISKY_COMMANDS[c]})" for c in commands if c in RISKY_COMMANDS]
    found += [f"{c} ({why})" for c in commands if (why := risky_custom.get((e.get("instance"), c)))]
    if found:
        _check(checks, "riskyCommand", "warning", "Runs " + "; ".join(found))


def _auth_checks(e: dict[str, Any], roles: set[tuple] | None, checks: list[dict[str, str]]) -> None:
    """LDAP strategies without TLS or certificate checks; group mappings to roles that do
    not exist, or of groups the directory does not have."""
    p = e.get("properties") or {}
    if e["type"] == "authStrategy":
        if not p.get("active") or (p.get("provider") or "LDAP") != "LDAP":
            return
        if not p.get("ssl"):
            _check(
                checks,
                "ldapTls",
                "warning",
                "Talks to LDAP without SSL: the bind password and users' passwords "
                "cross the network in clear",
            )
        elif not p.get("verifyServerCert"):
            _check(
                checks,
                "ldapTls",
                "warning",
                "Uses SSL but does not check the LDAP server's certificate, so another "
                "server could pose as it",
            )
        return
    if roles is not None:
        missing = [r for r in p.get("roles") or [] if (e.get("instance"), r) not in roles]
        if missing:
            _check(
                checks,
                "authGroupRole",
                "warning",
                "Mapped to roles that do not exist: " + ", ".join(missing),
            )
    if p.get("foundInDirectory") is False:
        _check(
            checks,
            "authGroupNotFound",
            "warning",
            f"Not found in LDAP strategy {p.get('strategy')}: the mapping gives its roles "
            "to nobody (group renamed or deleted?)",
        )


def _stream_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Stream: groups naming missing streams, expired captures, streams nobody sends,
    forwarders not sending what their groups deploy."""
    p = e.get("properties") or {}
    if e["type"] == "streamGroup" and p.get("missingStreams"):
        _check(
            checks,
            "streamMissing",
            "warning",
            "Deploys streams that do not exist: " + ", ".join(p["missingStreams"]),
        )
    elif e["type"] == "streamDefinition":
        if p.get("expired"):
            _check(
                checks,
                "streamExpired",
                "warning",
                f"Ephemeral capture expired {str(p.get('expiresAt', ''))[:10]}: it captures "
                "nothing any more",
            )
        elif p.get("observedSending") is False:
            _check(
                checks,
                "streamNoData",
                "warning",
                f"No forwarder sent {p.get('sourcetype')} in the last 7 days",
            )
    elif e["type"] == "streamForwarder" and p.get("notSending"):
        _check(
            checks,
            "streamsNotArriving",
            "warning",
            "Its groups deploy " + ", ".join(p["notSending"]) + " but it sent none of that "
            "data in the last 7 days (it may see no such traffic)",
        )


# Provider connection states that are not a problem (unknown is "not tested yet").
_FED_OK = {"valid", "ok", "connected", "unknown", "untested", ""}


def _federated_checks(
    e: dict[str, Any], providers: dict[tuple, dict[str, Any]], checks: list[dict[str, str]]
) -> None:
    """Federated search: a provider Splunk cannot reach, and federated indexes whose
    provider is off or gone (searches of them return nothing)."""
    p = e.get("properties") or {}
    if e["type"] == "federatedProvider":
        status = str(p.get("connectivityStatus") or "").lower()
        if not e.get("disabled") and status not in _FED_OK:
            _check(
                checks,
                "federatedUnreachable",
                "critical",
                f"Connection status is {p['connectivityStatus']}: federated searches through "
                "it return nothing",
            )
        return
    name = p.get("provider")
    if e.get("disabled") or not name:
        return
    prov = providers.get((e.get("instance"), name))
    if prov is None:
        _check(
            checks,
            "federatedNoProvider",
            "warning",
            f"Its provider {name} does not exist: searches of it return nothing",
        )
    elif prov.get("disabled"):
        _check(
            checks,
            "federatedNoProvider",
            "warning",
            f"Its provider {name} is disabled: searches of it return nothing",
        )


def _pipeline_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Edge and Ingest Processor pipelines: not applied, or not running where applied."""
    p = e.get("properties") or {}
    state = p.get("status")
    if state and state not in ("APPLIED", "DEPLOYED", "ACTIVE") and not e.get("disabled"):
        _check(
            checks,
            "pipelineNotApplied",
            "warning",
            f"Pipeline status is {state}: the data it should shape passes unchanged or not at all",
        )
    if p.get("notRunningOn"):
        _check(
            checks,
            "pipelineNotRunning",
            "critical",
            "Not running on "
            + ", ".join(p["notRunningOn"])
            + ": data through that processor is not processed",
        )


def _catalog_dataset_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Data Management datasets (federated S3 and Azure): discovery failing, or no data
    searches can use."""
    p = e.get("properties") or {}
    state = str(p.get("discovery") or "").upper()
    if state and state not in ("HEALTHY", "DONE", "OK", "ACTIVE", "RUNNING", "IN_PROGRESS"):
        _check(
            checks,
            "catalogDatasetUnhealthy",
            "warning",
            f"Discovery of its files is {state}: new data there may not be found by searches",
        )
    elif str(p.get("schemaInference") or "").upper() in ("ERROR", "FAILED"):
        _check(
            checks,
            "catalogDatasetUnhealthy",
            "warning",
            "Working out its fields failed (schema inference error): searches of it may "
            "miss or misread fields",
        )
    elif str(p.get("state") or "").lower() == "error":
        _check(
            checks,
            "catalogDatasetUnhealthy",
            "warning",
            "Data Management reports it in error: searches and routing to it may fail",
        )
    elif p.get("hasUsableData") is False:
        _check(
            checks,
            "catalogDatasetUnhealthy",
            "warning",
            "Data Management found no data it can use there: searches of it return nothing",
        )


def _soar_asset_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A SOAR asset whose webhook is on, asks for no authentication and takes calls from
    any address."""
    hook = (e.get("properties") or {}).get("webhook") or {}
    if hook.get("enabled") and not hook.get("requiresAuth") and hook.get("openToAll"):
        _check(
            checks,
            "soarWebhookOpen",
            "warning",
            "Its webhook is on, asks for no authentication and accepts calls from any address",
        )


def _splunkbase_checks(e: dict[str, Any], as_of: datetime, checks: list[dict[str, str]]) -> None:
    """Splunkbase (from the Splunkbase Version Catalog app): a newer version, an app archived
    upstream, and a catalogue that stopped refreshing."""
    p = e.get("properties") or {}
    sb = p.get("splunkbase") or {}
    released = f" (released {str(sb['releaseDate'])[:10]})" if sb.get("releaseDate") else ""
    if sb.get("archived"):
        _check(
            checks,
            "appArchived",
            "warning",
            "Archived on Splunkbase: no longer maintained, so no fixes or security updates"
            + (f"; its last release is {sb['latestVersion']}" if sb.get("latestVersion") else ""),
        )
    if sb.get("updateAvailable"):
        _check(
            checks,
            "appUpdate",
            "warning",
            f"Splunkbase has version {sb.get('latestVersion')}{released}; "
            f"this is {p.get('version') or 'an unknown version'}",
        )
    cat = p.get("splunkbaseCatalog") or {}
    age = _age_hours(as_of, cat.get("lastChecked"))
    if age is not None and age > SPLUNKBASE_STALE_DAYS * 24:
        _check(
            checks,
            "splunkbaseStale",
            "warning",
            f"Its Splunkbase catalogue was last refreshed {_fmt_age(age)} ago (it refreshes "
            "daily): newer versions published since are not known",
        )


def _db_checks(
    e: dict[str, Any], names: dict[tuple, dict[str, Any]], checks: list[dict[str, str]]
) -> None:
    """DB Connect: a missing identity or connection, a disabled connection in use, and
    runs that failed or did not happen (from DB Connect's job metrics)."""
    p, inst = e.get("properties") or {}, e.get("instance")
    if e["type"] == "dbConnection":
        ident = p.get("identity")
        if ident and not (i := names.get((inst, "dbIdentity", ident))):
            _check(
                checks,
                "dbMissing",
                "critical",
                f"Its identity {ident} does not exist, so DB Connect cannot connect",
            )
        elif ident and i.get("disabled"):
            _check(checks, "dbMissing", "critical", f"Its identity {ident} is disabled")
        return
    conn = p.get("connection")
    if conn:
        c = names.get((inst, "dbConnection", conn))
        if not c:
            _check(
                checks,
                "dbMissing",
                "critical",
                f"Its connection {conn} does not exist, so it cannot run",
            )
        elif c.get("disabled"):
            _check(
                checks,
                "dbMissing",
                "critical",
                f"Its connection {conn} is disabled, so it cannot run",
            )
    u = e.get("usage") or {}
    runs, failed = u.get("dbRuns"), u.get("dbFailedRuns") or 0
    window = str(u.get("dbWindow") or "").lstrip("-")
    if runs == 0 and e["type"] in ("dbInput", "dbOutput"):
        _check(
            checks,
            "dbNotRunning",
            "warning",
            f"No runs recorded in the last {window}" if window else "No runs recorded",
        )
    elif runs and failed:
        last = str(u.get("dbLastStatus") or "").upper()
        status = "critical" if failed == runs or last not in ("COMPLETED", "SUCCESS") else "warning"
        _check(
            checks,
            "dbFailed",
            status,
            f"{failed} of {runs} runs failed in the last {window}"
            + (f" (last run: {last.lower()})" if last else ""),
        )


# --- detections, data and platform -----------------------------------------------------

_LABEL = {
    "dataModel": "data model",
    "savedSearch": "saved search",
    "kvCollection": "KV store collection",
    "eventtype": "event type",
}


def _label(ref: str) -> str:
    """``dataModel:Endpoint`` as "data model Endpoint"."""
    t, _, name = ref.partition(":")
    return f"{_LABEL.get(t, t)} {name}"


def _blind_checks(
    e: dict[str, Any],
    empty: set[str],
    reads: list[str],
    models: dict[tuple[Any, str], bool],
    by_id: dict[str, dict[str, Any]],
    checks: list[dict[str, str]],
) -> None:
    """A scheduled search or detection that cannot see what it searches: objects it names
    that are not here, sourcetypes with no data, indexes with no events; and data models
    it reads with summariesonly=true that are not accelerated (it finds nothing)."""
    lin = e.get("lineage") or {}
    detection = e["type"] == "correlationSearch"
    status = "critical" if detection else "warning"
    what = "detection" if detection else "scheduled search"
    gaps = [f"{_label(r)} is not found" for r in lin.get("unresolved") or []]
    gaps += [f"sourcetype {st} has no data" for st in lin.get("noData") or []]
    gaps += [f"index {by_id[i]['name']} is empty" for i in sorted(reads) if i in empty]
    if gaps:
        _check(
            checks,
            "blindSearch",
            status,
            f"This {what} cannot see all it searches: "
            + "; ".join(gaps)
            + (" — it can stay quiet when it should fire" if detection else ""),
        )
    off = [m for m in lin.get("summariesOnly") or [] if models.get((e.get("instance"), m)) is False]
    if off:
        _check(
            checks,
            "summariesOnlyUnaccelerated",
            status,
            "Searches only accelerated summaries (summariesonly=true) of "
            + ", ".join(off)
            + (", which is" if len(off) == 1 else ", which are")
            + " not accelerated: it finds nothing",
        )


def _python2_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A script that asks for Python 2 (python.version = python2), end of life and being
    removed from Splunk."""
    p = e.get("properties") or {}
    v = str(p.get("pythonVersion") or p.get("pythonRequired") or "").strip().lower()
    if v in ("python2", "2", "2.7") or v.startswith("python2."):
        setting = "python.version" if p.get("pythonVersion") else "python.required"
        _check(
            checks,
            "python2",
            "warning",
            f"Asks for Python 2 ({setting} = {v}): it is end of life and being removed from "
            "Splunk; "
            "move the script to Python 3",
        )


def _index_unwritten_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    feeders: list[dict[str, Any]],
    readers: list[dict[str, Any]],
    checks: list[dict[str, str]],
) -> None:
    """An index with no events that inputs send to, or scheduled searches read."""
    if obs.get("totalEventCount") != 0 or not (feeders or readers):
        return

    def names(es: list[dict[str, Any]]) -> str:
        shown = ", ".join(sorted(x["name"] for x in es)[:3])
        return shown + (f" and {len(es) - 3} more" if len(es) > 3 else "")

    parts = []
    if feeders:
        one = len(feeders) == 1
        parts.append(
            f"{len(feeders)} input{'' if one else 's'} send{'s' if one else ''} to it "
            f"({names(feeders)}): {'it' if one else 'they'} may fail, or send elsewhere"
        )
    if readers:
        one = len(readers) == 1
        parts.append(
            f"{len(readers)} scheduled search{'' if one else 'es'} read{'s' if one else ''} "
            f"it ({names(readers)}) and find{'s' if one else ''} nothing"
        )
    _check(checks, "indexUnwritten", "warning", "Empty, yet " + "; ".join(parts))


def _inactive_user_checks(
    e: dict[str, Any],
    as_of: datetime,
    risky_roles: dict[tuple[Any, str], list[str]],
    searches_counted: bool,
    checks: list[dict[str, str]],
) -> None:
    """A user who has not searched for a long time (or in the whole usage window) and holds
    a role with high-risk capabilities: an account that is not needed is a risk if it is
    taken over."""
    usage = e.get("usage") or {}
    p = e.get("properties") or {}
    if p.get("locked") or not (usage or searches_counted):
        return
    age = _age_hours(as_of, usage.get("lastUsed"))
    if usage.get("unused") or (searches_counted and not usage.get("searches")):
        idle = "Has not searched in the usage window"
    elif age is not None and age > INACTIVE_USER_DAYS * 24:
        idle = f"Last searched {_fmt_age(age)} ago"
    else:
        return
    risky = sorted(
        {c for r in p.get("roles") or [] for c in risky_roles.get((e.get("instance"), r), [])}
    )
    if not risky:
        return
    roles = [r for r in p.get("roles") or [] if risky_roles.get((e.get("instance"), r))]
    shown = ", ".join(risky[:4]) + (f" and {len(risky) - 4} more" if len(risky) > 4 else "")
    _check(
        checks,
        "inactivePrivileged",
        "warning",
        f"{idle}, yet holds high-risk capabilities through {', '.join(roles)} ({shown}): "
        "remove the role or the account if it is not needed",
    )


def _future_checks(e: dict[str, Any], obs: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Events stamped later than now: a wrong time zone or clock on the source. Searches of
    the last minutes or hours do not look there, so alerts miss them until that time comes."""
    ahead, n = obs.get("futureSecs"), obs.get("futureEvents")
    if not ahead or not n:
        return
    _check(
        checks,
        "futureEvents",
        "critical" if ahead >= FUTURE_CRITICAL_SECS else "warning",
        f"{n:,} event{'s' if n != 1 else ''} stamped up to {_dur(ahead)} in the future: "
        "searches of recent time miss them (wrong time zone or clock?)",
    )


def _platform_checks(
    e: dict[str, Any], obs: dict[str, Any], kv_collections: int, checks: list[dict[str, str]]
) -> None:
    """The instance itself: splunkd's health report, the licence and the KV store."""
    features = obs.get("splunkdFeatures") or {}
    red = sorted(f for f, c in features.items() if c == "red")
    yellow = sorted(f for f, c in features.items() if c == "yellow")
    if red or yellow:
        _check(
            checks,
            "splunkdHealth",
            "critical" if red else "warning",
            "splunkd's health report: "
            + "; ".join(
                [f"red: {', '.join(red)}"] * bool(red)
                + [f"yellow: {', '.join(yellow)}"] * bool(yellow)
            ),
        )
    messages = obs.get("licenseMessages") or {}
    used, quota = obs.get("licenseUsedMB"), obs.get("licenseQuotaMB")
    lic = []
    if messages:
        lic.append(
            "licence messages: "
            + ", ".join(
                f"{n} {k.split(' ', 1)[1].replace('_', ' ')} "
                f"{'error' if k.startswith('ERROR') else 'warning'}{'s' if n != 1 else ''}"
                for k, n in sorted(messages.items())
            )
        )
    if used and quota and used >= LICENSE_WARNING_RATIO * quota:
        lic.append(f"{used:,.0f} MB of the {quota:,.0f} MB daily quota used today")
    if lic:
        error = any(k.startswith("ERROR") for k in messages) or bool(
            used and quota and used > quota
        )
        text = "; ".join(lic)
        _check(checks, "license", "critical" if error else "warning", text[0].upper() + text[1:])
    kv = obs.get("kvStoreStatus")
    if kv and kv != "ready":
        if kv == "disabled":
            if kv_collections:
                _check(
                    checks,
                    "kvStore",
                    "warning",
                    f"The KV store is disabled, yet {kv_collections} KV store "
                    + ("collection is" if kv_collections == 1 else "collections are")
                    + " defined: lookups of them fail",
                )
        else:
            _check(
                checks,
                "kvStore",
                "critical",
                f"The KV store is {kv}, not ready: KV store lookups, and apps that keep their "
                "state there, fail until it is",
            )


def _lookup_size_checks(
    e: dict[str, Any], obs: dict[str, Any], automatic: list[str], checks: list[dict[str, str]]
) -> None:
    """A lookup file larger than Splunk keeps in memory (max_memtable_bytes, 25 MB by
    default): Splunk indexes it on disk, it slows every search that uses it, and it is
    copied to every search peer with the knowledge bundle."""
    mb = obs.get("sizeMB")
    if not isinstance(mb, (int, float)) or mb < LOOKUP_LARGE_MB:
        return
    auto = (
        "; automatic lookups apply it to every search of their sourcetypes "
        f"({', '.join(automatic)})"
        if automatic
        else ""
    )
    _check(
        checks,
        "lookupLarge",
        "warning",
        f"{mb:,.1f} MB: larger than Splunk keeps in memory, so it is indexed on disk, slows the "
        f"searches that use it and enlarges the bundle sent to search peers{auto}",
    )


def evaluate_health(
    entities: list[dict[str, Any]],
    as_of_iso: str | None,
    scheduler_since_iso: str | None = None,
    edges: list[dict[str, Any]] | None = None,
    available: set[str] | None = None,
) -> None:
    """``available``: the usage parts that ran (as for ``mark_unused``): a user with no
    searches is idle only where searches were counted."""
    as_of = _parse(as_of_iso) or datetime.now().astimezone()
    searches_counted = bool(available and {"usageSavedSearches", "usageAdhocSearches"} & available)
    busy = busy_minutes(entities)
    # Ingest delay of the sourcetypes each search reads (directly, or in the indexes it reads).
    by_id = {e["id"]: e for e in entities}
    in_index: dict[tuple[Any, str], list[str]] = defaultdict(list)
    for e in entities:
        if e["type"] == "sourcetype":
            for ix in ((e.get("properties") or {}).get("observed") or {}).get(
                "eventsByIndex"
            ) or {}:
                in_index[(e.get("instance"), ix)].append(e["id"])
    reads: dict[str, set[str]] = defaultdict(set)
    for x in edges or []:
        if x["type"] != "reads":
            continue
        t = by_id.get(x["to"])
        if not t:
            continue
        if t["type"] == "sourcetype":
            reads[x["from"]].add(t["id"])
        elif t["type"] == "index":
            reads[x["from"]].update(in_index.get((t.get("instance"), t["name"]), []))

    def delays_of(e: dict[str, Any]) -> list[tuple[str, float]]:
        out = []
        for sid in reads.get(e["id"], ()):
            st = by_id[sid]
            d = ((st.get("properties") or {}).get("observed") or {}).get("ingestDelaySecs")
            if isinstance(d, (int, float)) and st["name"] not in SUMMARY_SOURCETYPES:
                out.append((st["name"], float(d)))
        return out

    # Indexes with no events; what each search reads of them; who feeds and reads them.
    empty = {
        e["id"]
        for e in entities
        if e["type"] == "index"
        and not e.get("disabled")
        and ((e.get("properties") or {}).get("observed") or {}).get("totalEventCount") == 0
    }
    index_reads: dict[str, list[str]] = defaultdict(list)
    feeders: dict[str, list[dict[str, Any]]] = defaultdict(list)
    readers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    uses: dict[str, list[str]] = defaultdict(list)  # to -> from, for lookups
    for x in edges or []:
        src, dst = by_id.get(x["from"]), by_id.get(x["to"])
        if not src or not dst or src.get("disabled"):
            continue
        if x["type"] == "uses" and dst["type"] == "lookup":
            uses[dst["id"]].append(src["id"])
        if dst["type"] != "index":
            continue
        if x["type"] == "reads":
            index_reads[src["id"]].append(dst["id"])
            if (src.get("properties") or {}).get("isScheduled"):
                readers[dst["id"]].append(src)
        elif x["type"] == "feeds" and src["type"] == "input":
            feeders[dst["id"]].append(src)
    # Data models: accelerated (its setting, or a summary Splunk keeps for it) or not.
    summarised = {
        (e.get("instance"), (e.get("properties") or {}).get("dataModel"))
        for e in entities
        if e["type"] == "accelerationSummary"
    }
    models = {
        (e.get("instance"), e["name"]): bool((e.get("properties") or {}).get("accelerated"))
        or (e.get("instance"), e["name"]) in summarised
        for e in entities
        if e["type"] == "dataModel"
    }
    # Roles' high-risk capabilities (their own and imported ones).
    risky_roles = {
        (e.get("instance"), e["name"]): sorted(
            {
                c
                for c in [*(p.get("capabilities") or []), *(p.get("importedCapabilities") or [])]
                if risk_of(c)
            }
        )
        for e in entities
        if e["type"] == "role" and not e.get("disabled")
        for p in [e.get("properties") or {}]
    }
    # ... less what Splunk's own "user" role grants everyone (run_dump, run_sendalert and
    # the like): an idle account matters when it can do more than an ordinary user.
    ordinary = {inst: set(caps) for (inst, name), caps in risky_roles.items() if name == "user"}
    for (inst, name), caps in list(risky_roles.items()):
        risky_roles[(inst, name)] = [c for c in caps if c not in ordinary.get(inst, set())]
    kv_collections: dict[Any, int] = defaultdict(int)
    for e in entities:
        if e["type"] == "kvCollection":
            kv_collections[e.get("instance")] += 1

    def automatic_on(file_id: str) -> list[str]:
        """Sourcetypes an automatic lookup applies this lookup file (or definition) to."""
        out: set[str] = set()
        for d in [file_id, *uses.get(file_id, [])]:
            for a in uses.get(d, []):
                ae = by_id.get(a)
                if ae and ae["type"] == "automaticLookup":
                    st = (ae.get("properties") or {}).get("stanza")
                    if st:
                        out.add(str(st))
        return sorted(out)

    # What each data model reads, for how far its acceleration summary is behind its data.
    model_reads: dict[str, list[str]] = defaultdict(list)
    accelerates: dict[str, str] = {}
    for x in edges or []:
        if x["type"] == "reads" and x["from"] in by_id and by_id[x["from"]]["type"] == "dataModel":
            model_reads[x["from"]].append(x["to"])
        elif x["type"] == "accelerates":
            accelerates[x["from"]] = x["to"]

    def newest_source(summary_id: str) -> datetime | None:
        times = []
        for t in model_reads.get(accelerates.get(summary_id, ""), []):
            o = ((by_id.get(t) or {}).get("properties") or {}).get("observed") or {}
            if (ts := _parse(o.get("latestEvent") or o.get("lastSeen"))) is not None:
                times.append(ts)
        return max(times) if times else None

    scheduler_since = _parse(scheduler_since_iso)
    # Users per instance, for tokens; None where users were not collected.
    user_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "user"}
    index_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "index"}
    with_indexes = {i for i, _ in index_names}
    with_users = {i for i, _ in user_names}
    role_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "role"}
    with_roles = {i for i, _ in role_names}
    # Custom commands commands.conf marks risky, or that run with the user's session.
    risky_custom = {
        (e.get("instance"), e["name"]): (
            "runs with the user's session" if p.get("passAuth") else "marked risky in commands.conf"
        )
        for e in entities
        if e["type"] == "searchCommand"
        and ((p := e.get("properties") or {}).get("risky") or p.get("passAuth"))
    }
    # DB Connect: identities and connections per instance, and which connections are off.
    providers = {
        (e.get("instance"), e["name"]): e for e in entities if e["type"] == "federatedProvider"
    }
    db_names = {
        (e.get("instance"), e["type"], e["name"]): e
        for e in entities
        if e["type"] in ("dbIdentity", "dbConnection")
    }
    for e in entities:
        if e.get("disabled"):
            e.pop("health", None)
            sent = (e.get("usage") or {}).get("hecRequestsToDisabled")
            if sent:  # a disabled HEC token someone still sends to: their data is lost
                msg = f"{sent:,} requests sent to this disabled token were refused"
                e["health"] = {
                    "status": "warning",
                    "checks": [{"check": "hecDisabledInUse", "status": "warning", "message": msg}],
                }
            continue
        checks: list[dict[str, str]] = []
        obs = (e.get("properties") or {}).get("observed") or {}
        usage = e.get("usage") or {}
        if e["type"] in ("index", "sourcetype"):
            _data_checks(e, obs, as_of, checks)
        if e["type"] == "sourcetype":
            _future_checks(e, obs, checks)
        if e["type"] == "index":
            _retention_checks(e, obs, as_of, checks)
            _index_unwritten_checks(
                e, obs, feeders.get(e["id"], []), readers.get(e["id"], []), checks
            )
        elif e["type"] in ("savedSearch", "correlationSearch", "scheduledView"):
            props = e.get("properties") or {}
            interval = (
                regular_interval(props.get("cronSchedule")) if props.get("isScheduled") else None
            )
            _scheduler_checks(e, usage, checks, interval)
            _alert_checks(e, usage, checks)
            if props.get("isScheduled"):
                _schedule_checks(e, interval, delays_of(e), busy.get(e.get("instance"), {}), checks)
                _blind_checks(e, empty, index_reads.get(e["id"], []), models, by_id, checks)
            if props.get("isScheduled") and not usage.get("scheduler") and scheduler_since:
                rate = runs_per_day(props.get("cronSchedule"))
                covered_days = max(0.0, (as_of - scheduler_since).total_seconds() / 86400)
                expected = rate * min(covered_days, HEALTH_WINDOW_DAYS) if rate else 0
                if expected >= 2:
                    _check(
                        checks,
                        "notRunning",
                        "warning",
                        f"Scheduled to run about {expected:.0f} times since "
                        f"{scheduler_since.date()}, but the scheduler has no record of it",
                    )
        elif e["type"] in ("forwarder", "streamForwarder"):
            age = _age_hours(as_of, obs.get("lastSeen"))
            if age is not None and age > FORWARDER_SILENT_HOURS:
                _check(
                    checks,
                    "silent",
                    "warning" if age < 24 else "critical",
                    f"Last data {_fmt_age(age)} ago",
                )
        elif e["type"] == "input" and (e.get("properties") or {}).get("kind") == "http":
            _hec_checks(e, usage, checks)
        elif e["type"] == "transform" and e.get("instance") in with_indexes:
            _routing_checks(e, index_names, checks)
        elif e["type"] == "accelerationSummary":
            _summary_checks(e, as_of, checks, newest_source(e["id"]))
        elif e["type"] == "esSuppression":
            _suppression_checks(e, as_of, checks)
        elif e["type"] == "authToken":
            _token_checks(e, as_of, user_names if e.get("instance") in with_users else None, checks)
        elif e["type"] == "deploymentClient":
            age = _age_hours(as_of, obs.get("lastPhoneHome"))
            interval = (obs.get("phoneHomeIntervalSecs") or 60) / 3600
            if age is not None and age > max(3 * interval, 0.25):
                _check(
                    checks,
                    "phoneHome",
                    "warning" if age < 24 else "critical",
                    f"Last phoned home {_fmt_age(age)} ago",
                )
            failed = [a for a, r in (obs.get("apps") or {}).items() if r and r != "Ok"]
            if failed:
                why = obs.get("appFailures") or {}
                parts = [
                    f"{a} ({why[a]['reason']})" if (why.get(a) or {}).get("reason") else a
                    for a in failed
                ]
                _check(checks, "deployment", "warning", f"Apps not installed: {', '.join(parts)}")
        elif e["type"] == "instance":
            _platform_checks(e, obs, kv_collections[e.get("instance")], checks)
        elif e["type"] == "user":
            _inactive_user_checks(e, as_of, risky_roles, searches_counted, checks)
        elif e["type"] == "lookup":
            _lookup_size_checks(e, obs, automatic_on(e["id"]), checks)
        if e["type"] in ("searchCommand", "input", "adaptiveResponseAction"):
            _python2_checks(e, checks)
        if e["type"] in ("authStrategy", "authGroup"):
            _auth_checks(e, role_names if e.get("instance") in with_roles else None, checks)
        if e["type"] == "deploymentApp":
            dp = e.get("properties") or {}
            if dp.get("serverClassCount") == 0 and dp.get("clientCount") == 0:
                _check(
                    checks,
                    "deploymentAppUnused",
                    "warning",
                    "In no server class and on no client: nothing deploys it (remove it, or "
                    "add it to a server class)",
                )
        if e["type"] in ("streamDefinition", "streamGroup", "streamForwarder"):
            _stream_checks(e, checks)
        if e["type"] in ("dbConnection", "dbInput", "dbOutput", "dbLookup"):
            _db_checks(e, db_names, checks)
        if e["type"] == "dmPipeline":
            _pipeline_checks(e, checks)
        if e["type"] in ("dmCatalogObject", "spl2Dataset"):
            _catalog_dataset_checks(e, checks)
        if e["type"] == "soarAsset":
            _soar_asset_checks(e, checks)
        if e["type"] == "ariSource" and (e.get("properties") or {}).get("healthVerdict") == "Fail":
            p = e["properties"]
            window = p.get("complianceWindowSecs")
            _check(
                checks,
                "eaSourceStale",
                "warning",
                "Exposure Analytics marks it Fail: no data"
                + (
                    f" within its {round(window / 86400, 1):g}-day compliance window"
                    if window
                    else ""
                )
                + (f" (last at {p['lastSeen']})" if p.get("lastSeen") else ""),
            )
        if e["type"] in ("federatedProvider", "federatedIndex"):
            _federated_checks(e, providers, checks)
        if e["type"] == "app":
            _splunkbase_checks(e, as_of, checks)
        _command_checks(e, risky_custom, checks)
        _orphan_checks(e, user_names if e.get("instance") in with_users else None, checks)
        if e["type"] == "role" and e["name"] not in SPLUNK_ROLES:
            risky = [c for c in (e.get("properties") or {}).get("capabilities") or [] if risk_of(c)]
            if risky:
                _check(
                    checks,
                    "riskyCapability",
                    "warning",
                    "Grants high-risk capabilities: " + ", ".join(sorted(risky)),
                )
        if e["type"] == "fieldFilter" and (e.get("properties") or {}).get("appliesToBuilder"):
            _check(
                checks,
                "fieldFilterOnBuilder",
                "warning",
                "Applies to the account that built this catalog: its searches saw filtered "
                "data and Splunk restricts some commands for it, so the catalog may miss data",
            )
        if checks:
            worst = max(checks, key=lambda c: SEVERITY[c["status"]])["status"]
            e["health"] = {"status": worst, "checks": checks}
        else:
            e.pop("health", None)


# --- cleanup --------------------------------------------------------------------------


def mark_unused(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]], available: set[str]
) -> int:
    """Flag objects nothing uses. Only judges what the available usage data can show."""
    consumers: dict[str, int] = defaultdict(int)
    producers: dict[str, int] = defaultdict(int)
    for edge in edges:
        if edge["type"] in CONSUMER_EDGES:
            consumers[edge["to"]] += 1
        elif edge["type"] in ("writes", "feeds"):
            producers[edge["to"]] += 1  # an index something writes into is a destination
    # Vendor content: Splunk-authored apps and apps that belong to a Splunk product (ES, SOAR,
    # Stream, ...). Listed in the cleanup report only on request.
    builtin_apps = {
        e["name"]
        for e in entities
        if e["type"] == "app"
        and (
            "splunk" in str((e.get("properties") or {}).get("author", "")).lower()
            or (e.get("properties") or {}).get("builtin")
            or e.get("product") not in (None, "splunk")
        )
    }
    audit = "usageSavedSearches" in available or "usageAdhocSearches" in available
    # Dashboards an app's navigation menu links to (when menus were read).
    menus = {e["id"] for e in entities if e["type"] == "navMenu"}
    in_menu = {x["to"] for x in edges if x["from"] in menus}
    views = "usageDashboardViews" in available
    n = 0
    for e in entities:
        u = e.get("usage") or {}
        reason = None
        t = e["type"]
        if e.get("disabled"):
            pass
        elif t in ("savedSearch", "correlationSearch") and audit:
            props = e.get("properties") or {}
            scheduled = props.get("isScheduled")
            ran = (u.get("runs") or 0) + ((u.get("scheduler") or {}).get("total") or 0)
            if not ran and not consumers.get(e["id"]) and not scheduled:
                reason = "Not scheduled, never run in the usage window, nothing uses it"
        elif t == "dashboard" and views:
            if not (u.get("views") or u.get("panelSearchRuns")):
                reason = (
                    "Not viewed in the usage window (it is in its app's menu)"
                    if e["id"] in in_menu
                    else "Not viewed in the usage window, and in no app's menu"
                    if menus
                    else "Not viewed in the usage window"
                )
        elif t in KO_TYPES and audit and (e.get("properties") or {}).get("kind") != "runtime":
            if not consumers.get(e["id"]) and not u.get("adhocSearches"):
                reason = "Nothing in the catalog uses it and no search referenced it"
        elif t == "index" and audit:
            obs = (e.get("properties") or {}).get("observed") or {}
            searched = consumers.get(e["id"]) or u.get("adhocSearches") or producers.get(e["id"])
            if not obs.get("totalEventCount") and not searched and not e["name"].startswith("_"):
                reason = "Empty, never searched, and nothing writes to it"
        elif t == "authToken" and (
            stale := [
                c
                for c in (e.get("health") or {}).get("checks", [])
                if c["check"] in ("tokenExpired", "tokenStale", "tokenNoOwner")
            ]
        ):
            reason = f"Authentication token: {stale[0]['message']}"
        elif t == "accelerationSummary" and any(
            c["check"] == "summaryUnused" for c in (e.get("health") or {}).get("checks", [])
        ):
            reason = "Acceleration summary no search uses"
        elif t == "esSuppression" and any(
            c["check"] == "suppressionExpired" for c in (e.get("health") or {}).get("checks", [])
        ):
            reason = "Suppression that has ended"
        elif t == "user" and audit and not u.get("searches"):
            reason = "No searches in the usage window"
        elif (
            t == "input"
            and "usageHec" in available
            and (e.get("properties") or {}).get("kind") == "http"
            and not u.get("hecEvents")
        ):
            reason = "HTTP Event Collector token: no events received in the usage window"
        if reason:
            u = e.setdefault("usage", {})
            u["unused"] = True
            u["reason"] = reason
            # HEC tokens live in Splunk's own apps (search, splunk_httpinput) but are made by
            # people, so an idle one is never "built-in" (hidden from cleanup by default).
            hec_token = t == "input" and (e.get("properties") or {}).get("kind") == "http"
            if not hec_token and (e.get("app") in builtin_apps or e.get("sharing") == "system"):
                u["builtin"] = True
            n += 1
        elif "usage" in e:
            e["usage"].pop("unused", None)
            e["usage"].pop("reason", None)
    return n


# --- history --------------------------------------------------------------------------


# Objects people are expected to document and own (the web's Insights targets use the same).
DOCUMENTED_TYPES = {
    "index", "sourcetype", "savedSearch", "correlationSearch", "dashboard", "lookup",
    "kvCollection", "macro", "dataModel", "eventtype", "soarPlaybook", "dbInput", "dbOutput",
    "dbConnection", "uebaModel",
}  # fmt: skip


def documentation_counts(entities: list[dict[str, Any]]) -> dict[str, int]:
    """How many custom objects of documented types there are, and how many are described,
    owned and in a domain (Splunk and product apps left out, as on the Insights page)."""
    vendor = {
        e["name"]
        for e in entities
        if e["type"] == "app"
        and (
            "splunk" in str((e.get("properties") or {}).get("author", "")).lower()
            or (e.get("properties") or {}).get("builtin")
            or e.get("product") not in (None, "splunk")
        )
    }
    out = {"documented": 0, "described": 0, "owned": 0, "inDomain": 0}
    for e in entities:
        if e["type"] not in DOCUMENTED_TYPES or e.get("sharing") == "system":
            continue
        if (e.get("usage") or {}).get("builtin") or e.get("app") in vendor:
            continue
        a = e.get("annotations") or {}
        out["documented"] += 1
        out["described"] += bool(a.get("description") or e.get("description"))
        out["owned"] += bool(a.get("owners"))
        out["inDomain"] += bool(a.get("domain"))
    return out


def refresh_documentation_point(bundle: dict[str, Any]) -> None:
    """Update the latest trend point's documentation counts (after annotations change them)."""
    history = bundle.get("healthHistory")
    if history and history[-1].get("at") == bundle.get("generatedAt"):
        history[-1].update(documentation_counts(bundle["entities"]))


def _counts(entities: list[dict[str, Any]], at: str) -> dict[str, Any]:
    statuses = [e["health"]["status"] for e in entities if e.get("health")]
    return {
        "at": at,
        "critical": statuses.count("critical"),
        "warning": statuses.count("warning"),
        "findings": sum(
            1
            for e in entities
            for c in (e.get("health") or {}).get("checks", [])
            if c["status"] != "ok"
        ),
        "unused": sum(1 for e in entities if (e.get("usage") or {}).get("unused")),
        **documentation_counts(entities),
    }


def has_health(bundle: dict[str, Any]) -> bool:
    """Whether the bundle's build evaluated health."""
    return any(r.get("connector") == "health" for r in bundle.get("ingestionReport") or [])


def apply_health_history(
    bundle: dict[str, Any], previous: dict[str, Any] | None, generated_at: str
) -> None:
    """Compare health with the previous catalog.

    - each finding gets ``since``: when it was first seen (carried from the previous
      catalog, or this build when it is new);
    - ``resolvedFindings``: findings the previous catalog had and this one does not;
    - ``healthHistory``: this build's counts appended to the previous trend.

    Only for builds that evaluated health (call it only then): otherwise every
    finding would look fixed."""
    entities = bundle["entities"]
    if previous is not None and not has_health(previous):
        # The previous catalog was built without health (a partial build): nothing to
        # compare findings with. Keep its trend; first-seen times start again next build.
        history = [h for h in previous.get("healthHistory") or [] if h.get("at") != generated_at]
        bundle["healthHistory"] = [*history, _counts(entities, generated_at)][-HISTORY_POINTS:]
        return
    before: dict[tuple[str, str], dict[str, Any]] = {}
    old_entities: dict[str, dict[str, Any]] = {}
    for e in (previous or {}).get("entities", []):
        old_entities[e["id"]] = e
        for c in (e.get("health") or {}).get("checks", []):
            before[(e["id"], c["check"])] = c
    prev_at = (previous or {}).get("generatedAt")
    now_keys: set[tuple[str, str]] = set()
    for e in entities:
        for c in (e.get("health") or {}).get("checks", []):
            key = (e["id"], c["check"])
            now_keys.add(key)
            old = before.get(key)
            c["since"] = (old.get("since") or prev_at or generated_at) if old else generated_at
    if previous is None:
        bundle["healthHistory"] = [_counts(entities, generated_at)]
        return
    current = {e["id"]: e for e in entities}
    resolved = []
    for (id_, check), c in sorted(before.items()):
        if (id_, check) in now_keys or c.get("status") not in ("warning", "critical"):
            continue
        old = old_entities[id_]
        now = current.get(id_)
        how = "removed" if now is None else "disabled" if now.get("disabled") else "fixed"
        resolved.append(
            {
                "id": id_,
                "type": old["type"],
                "name": old["name"],
                **({"app": old["app"]} if old.get("app") else {}),
                "check": check,
                "status": c["status"],
                "message": c["message"],
                **({"since": c["since"]} if c.get("since") else {}),
                "how": how,
            }
        )
    if resolved:
        bundle["resolvedFindings"] = resolved
    else:
        bundle.pop("resolvedFindings", None)
    history = list(previous.get("healthHistory") or [])
    if not history and prev_at and any(e.get("health") for e in old_entities.values()):
        history = [_counts(list(old_entities.values()), prev_at)]  # catalogs from before trends
    history = [h for h in history if h.get("at") != generated_at]
    bundle["healthHistory"] = [*history, _counts(entities, generated_at)][-HISTORY_POINTS:]
