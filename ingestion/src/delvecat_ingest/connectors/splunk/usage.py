"""Usage and health measurements from Splunk's own logs (``_audit``, ``_internal``).

Read-only searches; Licoryx Delvecat's own searches carry a marker comment and are left
out. Knowledge-object usage is recorded by name (``ExtractResult.usage``) and
matched to entities after merging; data measurements go straight onto
indexes and sourcetypes as ``observed`` values.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import date, datetime, timedelta
from typing import Any

from ...compat import UTC
from ...model import ExtractResult
from ...transport import SEARCH_MARKER, EndpointForbidden, EndpointNotFound, SearchError
from .common import Ctx, add_global, epoch_seconds, epoch_to_iso, to_int
from .security import scrub_spl

NOT_US = f'NOT search="*{SEARCH_MARKER.strip("`")}*"'
ALL = "(index=* OR index=_*)"


def _unquote_search(s: str) -> str:
    s = (s or "").strip()
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] == "'" else s


def _float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def extract_saved_search_runs(ctx: Ctx, out: ExtractResult) -> int:
    """Runs of saved searches (scheduled, dashboards, ad hoc) from the audit log."""
    rows = ctx.transport.search(
        "usage_saved_searches",
        f'index=_audit action=search info=completed savedsearch_name=* savedsearch_name!="" '
        f"{NOT_US} | stats count as runs dc(user) as users max(_time) as last "
        "sum(total_run_time) as runtime by app, savedsearch_name",
        earliest=ctx.options.usage_window,
    )
    for r in rows:
        out.usage.append(
            {
                "types": ["savedSearch", "correlationSearch", "scheduledView"],
                "name": r.get("savedsearch_name"),
                "app": r.get("app"),
                "usage": {
                    "runs": to_int(r.get("runs")),
                    "users": to_int(r.get("users")),
                    "lastUsed": epoch_to_iso(r.get("last")),
                    "runtimeSecs": _float(r.get("runtime")),
                    # The window the runtime is summed over, for a figure a day (showback).
                    "runtimeWindow": ctx.options.usage_window,
                },
            }
        )
    return len(rows)


def extract_adhoc_searches(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Distinct ad-hoc and dashboard searches: analyzed for the objects they use, and the
    most-run ad-hoc ones (not dashboard panels) become catalog objects of their own."""
    limit = ctx.options.max_adhoc_searches
    rows = ctx.transport.search(
        "usage_adhoc_searches",
        "index=_audit action=search info=completed "
        f'(savedsearch_name="" OR NOT savedsearch_name=*) '
        f"{AUDIT_SEARCH_TEXT} | where NOT like(search, {MARKER_LIKE}) "
        "| stats count as runs dc(user) as users max(_time) as last "
        "sum(total_run_time) as runtime "
        f"by app, provenance, search | sort 0 - runs | head {limit}",
        earliest=ctx.options.usage_window,
    )
    objects: dict[tuple[str, str], dict[str, Any]] = {}
    # Search time by app (ad-hoc searches and dashboard panels): never by user, as the
    # people who ran ad-hoc searches are not kept.
    app_runtime: dict[str, float] = defaultdict(float)
    for r in rows:
        prov = r.get("provenance") or ""
        runtime = _float(r.get("runtime"))
        if runtime is not None:
            app_runtime[r.get("app") or "search"] += runtime
        row = {
            "app": r.get("app"),
            # As typed: only analysed here (apply_usage), never written to the catalog. The
            # catalog's copy below is masked.
            "search": _unquote_search(r.get("search")),
            "runs": to_int(r.get("runs")) or 0,
            "lastUsed": epoch_to_iso(r.get("last")),
            "dashboard": prov.split(":", 2)[2] if prov.startswith("UI:Dashboard:") else None,
            "runtimeSecs": runtime,
            "runtimeWindow": ctx.options.usage_window if runtime is not None else None,
        }
        out.adhoc_searches.append(row)
        if row["dashboard"] or not _is_adhoc_object(row["search"], prov):
            continue  # dashboard panels are part of their dashboards
        if not ctx.options.adhoc_splunk_apps and (row["app"] or "") in SPLUNK_APPS:
            continue
        # What people typed can hold a password, token or session key they pasted in:
        # every delvecat_user sees the text, so credential-like values are masked (with the
        # SPL-aware masks, so macros, subsearches and $tok$ survive).
        shown = scrub_spl(row["search"])
        # One object per app and text with its whitespace collapsed, as adhoc_name names it.
        key = (row["app"] or "search", " ".join(shown.split()))
        o = objects.setdefault(
            key,
            {
                "runs": 0,
                "users": 0,
                "lastUsed": None,
                "from": set(),
                "search": "",
                "most": -1,
                "runtime": None,
            },
        )
        if runtime is not None:
            o["runtime"] = (o["runtime"] or 0.0) + runtime
        if row["runs"] > o["most"]:  # the text as it was most often typed
            o["search"], o["most"] = shown, row["runs"]
        o["runs"] += row["runs"]
        o["users"] = max(o["users"], to_int(r.get("users")) or 0)  # people may overlap
        o["lastUsed"] = max(filter(None, (o["lastUsed"], row["lastUsed"])), default=None)
        o["from"].add(_provenance_label(prov))
    top = sorted(objects.items(), key=lambda kv: -kv[1]["runs"])[: ctx.options.adhoc_objects]
    for (app, _), o in top:
        spl = o["search"]
        add_global(
            ctx,
            out,
            "adhocSearch",
            adhoc_name(app, spl),
            app=app,
            displayName=adhoc_title(spl),
            properties={
                "search": spl[:ADHOC_MAX_CHARS],
                "truncated": len(spl) > ADHOC_MAX_CHARS or None,
                "runFrom": sorted(o["from"]),
                "usageWindow": ctx.options.usage_window,
            },
            usage={
                "runs": o["runs"],
                "users": o["users"],
                "lastUsed": o["lastUsed"],
                **(
                    {
                        "runtimeSecs": round(o["runtime"], 3),
                        "runtimeWindow": ctx.options.usage_window,
                    }
                    if o["runtime"] is not None
                    else {}
                ),
            },
        )
    for app, secs in sorted(app_runtime.items()):
        out.usage.append(
            {
                "types": ["app"],
                "name": app,
                "usage": {
                    "adhocRuntimeSecs": round(secs, 3),
                    "runtimeWindow": ctx.options.usage_window,
                },
            }
        )
    if limit and len(rows) >= limit:
        return len(rows), (
            f"the {limit:,} most-run ad-hoc and dashboard searches were read; less-run ones "
            "are not counted (raise --max-adhoc-searches to read more)"
        )
    return len(rows)


# The search text as _audit wrote it. Splunk's own ``search`` field is cut at the first
# quote inside the search (the audit log does not escape them), goes wrong when the search
# itself contains "search=", and is only "'search" past the first 10,240 characters of the
# event (limits.conf [kv] maxchars). The text is the last quoted value of the completed
# event: ``..., search='<text>', is_federated_search=0, is_fsh_remote_search=0]``, followed
# only by unquoted key=value pairs (none in older versions).
_AUDIT_TEXT_RE = "(?s)^.*?, search='(.*)'(, [a-z_]+=[^],']*)*] *$"
AUDIT_SEARCH_TEXT = (
    f'| eval search=if(match(_raw, "{_AUDIT_TEXT_RE}"), '
    f'replace(_raw, "{_AUDIT_TEXT_RE}", "\\1"), search)'
)
# This build's own searches carry the marker comment; told apart on the whole text.
MARKER_LIKE = f'"%{SEARCH_MARKER.strip("`")}%"'


# Kept whole so lineage reads all of it (what it reads and writes is often at the end);
# only an absurdly large search is cut here, and marked "truncated" (as dashboards.py).
ADHOC_MAX_CHARS = 100_000


def adhoc_name(app: str, spl: str) -> str:
    """A stable name for an ad-hoc search: the same text in the same app, the same object."""
    digest = hashlib.sha1(f"{app}\0{' '.join(spl.split())}".encode()).hexdigest()
    return f"adhoc-{digest[:12]}"


def adhoc_title(spl: str, width: int = 90) -> str:
    one = " ".join(spl.split())
    return one if len(one) <= width else one[: width - 1].rstrip() + "…"


def _provenance_label(prov: str) -> str:
    """Where a search was run from, as _audit records it (UI:Search, rest, ...)."""
    if prov.startswith("UI:"):
        return prov.split(":", 2)[1] or "UI"
    return "REST API" if prov in ("", "N/A") or prov.startswith("rest") else prov


# Apps that ship with Splunk and search on their own (health checks, telemetry, consoles).
SPLUNK_APPS = frozenset(
    {
        "splunk_monitoring_console",
        "splunk_instrumentation",
        "SplunkDeploymentServerConfig",
        "splunk_secure_gateway",
        "splunk_rapid_diag",
        "splunk_assist",
        "python_upgrade_readiness_app",
        "splunk_internal_metrics",
        "splunk_metrics_workspace",
        "splunk-dashboard-studio",
        "dmc",
        "launcher",
    }
)

# Searches Splunk runs for itself, and this app's own build command.
_SYSTEM_SEARCH = re.compile(r"^\s*\|?\s*(summarize|delvecatbuild)\b", re.IGNORECASE)


def _is_adhoc_object(spl: str, prov: str) -> bool:
    return bool(spl.strip()) and prov != "summary_director" and not _SYSTEM_SEARCH.match(spl)


def extract_user_activity(ctx: Ctx, out: ExtractResult) -> int:
    rows = ctx.transport.search(
        "usage_users",
        f"index=_audit action=search info=completed {NOT_US} "
        "| stats count as searches max(_time) as last by user",
        earliest=ctx.options.usage_window,
    )
    for r in rows:
        out.usage.append(
            {
                "types": ["user"],
                "name": r.get("user"),
                "usage": {
                    "searches": to_int(r.get("searches")),
                    "lastUsed": epoch_to_iso(r.get("last")),
                },
            }
        )
    return len(rows)


def extract_dashboard_views(ctx: Ctx, out: ExtractResult) -> int:
    rows = ctx.transport.search(
        "usage_dashboard_views",
        'index=_internal sourcetype=splunk_web_access uri_path="*/app/*/*" status<400 '
        '| rex field=uri_path "/app/(?<app>[^/]+)/(?<view>[^/?]+)" '
        "| stats count as views dc(user) as users max(_time) as last by app, view",
        earliest=ctx.options.usage_window,
    )
    for r in rows:
        out.usage.append(
            {
                "types": ["dashboard"],
                "name": r.get("view"),
                "app": r.get("app"),
                "usage": {
                    "views": to_int(r.get("views")),
                    "viewers": to_int(r.get("users")),
                    "lastUsed": epoch_to_iso(r.get("last")),
                },
            }
        )
    return len(rows)


def _day(t: Any) -> str | None:
    """A search result's ``_time`` (epoch or ISO) as a date."""
    if not t:
        return None
    if str(t).replace(".", "").isdigit():
        return (epoch_to_iso(t) or "")[:10] or None
    return str(t)[:10]


def _daily(by_day: dict[str, int], days: list[str]) -> dict[str, Any]:
    return {"start": days[0], "counts": [by_day.get(d, 0) for d in days]}


def _days_between(days: set[str]) -> list[str]:
    """Every date from the first to the last seen (so a quiet day is a 0, not a gap)."""
    if not days:
        return []
    first, last = (datetime.fromisoformat(d) for d in (min(days), max(days)))
    return [(first + timedelta(days=i)).date().isoformat() for i in range((last - first).days + 1)]


def extract_scheduler(ctx: Ctx, out: ExtractResult) -> int:
    # Per day as well, so the health page can show when runs were skipped or failed.
    rows = ctx.transport.search(
        "health_scheduler",
        "index=_internal sourcetype=scheduler savedsearch_name=* "
        # Lag: how long after its scheduled time a run started (both are epoch seconds).
        "| eval lag=if(isnum(dispatch_time) AND isnum(scheduled_time), "
        # The time of each run before it is put into its day: the log's real start.
        "dispatch_time-scheduled_time, null()) | eval t=_time | bin _time span=1d "
        '| stats count(eval(status="success")) as success count(eval(status="skipped")) as '
        'skipped count(eval(status="continued")) as continued count(eval(like(status, "%fail%") '
        'OR status="abandoned")) as failed count as total avg(run_time) as avgRuntime '
        "max(run_time) as maxRuntime min(t) as first max(t) as last "
        "avg(lag) as avgLag max(lag) as maxLag count(lag) as lagRuns "
        'count(eval(status="success" AND result_count>0)) as withResults '
        'count(eval(status="delegated_remote_error")) as remoteErrors '
        "latest(reason) as lastReason by app, savedsearch_name, user, _time",
        earliest=ctx.options.health_window,
    )
    firsts = [to_int(r.get("first")) for r in rows if to_int(r.get("first"))]
    if firsts:  # how far back the scheduler log goes, so health can judge "should have run"
        out.instance_facts.setdefault("properties", {})["schedulerLogSince"] = epoch_to_iso(
            min(firsts)
        )
    skip_reasons = _skip_reasons(ctx)
    COUNTS = ("total", "success", "skipped", "continued", "failed")
    merged: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    all_days: set[str] = set()
    for r in rows:
        key = (r.get("app"), r.get("savedsearch_name"), r.get("user"))
        m = merged.setdefault(
            key,
            {
                **{k: 0 for k in COUNTS},
                "runtime": 0.0,
                "max": None,
                "last": None,
                "days": {},
                "lag": 0.0,
                "lagRuns": 0,
                "maxLag": None,
                "withResults": None,
                "remoteErrors": 0,
            },
        )
        # Lag, results and remote errors: fields older recordings do not have.
        lag_runs = to_int(r.get("lagRuns")) or 0
        if lag_runs:
            m["lagRuns"] += lag_runs
            m["lag"] += (_float(r.get("avgLag")) or 0) * lag_runs
            ml = _float(r.get("maxLag"))
            if ml is not None and (m["maxLag"] is None or ml > m["maxLag"]):
                m["maxLag"] = ml
        if r.get("withResults") is not None:
            m["withResults"] = (m["withResults"] or 0) + (to_int(r.get("withResults")) or 0)
        m["remoteErrors"] += to_int(r.get("remoteErrors")) or 0
        total = to_int(r.get("total")) or 0
        for k in COUNTS:
            m[k] += to_int(r.get(k)) or 0
        m["runtime"] += (_float(r.get("avgRuntime")) or 0) * total
        mx = _float(r.get("maxRuntime"))
        if mx is not None and (m["max"] is None or mx > m["max"]):
            m["max"] = mx
        last = _float(r.get("last"))
        if last is not None and (m["last"] is None or last > m["last"]):
            m["last"] = last
            m["reason"] = r.get("lastReason") or m.get("reason")
        elif not m.get("reason"):
            m["reason"] = r.get("lastReason")
        if day := _day(r.get("_time")):
            all_days.add(day)
            bad = (to_int(r.get("skipped")) or 0) + (to_int(r.get("failed")) or 0)
            m["days"][day] = (
                m["days"].get(day, (0, 0))[0] + total,
                m["days"].get(day, (0, 0))[1] + bad,
            )
    days = _days_between(all_days)
    for (app, name, user), m in merged.items():
        scheduler: dict[str, Any] = {
            "total": m["total"],
            "success": m["success"],
            "skipped": m["skipped"],
            "continued": m["continued"],
            "failed": m["failed"],
            "avgRuntimeSecs": round(m["runtime"] / m["total"], 3) if m["total"] else None,
            "maxRuntimeSecs": m["max"],
            "lastRun": epoch_to_iso(m["last"]),
            "lastSkipReason": m.get("reason") or None,
            "window": ctx.options.health_window,
        }
        if m["lagRuns"]:
            scheduler["avgLagSecs"] = round(m["lag"] / m["lagRuns"], 1)
            scheduler["maxLagSecs"] = m["maxLag"]
        if m["withResults"] is not None:
            scheduler["withResults"] = m["withResults"]
        if m["remoteErrors"]:
            scheduler["remoteErrors"] = m["remoteErrors"]
        if reasons := skip_reasons.get((app, name, user)):
            scheduler["skipReasons"] = dict(sorted(reasons.items(), key=lambda kv: -kv[1])[:5])
        if days and m["days"]:
            # Runs and runs that were skipped or failed, per day.
            scheduler["daily"] = {
                "start": days[0],
                "runs": [m["days"].get(d, (0, 0))[0] for d in days],
                "problems": [m["days"].get(d, (0, 0))[1] for d in days],
            }
        out.usage.append(
            {
                "types": ["savedSearch", "correlationSearch", "scheduledView"],
                "name": name,
                "app": app,
                "owner": user,
                "usage": {"scheduler": scheduler},
            }
        )
    return len(merged)


def _skip_reasons(ctx: Ctx) -> dict[tuple[Any, Any, Any], dict[str, int]]:
    """How often each search was skipped for each reason (the reason names the limit hit:
    its own previous run, the stack's limit, a role's quota). Empty where the search is not
    available (older recordings)."""
    try:
        rows = ctx.transport.search(
            "health_scheduler_skips",
            "index=_internal sourcetype=scheduler savedsearch_name=* status=skipped "
            "| stats count by app, savedsearch_name, user, reason",
            earliest=ctx.options.health_window,
        )
    except (EndpointNotFound, EndpointForbidden, SearchError):
        return {}  # the counts per reason are extra: the scheduler checks work without them
    out: dict[tuple[Any, Any, Any], dict[str, int]] = {}
    for r in rows:
        why = (r.get("reason") or "").strip()
        if not why:
            continue
        d = out.setdefault((r.get("app"), r.get("savedsearch_name"), r.get("user")), {})
        d[why] = d.get(why, 0) + (to_int(r.get("count")) or 0)
    return out


def extract_license(ctx: Ctx, out: ExtractResult) -> int:
    rows = ctx.transport.search(
        "health_license",
        "index=_internal source=*license_usage.log* type=Usage "
        "| stats sum(b) as bytes min(_time) as first max(_time) as last by idx, st",
        earliest=ctx.options.usage_window,
    )
    per_index: dict[str, float] = defaultdict(float)
    per_st: dict[str, float] = defaultdict(float)
    days = 1.0
    for r in rows:
        b = _float(r.get("bytes")) or 0
        per_index[r.get("idx") or "?"] += b
        per_st[r.get("st") or "?"] += b
        span = ((_float(r.get("last")) or 0) - (_float(r.get("first")) or 0)) / 86400
        days = max(days, span)
    for idx, b in per_index.items():
        add_global(ctx, out, "index", idx, observed={"licenseMBPerDay": round(b / days / 2**20, 3)})
    for st, b in per_st.items():
        add_global(
            ctx, out, "sourcetype", st, observed={"licenseMBPerDay": round(b / days / 2**20, 3)}
        )
    return len(rows) + _license_daily(ctx, out)


def _license_daily(ctx: Ctx, out: ExtractResult) -> int:
    """The license used a day, from the license manager's daily rollover summaries: totals
    only (MB a day), for a trend beside today's use against the quota. A rollover summary is
    written just after midnight for the day before, so it counts for that day."""
    try:
        rows = ctx.transport.search(
            "health_license_daily",
            "index=_internal source=*license_usage.log* type=RolloverSummary "
            '| eval day=strftime(_time - 43200, "%Y-%m-%d") '
            "| stats sum(b) as bytes by day | sort 0 day",
            earliest=ctx.options.usage_window,
        )
    except EndpointNotFound:
        return 0
    per_day: dict[str, float] = {}
    for r in rows:
        day, b = str(r.get("day") or ""), _float(r.get("bytes"))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) and b is not None:
            per_day[day] = per_day.get(day, 0) + b
    if not per_day:
        return 0
    first = date.fromisoformat(min(per_day))
    last = date.fromisoformat(max(per_day))
    span = (last - first).days + 1
    counts = [
        round(per_day.get((first + timedelta(days=i)).isoformat(), 0) / 2**20, 1)
        for i in range(span)
    ]
    props = out.instance_facts.setdefault("properties", {})
    props["licenseDaily"] = {"start": first.isoformat(), "counts": counts}
    props["licenseDailyWindow"] = ctx.options.usage_window
    return len(rows)


def extract_daily_volume(ctx: Ctx, out: ExtractResult) -> int:
    days = ctx.options.volume_days
    rows = ctx.transport.search(
        "health_daily_volume",
        f"| tstats count where {ALL} by _time span=1d, index, sourcetype",
        earliest=f"-{days}d@d",
    )
    series: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
    all_days: set[str] = set()
    for r in rows:
        t = r.get("_time")
        day = (
            str(t)[:10]
            if t and not str(t).replace(".", "").isdigit()
            else (epoch_to_iso(t) or "")[:10]
        )
        if not day:
            continue
        all_days.add(day)
        c = to_int(r.get("count")) or 0
        for key in (("index", r.get("index")), ("sourcetype", r.get("sourcetype"))):
            if key[1]:
                series[key][day] = series[key].get(day, 0) + c
    if not all_days:
        return 0
    end = max(datetime.fromisoformat(d) for d in all_days)
    window = [(end - timedelta(days=i)).date().isoformat() for i in range(days - 1, -1, -1)]
    for (type_, name), by_day in series.items():
        add_global(
            ctx,
            out,
            type_,
            name,
            observed={
                "dailyEvents": {"start": window[0], "counts": [by_day.get(d, 0) for d in window]}
            },
        )
    return len(series)


def extract_ingest_delay(ctx: Ctx, out: ExtractResult) -> int:
    rows = ctx.transport.search(
        "health_ingest_delay",
        "| tstats max(_indextime) as indexed max(_time) as newest "
        f"where {ALL} by index, sourcetype",
        earliest="-24h",
    )
    worst: dict[str, int] = {}
    for r in rows:
        indexed, newest = _float(r.get("indexed")), _float(r.get("newest"))
        if indexed is None or newest is None:
            continue
        # How far behind the newest indexed event's timestamp is the newest indexing time;
        # a sourcetype in several indexes is as late as its latest index.
        delay = max(0, round(indexed - newest))
        st = r.get("sourcetype") or "?"
        worst[st] = max(delay, worst.get(st, 0))
    future = _future_events(ctx)
    for st, delay in worst.items():
        add_global(
            ctx, out, "sourcetype", st, observed={"ingestDelaySecs": delay, **future.pop(st, {})}
        )
    for st, ahead in future.items():
        add_global(ctx, out, "sourcetype", st, observed=ahead)
    return len(rows)


FUTURE_MARGIN = "+5m"  # clocks a few minutes apart are normal


def _future_events(ctx: Ctx) -> dict[str, dict[str, Any]]:
    """Sourcetypes with events stamped later than now (beyond a few minutes): how many,
    and how far ahead the latest is. A wrong time zone or clock on the source puts events
    where searches of the last few minutes or hours do not look. Empty where the search
    fails: the delay check works without it."""
    try:
        rows = ctx.transport.search(
            "health_future_events",
            f"| tstats count max(_time) as newest where {ALL} by sourcetype "
            "| eval ahead=round(newest-now())",
            earliest=FUTURE_MARGIN,
            latest="+10y",
        )
    except (EndpointNotFound, EndpointForbidden, SearchError):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        ahead, count = _float(r.get("ahead")), to_int(r.get("count")) or 0
        st = r.get("sourcetype")
        if st and ahead is not None and ahead > 0 and count:
            out[st] = {"futureEvents": count, "futureSecs": round(ahead)}
    return out


# What a parsing warning is about, told inside the search from the component and the
# message, so only the kind and a count leave Splunk (never the message: it quotes events).
PARSING_KIND = (
    "eval kind=case("
    'component="LineBreakingProcessor" AND match(_raw, "Truncating line"), "truncated", '
    'component="DateParserVerbose", "timestamp", '
    'component="AggregatorMiningProcessor" AND '
    'match(_raw, "Breaking event because limit of|MAX_EVENTS"), "eventBreaking", '
    'true(), "other")'
)


def extract_parsing_warnings(ctx: Ctx, out: ExtractResult) -> int:
    """Parsing warnings per sourcetype: summed by component (``parsingWarnings``) and by
    kind (``parsingKinds``: lines truncated, timestamps not found, events cut at the line
    merge limit, other). Recordings without the kind have the component counts only."""
    rows = ctx.transport.search(
        "health_parsing",
        "index=_internal sourcetype=splunkd log_level=WARN (component=DateParserVerbose OR "
        "component=LineBreakingProcessor OR component=AggregatorMiningProcessor) "
        f"data_sourcetype=* | {PARSING_KIND} | stats count by component, kind, data_sourcetype",
        earliest=ctx.options.health_window,
    )
    per_st: dict[str, dict[str, int]] = defaultdict(dict)
    kinds: dict[str, dict[str, int]] = defaultdict(dict)
    for r in rows:
        st, n = r["data_sourcetype"], to_int(r.get("count")) or 0
        comp = r.get("component") or "?"
        per_st[st][comp] = per_st[st].get(comp, 0) + n
        if r.get("kind"):
            kinds[st][r["kind"]] = kinds[st].get(r["kind"], 0) + n
    for st, counts in per_st.items():
        observed: dict[str, Any] = {"parsingWarnings": counts}
        if st in kinds:
            observed["parsingKinds"] = kinds[st]
            observed["parsingWindow"] = ctx.options.health_window
        add_global(ctx, out, "sourcetype", st, observed=observed)
    return len(per_st)


def extract_queue_blocked(ctx: Ctx, out: ExtractResult) -> int:
    """Blocked queues per host: how many of metrics.log's queue samples (one per queue every
    30 seconds) said ``blocked=true`` in the health window. Only the blocked samples are
    read, so the search stays cheap; the share of time is worked out from the window."""
    rows = ctx.transport.search(
        "health_queue_blocked",
        "index=_internal source=*metrics.log* group=queue blocked=true "
        "| stats count as blocked by host, name",
        earliest=ctx.options.health_window,
    )
    per_host: dict[str, dict[str, int]] = defaultdict(dict)
    for r in rows:
        host, queue = r.get("host"), r.get("name")
        n = to_int(r.get("blocked")) or 0
        if host and queue and n:
            per_host[host][queue] = per_host[host].get(queue, 0) + n
    for host, queues in per_host.items():
        out.usage.append(
            {
                # The forwarder, else the host (an indexer or this instance) of that name.
                "types": ["forwarder", "host"],
                "prefer": True,
                "name": host,
                "usage": {"queueBlocked": queues, "queueWindow": ctx.options.health_window},
            }
        )
    return len(per_host)


GAP_MIN_HOURS = 2  # hours without data in a row before a pause is counted


def extract_hourly_gaps(ctx: Ctx, out: ExtractResult) -> int:
    """Gaps in each sourcetype's hourly data over the health window: the hours with data,
    the hours from first to last, and how many gaps of each length (in hours) came between
    two hours with data. The hourly series itself stays in Splunk."""
    rows = ctx.transport.search(
        "health_hourly_gaps",
        "| tstats count where index=* by _time span=1h, sourcetype "
        "| sort 0 sourcetype _time "
        "| streamstats current=f last(_time) as prev by sourcetype "
        "| eval gap=if(isnull(prev), 0, round((_time-prev)/3600)-1) "
        "| eventstats count as activeHours min(_time) as first max(_time) as last by sourcetype "
        f"| where gap>={GAP_MIN_HOURS} "
        "| stats count as gaps by sourcetype, gap, activeHours, first, last",
        earliest=ctx.options.health_window,
    )
    per_st: dict[str, dict[str, Any]] = {}
    for r in rows:
        st, gap = r.get("sourcetype"), to_int(r.get("gap"))
        first, last = _float(r.get("first")), _float(r.get("last"))
        if not st or gap is None or first is None or last is None:
            continue
        g = per_st.setdefault(
            st,
            {
                "activeHours": to_int(r.get("activeHours")) or 0,
                "spanHours": round((last - first) / 3600) + 1,
                "gaps": {},
                "window": ctx.options.health_window,
            },
        )
        g["gaps"][str(gap)] = g["gaps"].get(str(gap), 0) + (to_int(r.get("gaps")) or 0)
    for st, g in per_st.items():
        add_global(ctx, out, "sourcetype", st, observed={"hourlyGaps": g})
    return len(per_st)


def extract_alert_action_failures(ctx: Ctx, out: ExtractResult) -> int:
    """Alert actions that failed, per action and per search where the log names it.

    splunkd logs each run of a custom alert action (component sendmodalert): "Invoking
    modular alert action=X for search="..." ... in app="..."", then "action=X - Alert action
    script completed in duration=N ms with exit code=C" from the same thread. The search
    name is carried from the first line to the second; an exit code other than 0 is a
    failure. The email action logs its errors in python.log (sendemail), without the search.
    Only names and counts are kept, never the messages (they can hold addresses)."""
    rows = ctx.transport.search(
        "health_alert_actions",
        "index=_internal ((sourcetype=splunkd component=sendmodalert) OR "
        "(sourcetype=splunk_python sendemail ERROR)) "
        '| rex "\\[\\d+ (?<thread>[^\\]]+)\\]" '
        '| rex "Invoking modular alert action=\\S+ for search=\\"(?<ssname>[^\\"]+)\\"'
        '.*? in app=\\"(?<ssapp>[^\\"]+)\\"" '
        '| rex "action=(?<alertAction>[\\w:.-]+)" '
        '| rex "completed in duration=\\S+ ms with exit code=(?<code>-?\\d+)" '
        '| eval alertAction=if(sourcetype="splunk_python", "email", alertAction) '
        '| fillnull value="" thread '
        "| sort 0 _time "
        "| streamstats last(ssname) as ssname last(ssapp) as ssapp by host, thread "
        '| eval failed=if(sourcetype="splunk_python" OR (isnotnull(code) AND code!=0), 1, 0) '
        '| fillnull value="" ssname ssapp '
        "| stats sum(failed) as failed by alertAction, ssname, ssapp "
        "| where failed>0",
        earliest=ctx.options.health_window,
    )
    searches: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
    actions: dict[str, dict[str, Any]] = {}
    for r in rows:
        action, n = r.get("alertAction"), to_int(r.get("failed")) or 0
        if not action or not n:
            continue
        a = actions.setdefault(action, {"failures": 0, "searches": set()})
        a["failures"] += n
        if r.get("ssname"):
            key = (r["ssname"], r.get("ssapp") or "")
            searches[key][action] = searches[key].get(action, 0) + n
            a["searches"].add(key)
    window = ctx.options.health_window
    for (name, app), failures in searches.items():
        out.usage.append(
            {
                "types": ["savedSearch", "correlationSearch"],
                "name": name,
                "app": app or None,
                "usage": {"alertActionFailures": failures, "alertActionWindow": window},
            }
        )
    for action, a in actions.items():
        out.usage.append(
            {
                "types": ["adaptiveResponseAction"],
                "name": action,
                "usage": {
                    "actionFailures": a["failures"],
                    "actionFailedSearches": len(a["searches"]),
                    "alertActionWindow": window,
                },
            }
        )
    return len(actions)


# Splunk's error codes ("LOOKUP:INVALID_LOOKUP").
_MESSAGE_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,40}:[A-Z][A-Z0-9_]{0,80}$")
# What a scheduled run's sid names: the saved search, or "RMD5" and the last 16 hex
# digits of the MD5 of its name.
_SID_SEARCH = re.compile(r"^(?:RMD5(?P<hash>[0-9a-f]{16})|(?P<name>.+))$")


def _lookup_name(text: str) -> bool:
    """A lookup name as a message quotes it: printable, no quotes, at most 200 characters."""
    return 0 < len(text) <= 200 and text.isprintable() and not any(q in text for q in "'\"")


def extract_lookup_errors(ctx: Ctx, out: ExtractResult) -> int:
    """Scheduled runs that failed on a lookup, from Splunk's search messages log (_internal
    splunk_search_messages, Splunk 9.x and later): per run's search, lookup and error code,
    how many runs. The scheduler often records such a run as a success. The search is
    found from the run's sid (its name, or a hash of it: matched to the saved searches when
    the catalog is assembled). Only names, Splunk's error codes and counts are kept, never
    the messages."""
    rows = ctx.transport.search(
        "health_lookup_errors",
        'index=_internal sourcetype=splunk_search_messages sid="scheduler_*" '
        '(message_key="LOOKUP:*" OR message_key="LOOKUPS:*" OR message_key="INPUT_CSV:*" '
        'OR message_key="OUTPUT_CSV:*") '
        "| rex field=message \"lookup(?: table)? '(?<lookup>[^',]+)\" "
        '| rex field=sid "^scheduler__(?<run>.+)_at_\\d+_\\d+$" '
        '| fillnull value="" lookup '
        "| stats dc(sid) as runs max(_time) as last by run, message_key, lookup",
        earliest=ctx.options.health_window,
    )
    errors = []
    for r in rows:
        run, key = str(r.get("run") or ""), str(r.get("message_key") or "")
        m = _SID_SEARCH.match(run.rsplit("__", 1)[-1]) if run else None
        if not m or not _MESSAGE_KEY.match(key):
            continue
        lookup = str(r.get("lookup") or "").strip()
        errors.append(
            {
                **({"searchHash": m["hash"]} if m["hash"] else {"search": m["name"]}),
                "lookup": lookup if _lookup_name(lookup) else None,
                "reason": key,
                "runs": to_int(r.get("runs")) or 0,
                "last": epoch_to_iso(r.get("last")),
            }
        )
    props = out.instance_facts.setdefault("properties", {})
    props["lookupErrors"] = errors
    props["lookupErrorsWindow"] = ctx.options.health_window
    return len(errors)


# A script's name as a log quotes it: a file name, printable, at most 200 characters.
_SCRIPT_NAME = re.compile(r"^[^/\\\s'\"]{1,200}$")
# An app folder name.
_APP_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
INPUT_ERROR_ROWS = 500
# A path separator, and a character of a path part, in a rex (SPL text: "\\\\" is one
# backslash to the regex).
_SEP = r"[/\\\\]"
_PART = r"[^/\\\\]"


def extract_script_errors(ctx: Ctx, out: ExtractResult) -> int:
    """Scripted and modular inputs whose scripts logged errors, from splunkd's log
    (_internal, ExecProcessor): what a script writes to stderr at ERROR level, and scripts
    that could not be started. Per app and script: how many errors, on how many hosts,
    when last. Only the app and script file names and counts are kept: never the
    messages, the command line or its arguments, or the hosts."""
    rows = ctx.transport.search(
        "health_script_errors",
        "index=_internal sourcetype=splunkd component=ExecProcessor log_level=ERROR "
        '| rex "\\"(?<cmd>[^\\"]+)\\"" '
        f'| rex field=cmd "apps{_SEP}(?<app>{_PART}+){_SEP}bin{_SEP}(?<script>{_PART[:-1]} ]+)" '
        f'| rex field=cmd "^(?:[^ ]*{_SEP})?(?<command>{_PART[:-1]} ]+)" '
        "| eval script=coalesce(script, command), started=if(match(_raw, "
        '"(?i)couldn.t start|failed to start|unable to start|cannot start"), 0, 1) '
        '| fillnull value="" app '
        "| stats count as errors dc(host) as hosts min(started) as started "
        "max(_time) as last by app, script "
        f"| sort 0 - errors | head {INPUT_ERROR_ROWS}",
        earliest=ctx.options.health_window,
    )
    errors = []
    for r in rows:
        app, script = str(r.get("app") or ""), str(r.get("script") or "")
        if not _SCRIPT_NAME.match(script) or (app and not _APP_NAME.match(app)):
            continue
        errors.append(
            {
                "app": app or None,
                "script": script,
                "errors": to_int(r.get("errors")) or 0,
                "hosts": to_int(r.get("hosts")) or 0,
                "notStarted": str(r.get("started")) == "0" or None,
                "last": epoch_to_iso(r.get("last")),
            }
        )
    props = out.instance_facts.setdefault("properties", {})
    props["scriptErrors"] = errors
    props["inputErrorsWindow"] = ctx.options.health_window
    return len(errors)


# What a file-reading error is about, as Health words it.
FILE_ERROR_REASONS = ("checksum", "permission", "error")


def extract_file_errors(ctx: Ctx, out: ExtractResult) -> int:
    """Files that monitor and batch inputs could not read, from splunkd's log (_internal:
    TailReader, WatchedFile, TailingProcessor): files left unread because they start like
    a file already read (the crcSalt or initCrcLength problem), files Splunk has no
    permission to read, and other read errors. Per file and reason: how many times, on
    how many hosts, when last. The file is matched to the input that reads it when the
    catalog is assembled and then dropped: only the input, the reason and counts are
    kept, never the file names, the messages or the hosts."""
    rows = ctx.transport.search(
        "health_file_errors",
        "index=_internal sourcetype=splunkd "
        "(component=TailReader OR component=WatchedFile OR component=TailingProcessor "
        "OR component=FilesystemChangeWatcher) "
        '(log_level=ERROR OR (log_level=WARN "Insufficient permissions")) '
        "| rex \"file='(?<f1>[^']+)'\" "
        '| rex "\\(file=(?<f2>[^)]+)\\)" '
        "| eval file=coalesce(f1, f2) | where isnotnull(file) "
        '| eval reason=case(match(_raw, "seekptr checksum|initCrcLen|crcSalt"), "checksum", '
        'match(_raw, "(?i)permission"), "permission", true(), "error") '
        "| stats count as times dc(host) as hosts max(_time) as last by file, reason "
        f"| sort 0 - times | head {INPUT_ERROR_ROWS}",
        earliest=ctx.options.health_window,
    )
    errors = []
    for r in rows:
        file, reason = str(r.get("file") or "").strip(), str(r.get("reason") or "")
        if not file or reason not in FILE_ERROR_REASONS:
            continue
        errors.append(
            {
                "file": file,  # matched to an input, then dropped (health.attach_input_errors)
                "reason": reason,
                "times": to_int(r.get("times")) or 0,
                "hosts": to_int(r.get("hosts")) or 0,
                "last": epoch_to_iso(r.get("last")),
            }
        )
    props = out.instance_facts.setdefault("properties", {})
    props["fileErrors"] = errors
    props["inputErrorsWindow"] = ctx.options.health_window
    return len(errors)


# splunkd's own callers: internal services authenticate as these users.
_INTERNAL_CALLERS = 'user!="-" user!="splunk-system-user" user!="sidecar*" user!="nobody"'


def extract_rest_api_calls(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Calls to splunkd's REST API per endpoint, from its access log (_internal
    splunkd_access): how many, how many changed something (POST, PUT, DELETE), how many
    failed, when last, and from what kind of client. Splunk's own internal callers and this
    build's calls are left out. Counts and endpoint names only: never who called, from
    where, the query string, or the object a call named (see rest_endpoints)."""
    from ...rest_endpoints import client_kind, endpoint_key, sensitivity
    from ...transport import USER_AGENT

    rows = ctx.transport.search(
        "usage_rest_api",
        'index=_internal sourcetype=splunkd_access (uri_path="/services/*" OR '
        f'uri_path="/servicesNS/*") {_INTERNAL_CALLERS} useragent!="{USER_AGENT}*" '
        # The collection is within the first six segments; deeper ones name objects.
        '| eval path=mvjoin(mvindex(split(uri_path, "/"), 0, 6), "/") '
        '| eval write=if(method="POST" OR method="PUT" OR method="DELETE", 1, 0), '
        "failed=if(status>=400, 1, 0) "
        "| stats count as calls sum(write) as writes sum(failed) as failures "
        "max(_time) as last by path, useragent "
        f"| sort 0 - calls | head {REST_API_ROWS}",
        earliest=ctx.options.usage_window,
    )
    by_key: dict[str, dict[str, Any]] = {}
    for r in rows:
        key = endpoint_key(r.get("path"))
        if not key:
            continue
        u = by_key.setdefault(
            key, {"apiCalls": 0, "apiWrites": 0, "apiFailures": 0, "lastUsed": None, "by": {}}
        )
        calls = to_int(r.get("calls")) or 0
        u["apiCalls"] += calls
        u["apiWrites"] += to_int(r.get("writes")) or 0
        u["apiFailures"] += to_int(r.get("failures")) or 0
        kind = client_kind(r.get("useragent"))
        u["by"][kind] = u["by"].get(kind, 0) + calls
        last = epoch_to_iso(r.get("last"))
        u["lastUsed"] = max(filter(None, (u["lastUsed"], last)), default=None)
    for key, u in by_key.items():
        sens = sensitivity(key)
        add_global(
            ctx,
            out,
            "restEndpoint",
            key,
            product="splunk",
            properties={
                "path": key,
                "exposes": sens[0] if sens else None,
                "sensitivity": sens[1] if sens else None,
            },
            usage={
                "apiCalls": u["apiCalls"],
                "apiWrites": u["apiWrites"],
                "apiFailures": u["apiFailures"],
                "apiClients": dict(sorted(u["by"].items())),
                "lastUsed": u["lastUsed"],
                "apiWindow": ctx.options.usage_window,
            },
        )
    if len(rows) >= REST_API_ROWS:
        return len(by_key), (
            f"the {REST_API_ROWS:,} busiest endpoint and client pairs were read; "
            "less-called ones are not counted"
        )
    return len(by_key)


REST_API_ROWS = 20000


# HEC's metrics (_introspection http_event_collector_metrics), one sample a minute per
# server: the counters summed over the window, by token or for the whole instance.
_HEC_SUMS = (
    ("events", "num_of_events"),
    ("bytes", "total_bytes_received"),
    ("bytesIndexed", "total_bytes_indexed"),
    ("requests", "num_of_requests"),
    ("errors", "num_of_errors"),
    ("parserErrors", "num_of_parser_errors"),
    ("toDisabled", "num_of_requests_to_disabled_token"),
    ("ackQueries", "num_of_ack_requests"),
    ("acked", "num_of_requests_acked"),
    ("waitingAck", "num_of_requests_waiting_ack"),
    ("oversized", "num_of_oversized_events"),
)
# Counted for the instance only (a request that names no valid token or URL).
_HEC_INSTANCE_SUMS = (
    ("authFailures", "num_of_auth_failures"),
    ("incorrectUrl", "num_of_requests_to_incorrect_url"),
)
_HEC_METRICS = "index=_introspection sourcetype=http_event_collector_metrics "
# The most senders kept per token (and for requests with an invalid token).
HEC_SENDERS = 10


def _hec_stats(pairs: tuple[tuple[str, str], ...]) -> str:
    return " ".join(f"sum(data.{field}) as {name}" for name, field in pairs)


def extract_hec_usage(ctx: Ctx, out: ExtractResult) -> int:
    """HTTP Event Collector use, from HEC's metrics (``_introspection``) over the usage
    window: per token, events, bytes received and indexed, requests, errors, requests to
    a disabled token, oversized events, indexer acknowledgement (ack queries, requests
    acknowledged and waiting), when it last received events, and the same a day at a
    time; for the instance, the totals (also requests with a bad token or URL) and a day
    at a time. Over the health window: why requests were rejected and the addresses
    that sent them (HEC logs the sender only for a request it rejects), and HEC's queue
    (metrics.log: its size, peak, blocked samples and events it could not queue).

    The metrics record a token only in minutes it was used. Requests with an invalid
    token are counted for the instance with their senders; the token they tried is never
    read into the catalog (it may be someone's real token). Splunk records no request
    latency or acknowledgement times for HEC."""
    # One scan of the metrics over the usage window, a row per token (or ``*`` for the
    # instance's own series) and day: the totals, the daily series and the servers are
    # all rolled up from it here, so the 30 days of metrics are read once, not three times.
    rows = ctx.transport.search(
        "usage_hec_by_day",
        _HEC_METRICS + "(data.series=http_event_collector_token OR "
        "data.series=http_event_collector) "
        "| eval token=if('data.series'=\"http_event_collector\", \"*\", 'data.token_name') "
        '| eval day=strftime(_time, "%Y-%m-%d") '
        "| eval used=if('data.num_of_events'>0, _time, null()) "
        '| eval server=if(token="*", host, null()) '
        f"| stats {_hec_stats(_HEC_SUMS + _HEC_INSTANCE_SUMS)} max(used) as last "
        "values(server) as servers by token, day",
        earliest=ctx.options.usage_window,
    )
    by_token = _hec_rollup(rows)
    hec = out.instance_facts.setdefault("properties", {}).setdefault("httpEventCollector", {})
    hec["usageWindow"] = ctx.options.usage_window
    for token, got in by_token.items():
        n = got["sums"]
        if token == "*":
            totals = {k: n[k] for k, _ in _HEC_SUMS + _HEC_INSTANCE_SUMS}
            totals["servers"] = len(got["servers"])
            hec["totals"] = totals
            hec["daily"] = got["daily"]
            continue
        out.usage.append(
            {
                "types": ["input"],
                "name": f"http://{token}",
                "usage": {
                    "hecEvents": n["events"],
                    "hecBytes": n["bytes"],
                    "hecBytesIndexed": n["bytesIndexed"],
                    "hecRequests": n["requests"],
                    "hecErrors": n["errors"] + n["parserErrors"],
                    "hecRequestsToDisabled": n["toDisabled"],
                    "hecOversizedEvents": n["oversized"],
                    "hecAckQueries": n["ackQueries"],
                    "hecAcked": n["acked"],
                    "hecWaitingAck": n["waitingAck"],
                    "lastUsed": epoch_to_iso(got["last"]),
                    "hecWindow": ctx.options.usage_window,
                    "hecDaily": got["daily"],
                },
            }
        )
    _hec_rejections(ctx, out, hec)
    _hec_queue(ctx, hec)
    return len(rows)


def _hec_rollup(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per token (``*`` for the instance), in the order the rows name them: the counters
    summed over the days, when it last received events, the servers that reported (the
    instance only) and the daily series (events, bytes, requests, errors), oldest first."""
    by_token: dict[str, dict[str, Any]] = {}
    for r in rows:
        token = r.get("token")
        if not token:
            continue
        got = by_token.setdefault(
            str(token),
            {
                "sums": {k: 0 for k, _ in _HEC_SUMS + _HEC_INSTANCE_SUMS},
                "last": None,
                "servers": set(),
                "daily": [],
            },
        )
        n = {k: to_int(r.get(k)) or 0 for k, _ in _HEC_SUMS + _HEC_INSTANCE_SUMS}
        for k, v in n.items():
            got["sums"][k] += v
        last = epoch_seconds(r.get("last"))
        if last is not None and (got["last"] is None or last > got["last"]):
            got["last"] = last
        servers = r.get("servers")
        # values() gives a list, or a plain string when there is only one.
        got["servers"].update(
            servers if isinstance(servers, list) else [servers] if servers else []
        )
        day = str(r.get("day") or "")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            got["daily"].append(
                {
                    "day": day,
                    "events": n["events"],
                    "bytes": n["bytes"],
                    "requests": n["requests"],
                    "errors": n["errors"] + n["parserErrors"],
                }
            )
    for got in by_token.values():
        got["daily"].sort(key=lambda x: x["day"])
    return by_token


def _senders(by_ip: dict[str, list[Any]]) -> list[dict[str, Any]]:
    top = sorted(by_ip.items(), key=lambda x: -x[1][0])[:HEC_SENDERS]
    return [{"ip": ip, "count": c, "last": epoch_to_iso(last)} for ip, (c, last) in top]


def _hec_rejections(ctx: Ctx, out: ExtractResult, hec: dict[str, Any]) -> None:
    """Why requests were rejected, per token, and who sent them (HttpInputDataHandler logs
    each one with the sender's address). Only the token's name, the reason, an invalid
    index's name and the sender are read: never the rest of the line (it can hold the
    token a client tried)."""
    rejected = ctx.transport.search(
        "usage_hec_rejections",
        "index=_internal sourcetype=splunkd component=HttpInputDataHandler log_level=ERROR "
        '| rex "token name=(?<token>[^,]+)" '
        '| rex "source_IP=(?<sender>[0-9A-Fa-f.:]+)" '
        '| rex "status_message=\\"(?<reason>[^\\"]+)\\"" '
        "| rex \"invalid_index='(?<badIndex>[^']+)'\" "
        '| fillnull value="" badIndex sender '  # stats drops events missing a "by" field
        "| stats count max(_time) as last by token, reason, badIndex, sender",
        earliest=ctx.options.health_window,
    )
    reasons: dict[str, dict[tuple[str, str], list[Any]]] = defaultdict(dict)
    senders: dict[str, dict[str, list[Any]]] = defaultdict(dict)
    invalid_token = 0
    for r in rejected:
        token, count = r.get("token"), to_int(r.get("count")) or 0
        last, ip = to_int(r.get("last")), str(r.get("sender") or "")
        if not token:
            continue
        if token == "unknown":  # an invalid token: count it and its senders, keep nothing else
            invalid_token += count
            token = "*"
        else:
            key = (str(r.get("reason") or "rejected"), str(r.get("badIndex") or ""))
            got = reasons[token].setdefault(key, [0, None])
            got[0] += count
            got[1] = max(x for x in (got[1], last) if x is not None) if last else got[1]
        if ip:
            got = senders[token].setdefault(ip, [0, None])
            got[0] += count
            got[1] = max(x for x in (got[1], last) if x is not None) if last else got[1]
    for token, by in reasons.items():
        listed = sorted(
            (
                {"reason": k[0], "index": k[1] or None, "count": v[0], "last": epoch_to_iso(v[1])}
                for k, v in by.items()
            ),
            key=lambda x: -x["count"],
        )
        out.usage.append(
            {
                "types": ["input"],
                "name": f"http://{token}",
                "usage": {
                    "hecRejections": listed[:10],
                    "hecRejectedSenders": _senders(senders.get(token, {})) or None,
                    "hecRejectionWindow": ctx.options.health_window,
                },
            }
        )
    hec["invalidTokenRequests"] = invalid_token
    if senders.get("*"):
        hec["invalidTokenSenders"] = _senders(senders["*"])
    hec["rejectionWindow"] = ctx.options.health_window


def _hec_queue(ctx: Ctx, hec: dict[str, Any]) -> None:
    """HEC's input queue over the health window (metrics.log, every server): its size
    limit, the most it held, how often it was blocked, and events HEC could not queue
    (refused while it was full)."""
    rows = ctx.transport.search(
        "health_hec_queue",
        "index=_internal source=*metrics.log* "
        "((group=queue name=httpinputq) OR group=http_input_queue_report_metrics) "
        "| stats max(max_size_kb) as maxSizeKb max(current_size_kb) as peakKb "
        'max(largest_size) as peakEvents count(eval(blocked="true")) as blocked '
        'count(eval(group="queue")) as samples '
        "sum(hec_queue_insertion_failures) as insertionFailures dc(host) as servers",
        earliest=ctx.options.health_window,
    )
    r = rows[0] if rows else {}
    if not r or not to_int(r.get("samples")):
        return
    hec["queue"] = {
        "maxSizeKb": to_int(r.get("maxSizeKb")),
        "peakKb": to_int(r.get("peakKb")),
        "peakEvents": to_int(r.get("peakEvents")),
        "blockedSamples": to_int(r.get("blocked")) or 0,
        "samples": to_int(r.get("samples")) or 0,
        "insertionFailures": to_int(r.get("insertionFailures")) or 0,
        "servers": to_int(r.get("servers")) or 0,
        "window": ctx.options.health_window,
    }


def extract_alert_fires(ctx: Ctx, out: ExtractResult) -> int:
    """How often each alert actually fired, as opposed to ran.

    Two records of a firing: the scheduler log (every run, with the actions it
    triggered and whether throttling suppressed it) and ``_audit`` ``alert_fired``
    (tracked alerts only, including ones with no actions). Per alert the larger count
    is used, so a firing recorded in both is counted once."""
    rows = ctx.transport.search(
        "usage_alert_fires",
        "(index=_internal sourcetype=scheduler savedsearch_name=* status=success) "
        "OR (index=_audit action=alert_fired) "
        "| eval name=coalesce(ss_name, savedsearch_name), ssApp=coalesce(ss_app, app) "
        '| eval sched=if(sourcetype=="scheduler" AND alert_actions!="" AND suppressed!="1", 1, 0), '
        'supp=if(sourcetype=="scheduler" AND suppressed=="1", 1, 0), '
        'audit=if(action=="alert_fired", 1, 0), '
        "firedAt=if(sched==1 OR audit==1, _time, null()) "
        "| bin _time span=1d "
        "| stats sum(sched) as schedFired sum(supp) as suppressed sum(audit) as auditFired "
        "max(firedAt) as last by ssApp, name, _time "
        "| where schedFired>0 OR suppressed>0 OR auditFired>0",
        earliest=ctx.options.usage_window,
    )
    # One row per alert and day (older recordings: per alert); summed here.
    alerts: dict[tuple[str, Any], dict[str, Any]] = {}
    all_days: set[str] = set()
    for r in rows:
        if not r.get("name"):
            continue
        a = alerts.setdefault(
            (r["name"], r.get("ssApp")), {"fires": 0, "suppressed": 0, "last": None, "days": {}}
        )
        fires = max(to_int(r.get("schedFired")) or 0, to_int(r.get("auditFired")) or 0)
        a["fires"] += fires
        a["suppressed"] += to_int(r.get("suppressed")) or 0
        last = _float(r.get("last"))
        if last is not None and (a["last"] is None or last > a["last"]):
            a["last"] = last
        if day := _day(r.get("_time")):
            all_days.add(day)
            a["days"][day] = a["days"].get(day, 0) + fires
    days = _days_between(all_days)
    for (name, app), a in alerts.items():
        usage: dict[str, Any] = {
            "alertFires": a["fires"],
            "alertsSuppressed": a["suppressed"],
            "lastFired": epoch_to_iso(a["last"]),
            "alertWindow": ctx.options.usage_window,
        }
        if days and a["days"]:
            usage["alertDaily"] = _daily(a["days"], days)
        out.usage.append(
            {
                "types": ["savedSearch", "correlationSearch"],
                "name": name,
                "app": app,
                "usage": usage,
            }
        )
    # Alerts with no record fired zero times in this window (set after matching).
    out.instance_facts.setdefault("properties", {})["alertUsageWindow"] = ctx.options.usage_window
    return len(alerts)


def extract_risk_events(ctx: Ctx, out: ExtractResult) -> int:
    """Risk events each search made (risk-based alerting): how many and their total score,
    over the health window. Counts and search names only: no risk object (user or
    system), threat object or message leaves Splunk."""
    rows = ctx.transport.search(
        "usage_risk_events",
        "index=risk | stats count sum(risk_score) as score latest(_time) as last by source",
        earliest=ctx.options.health_window,
    )
    n = 0
    for r in rows:
        name = r.get("source")
        if not name:
            continue
        out.usage.append(
            {
                "types": ["savedSearch", "correlationSearch"],
                "name": name,
                "usage": {
                    "riskEvents": to_int(r.get("count")) or 0,
                    "riskScoreTotal": _float(r.get("score")) or 0,
                    "lastRisk": epoch_to_iso(_float(r.get("last"))),
                    "riskWindow": ctx.options.health_window,
                },
            }
        )
        n += 1
    return n


def extract_default_certificates(ctx: Ctx, out: ExtractResult) -> int:
    """Splunk instances still using a certificate issued by Splunk's own default
    certificate authority, from splunkd's X509Verify warnings over the health window
    (Splunk asks for certificates to be replaced by 1 March 2027). Host names and counts
    only: no certificate subject, issuer or message text leaves Splunk."""
    rows = ctx.transport.search(
        "usage_default_certs",
        'index=_internal sourcetype=splunkd component=X509Verify "default Certificate Authority"'
        " | stats count latest(_time) as last by host",
        earliest=ctx.options.health_window,
    )
    hosts = sorted({str(r["host"]) for r in rows if r.get("host")})
    out.usage.append(
        {
            "types": ["instance"],
            "name": ctx.instance,
            "usage": {
                "defaultCertHosts": hosts[:50],
                "defaultCertHostCount": len(hosts),
                "defaultCertWindow": ctx.options.health_window,
            },
        }
    )
    return len(hosts)


# Microsoft add-ons, by the start of their log files' names (lower case), in _internal.
# Log file name prefixes of the Microsoft add-ons (in _internal), dashes read as
# underscores: Cloud Services writes "splunk_ta_microsoft-cloudservices_azure_audit.log"
# and, per Event Hub input, "splunk_ta_microsoft_cloudservices_mscs_azure_event_hub_<input>
# .log"; Office 365 "splunk_ta_o365_management_activity_<input>.log" and others.
MS_ADD_ON_LOGS: dict[str, str] = {
    "splunk_ta_microsoft_cloudservices": "Splunk Add-on for Microsoft Cloud Services",
    "splunk_ta_mscs": "Splunk Add-on for Microsoft Cloud Services",
    "splunk_ta_o365": "Splunk Add-on for Microsoft Office 365",
    "ta_ms_aad": "Splunk Add-on for Microsoft Azure",
    "splunk_ta_ms_security": "Splunk Add-on for Microsoft Security",
}
# Their own log sourcetypes, for files whose name says nothing (Office 365's Graph,
# message trace and other inputs): mscs:azure:audit:log and the like, splunk:ta:o365:log,
# ta:ms:aad:log (TA-MS-AAD writes ta_ms_aad_<input type>.log), ta:ms:defender:log
# (Microsoft Security writes Splunk_TA_MS_Security_<input type>.log).
MS_ADD_ON_LOG_SOURCETYPES: dict[str, str] = {
    "mscs:": "Splunk Add-on for Microsoft Cloud Services",
    "splunk:ta:o365:log": "Splunk Add-on for Microsoft Office 365",
    "ta:ms:aad:log": "Splunk Add-on for Microsoft Azure",
    "ta:ms:defender:log": "Splunk Add-on for Microsoft Security",
    "ta:ms:security:": "Splunk Add-on for Microsoft Security",
}
# What an add-on error is about, from words in the message (the first that fits). The
# message itself is never kept. HTTP statuses only next to "status", "code" or "HTTP"
# (and never a code_line_no=), so source line numbers ("pos=x.py:run:401") don't count.
MS_ERROR_KINDS = ("auth", "permission", "throttled", "eventHub", "network", "other")
_HTTP = r"(status|code|http|exception=)[^0-9\\n]{0,20}(?<!line_no=)"
MS_ERROR_CASE = (
    'case(match(_raw, "(?i)AADSTS|invalid_client|invalid_grant|unauthori[sz]ed|'
    f"{_HTTP}401\\b|authenticat|put-token|cbs token|token header|"
    "expired.{0,20}(secret|certificate|credential)|unable to (obtain|fetch|get) access token|"
    'fetch_token_failure|keyerror: .access_token|could not get credential"), "auth", '
    f'match(_raw, "(?i){_HTTP}403\\b|forbidden|insufficient privilege|authorizationfailed|'
    "authorization has been denied|permission|access denied|missing application roles|"
    'AF2002[0-9]"), "permission", '
    f'match(_raw, "(?i){_HTTP}429\\b|throttl|too many requests|rate ?limit|AF429"), '
    '"throttled", '
    'match(_raw, "(?i)checkpoint|partition|ownership|lease|consumer group|epoch|'
    'load-balancing"), "eventHub", '
    'match(_raw, "(?i)timed? ?out|connection (reset|refused|aborted|error)|ssl|'
    "certificate.verify|proxy|tunnel connection|name resolution|name or service not known|"
    "unreachable|max retries|newconnectionerror|mgmt link|selected networks|"
    'resolve broker hostname"), "network", '
    'true(), "other")'
)
# The level of a line: level=ERROR (Cloud Services, Office 365), log_level=ERROR or, in
# older builds, a bare "ERROR pid=" after the time (TA-MS-AAD, Microsoft Security).
MS_LEVEL_RE = r"^[^|]*?(?:\b(?:log_)?level=|,\d{3} (?!\w+=))(?<lvl>[A-Za-z]+)\b"
_MS_LOG_FILE = re.compile(r"^[A-Za-z0-9_.-]{1,200}\.log(\.\d+)?$")
_MS_INPUT_NAME = re.compile(r"^[A-Za-z0-9_.:@ -]{1,200}$")
MS_ERROR_ROWS = 1000


def ms_add_on_of(file: str, sourcetype: str = "") -> str | None:
    """The Microsoft add-on a log file is of, by its name (dashes read as underscores) or
    else its sourcetype."""
    f = file.lower().replace("-", "_")
    st = sourcetype.lower()
    return next((n for p, n in MS_ADD_ON_LOGS.items() if f.startswith(p)), None) or next(
        (n for p, n in MS_ADD_ON_LOG_SOURCETYPES.items() if st.startswith(p)), None
    )


def extract_microsoft_addon_errors(ctx: Ctx, out: ExtractResult) -> int:
    """Errors the Microsoft add-ons logged (their own log files in _internal, lines at
    level=ERROR or CRITICAL; log_level= or a bare "ERROR pid=" in others): per log file
    and input (the datainput= Office 365 writes on each line; input_name= or input= in
    some messages of the others), what kind (authentication, permission,
    throttling, Event Hub checkpoint or partition, network, other: from words in the
    message), how many, on how many hosts, when last. Health matches each to the input
    it is of and then drops the file name. Messages, hosts, tenant and account names are
    never kept."""
    sources = " OR ".join(
        [f"source=*{p.replace('_', '*')}*" for p in MS_ADD_ON_LOGS]
        + [f"sourcetype={st}*" for st in MS_ADD_ON_LOG_SOURCETYPES]
    )
    rows = ctx.transport.search(
        "health_ms_addon_errors",
        f"index=_internal ({sources}) (ERROR OR CRITICAL) "
        f'| rex "{MS_LEVEL_RE}" '
        '| where in(upper(lvl), "ERROR", "CRITICAL") '
        f'| eval file=replace(source, "^.*{_SEP}", "") '
        '| rex "\\b(?:datainput|input_name|input)=\\"?(?<input>[^\\"|,\\s]+)" '
        f"| eval kind={MS_ERROR_CASE} "
        '| fillnull value="" input '
        "| stats count as errors dc(host) as hosts max(_time) as last by file, sourcetype, "
        "input, kind "
        f"| sort 0 - errors | head {MS_ERROR_ROWS}",
        earliest=ctx.options.health_window,
    )
    errors = []
    for r in rows:
        file, kind = str(r.get("file") or ""), str(r.get("kind") or "other")
        add_on = ms_add_on_of(file, str(r.get("sourcetype") or ""))
        if not add_on or not _MS_LOG_FILE.match(file) or kind not in MS_ERROR_KINDS:
            continue
        name = str(r.get("input") or "").strip()
        errors.append(
            {
                "addOn": add_on,
                "file": file,
                **({"input": name} if _MS_INPUT_NAME.match(name) else {}),
                "kind": kind,
                "errors": to_int(r.get("errors")) or 0,
                "hosts": to_int(r.get("hosts")) or 0,
                "last": epoch_to_iso(r.get("last")),
            }
        )
    props = out.instance_facts.setdefault("properties", {})
    props["msAddOnErrors"] = errors
    props["inputErrorsWindow"] = ctx.options.health_window
    return len(errors)


# Event Hub events of the Splunk Add-on for Microsoft Cloud Services carry
# source=eventhub://<namespace>.servicebus.windows.net/<event hub>; (then partition_id= and
# consumer_group= when the input's event_format_flags ask for them), whatever sourcetype
# the input gives them.
_HUB_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
HUB_DATA_ROWS = 20000


def extract_event_hub_data(ctx: Ctx, out: ExtractResult) -> int:
    """Events per Azure event hub and day (index metadata only: tstats by source), for
    the Event Hub inputs that read each hub. Only the namespace name (its first label),
    the hub, the consumer group when the source names one, daily counts and the newest
    event time are kept, on the instance until health puts them on the inputs."""
    days = ctx.options.volume_days
    rows = ctx.transport.search(
        "health_event_hub_data",
        f'| tstats count max(_time) as last where {ALL} source="eventhub://*" '
        "by source, _time span=1d "
        '| rex field=source "^eventhub://(?<ns>[^/;.]+)[^/;]*/(?<hub>[^;]+);'
        '(?:.*consumer_group=(?<cg>[^;]+))?" '
        '| fillnull value="" cg '
        "| stats sum(count) as count max(last) as last by ns, hub, cg, _time "
        f"| head {HUB_DATA_ROWS}",
        earliest=f"-{days}d@d",
    )
    hubs: dict[tuple[str, str, str], dict[str, Any]] = {}
    all_days: set[str] = set()
    for r in rows:
        ns, hub, cg = (str(r.get(k) or "").strip() for k in ("ns", "hub", "cg"))
        if (
            not _HUB_NAME.match(ns)
            or not _HUB_NAME.match(hub)
            or (cg and not _HUB_NAME.match(cg.lstrip("$")))
        ):
            continue
        t = r.get("_time")
        day = (
            str(t)[:10]
            if t and not str(t).replace(".", "").isdigit()
            else (epoch_to_iso(t) or "")[:10]
        )
        if not day:
            continue
        all_days.add(day)
        h = hubs.setdefault((ns.lower(), hub.lower(), cg.lower()), {"days": {}, "last": None})
        h["days"][day] = h["days"].get(day, 0) + (to_int(r.get("count")) or 0)
        last = epoch_to_iso(r.get("last"))
        if last and (not h["last"] or last > h["last"]):
            h["last"] = last
    if not all_days:
        return 0
    end = max(datetime.fromisoformat(d) for d in all_days)
    window = [(end - timedelta(days=i)).date().isoformat() for i in range(days - 1, -1, -1)]
    data = []
    for (ns, hub, cg), h in sorted(hubs.items()):
        counts = [h["days"].get(d, 0) for d in window]
        data.append(
            {
                "namespace": ns,
                "hub": hub,
                **({"consumerGroup": cg} if cg else {}),
                "eventCount": sum(counts),
                "dailyEvents": {"start": window[0], "counts": counts},
                **({"lastSeen": h["last"]} if h["last"] else {}),
            }
        )
    out.instance_facts.setdefault("properties", {})["eventHubData"] = data
    return len(data)


USAGE_EXTRACTORS = {
    "usageSavedSearches": extract_saved_search_runs,
    "usageAdhocSearches": extract_adhoc_searches,
    "usageUsers": extract_user_activity,
    "usageDashboardViews": extract_dashboard_views,
    "healthScheduler": extract_scheduler,
    "healthLicense": extract_license,
    "healthDailyVolume": extract_daily_volume,
    "healthIngestDelay": extract_ingest_delay,
    "healthParsing": extract_parsing_warnings,
    "healthQueues": extract_queue_blocked,
    "healthDataGaps": extract_hourly_gaps,
    "healthAlertActions": extract_alert_action_failures,
    "healthLookupErrors": extract_lookup_errors,
    "healthScriptErrors": extract_script_errors,
    "healthFileErrors": extract_file_errors,
    "healthMicrosoftAddOnErrors": extract_microsoft_addon_errors,
    "healthEventHubData": extract_event_hub_data,
    "usageHec": extract_hec_usage,
    "usageRestApi": extract_rest_api_calls,
    "usageAlerts": extract_alert_fires,
    "usageRisk": extract_risk_events,
    "usageCertificates": extract_default_certificates,
}


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
