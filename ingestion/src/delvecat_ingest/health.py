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

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from statistics import median
from typing import Any

from .compat import UTC, parse_iso
from .connectors.splunk.capabilities import risk_of
from .connectors.splunk.data import OLD_TLS, allowed_tls
from .cron import runs_per_day
from .drilldown import evaluate_drilldowns
from .es8 import evaluate_es8
from .fleet import fleet_checks
from .lineage import (
    KNOWLEDGE_TYPES,
    MacroLibrary,
    add_command_refs,
    command_names,
    federated_refs,
)
from .mltk import UNUSED_REASON as MLTK_UNUSED
from .mltk import applied_models, model_checks
from .model import Target, fqn
from .model import edge as make_edge
from .rba import RISK_NOISY_PER_DAY, evaluate_rba
from .resolve import Resolver
from .rsyslog import CHECKS as RSYSLOG_CHECKS
from .soar_health import evaluate_soar
from .spl import analyze
from .support import support_checks
from .workload_health import workload_checks

STALE_WARNING_HOURS = 24
STALE_CRITICAL_HOURS = 24 * 7
VOLUME_MIN_HISTORY_DAYS = 5
VOLUME_LOW_RATIO = 0.3
VOLUME_HIGH_RATIO = 3.0
DELAY_WARNING_SECS = 600
DELAY_CRITICAL_SECS = 3600
SKIP_WARNING_RATIO = 0.10
SKIP_CRITICAL_RATIO = 0.50
# Searches that must run (schedule_priority higher or highest, ES correlation searches): as
# health.conf's searches_skipped treats high-priority searches, a few skips already matter.
SKIP_PRIORITY_WARNING_RATIO = 0.01
SKIP_PRIORITY_CRITICAL_RATIO = 0.10
RUNTIME_WARNING_SECS = 300  # searches with no regular schedule; others: their interval
LAG_WARNING_SECS = 60  # average start this late after the scheduled time
LAG_MAX_WARNING_SECS = 300  # or one run this late
DEFERRED_WARNING_RATIO = 0.10  # runs put off ("continued") by the scheduler
BUSY_MINUTE_MIN = 10  # searches due in one minute of the hour before it is crowded
BUSY_MINUTE_FACTOR = 3  # ... and this many times the stack's average minute
NEVER_FINDS_MIN_RUNS = 7  # runs with no results before an alert is called quiet
LATE_DATA_MIN_SECS = 60  # ingest delay below this is not worth a finding
FORWARDER_SILENT_HOURS = 0.25  # the Monitoring Console calls a forwarder missing after 15 minutes
HEALTH_WINDOW_DAYS = 7
TOKEN_EXPIRY_WARNING_DAYS = 14  # a token expiring this soon breaks whatever uses it
TOKEN_STALE_DAYS = 90  # not used for this long: probably not needed
SUMMARY_UNUSED_DAYS = 30  # an acceleration summary no search used for this long
RETENTION_SIZE_RATIO = 0.9  # an index this full freezes data by size, not by age
RETENTION_KEPT_CRITICAL_RATIO = 0.1  # ... critical when it keeps under this share of its retention
TRUNCATED_CRITICAL_RATIO = 0.01  # share of a sourcetype's events cut before truncation is critical
ALERT_NOISY_PER_DAY = 24  # an alert firing more than hourly on average is hard to act on
ALERT_SPIKE_RATIO = 3.0  # a day with this many times an alert's usual firings ...
ALERT_SPIKE_MIN_FIRES = 10  # ... and at least this many (a jump from 1 to 3 is noise)
ALERT_SILENT_DAYS = 2  # complete days without a firing, for an alert that fired ...
ALERT_SILENT_REGULAR_RATIO = 0.8  # ... on at least this share of the days before
LOOKBACK_SLACK_SECS = 86400  # buckets freeze whole: a day past retention is not worth a word
SPLUNKBASE_STALE_DAYS = 3  # the Splunkbase catalogue refreshes daily: older means it stopped
IMPORT_STALE_DAYS = 7  # an imported stack's copy this old (the web's default stale badge too)
SUMMARY_SOURCETYPES = ("stash", "stash_new", "stash_hec")  # summary data: delay by design
INACTIVE_USER_DAYS = 90  # a user with high-risk capabilities not seen for this long
FUTURE_CRITICAL_SECS = 86400  # events stamped this far ahead: a wrong time zone or clock
SUMMARY_BEHIND_HOURS = 6  # an acceleration summary whose newest data is this old
SUMMARY_COMPLETE_WARNING = 95  # ... or that covers less than this percent of its range
LOOKUP_LARGE_MB = 25  # Splunk's default max_memtable_bytes: larger files are indexed on disk
LICENSE_WARNING_RATIO = 0.9  # of the license quota used today
PARSING_MIN_EVENTS_PER_DAY = 1000  # a sourcetype this busy should say how to parse itself
QUEUE_BLOCKED_WARNING_RATIO = 0.05  # share of the time blocked (1% is ordinary back-pressure)
QUEUE_BLOCKED_CRITICAL_RATIO = 0.10
QUEUE_SAMPLE_SECS = 30  # metrics.log writes each queue's state this often
DATA_GAP_HOURS = 3  # hours in a row without data, in a sourcetype that sends hourly
DATA_GAP_REGULAR_RATIO = 0.8  # ... "hourly": data in at least this share of its hours
WINDOW_OVERLAP_FACTOR = 3  # a time range this many times the interval searches it again
DISPATCH_TTL_LONG_SECS = 86400  # results kept longer than this ...
DISPATCH_TTL_MIN_RUNS_PER_DAY = 24  # ... by a search that runs at least this often
SUPPORT_ENDS_WARNING_DAYS = 180  # a release whose Splunk support ends this soon: plan the upgrade
DEPLOYMENT_SERVER_CLIENTS_WARNING = 25000  # clients on one deployment server (Fleet tab)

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
        "skipPriorityWarningRatio": SKIP_PRIORITY_WARNING_RATIO,
        "skipPriorityCriticalRatio": SKIP_PRIORITY_CRITICAL_RATIO,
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
        "retentionKeptCriticalRatio": RETENTION_KEPT_CRITICAL_RATIO,
        "truncatedCriticalRatio": TRUNCATED_CRITICAL_RATIO,
        "alertNoisyPerDay": ALERT_NOISY_PER_DAY,
        "alertSpikeRatio": ALERT_SPIKE_RATIO,
        "alertSpikeMinFires": ALERT_SPIKE_MIN_FIRES,
        "alertSilentDays": ALERT_SILENT_DAYS,
        "alertSilentRegularRatio": ALERT_SILENT_REGULAR_RATIO,
        "lookbackSlackSecs": LOOKBACK_SLACK_SECS,
        "riskNoisyPerDay": RISK_NOISY_PER_DAY,
        "splunkbaseStaleDays": SPLUNKBASE_STALE_DAYS,
        "importStaleDays": IMPORT_STALE_DAYS,
        "inactiveUserDays": INACTIVE_USER_DAYS,
        "futureCriticalSecs": FUTURE_CRITICAL_SECS,
        "summaryBehindHours": SUMMARY_BEHIND_HOURS,
        "summaryCompleteWarning": SUMMARY_COMPLETE_WARNING,
        "lookupLargeMB": LOOKUP_LARGE_MB,
        "licenseWarningRatio": LICENSE_WARNING_RATIO,
        "parsingMinEventsPerDay": PARSING_MIN_EVENTS_PER_DAY,
        "queueBlockedWarningRatio": QUEUE_BLOCKED_WARNING_RATIO,
        "queueBlockedCriticalRatio": QUEUE_BLOCKED_CRITICAL_RATIO,
        "dataGapHours": DATA_GAP_HOURS,
        "dataGapRegularRatio": DATA_GAP_REGULAR_RATIO,
        "windowOverlapFactor": WINDOW_OVERLAP_FACTOR,
        "dispatchTtlLongSecs": DISPATCH_TTL_LONG_SECS,
        "dispatchTtlMinRunsPerDay": DISPATCH_TTL_MIN_RUNS_PER_DAY,
        "supportEndsWarningDays": SUPPORT_ENDS_WARNING_DAYS,
        "deploymentServerMaxClients": DEPLOYMENT_SERVER_CLIENTS_WARNING,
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
CONSUMER_EDGES = ("uses", "reads", "drillsInto")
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


# Saved searches whose scheduled runs can fail on a lookup.
_RUN_TYPES = ("savedSearch", "correlationSearch", "scheduledView")


def attach_lookup_errors(entities: list[dict[str, Any]], instances: list[dict[str, Any]]) -> int:
    """Put each instance's lookup errors (see usage.extract_lookup_errors) on the saved
    searches they are of: by name, or by the hash a scheduled run's sid names it by (the
    last 16 hex digits of the MD5 of its name). Taken off the instance. Returns how many
    searches got some."""
    found = 0
    for inst in instances:
        props = inst.get("properties") or {}
        rows = props.pop("lookupErrors", None)
        window = props.pop("lookupErrorsWindow", None)
        if not rows:
            continue
        by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_hash: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for e in entities:
            if e["type"] in _RUN_TYPES and e.get("instance") == inst["id"]:
                by_name[e["name"]].append(e)
                by_hash[hashlib.md5(e["name"].encode("utf-8")).hexdigest()[-16:]].append(e)
        for r in rows:
            hit = (
                by_hash.get(r["searchHash"], [])
                if "searchHash" in r
                else by_name.get(r.get("search") or "", [])
            )
            for e in hit:
                obs = e.setdefault("properties", {}).setdefault("observed", {})
                errs = obs.setdefault("lookupErrors", [])
                if not errs:
                    found += 1
                errs.append({k: r[k] for k in ("lookup", "reason", "runs", "last") if r.get(k)})
                if window:
                    obs["lookupErrorsWindow"] = window
    return found


def _script_key(e: dict[str, Any]) -> tuple[str | None, str] | None:
    """(app, script file name) a scripted input runs; (None, scheme) for a modular input,
    whose script is named after its scheme. None for other inputs."""
    p = e.get("properties") or {}
    if p.get("modular"):
        return (None, str(p.get("kind") or "")) if p.get("kind") else None
    if p.get("kind") != "script":
        return None
    stanza = str(p.get("stanza") or e["name"])
    _, sep, target = stanza.partition("://")
    if not sep or not target.strip():
        return None
    parts = target.replace("\\", "/").split("/")
    script = parts[-1].split()[0] if parts[-1].split() else ""
    app = None
    for i in range(len(parts) - 3, -1, -1):
        if parts[i].endswith("apps") and parts[i + 2] == "bin":
            app = parts[i + 1]
            break
    return (app or p.get("deploymentApp") or e.get("app"), script) if script else None


def _read_path(e: dict[str, Any]) -> str | None:
    """The path a monitor or batch input reads."""
    p = e.get("properties") or {}
    if p.get("kind") == "batch":
        p = {**p, "kind": "monitor"}
        e = {**e, "properties": p}
    return _monitor_path(e)


def _file_key(path: str) -> str:
    path = path.replace("\\", "/").rstrip("/")
    return path.lower() if len(path) > 1 and path[1] == ":" else path


# The most sources one input is linked to (a directory monitor can read thousands of files).
INPUT_SOURCE_LINKS = 1000


def _monitor_pattern(path: str) -> re.Pattern[str]:
    """A monitor path as Splunk matches files under it: ``*`` within one directory level,
    ``...`` across any number; a file the path names, or any file below a directory it
    names (a monitored directory is read recursively)."""
    out = []
    i = 0
    while i < len(path):
        if path.startswith("...", i):
            out.append(".*")
            i += 3
        elif path[i] == "*":
            out.append("[^/]*")
            i += 1
        elif path[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(path[i]))
            i += 1
    return re.compile("".join(out) + "(?:/.*)?", re.S)


# Where Splunk is installed when the build did not read it (server/settings): the defaults.
SPLUNK_HOMES = (
    "/opt/splunk",
    "/opt/splunkforwarder",
    "c:/program files/splunk",
    "c:/program files/splunkuniversalforwarder",
)
# Sourcetypes whose host Splunk takes from the event at index time out of the box.
HOST_FROM_EVENT = frozenset({"syslog"})
# Inputs whose events often set their own host: linked to a host only when the data shows it.
HOST_PER_EVENT = frozenset({"http"})
FILE_INPUTS = frozenset({"monitor", "batch"})


def _scheme_and_path(e: dict[str, Any]) -> tuple[str, str]:
    p = e.get("properties") or {}
    stanza = str(p.get("stanza") or e["name"])
    scheme, sep, rest = stanza.partition("://")
    if not sep:
        return str(p.get("kind") or ""), stanza
    return scheme, rest


def _expand_home(path: str, home: str | None) -> list[str]:
    """A path with $SPLUNK_HOME filled in: the instance's own install folder when known,
    else each default one."""
    if "$SPLUNK_HOME" not in path:
        return [path]
    homes = [home] if home else list(SPLUNK_HOMES)
    return [path.replace("$SPLUNK_HOME", h.replace("\\", "/").rstrip("/")) for h in homes]


def _file_pattern(path: str) -> re.Pattern[str]:
    """_monitor_pattern, also matching a member of an archive it reads (``x.tar.gz:a.log``)."""
    return re.compile(_monitor_pattern(path).pattern + "(?::.*)?", re.S)


def _regex(text: Any) -> re.Pattern[str] | None:
    try:
        return re.compile(str(text)) if text else None
    except re.error:
        return None


def _specificity(path: str) -> int:
    """How much of a monitor path is literal (before its first wildcard): the input with
    the most literal path reads a file two inputs cover."""
    cut = min(
        [i for i in (path.find("*"), path.find("..."), path.find("?")) if i >= 0] or [len(path)]
    )
    return cut


def _source_rule(e: dict[str, Any], home: str | None):
    """How an input names its events' source: ("exact", names) or ("files", patterns,
    whitelist, blacklist, specificity) or None when it cannot be told."""
    p = e.get("properties") or {}
    # An Event Hub input names its events' source itself: eventhub://<namespace>/<hub>;
    if p.get("kind") == "mscs_azure_event_hub" and p.get("calculated_source"):
        return ("exact", {str(p["calculated_source"])})
    if p.get("source"):
        return ("exact", {str(p["source"])})
    scheme, path = _scheme_and_path(e)
    kind = str(p.get("kind") or scheme)
    if kind in FILE_INPUTS:
        keys = [_file_key(x) for x in _expand_home(path, home)]
        return (
            "files",
            [_file_pattern(k) for k in keys],
            _regex(p.get("whitelist")),
            _regex(p.get("blacklist")),
            max(_specificity(k) for k in keys),
        )
    if kind == "WinEventLog":
        return ("exact", {f"{'XmlWinEventLog' if p.get('renderXml') else 'WinEventLog'}:{path}"})
    if kind == "perfmon":
        return ("exact", {f"Perfmon:{path}"})
    if kind == "http":
        return ("exact", {f"http:{path.removeprefix('http://')}"})
    if kind in ("tcp", "udp"):
        return ("exact", {f"{kind}:{path.rsplit(':', 1)[-1]}"})
    if kind == "script":
        script = path.split(" ")[0].replace("\\", "/")
        if script.startswith("./"):
            tail = f"/etc/apps/{e.get('app') or ''}/{script[2:]}"
            return ("files", [re.compile(".*" + re.escape(tail), re.S)], None, None, len(tail))
        keys = [_file_key(x) for x in _expand_home(script, home)]
        return ("files", [re.compile(re.escape(k)) for k in keys], None, None, 1 << 29)
    if scheme and path:
        return ("exact", {f"{scheme}://{path}"})
    return None


def _rule_host(e: dict[str, Any], server: str, host_rewrites: set[str]) -> str | None:
    """The host Splunk gives an input's events by its settings alone, or None when the
    event, the sender or the file path decides it (see Splunk's order of precedence)."""
    p = e.get("properties") or {}
    scheme, _ = _scheme_and_path(e)
    kind = str(p.get("kind") or scheme)
    if p.get("sourcetype") in host_rewrites or kind in HOST_PER_EVENT:
        return None
    if p.get("hostSegment") or p.get("hostRegex"):
        return None
    if kind in ("tcp", "tcp-ssl", "udp") and str(p.get("connectionHost") or "ip").lower() != "none":
        return None
    name = str(p.get("host") or "")
    if not name or name == "$decideOnStartup":
        name = server
    return None if not name or name.startswith("$") else name


def link_inputs(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]], instances: list[dict[str, Any]]
) -> tuple[int, int]:
    """Each enabled input ``feeds`` the observed sources and hosts its events carry.

    The source by how Splunk names it: the input's ``source`` setting; a monitor or batch
    input's files (its path with $SPLUNK_HOME filled in, ``...`` and ``*``, a member of an
    archive, its whitelist and blacklist; a file two inputs cover goes to the more
    specific); an Event Hub input's ``calculated_source``; ``WinEventLog:<channel>``,
    ``Perfmon:<object>``, ``http:<token>``,
    ``tcp:<port>``, ``udp:<port>``, a script's path; a modular input's ``scheme://name``.

    The build's observed streams (the streams part: index, sourcetype, source and host
    together) decide: a source is linked when its events went to the input's index
    (``observed``), and the hosts are those the input's sources were seen with, whatever
    set them (a syslog header, the sender of a network input, the file path, HEC). Without
    the streams, or for data beyond their limit, the settings alone decide (``inferred``):
    the input's ``host`` or the server's name, but not when the host comes from the
    event, the sender or the path. The streams are then taken off the instances.
    Returns how many source and host links were added."""
    from .connectors.splunk.data import STREAMS_KEY

    seen = {}
    for inst in instances:
        props = inst.get("properties") or {}
        got = props.pop(STREAMS_KEY, None)
        if isinstance(got, dict):
            seen[inst["id"]] = got
    server = {i["id"]: str((i.get("properties") or {}).get("serverName") or "") for i in instances}
    by_id = {e["id"]: e for e in entities}
    sources: dict[Any, dict[str, str]] = defaultdict(dict)
    hosts: dict[Any, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    all_hosts: dict[str, list[str]] = defaultdict(list)
    for e in entities:
        if e["type"] == "source":
            sources[e.get("instance")][e["name"]] = e["id"]
        elif e["type"] == "host":
            hosts[e.get("instance")][str(e["name"]).casefold()].append(e["id"])
            all_hosts[str(e["name"]).casefold()].append(e["id"])
    host_rewrites = set(HOST_FROM_EVENT)
    for e in entities:
        if e["type"] == "sourcetype":
            for rule in (e.get("properties") or {}).get("indexTime") or []:
                if isinstance(rule, dict) and "setHost" in (rule.get("actions") or []):
                    host_rewrites.add(e["name"])
    sends: dict[str, set[str]] = defaultdict(set)
    have: set[tuple[str, str]] = set()
    for x in edges:
        if x["type"] == "feeds":
            have.add((x["from"], x["to"]))
            to = by_id.get(x["to"])
            if to is not None and to["type"] == "sourcetype":
                sends[x["from"]].add(str(to["name"]))
    # The streams by source, per instance: (index, sourcetype, host).
    streams: dict[Any, dict[str, list[tuple[str, str, str]]]] = {}
    for inst, got in seen.items():
        per: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for row in got.get("rows") or []:
            if isinstance(row, list) and len(row) == 4:
                per[str(row[2])].append((str(row[0]), str(row[1]), str(row[3])))
        streams[inst] = per

    def add(a: str, b: str, origin: str) -> bool:
        if (a, b) in have:
            return False
        edges.append(make_edge(a, b, "feeds", origin))
        have.add((a, b))
        return True

    # Sources: which input names each observed source (a file the most specific).
    claims: dict[tuple[Any, str], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for e in entities:
        if e["type"] != "input" or e.get("disabled"):
            continue
        inst = e.get("instance")
        rule = _source_rule(e, (seen.get(inst) or {}).get("splunkHome"))
        names = sources.get(inst) or {}
        if rule is None or not names:
            continue
        if rule[0] == "exact":
            for n in rule[1]:
                if n in names:
                    claims[(inst, n)].append((1 << 30, e))
            continue
        _, patterns, white, black, spec = rule
        linked = 0
        for n in names:
            key = _file_key(n)
            if not any(pt.fullmatch(key) for pt in patterns):
                continue
            path = key.split(":", 1)[0] if not re.match(r"^[a-z]:/", key) else key
            if (white and not white.search(path)) or (black and black.search(path)):
                continue
            claims[(inst, n)].append((spec, e))
            linked += 1
            if linked >= INPUT_SOURCE_LINKS:
                break

    def indexes_of(e: dict[str, Any]) -> set[str]:
        p = e.get("properties") or {}
        idx = str(p.get("index") or "")
        out = {idx if idx and idx != "default" else "main"}
        out.update(str(i) for i in p.get("allowedIndexes") or [])
        return out

    n_sources = 0
    input_sources: dict[str, list[str]] = defaultdict(list)
    for (inst, name), got in claims.items():
        best = max(s for s, _ in got)
        rows = streams.get(inst, {}).get(name)
        for _, e in (x for x in got if x[0] == best):
            if rows:
                if not any(r[0] in indexes_of(e) for r in rows):
                    continue  # another input's data: it went elsewhere
                origin = "observed"
            else:
                origin = "inferred"
            input_sources[e["id"]].append(name)
            n_sources += add(e["id"], sources[inst][name], origin)

    # Hosts: those its sources were seen with; else by its settings.
    n_hosts = 0
    for e in entities:
        if e["type"] != "input" or e.get("disabled"):
            continue
        inst = e.get("instance")
        per = streams.get(inst)
        found: set[str] = set()
        if per is not None:
            for name in input_sources.get(e["id"], []):
                for idx, _, h in per.get(name, []):
                    if idx in indexes_of(e):
                        found.add(h.casefold())
        if found:
            for h in sorted(found)[:INPUT_SOURCE_LINKS]:
                for hid in hosts[inst].get(h) or all_hosts.get(h, []):
                    n_hosts += add(e["id"], hid, "observed")
            continue
        if per is not None and seen[inst].get("complete"):
            continue  # the streams were read in full: no host seen, none linked
        name = _rule_host(e, server.get(inst, ""), host_rewrites)
        if not name:
            continue
        st = (e.get("properties") or {}).get("sourcetype")
        for hid in all_hosts.get(name.casefold(), []):
            if st and sends[hid] and st not in sends[hid]:
                continue
            n_hosts += add(e["id"], hid, "inferred")
    return n_sources, n_hosts


def _ms_input_of(
    r: dict[str, Any], inputs: list[dict[str, Any]], inst_id: Any
) -> dict[str, Any] | None:
    """The Microsoft add-on input an add-on log row is of, the file's own stack first:
    the input its lines name (datainput=, Office 365; none if not catalogued); else an
    input of that add-on whose name (after scheme://) is in the file name, the longest
    such (Event Hub inputs have their own file); else, when the file is of one input
    type (azure_audit, storage_table, MS_AAD_signins and the like) and the stack has only
    one such input, that one; else, when the stack has only one input of that add-on,
    that one. None otherwise."""
    file = str(r.get("file") or "").lower().replace("-", "_")
    add_on = r.get("addOn")
    mine = [
        e
        for e in inputs
        if ((e.get("properties") or {}).get("microsoft") or {}).get("addOn") == add_on
    ]

    def first(found: list[dict[str, Any]]) -> dict[str, Any] | None:
        own = [e for e in found if e.get("instance") == inst_id]
        return (own or found or [None])[0]

    def stanza(e: dict[str, Any]) -> str:
        return str(e.get("name") or "").split("://", 1)[-1].lower()

    if name := str(r.get("input") or "").lower():
        # Its lines name the input: that one, or none (an input not catalogued).
        return first([e for e in mine if stanza(e) == name])
    best: tuple[int, int, dict[str, Any]] | None = None
    for e in mine:
        st = stanza(e).replace("-", "_")
        if len(st) < 3 or not re.search(rf"(^|[_.]){re.escape(st)}([_.]|$)", file):
            continue
        rank = (int(e.get("instance") == inst_id), len(st), e)
        if best is None or rank[:2] > best[:2]:
            best = rank
    if best:
        return best[2]
    by_type = []
    for e in mine:
        if e.get("instance") != inst_id or "://" not in str(e.get("name") or ""):
            continue
        scheme = str(e["name"]).split("://", 1)[0].lower().removeprefix("mscs_")
        if len(scheme) >= 5 and re.search(rf"(^|_){re.escape(scheme)}(_|\.)", file):
            by_type.append(e)
    if len(by_type) == 1:
        return by_type[0]
    own = [e for e in mine if e.get("instance") == inst_id]
    return own[0] if len(own) == 1 and not by_type else None


def _hub_namespace(v: Any) -> str:
    """An Event Hubs namespace's name: its first label, lower case (as the web app's)."""
    v = re.sub(r"^[a-z]+://", "", str(v or "").strip().lower())
    return v.split("/", 1)[0].split(".", 1)[0]


def attach_event_hub_data(entities: list[dict[str, Any]], instances: list[dict[str, Any]]) -> int:
    """Put each instance's events per event hub (usage.extract_event_hub_data) on the
    enabled Event Hub inputs of that instance that read the hub (namespace and name):
    eventCount, dailyEvents and lastSeen in observed. An input whose event_format_flags
    has bit 4 names its consumer group in its events' source, so it gets the events of its
    group; the others get the events naming none. Inputs that cannot be told apart each
    get the hub's counts, with eventHubShared. Taken off the instance either way. Returns
    how many inputs got some."""

    def settings(e: dict[str, Any]) -> dict[str, Any]:
        return ((e.get("properties") or {}).get("microsoft") or {}).get("settings") or {}

    def names_group(e: dict[str, Any]) -> bool:
        try:
            return bool(int(str(settings(e).get("event_format_flags") or 0)) & 4)
        except ValueError:
            return False

    readers: dict[tuple[Any, str, str], list[dict[str, Any]]] = {}
    for e in entities:
        if e["type"] != "input" or e.get("disabled"):
            continue
        st = settings(e)
        ns = _hub_namespace(st.get("event_hub_namespace"))
        hub = str(st.get("event_hub_name") or "").strip().lower()
        if ns and hub and "event_hub" in str(e.get("name") or "").split("://", 1)[0]:
            readers.setdefault((e.get("instance"), ns, hub), []).append(e)
    by_id = {e["id"]: e for es in readers.values() for e in es}
    touched = 0
    for inst in instances:
        props = inst.get("properties") or {}
        data = props.pop("eventHubData", None) or []
        got: dict[str, list[dict[str, Any]]] = {}
        shared: set[str] = set()
        for d in data:
            these = readers.get((inst["id"], d.get("namespace"), d.get("hub")), [])
            if cg := d.get("consumerGroup"):
                these = [
                    e
                    for e in these
                    if names_group(e)
                    and str(settings(e).get("consumer_group") or "$default").lower() == cg
                ]
            else:
                these = [e for e in these if not names_group(e)]
            for e in these:
                got.setdefault(e["id"], []).append(d)
            if len(these) > 1:
                shared.update(e["id"] for e in these)
        for eid, ds in got.items():
            o = by_id[eid].setdefault("properties", {}).setdefault("observed", {})
            n = len(ds[0]["dailyEvents"]["counts"])
            counts = [sum(d["dailyEvents"]["counts"][i] for d in ds) for i in range(n)]
            o["eventCount"] = sum(counts)
            o["dailyEvents"] = {"start": ds[0]["dailyEvents"]["start"], "counts": counts}
            if last := max((d.get("lastSeen") or "" for d in ds), default=""):
                o["lastSeen"] = last
            if eid in shared:
                o["eventHubShared"] = True
            touched += 1
    return touched


def attach_input_errors(entities: list[dict[str, Any]], instances: list[dict[str, Any]]) -> int:
    """Put each instance's script and file errors (see usage.extract_script_errors and
    extract_file_errors) on the inputs they are of: a script's errors on the scripted
    input that runs it (by app and file name) or on the modular inputs of its scheme; a
    file's on the monitor or batch inputs that read it (the most specific path). Inputs
    of the same instance are tried first, then any. What matches no input goes on the
    instance object, by app and script name, or as counts per reason for files. File
    names are dropped either way; everything is taken off the instance. Returns how many
    inputs got some."""
    inputs = [e for e in entities if e["type"] == "input" and not e.get("disabled")]
    instance_objs = {e.get("instance"): e for e in entities if e["type"] == "instance"}
    touched: set[str] = set()

    def obs_of(e: dict[str, Any], window: Any) -> dict[str, Any]:
        o = e.setdefault("properties", {}).setdefault("observed", {})
        if window:
            o["inputErrorsWindow"] = window
        return o

    def pick(inst_id: Any, match: Any) -> list[dict[str, Any]]:
        own = [e for e in inputs if e.get("instance") == inst_id and match(e)]
        return own or [e for e in inputs if match(e)]

    for inst in instances:
        props = inst.get("properties") or {}
        scripts = props.pop("scriptErrors", None) or []
        files = props.pop("fileErrors", None) or []
        ms_errors = props.pop("msAddOnErrors", None) or []
        window = props.pop("inputErrorsWindow", None)
        unmatched_scripts: list[dict[str, Any]] = []
        unmatched_files: dict[str, dict[str, Any]] = {}
        for r in scripts:
            app, script = r.get("app"), str(r.get("script") or "")
            stem = script.rsplit(".", 1)[0] if "." in script else script

            def is_of(e: dict[str, Any], app: Any = app, script: str = script, stem: str = stem):
                k = _script_key(e)
                if not k:
                    return False
                if k[0] is None:  # modular: its scheme's script
                    return k[1] == stem
                return k[1] == script and (not app or not k[0] or k[0] == app)

            row = {k: r[k] for k in ("errors", "hosts", "notStarted", "last") if r.get(k)}
            hit = pick(inst["id"], is_of)
            for e in hit:
                obs_of(e, window).setdefault("scriptErrors", []).append({"script": script, **row})
                touched.add(e["id"])
            if not hit:
                unmatched_scripts.append({"app": app, "script": script, **row})
        paths = [(e, p) for e in inputs if (p := _read_path(e))]
        for r in files:
            file = _file_key(str(r.get("file") or ""))
            reason = str(r.get("reason") or "error")
            covering = [(e, p) for e, p in paths if _covers(p, file)]
            own = [(e, p) for e, p in covering if e.get("instance") == inst["id"]]
            covering = own or covering
            longest = max((len(p) for _, p in covering), default=0)
            hit = [e for e, p in covering if len(p) == longest]
            targets = [obs_of(e, window).setdefault("fileErrors", {}) for e in hit] or [
                unmatched_files
            ]
            for e in hit:
                touched.add(e["id"])
            for t in targets:
                agg = t.setdefault(reason, {"files": 0, "times": 0, "hosts": 0})
                agg["files"] += 1
                agg["times"] += r.get("times") or 0
                agg["hosts"] = max(agg["hosts"], r.get("hosts") or 0)
                agg["last"] = _later(agg.get("last"), r.get("last"))
        unmatched_ms: dict[str, dict[str, Any]] = {}
        for r in ms_errors:
            hit = _ms_input_of(r, inputs, inst["id"])
            if hit is not None:
                touched.add(hit["id"])
                target = obs_of(hit, window).setdefault("addOnErrors", {})
            else:
                target = unmatched_ms.setdefault(str(r.get("addOn") or "?"), {})
            agg = target.setdefault(str(r.get("kind") or "other"), {"errors": 0, "hosts": 0})
            agg["errors"] += r.get("errors") or 0
            agg["hosts"] = max(agg["hosts"], r.get("hosts") or 0)
            agg["last"] = _later(agg.get("last"), r.get("last"))
        if unmatched_ms and (io := instance_objs.get(inst["id"])):
            obs_of(io, window)["addOnErrors"] = unmatched_ms
        if (unmatched_scripts or unmatched_files) and (io := instance_objs.get(inst["id"])):
            o = obs_of(io, window)
            if unmatched_scripts:
                o["scriptErrors"] = unmatched_scripts
            if unmatched_files:
                o["fileErrors"] = unmatched_files
    return len(touched)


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
        if rec.get("prefer"):  # the first of its types that has one of that name
            candidates.sort(key=lambda e: rec["types"].index(e["type"]))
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
    private_models: dict[tuple[Any, str], list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        if e["type"] == "mltkModel" and e.get("sharing") == "user":
            private_models[(e.get("app"), e["name"])].append(e)
    for row in adhoc:
        runs, last, app = row["runs"], row.get("lastUsed"), row.get("app")
        if row.get("dashboard") and (d := dashboards.get((app, row["dashboard"]))):
            _merge_usage(
                d.setdefault("usage", {}),
                {
                    "panelSearchRuns": runs,
                    "lastUsed": last,
                    # Search time of its panels (by dashboard, never by user).
                    "panelRuntimeSecs": row.get("runtimeSecs"),
                    # The window it covers, to turn it into search time a day.
                    "runtimeWindow": row.get("runtimeWindow")
                    if row.get("runtimeSecs") is not None
                    else None,
                },
            )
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
            found = resolver.candidates(target)
            if not found and target_type == "mltkModel" and not name.lower().startswith("app:"):
                # Who typed it is not known: any user's private model of that name in the app.
                found = private_models.get((app, name), [])
            for e in found:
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


def _complete_alert_days(u: dict[str, Any], as_of: datetime) -> list[int]:
    """An alert's firings per complete day up to yesterday (``usage.alertDaily``). The
    series stops at the last day any alert fired, so the days after it are zeros; today is
    still filling and is left out."""
    daily = u.get("alertDaily") or {}
    counts = [c if isinstance(c, (int, float)) else 0 for c in daily.get("counts") or []]
    try:
        first = datetime.fromisoformat(str(daily.get("start"))).date()
    except ValueError:
        return []
    upto = (as_of.date() - first).days  # today's position in the series
    if not counts or upto < 1:
        return []
    return (counts + [0] * max(0, upto - len(counts)))[:upto]


def _own_history(e: dict[str, Any], u: dict[str, Any], history: list[int]) -> list[int]:
    """The days before yesterday on which this alert existed in its current form. The
    series starts on the first day any alert fired, so a new alert would otherwise be
    measured against days it did not exist (a usual 0) and a steady new alert reported as
    a spike. Days before its first firing, and before its last change when that falls in
    the window, are left out."""
    start = 0
    try:
        first = datetime.fromisoformat(str((u.get("alertDaily") or {}).get("start"))).date()
    except ValueError:
        first = None
    changed = _parse(e.get("updatedAt"))
    if first is not None and changed is not None:
        start = max(0, (changed.date() - first).days)
    while start < len(history) and not history[start]:
        start += 1
    return history[start:]


def _alert_volume_checks(
    e: dict[str, Any], u: dict[str, Any], as_of: datetime, checks: list[dict[str, str]]
) -> None:
    """An alert measured against its own usual day: a day with far more firings than usual
    (a new noise source, or an attack), or a steady alert that stopped firing (its data, a
    lookup or the search itself may have changed). The fixed daily limit (alertNoisy)
    misses both."""
    if not is_alert(e):
        return
    days = _complete_alert_days(u, as_of)
    if len(days) <= VOLUME_MIN_HISTORY_DAYS:
        return
    latest, history = days[-1], _own_history(e, u, days[:-1])
    base = median(history) if history else 0
    if (
        len(history) >= VOLUME_MIN_HISTORY_DAYS
        and latest >= ALERT_SPIKE_MIN_FIRES
        and latest > base * ALERT_SPIKE_RATIO
    ):
        _check(
            checks,
            "alertVolumeChange",
            "warning",
            f"Fired {latest:,} times yesterday against a usual {base:,.0f} a day: "
            "check what changed (new data, a broken exclusion, or real activity)",
        )
    tail, before = days[-ALERT_SILENT_DAYS:], days[:-ALERT_SILENT_DAYS]
    fired_on = sum(1 for c in before if c)
    if (
        len(before) >= VOLUME_MIN_HISTORY_DAYS
        and not any(tail)
        and fired_on >= ALERT_SILENT_REGULAR_RATIO * len(before)
    ):
        what = "detection" if e["type"] == "correlationSearch" else "alert"
        _check(
            checks,
            "alertWentSilent",
            "warning",
            f"This {what} fired on {fired_on} of {len(before)} days, then not at all in the "
            f"last {len(tail)} complete days: its data, a lookup or the search may have "
            "changed",
        )


# --- health ---------------------------------------------------------------------------


def _check(checks: list[dict[str, str]], id_: str, status: str, message: str) -> None:
    checks.append({"check": id_, "status": status, "message": message})


# What the rsyslog part's checks found, stored on its objects as ``lint``.
RSYSLOG_FINDINGS = RSYSLOG_CHECKS


def _rsyslog_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """An rsyslog configuration's or destination's findings as health checks: one per
    kind, its first finding's message (they name rules by line, never by value) and the
    lines of the others."""
    by_check: dict[str, list[dict[str, Any]]] = {}
    for item in (e.get("properties") or {}).get("lint") or []:
        if isinstance(item, dict) and item.get("check") in RSYSLOG_FINDINGS:
            by_check.setdefault(item["check"], []).append(item)
    for check in RSYSLOG_FINDINGS:
        items = by_check.get(check)
        if not items:
            continue
        message = str(items[0].get("message") or "")
        lines = sorted(
            {i["line"] for i in items[1:] if isinstance(i.get("line"), int)}
            - {items[0].get("line")}
        )
        if lines:
            listed = ", ".join(str(n) for n in lines[:-1])
            listed = f"{listed} and {lines[-1]}" if listed else str(lines[-1])
            message += f" The same on line{'s' if len(lines) > 1 else ''} {listed}."
        elif len(items) > 1:
            message += f" ({len(items)} findings.)"
        _check(checks, check, "warning", message)


def _age_hours(as_of: datetime, ts: Any) -> float | None:
    t = _parse(ts)
    return (as_of - t).total_seconds() / 3600 if t else None


def _fmt_age(hours: float) -> str:
    if hours >= 48:
        return f"{hours / 24:.1f} days"
    if hours < 1:
        m = max(1, round(hours * 60))
        return f"{m} minute{'' if m == 1 else 's'}"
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
    _parsing_checks(obs, checks)


def _parsing_checks(obs: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """splunkd's parsing warnings, by kind where the build counted them by kind (lines
    truncated, timestamps not found, events cut at the line merge limit), else as one
    count per component (older catalogs and recordings)."""
    warnings = obs.get("parsingWarnings") or {}
    kinds = obs.get("parsingKinds")
    window = _window(obs.get("parsingWindow") or f"-{HEALTH_WINDOW_DAYS}d")
    if kinds is None:
        if sum(warnings.values()):
            detail = ", ".join(f"{k} {v}" for k, v in sorted(warnings.items()))
            _check(checks, "parsing", "warning", f"Parsing warnings: {detail}")
        return

    def times(n: int) -> str:
        return f"{n:,} time{'s' if n != 1 else ''} in {window}"

    if n := kinds.get("truncated"):
        # Critical once a real share of the events is cut; one long line now and then is a warning.
        events = obs.get("eventCount") or 0
        share = n / events if events else None
        _check(
            checks,
            "truncated",
            "critical" if share is None or share >= TRUNCATED_CRITICAL_RATIO else "warning",
            f"Lines cut at the truncate limit {times(n)}"
            + (f" ({share:.1%} of its events)" if share is not None else "")
            + ": the rest of each of those events is lost",
        )
    if n := kinds.get("timestamp"):
        _check(
            checks,
            "timestampFallback",
            "warning",
            f"No usable timestamp found {times(n)}: those events got the previous event's "
            "time or the time they were read, so searches put them at the wrong time",
        )
    if n := kinds.get("eventBreaking"):
        _check(
            checks,
            "eventBreaking",
            "warning",
            f"Events cut at the line merge limit {times(n)}: lines are joined into events "
            "they do not belong to, or one event is split in several",
        )
    if n := kinds.get("other"):
        _check(checks, "parsing", "warning", f"Other parsing warnings: {times(n)}")


def _runs_checks(
    e: dict[str, Any],
    props: dict[str, Any],
    sched: dict[str, Any],
    scheduler_since: datetime,
    as_of: datetime,
    checks: list[dict[str, str]],
) -> None:
    """Runs the schedule asks for against the runs the scheduler log has. Counted from the
    later of the log's start and when the search was last changed (Splunk's ``updated``): a
    search made this week is not expected to have run before it existed. (The catalog's own
    first-seen time is the build time on a first build, so it is not used.)"""
    rate = runs_per_day(props.get("cronSchedule"))
    if not rate:
        return
    start = scheduler_since
    changed = _parse(e.get("updatedAt"))
    if changed and changed > start:
        start = changed
    covered_days = max(0.0, (as_of - start).total_seconds() / 86400)
    expected = rate * min(covered_days, HEALTH_WINDOW_DAYS)
    detection = e["type"] == "correlationSearch"
    total = sched.get("total") or 0
    if not total:
        if expected >= 2:
            _check(
                checks,
                "notRunning",
                "critical" if detection else "warning",
                f"Scheduled to run about {expected:.0f} times since "
                f"{start.date()}, but the scheduler has no record of it"
                + (": the detection cannot fire" if detection else ""),
            )
    elif expected >= 10 and total < expected * 0.5:
        _check(
            checks,
            "fewerRuns",
            "warning",
            f"Ran {total:,} times since {start.date()}; its schedule asks for about "
            f"{expected:,.0f}",
        )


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
    p = e.get("properties") or {}
    priority = str(p.get("schedulePriority") or "")
    high = e.get("type") == "correlationSearch" or priority in ("higher", "highest")
    crit, warn = (
        (SKIP_PRIORITY_CRITICAL_RATIO, SKIP_PRIORITY_WARNING_RATIO)
        if high
        else (SKIP_CRITICAL_RATIO, SKIP_WARNING_RATIO)
    )
    why = " (a high-priority search)" if high else ""
    if ratio > crit:
        _check(checks, "skipped", "critical", f"Skipped {skipped} of {total} runs{why}{reason}")
    elif ratio > warn:
        _check(checks, "skipped", "warning", f"Skipped {skipped} of {total} runs{why}{reason}")
    if s.get("failed"):
        # A detection whose runs mostly fail stays quiet when it should fire.
        bad = e.get("type") == "correlationSearch" and s["failed"] * 2 >= total
        _check(
            checks,
            "failed",
            "critical" if bad else "warning",
            f"{s['failed']} failed runs"
            + (f" of {total}: the detection cannot fire" if bad else ""),
        )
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
                "runs: the next run usually waits or is skipped",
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
            # Throttled (alert.suppress): the same events do not alert again, by design.
            if window > WINDOW_OVERLAP_FACTOR * interval and not p.get("alertSuppress"):
                times = f"{window / interval:,.0f}"
                summarizes = "summary_index" in (p.get("actions") or []) or re.search(
                    r"\|\s*(collect|mcollect|tscollect)\b", spl, re.I
                )
                if p.get("rbaRole") == "incidentRule":
                    # A risk incident rule looks back over its threshold window on purpose: the
                    # problem is only that nothing stops the same risk object firing again.
                    msg = (
                        f"A risk incident rule run every {_dur(interval)} over the last "
                        f"{_dur(window)}, without throttling: the same risk object can raise a "
                        "new finding on every run (throttle by risk_object for the window)"
                    )
                elif summarizes:
                    msg = (
                        f"Runs every {_dur(interval)} but summarizes the last {_dur(window)} "
                        f"each time: every event goes into the summary about {times} times, "
                        "so the summary holds duplicates"
                    )
                else:
                    msg = (
                        f"Runs every {_dur(interval)} but searches the last {_dur(window)} "
                        f"each time: every event is searched about {times} times, and an "
                        "alert can fire again for the same events"
                    )
                _check(checks, "windowOverlap", "warning", msg)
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
    # SmartStore: the limit is for the remote store across the cluster, the size this stack
    # reads is the local cache, so the two cannot be compared.
    if (p.get("storage") or {}).get("model") == "smartStore":
        return
    limit = p.get("maxGlobalDataSizeMB") or p.get("maxTotalDataSizeMB")
    size = obs.get("currentDBSizeMB")
    if not limit or size is None or size < RETENTION_SIZE_RATIO * limit:
        return
    archived = p.get("frozenAction") in ("archiveDir", "archiveScript", "activeArchive")
    kept = ""
    if (age := _age_hours(as_of, obs.get("earliestEvent"))) is not None:
        kept = f"; its oldest data is {_fmt_age(age)} old"
    days = p.get("retentionDays")
    # Critical when it keeps only a sliver of what its retention promises.
    # An index that archives frozen data keeps it, only no longer searchable: a warning.
    short = (
        not archived
        and age is not None
        and bool(days)
        and age / 24 < RETENTION_KEPT_CRITICAL_RATIO * days
    )
    _check(
        checks,
        "retentionBySize",
        "critical" if short else "warning",
        f"Uses {size:,} MB of its {limit:,} MB limit: the oldest data is "
        + ("archived (kept, no longer searchable)" if archived else "frozen")
        + " by size"
        + (f" before its {days:g}-day retention" if days else "")
        + kept,
    )


def _hec_index_checks(
    e: dict[str, Any], index_names: set[tuple[Any, str]], checks: list[dict[str, str]]
) -> None:
    """A HEC token whose index (or an allowed index) is not defined on its stack: its events
    are dropped, or land in lastChanceIndex where one is set."""
    p = e.get("properties") or {}
    wanted = [p.get("index")] + list(p.get("allowedIndexes") or [])
    missing = sorted(
        {
            str(i)
            for i in wanted
            if i and str(i).lower() != "default" and (e.get("instance"), str(i)) not in index_names
        }
    )
    if missing:
        one = len(missing) == 1
        _check(
            checks,
            "hecIndexMissing",
            "warning",
            f"Sends to {'an index' if one else 'indexes'} this stack does not define "
            f"({', '.join(missing)}): its events are dropped, or go to lastChanceIndex "
            "where one is set (if the index lives only on the indexers, check it is there)",
        )


def _routing_checks(
    e: dict[str, Any],
    index_names: set[tuple[Any, str]],
    checks: list[dict[str, str]],
    forwards_only: bool = False,
    indexers: dict[Any, set[str]] | None = None,
) -> None:
    """An index-time transform that routes events to an index this instance does not
    have. Where the events are indexed, a missing index means they are discarded (or
    land in lastChanceIndex, if one is set).

    ``forwards_only``: the instance forwards everything and indexes nothing (a heavy
    forwarder): its own index list (main, _internal) says nothing about the indexers, so
    the targets are looked up on the indexing stacks of this catalog (``indexers``: index
    names per stack) and not judged where there is none."""
    p = e.get("properties") or {}
    targets = {
        t
        for a in p.get("indexTime") or []
        if a.get("action") == "routeToIndex"
        for t in a.get("targets") or []
    }
    if forwards_only:
        if not indexers:
            return
        missing = sorted(t for t in targets if not any(t in ns for ns in indexers.values()))
        if missing:
            stacks = ", ".join(sorted(str(i) for i in indexers))
            _check(
                checks,
                "routeToMissingIndex",
                "warning",
                f"Routes events to {', '.join(missing)}, an index none of the indexing stacks "
                f"in this catalog has ({stacks}): this instance only forwards, so if its "
                "indexers are among them the events are discarded there (or go to "
                "lastChanceIndex)",
            )
        return
    missing = sorted(t for t in targets if (e.get("instance"), t) not in index_names)
    if missing:
        _check(
            checks,
            "routeToMissingIndex",
            "warning",
            f"Routes events to {', '.join(missing)}, not an index on this instance: where "
            "the events are indexed, a missing index means they are discarded "
            "(or go to lastChanceIndex)",
        )


def forward_only_instances(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]] | None = None
) -> set[Any]:
    """Instances with an enabled default tcpout group that do not index what they forward
    (outputs.conf indexAndForward off, Splunk's default once forwarding is set up): a
    heavy forwarder. From each instance's forwarding settings, its own splunkServer entry
    and its output groups; any sign that it indexes locally keeps it out."""
    forwards: set[Any] = set()
    indexes: set[Any] = set()
    for i in instances or []:
        f = (i.get("properties") or {}).get("forwarding") or {}
        if f.get("tcpoutDefaultGroups"):
            forwards.add(i.get("id"))
        if f.get("indexesLocally"):
            indexes.add(i.get("id"))
    for e in entities:
        p = e.get("properties") or {}
        if e["type"] == "splunkServer" and p.get("thisServer"):
            if p.get("tcpoutDefaultGroups"):
                forwards.add(e.get("instance"))
            if p.get("indexesLocally"):
                indexes.add(e.get("instance"))
        elif (
            e["type"] == "outputGroup"
            and not e.get("disabled")
            and p.get("kind") == "tcpout"
            and p.get("default")
        ):
            forwards.add(e.get("instance"))
    return forwards - indexes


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


def _summary_left_checks(
    e: dict[str, Any], accel_setting: dict[tuple[Any, Any], bool], checks: list[dict[str, str]]
) -> None:
    """A data model summary whose data model is no longer accelerated: it stays on the
    indexers' disks, is not kept up to date, and summariesonly searches still read it."""
    p = e.get("properties") or {}
    model = p.get("dataModel")
    if p.get("kind") != "dataModel" or not model:
        return
    if accel_setting.get((e.get("instance"), model)) is not False:
        return
    size = f" ({p['sizeMB']:,g} MB)" if p.get("sizeMB") else ""
    _check(
        checks,
        "summaryLeftBehind",
        "warning",
        f"Data model {model} is no longer accelerated, but its summary{size} is still on the "
        "indexers: it is not kept up to date, and summariesonly searches read stale results",
    )


def _search_head_indexing_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """The stack's own server searches other Splunk servers (a search head) and also
    indexes data itself while it forwards: Splunk's guidance is that a search head
    forwards everything to the indexers, so its own data (_internal, _audit, summaries)
    is searchable with the rest and kept as long."""
    p = e.get("properties") or {}
    if not p.get("thisServer") or not p.get("indexesLocally") or not p.get("tcpoutDefaultGroups"):
        return
    roles = set(p.get("roles") or [])
    named = [
        label
        for role, label in (
            ("cluster_manager", "cluster manager"),
            ("cluster_master", "cluster manager"),
            ("search_head", "search head"),
            ("shc_member", "search head"),
            ("deployment_server", "deployment server"),
            ("license_manager", "license manager"),
            ("license_master", "license manager"),
            ("management_console", "monitoring console"),
        )
        if role in roles
    ]
    what = " and ".join(dict.fromkeys(named)) or "server"
    _check(
        checks,
        "searchHeadIndexes",
        "warning",
        f"This {what} forwards to "
        + ", ".join(p["tcpoutDefaultGroups"])
        + " but also indexes locally (indexAndForward): its own logs and summaries are split "
        "between it and the indexers; in outputs.conf set [indexAndForward] index = false "
        "(or [tcpout] indexAndForward = false)",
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
            "warning",
            # SAML and LDAP users are listed only once Splunk has cached them, so a missing
            # user may simply not have logged in lately: a warning, not proof of deletion.
            "Its user is not in Splunk's user list (deleted, or a SAML or LDAP user "
            "not seen lately)"
            if user
            else "No user",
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
# Commands that write into an index or a lookup. Scheduled searches use them by design
# (summary indexing, lookup generation; lineage shows what they write), so they count as
# risky only elsewhere: an ad hoc search, a dashboard or an unscheduled report.
# Object types whose searches people run (not scheduled for them): writing commands there
# change data outside any schedule's review.
_RUN_BY_PEOPLE = frozenset({"savedSearch", "dashboard", "panel", "adhocSearch", "scheduledView"})
WRITING_COMMANDS = {
    "collect": "writes events into an index",
    "mcollect": "writes metrics into an index",
    "meventcollect": "writes metrics into an index",
    "tscollect": "writes tsidx files on the search head",
    "outputlookup": "overwrites or appends to a lookup",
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
    # Writing results is a scheduled report's job; in a search people run, or in a macro
    # (whose writing a scheduled search may well be the one using), it is not flagged by type.
    if e["type"] in _RUN_BY_PEOPLE and not (e.get("properties") or {}).get("isScheduled"):
        found += [f"{c} ({WRITING_COMMANDS[c]})" for c in commands if c in WRITING_COMMANDS]
    found += [f"{c} ({why})" for c in commands if (why := risky_custom.get((e.get("instance"), c)))]
    if found:
        _check(checks, "riskyCommand", "warning", "Runs " + "; ".join(found))


# Where an object keeps its SPL.
_SPL_PROPS = ("search", "definition")
# What redaction leaves where it masked a credential (redact._mask_credentials and
# security.scrub_text): the search had one written in it.
_MASKED_CREDENTIAL = re.compile(
    r"(?i)\b(bearer|basic|splunk|password|passwd|pwd|secret|client[_-]?secret|token|"
    r"auth[_-]?token|access[_-]?token|api[_-]?key|apikey|access[_-]?key)"
    r"(?:\s*[:=]\s*|\s+)[\"']?<redacted>"
)


def _secret_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Searches with a password, token or key written into their SPL: everyone who can
    read the search (or the catalog) can read it. Filters on such a field
    (``password=*``, ``token=$tok$``) are not flagged, and the message never quotes the
    value."""
    from .connectors.splunk.security import literal_secrets

    props = e.get("properties") or {}
    words: list[str] = []
    for k in _SPL_PROPS:
        spl = props.get(k)
        if not isinstance(spl, str) or not spl:
            continue
        words += [w.lower() for w, _, _ in literal_secrets(spl)]
        words += [m.group(1).lower() for m in _MASKED_CREDENTIAL.finditer(spl)]
    if words:
        what = ", ".join(sorted(set(words)))
        _check(
            checks,
            "secretInSearch",
            "warning",
            f"Has a credential written in its search text ({what}; the value is not shown "
            "here): change it, and keep it in a stored credential instead",
        )


def _rest_checks(e: dict[str, Any], splunk_apps: set[tuple[Any, str]], checks) -> None:
    """Searches that read REST endpoints exposing credentials, who may do what or server
    settings (| rest): anyone who can run or see the search sees what the endpoint returns
    to its owner. Not for Splunk's own apps, which read them by design."""
    from .rest_endpoints import sensitivity

    called = (e.get("lineage") or {}).get("restEndpoints") or []
    if not called or (e.get("instance"), e.get("app")) in splunk_apps:
        return
    found = [(k, s) for k in called if (s := sensitivity(k))]
    if not found:
        return
    level = "critical" if any(s[1] == "critical" for _, s in found) else "warning"
    what = "; ".join(f"{k} ({s[0]})" for k, s in found)
    _check(checks, "sensitiveRestEndpoint", level, f"Reads {what} with | rest")


def _auth_checks(e: dict[str, Any], roles: set[tuple] | None, checks: list[dict[str, str]]) -> None:
    """LDAP strategies without TLS or certificate checks; group mappings to roles that do
    not exist, or of groups the directory does not have."""
    p = e.get("properties") or {}
    if e["type"] == "authStrategy":
        if not p.get("active") or (p.get("provider") or "LDAP") != "LDAP" or "ssl" not in p:
            return  # not in use, not LDAP, or its settings not read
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
                f"No forwarder sent {p.get('sourcetype')} in "
                f"{_window(p.get('observedWindow') or '-24h')}",
            )
    elif e["type"] == "streamForwarder" and p.get("notSending"):
        _check(
            checks,
            "streamsNotArriving",
            "warning",
            "Its groups deploy " + ", ".join(p["notSending"]) + " but it sent none of that "
            f"data in {_window((p.get('observed') or {}).get('window') or '-24h')} (it may see "
            "no such traffic)",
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
    elif hook.get("enabled") and not hook.get("requiresAuth") and hook.get("allowlistEmpty"):
        # SOAR's documentation does not say what an empty allow list admits: not taken
        # for "every address", but not for "none" either.
        _check(
            checks,
            "soarWebhookOpen",
            "warning",
            "Its webhook is on and asks for no authentication; its address allow list is "
            "empty, so who may call it depends on SOAR's default (it may be any address)",
        )


def splunkbase_app_checks(e: dict[str, Any]) -> list[dict[str, str]]:
    """An app's (or deployment app's) findings from its Splunkbase facts alone."""
    checks: list[dict[str, str]] = []
    _splunkbase_checks(e, None, checks)
    return checks


def _splunkbase_checks(
    e: dict[str, Any], as_of: datetime | None, checks: list[dict[str, str]]
) -> None:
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
    if as_of is None:
        return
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
    # (an MLTK model not found has a finding of its own, mltkModelMissing)
    gaps = [
        f"{_label(r)} is not found"
        for r in lin.get("unresolved") or []
        if not r.startswith("mltkModel:")
    ]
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


def _lookback_checks(
    e: dict[str, Any],
    indexes: list[dict[str, Any]],
    as_of: datetime,
    checks: list[dict[str, str]],
) -> None:
    """A scheduled search that looks back further than an index it reads keeps (its
    retention) or holds (its oldest event): baselines and first-seen searches then compare
    against less history than their time range promises, and nothing says so."""
    p = e.get("properties") or {}
    if p.get("realtime"):
        return
    secs = relative_secs(p.get("earliestTime"))
    if not secs or secs <= 0:
        return
    short = []
    for ix in sorted(indexes, key=lambda x: x["name"]):
        ip = ix.get("properties") or {}
        obs = ip.get("observed") or {}
        kept: list[tuple[float, str]] = []
        if days := ip.get("retentionDays"):
            kept.append((float(days) * 86400, f"keeps {_dur(float(days) * 86400)}"))
        age = _age_hours(as_of, obs.get("earliestEvent"))
        if age is not None and (obs.get("totalEventCount") or 0) > 0:
            kept.append((age * 3600, f"holds {_dur(age * 3600)} of data"))
        if kept:
            span, words = min(kept)
            if secs > span + LOOKBACK_SLACK_SECS:
                short.append(f"{ix['name']} {words}")
    if short:
        _check(
            checks,
            "lookbackBeyondData",
            "warning",
            f"Looks back {_dur(secs)} ({p.get('earliestTime')}), further than "
            + "; ".join(short)
            + ": the older part of its range is empty, so a baseline or first-seen "
            "comparison sees less history than it assumes",
        )


_INDEX_TERM = re.compile(r"\bindex\s*(?:=|::)\s*\"?([^\s\"()|,]+)", re.IGNORECASE)
_INDEX_IN = re.compile(r"\bindex\s+in\s*\(([^)]*)\)", re.IGNORECASE)


def _named_indexes(spl: str) -> tuple[set[str], bool]:
    """The index names a search writes out (lowercase), and whether it also uses a wildcard
    (index=*, index=web*): a wildcard reads whatever the owner may search, so only the
    indexes it names are expected to be readable."""
    terms = [m.group(1) for m in _INDEX_TERM.finditer(spl or "")]
    for m in _INDEX_IN.finditer(spl or ""):
        terms += [t.strip().strip('"') for t in m.group(1).replace(",", " ").split()]
    wild = any("*" in t or "?" in t for t in terms)
    return {t.lower() for t in terms if t and "*" not in t and "?" not in t}, wild


def _expected_indexes(
    e: dict[str, Any], indexes: list[dict[str, Any]], stack_indexes: int
) -> list[dict[str, Any]]:
    """The indexes a search reads that it means to read: when it uses a wildcard, only those
    it names. A wildcard reads whatever matches, so a matched index that is empty, short or
    out of reach is expected and says nothing about the search."""
    named, wild = _named_indexes(str((e.get("properties") or {}).get("search") or ""))
    # A macro can hide index=*: reads of every ordinary index of the stack that the search
    # text does not name are taken as a wildcard too.
    unnamed = {ix["name"] for ix in indexes if ix["name"].lower() not in named}
    plain = {n for n in unnamed if not n.startswith("_")}
    wild = wild or (stack_indexes > 1 and len(plain) >= stack_indexes)
    return [ix for ix in indexes if not wild or ix["name"].lower() in named]


def _role_reaches(role: dict[str, Any], index: str) -> bool:
    """Whether a role may search an index: its own and inherited srchIndexesAllowed
    patterns, less its srchIndexesDisallowed ones (they win, as in access.drop_disallowed)."""
    import fnmatch

    from .resolve import splunk_wildcard_match

    p = role.get("properties") or {}
    allowed = [
        str(x)
        for x in [
            *(p.get("srchIndexesAllowed") or []),
            *(p.get("importedSrchIndexesAllowed") or []),
        ]
        if x and not str(x).startswith("federated:")
    ]
    if not any(splunk_wildcard_match(a, index, ignore_case=True) for a in allowed):
        return False
    denied = [
        str(x).lower()
        for x in [
            *(p.get("srchIndexesDisallowed") or []),
            *(p.get("importedSrchIndexesDisallowed") or []),
        ]
        if x
    ]
    return not any(fnmatch.fnmatchcase(index.lower(), d) for d in denied)


def _time_window_secs(roles: list[dict[str, Any]]) -> float | None:
    """The longest time range the owner's roles allow a search (srchTimeWin, seconds);
    None when any role sets no limit (unset, 0 or -1 mean none)."""
    longest = 0.0
    for r in roles:
        try:
            v = float((r.get("properties") or {}).get("srchTimeWin"))
        except (TypeError, ValueError):
            return None
        if v <= 0:
            return None
        longest = max(longest, v)
    return longest or None


def _owner_access_checks(
    e: dict[str, Any],
    indexes: list[dict[str, Any]],
    user: dict[str, Any] | None,
    roles: dict[tuple[Any, str], dict[str, Any]],
    checks: list[dict[str, str]],
    stack_indexes: int = 0,
) -> None:
    """``stack_indexes``: how many indexes not starting with _ its stack has.

    A scheduled search runs with its owner's access (the scheduler uses the owner
    whatever dispatchAs says, which applies to runs through REST): an index none of the
    owner's roles may search returns nothing, without an error, so a detection stays quiet.
    Also a time range longer than the owner's roles allow (srchTimeWin): Splunk cuts it."""
    if not user or not indexes:
        return
    names = (user.get("properties") or {}).get("roles") or []
    own = [roles.get((e.get("instance"), str(n))) for n in names]
    if not names or any(r is None for r in own):
        return  # a role the catalog does not have: its grants are unknown
    owned = [r for r in own if r is not None]
    detection = e["type"] == "correlationSearch"
    what = "detection" if detection else "scheduled search"
    expected = _expected_indexes(e, indexes, stack_indexes)
    missing = sorted(
        {ix["name"] for ix in expected if not any(_role_reaches(r, ix["name"]) for r in owned)}
    )
    if missing:
        all_of = len(missing) == len({ix["name"] for ix in indexes})
        one = len(missing) == 1
        _check(
            checks,
            "ownerCannotSearch",
            "critical" if detection else "warning",
            f"Its owner {e.get('owner')} has no role that may search "
            f"{'index' if one else 'indexes'} {', '.join(missing)} ("
            + ", ".join(str(n) for n in names)
            + "): scheduled runs use the owner's access, so this "
            + what
            + (" finds nothing" if all_of else " misses the events there")
            + ", without an error",
        )
    secs = relative_secs((e.get("properties") or {}).get("earliestTime"))
    window = _time_window_secs(owned)
    if secs and window and secs > window:
        _check(
            checks,
            "ownerTimeWindowShort",
            "warning",
            f"Looks back {_dur(secs)}, but its owner's roles allow searches over "
            f"{_dur(window)} at most (srchTimeWin): Splunk shortens the range, so older "
            "events are not searched",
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


UNMAPPED_MIN_EVENTS = 1000
# Sourcetypes Splunk writes itself, read through its own apps rather than the CIM.
_OWN_SOURCETYPES = re.compile(
    r"^(splunk|splunkd|stash|mongod|scheduler|audittrail|kvstore|"
    r"django|python|searches|metrics|license_usage)",
    re.I,
)


def _unmapped_checks(
    e: dict[str, Any], obs: dict[str, Any], mapped: bool, checks: list[dict[str, str]]
) -> None:
    """A sourcetype with events but no tag, event type or data model: CIM searches and
    detections built on data models do not see it."""
    n = obs.get("eventCount") or 0
    if mapped or n < UNMAPPED_MIN_EVENTS or _OWN_SOURCETYPES.match(e["name"]):
        return
    _check(
        checks,
        "sourcetypeUnmapped",
        "warning",
        f"{n:,} events but no tag, event type or data model: searches and detections "
        "built on the CIM do not see this data",
    )


DISK_INGEST_MIN_MB = 1024


def _disk_ingest_checks(
    e: dict[str, Any], obs: dict[str, Any], checks: list[dict[str, str]]
) -> None:
    """Disk held against what the index takes in over the days it holds: far more points at
    data written another way (restored or copied buckets, a changed retention), far less at
    data frozen early or kept on other indexers."""
    disk = obs.get("currentDBSizeMB")
    per_day = obs.get("licenseMBPerDay")
    first, last = _parse(obs.get("earliestEvent")), _parse(obs.get("latestEvent"))
    if not disk or not per_day or not first or not last or last <= first:
        return
    days = min((last - first).total_seconds() / 86400, 3650)
    # One misdated old event stretches the span: never beyond what the index keeps.
    keep = (e.get("properties") or {}).get("retentionDays")
    if isinstance(keep, (int, float)) and keep > 0:
        days = min(days, float(keep))
    # Splunk stores raw data compressed with its index files: about half the raw size.
    expected = per_day * days * 0.5
    if max(disk, expected) < DISK_INGEST_MIN_MB or days < 7:
        return
    if disk > expected * 5:
        what = f"holds {disk / 1024:,.1f} GB, about {disk / expected:,.0f} times what"
    elif disk < expected / 10:
        what = f"holds {disk / 1024:,.1f} GB, about 1/{expected / disk:,.0f} of what"
    else:
        return
    _check(
        checks,
        "diskIngestMismatch",
        "warning",
        f"It {what} {per_day:,.0f} MB a day over {days:,.0f} days would take (about half "
        "the raw size): data restored or copied in, a retention change, or data kept "
        "elsewhere",
    )


def _output_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A forwarding group that sends without TLS or without indexer acknowledgement.
    Only where the build read these settings (catalogs from before lack them)."""
    p = e.get("properties") or {}
    if p.get("kind") != "tcpout" or "useAck" not in p:
        return
    missing = []
    if not p.get("ssl"):
        missing.append("TLS (data and the forwarder's identity travel in clear)")
    if not p.get("useAck"):
        missing.append("acknowledgement (useACK: data in flight is lost if an indexer goes)")
    if p.get("ssl") and "verifyServerCert" in p:
        if not p.get("verifyServerCert"):
            missing.append(
                "checking the indexers' certificates (sslVerifyServerCert: a machine posing"
                " as an indexer can take the data)"
            )
        elif not p.get("checksServerName"):
            missing.append(
                "checking the certificate's name (sslCommonNameToCheck or sslAltNameToCheck:"
                " any certificate from the same authority is taken)"
            )
    if missing:
        msg = "Sends without " + " and without ".join(missing)
        _check(checks, "outputInsecure", "warning", msg)


def _input_ssl_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """An input taking data over SSL that does not ask senders for a certificate (TCP; HEC
    senders show a token instead), or that allows TLS older than 1.2. Only where the build
    read these settings."""
    p = e.get("properties") or {}
    if not p.get("ssl"):
        return
    reasons = []
    if p.get("kind") != "http" and p.get("requireClientCert") is False:
        reasons.append(
            "does not require a client certificate (requireClientCert): any machine that"
            " reaches the port can send data"
        )
    old = [v for v in allowed_tls(p.get("sslVersions")) or [] if v in OLD_TLS]
    if old:
        names = ", ".join(v.replace("ssl3", "SSL 3").replace("tls", "TLS ") for v in old)
        reasons.append(f"allows {names} (sslVersions = {p['sslVersions']})")
    if reasons:
        msg = "Takes data over SSL but " + " and ".join(reasons)
        _check(checks, "inputSslWeak", "warning", msg)


def _input_reading_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Inputs set to skip data (a file input's followTail, a Windows event log input's
    current_only), and Windows event log inputs that look up every event's accounts in
    Active Directory (evt_resolve_ad_obj)."""
    p = e.get("properties") or {}
    if p.get("followTail"):
        _check(
            checks,
            "inputSkipsData",
            "warning",
            "followTail = 1: only what is written after the input starts is read; what a"
            " file held before, or gained while Splunk was down, is never indexed",
        )
    if p.get("currentOnly"):
        _check(
            checks,
            "inputSkipsData",
            "warning",
            "current_only = 1: only events logged while the input runs are read; events"
            " logged while the forwarder was down or restarting are never indexed",
        )
    if p.get("evtResolveAdObj"):
        _check(
            checks,
            "winEventAdLookup",
            "warning",
            "evt_resolve_ad_obj = 1: every event's security IDs and GUIDs are looked up in"
            " Active Directory, which slows the forwarder on busy servers (domain"
            " controllers above all) and loads the directory",
        )


def _output_drop_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A tcpout group that drops events when its queue stays full (dropEventsOnQueueFull
    of 0 or more; -1, Splunk's default, waits)."""
    wait = (e.get("properties") or {}).get("dropEventsOnQueueFull")
    if isinstance(wait, int) and wait >= 0:
        _check(
            checks,
            "outputDropsEvents",
            "warning",
            f"dropEventsOnQueueFull = {wait}: when every indexer is unreachable or slow and"
            f" the output queue stays full {'at all' if wait == 0 else f'{wait} seconds'},"
            " events are dropped instead of waiting",
        )


def _search_heads(entities: list[dict[str, Any]]) -> set[Any]:
    """Stacks whose own server searches other Splunk servers (search peers)."""
    return {
        e.get("instance")
        for e in entities
        if e["type"] == "splunkServer"
        and not (e.get("properties") or {}).get("thisServer")
        and ((e.get("properties") or {}).get("observed") or {}).get("searchPeerStatus")
    }


def _event_inventory(entities: list[dict[str, Any]]) -> tuple[set[tuple[Any, str]], set[Any]]:
    """Indexes the sourcetype inventory (tstats, run across the search peers) saw events
    in, and the stacks where that inventory ran at all."""
    seen: set[tuple[Any, str]] = set()
    ran: set[Any] = set()
    for e in entities:
        if e["type"] != "sourcetype":
            continue
        by_index = ((e.get("properties") or {}).get("observed") or {}).get("eventsByIndex")
        if not isinstance(by_index, dict):
            continue
        ran.add(e.get("instance"))
        for ix, n in by_index.items():
            if isinstance(n, (int, float)) and n > 0:
                seen.add((e.get("instance"), ix))
    return seen, ran


def looks_empty(
    e: dict[str, Any],
    inventory: tuple[set[tuple[Any, str]], set[Any]],
    search_heads: set[Any],
) -> bool:
    """Whether an index counts no events (``totalEventCount`` 0 or unset) and nothing
    contradicts it. The count is the stack's own REST view: a search head with its own
    copy of indexes.conf counts 0 for indexes whose events live on the indexers. So an
    index the sourcetype inventory saw events in is not empty, and on a search head
    without that inventory the count alone says nothing."""
    obs = (e.get("properties") or {}).get("observed") or {}
    if obs.get("totalEventCount"):
        return False
    seen, ran = inventory
    inst = e.get("instance")
    if (inst, e["name"]) in seen:
        return False
    return not (inst in search_heads and inst not in ran)


def _index_unwritten_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    feeders: list[dict[str, Any]],
    readers: list[dict[str, Any]],
    checks: list[dict[str, str]],
    empty: bool = True,
) -> None:
    """An index with no events that inputs send to, or scheduled searches read.
    ``empty``: whether nothing else (the sourcetype inventory) saw events in it."""
    if obs.get("totalEventCount") != 0 or not empty or not (feeders or readers):
        return

    def names(es: list[dict[str, Any]]) -> str:
        shown = ", ".join(sorted(x["name"] for x in es)[:3])
        return shown + (f" and {len(es) - 3} more" if len(es) > 3 else "")

    # A HEC token that indexed events into it contradicts the empty count: say so rather than
    # "Empty" (the count may come from another indexer, or the events went to a namesake).
    hec = [
        (f, (f.get("usage") or {}).get("hecEvents"))
        for f in feeders
        if (f.get("properties") or {}).get("kind") == "http"
    ]
    sent = [(f, n) for f, n in hec if isinstance(n, (int, float)) and n > 0]
    if sent:
        total = sum(n for _, n in sent)
        one = len(sent) == 1
        _check(
            checks,
            "indexUnwritten",
            "warning",
            f"Counts no events, yet HTTP Event Collector token{'' if one else 's'} "
            f"{names([f for f, _ in sent])} indexed {total:,.0f} events into it: its count "
            "may come from another indexer or the events landed in another index of that name",
        )
        return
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
    owned: dict[tuple[Any, str], list[str]] | None = None,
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
    # Removing the account orphans its scheduled detections: Splunk stops running them, so
    # say so before anyone acts on this finding.
    mine = (owned or {}).get((e.get("instance"), e.get("name")), [])
    stops = ""
    if mine:
        one = len(mine) == 1
        listed = ", ".join(mine[:3]) + (f" and {len(mine) - 3} more" if len(mine) > 3 else "")
        stops = (
            f"; it owns {len(mine)} enabled detection{'' if one else 's'} ({listed}) that "
            f"stop{'s' if one else ''} running if the account is removed: give "
            f"{'it' if one else 'them'} another owner first"
        )
    _check(
        checks,
        "inactivePrivileged",
        "warning",
        f"{idle}, yet holds high-risk capabilities through {', '.join(roles)} ({shown}): "
        "remove the role or the account if it is not needed" + stops,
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


MONGO_ENGINES = ("wiredtiger", "mmapv1")


def _splunk_version(v: Any) -> tuple[int, ...]:
    """Splunk's version as numbers: 9.4.1, or 10.6.0.5 (four parts from 10.6)."""
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4])


def _platform_checks(
    e: dict[str, Any], obs: dict[str, Any], kv_collections: int, checks: list[dict[str, str]]
) -> None:
    """The instance itself: splunkd's health report, the license and the KV store."""
    features = obs.get("splunkdFeatures") or {}
    red = sorted(f for f, c in features.items() if c == "red")
    yellow = sorted(f for f, c in features.items() if c == "yellow")
    overall = str(obs.get("splunkdHealth") or "").lower()
    if not (red or yellow) and overall in ("red", "yellow"):
        _check(
            checks,
            "splunkdHealth",
            "critical" if overall == "red" else "warning",
            f"splunkd's health report is {overall}: open its health report (Settings, Health "
            "report manager) for the feature that is not green",
        )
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
            "license messages: "
            + ", ".join(
                f"{n} {k.split(' ', 1)[1].replace('_', ' ')} "
                f"{'error' if k.startswith('ERROR') else 'warning'}{'s' if n != 1 else ''}"
                for k, n in sorted(messages.items())
            )
        )
    if used and quota and used >= LICENSE_WARNING_RATIO * quota:
        lic.append(f"{used / 1024:,.1f} GB of the {quota / 1024:,.1f} GB daily quota used today")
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
    engine = str(obs.get("kvStoreEngine") or "").lower()
    if engine in MONGO_ENGINES and _splunk_version(obs.get("splunkVersion")) >= (10, 6):
        _check(
            checks,
            "kvStoreNotMigrated",
            "warning",
            f"Splunk {obs.get('splunkVersion')} but the KV store still runs on MongoDB "
            f"({obs.get('kvStoreEngine')}): its move to PostgreSQL was postponed or failed",
        )
    usage = e.get("usage") or {}
    certs = usage.get("defaultCertHostCount") or 0
    if certs:
        hosts = usage.get("defaultCertHosts") or []
        shown = ", ".join(hosts[:5]) + (f" and {certs - 5} more" if certs > 5 else "")
        _check(
            checks,
            "defaultCertificate",
            "warning",
            f"{certs} Splunk instance{'s' if certs != 1 else ''} ({shown}) "
            f"{'use' if certs != 1 else 'uses'} a certificate from Splunk's default "
            "certificate authority: replace it with your own before 1 March 2027",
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


# Objects whose searches use a lookup, named in its finding.
_LOOKUP_USERS = ("savedSearch", "correlationSearch", "dashboard")


def _lookup_missing_checks(
    e: dict[str, Any],
    users: list[dict[str, Any]],
    automatic: list[str],
    checks: list[dict[str, str]],
) -> None:
    """A lookup definition whose file (or KV store collection) is not there: every search,
    and every automatic lookup, using it fails with "lookup table ... does not exist"."""
    if e.get("disabled"):
        return
    gone = [
        r
        for r in (e.get("lineage") or {}).get("unresolved") or []
        if r.startswith(("lookup:", "kvCollection:"))
    ]
    if not gone:
        return
    what = "; ".join(f"{_label(r)} is not found" for r in gone)
    searches = sorted(
        {u["name"] for u in users if u["type"] in _LOOKUP_USERS and not u.get("disabled")}
    )
    used = []
    if automatic:
        used.append(f"automatic lookups apply it to every search of {', '.join(automatic[:5])}")
    if searches:
        shown = ", ".join(searches[:3]) + (
            f" and {len(searches) - 3} more" if len(searches) > 3 else ""
        )
        used.append(f"used by {shown}")
    _check(
        checks,
        "lookupMissingFile",
        "critical" if used else "warning",
        f"{what}: searches using this lookup fail with an error"
        + (f" ({'; '.join(used)})" if used else ""),
    )


def _automatic_lookup_missing_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """An automatic lookup whose lookup definition is not there: every search of its
    sourcetype shows an error, and the fields it should add are missing."""
    if e.get("disabled"):
        return
    gone = [r for r in (e.get("lineage") or {}).get("unresolved") or [] if r.startswith("lookup:")]
    if not gone:
        return
    names = ", ".join(r.partition(":")[2] for r in gone)
    st = (e.get("properties") or {}).get("stanza")
    _check(
        checks,
        "automaticLookupMissing",
        "warning",
        f"Applies the lookup {names}, which is not found: every search of "
        + (f"sourcetype {st}" if st else "its sourcetype")
        + " shows an error, and the fields it should add are missing",
    )


# --- data sources: parsing settings, made-up names, default index, duplicate monitors,
# blocked queues, gaps, indexes nobody reads, data thrown away ------------------------

# Sourcetypes Splunk ships rules for (pretrained), by name or prefix: their parsing is set.
PRETRAINED_SOURCETYPES = frozenset(
    {
        "access_combined",
        "access_combined_wcookie",
        "access_common",
        "apache_error",
        "cisco_syslog",
        "csv",
        "db2_diag",
        "exim_main",
        "exim_reject",
        "iis",
        "json",
        "_json",
        "linux_messages_syslog",
        "linux_secure",
        "log4j",
        "mysqld",
        "mysqld_bin",
        "mysqld_error",
        "nagios",
        "postfix_syslog",
        "psv",
        "sendmail_syslog",
        "snort",
        "syslog",
        "tsv",
        "w3c",
        "weblogic_stdout",
        "websphere_activity",
        "websphere_core",
        "websphere_trlog",
        "windows_snare_syslog",
        "wmi",
    }
)
PRETRAINED_PREFIXES = ("WinEventLog", "XmlWinEventLog", "WMI:", "Perfmon:", "osx_", "asterisk_")
# Splunk's defaults: a value equal to these is not a choice made for the data.
_DEFAULT_PARSING = {"MAX_TIMESTAMP_LOOKAHEAD": "128", "TRUNCATE": "10000"}
_DEFAULT_LINE_BREAKER = "([\\r\\n]+)"


def _typical_daily(obs: dict[str, Any]) -> float:
    """Events on a usual day: the median of the days with events (0 when none)."""
    counts = [c for c in (obs.get("dailyEvents") or {}).get("counts") or [] if c]
    return float(median(counts)) if counts else 0.0


def _recent_daily(obs: dict[str, Any]) -> float:
    """The usual day's events, for data still arriving (yesterday or today has events)."""
    counts = (obs.get("dailyEvents") or {}).get("counts") or []
    return _typical_daily(obs) if any(counts[-2:]) else 0.0


def _internal_only(obs: dict[str, Any]) -> bool:
    """Data only in Splunk's own indexes (_internal, _introspection...): its own logs."""
    ixs = list((obs.get("eventsByIndex") or {}).keys())
    return bool(ixs) and all(i.startswith("_") for i in ixs)


def _falsy(v: Any) -> bool:
    return str(v).strip().lower() in ("false", "0", "f", "no", "n")


def _parsing_settings_checks(
    e: dict[str, Any], obs: dict[str, Any], checks: list[dict[str, str]]
) -> None:
    """A busy sourcetype whose props say nothing about where events end or where their
    time is: Splunk guesses both for every event (slower, and it can merge, split or
    misdate them). Splunk's own and pretrained sourcetypes and summaries are left out."""
    name = e["name"]
    p = e.get("properties") or {}
    if (
        name in PRETRAINED_SOURCETYPES
        or name.startswith(PRETRAINED_PREFIXES)
        or name in SUMMARY_SOURCETYPES
        or name.startswith(("splunk", "stash"))
        or _UNCONFIGURED.search(name)
        or _internal_only(obs)
    ):
        return
    daily = _typical_daily(obs)
    if daily < PARSING_MIN_EVENTS_PER_DAY:
        return
    parsing = {k: str(v).strip() for k, v in (p.get("parsing") or {}).items() if v is not None}
    if parsing.get("INDEXED_EXTRACTIONS"):
        return  # structured data (CSV, JSON...): its format says where events end
    set_ = {
        "LINE_BREAKER": bool(parsing.get("LINE_BREAKER"))
        and parsing["LINE_BREAKER"] != _DEFAULT_LINE_BREAKER,
        "SHOULD_LINEMERGE = false": "SHOULD_LINEMERGE" in parsing
        and _falsy(parsing["SHOULD_LINEMERGE"]),
        "TIME_PREFIX": bool(parsing.get("TIME_PREFIX")),
        "TIME_FORMAT": bool(parsing.get("TIME_FORMAT")),
        **{
            k: bool(parsing.get(k)) and parsing[k] != default
            for k, default in _DEFAULT_PARSING.items()
        },
    }
    breaking = set_["LINE_BREAKER"] or set_["SHOULD_LINEMERGE = false"]
    timing = set_["TIME_PREFIX"] or set_["TIME_FORMAT"]
    if breaking and timing:
        return
    missing = [k for k, v in set_.items() if not v]
    lacks = " and ".join(
        [w for w, ok in (("line breaking", breaking), ("timestamp", timing)) if not ok]
    )
    where = (
        "its props set no " if p.get("definedIn") else "it has no props on this instance, so no "
    )
    _check(
        checks,
        "parsingSettings",
        "warning",
        f"About {daily:,.0f} events a day, but {where}{lacks} rules ({', '.join(missing)} "
        "not set): Splunk guesses for every event, which is slower and can merge, split or "
        "misdate events",
    )


# Names Splunk makes up for data whose input sets no sourcetype: "<file>-too_small" (too
# little to learn from) and "<name>-<n>" (a learned variant).
_UNCONFIGURED = re.compile(r"(-too_small|-\d{1,3})$")


def _unconfigured_checks(
    e: dict[str, Any], obs: dict[str, Any], checks: list[dict[str, str]]
) -> None:
    m = _UNCONFIGURED.search(e["name"])
    count = obs.get("eventCount") or sum((obs.get("dailyEvents") or {}).get("counts") or [])
    if not m or not count or _internal_only(obs):
        return
    why = (
        "a file too small to learn its format from"
        if m.group(1) == "-too_small"
        else "a variant Splunk learned from the file"
    )
    ixs = ", ".join(sorted(obs.get("eventsByIndex") or {}))
    _check(
        checks,
        "unconfiguredSourcetype",
        "warning",
        f"A sourcetype name Splunk made up ({why}): {count:,} events"
        + (f" in {ixs}" if ixs else "")
        + " come from an input that sets no sourcetype, so no props apply and searches "
        "cannot find them by a stable name",
    )


# Inputs that receive forwarded data (the forwarder sets the index) or have none to set.
# Inputs whose events never go to the default index: forwarded data keeps its own index,
# and Enterprise Security's manager inputs write to their own stores (threat intelligence,
# assets and identities, content imports), not to an index.
_NO_INDEX_KINDS = (
    "splunktcp",
    "splunktcp-ssl",
    "fschange",
    "threatlist",
    "threat_intelligence_manager",
    "threat_intelligence_reload",
    "identity_manager",
    "app_imports_update",
    "ess_content_importer",
    "data_model_manager",
    "es_installer",
)


def _sets_no_index(e: dict[str, Any]) -> bool:
    p = e.get("properties") or {}
    return (
        e["type"] == "input"
        and not e.get("disabled")
        and not p.get("deploymentApp")  # deployment apps: "main" stands in for unset there
        and p.get("kind") not in _NO_INDEX_KINDS
        and str(p.get("index") or "default").strip().lower() == "default"
        and not p.get("allowedIndexes")
    )


def _default_index_checks(
    e: dict[str, Any],
    daily: float,
    no_index: dict[Any, list[dict[str, Any]]],
    checks: list[dict[str, str]],
    named: dict[Any, list[dict[str, Any]]] | None = None,
) -> None:
    """main, the default index, takes data every day and inputs that set no index feed it:
    data meant for its own index (and its own access and retention) lands here. Inputs that
    name the default index outright are listed too."""
    inputs = no_index.get(e.get("instance")) or []
    by_name = [
        i
        for i in (named or {}).get(e.get("instance")) or []
        if str((i.get("properties") or {}).get("index") or "").lower() == e["name"].lower()
    ]
    if not inputs:
        if by_name:
            names = sorted(i.get("displayName") or i["name"] for i in by_name)
            shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
            one = len(names) == 1
            _check(
                checks,
                "defaultIndex",
                "warning",
                f"The default index takes about {daily:,.0f} events a day, and {len(names)} "
                f"input{'' if one else 's'} send{'s' if one else ''} here by name ({shown}): "
                "data meant for its own index, access and retention is mixed in",
            )
        return
    names = sorted(i.get("displayName") or i["name"] for i in inputs)
    shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
    one = len(names) == 1
    _check(
        checks,
        "defaultIndex",
        "warning",
        f"The default index takes about {daily:,.0f} events a day, and {len(names)} "
        f"input{'' if one else 's'} that set{'s' if one else ''} no index send{'s' if one else ''} "
        f"here ({shown})"
        + (
            f", and {len(by_name)} more name it outright "
            f"({', '.join(sorted(i.get('displayName') or i['name'] for i in by_name)[:3])}"
            f"{' and more' if len(by_name) > 3 else ''})"
            if by_name
            else ""
        )
        + ": data meant for its own index, access and retention is mixed in",
    )


def _monitor_path(e: dict[str, Any]) -> str | None:
    p = e.get("properties") or {}
    if p.get("kind") != "monitor":
        return None
    stanza = str(p.get("stanza") or e["name"])
    _, sep, path = stanza.partition("://")
    if not sep or not path:
        return None
    path = path.replace("\\", "/").rstrip("/")
    return path.lower() if len(path) > 1 and path[1] == ":" else path  # Windows: any case


def _covers(a: str, b: str) -> bool:
    """Whether monitoring path ``a`` reads the files of path ``b`` (or ``b`` itself)."""
    from fnmatch import fnmatchcase

    if a == b or b.startswith(a + "/"):
        return True
    if any(c in a for c in "*?[") or "..." in a:
        pattern = a.replace("...", "*")
        return fnmatchcase(b, pattern) or fnmatchcase(b, pattern + "/*")
    return False


def duplicate_monitors(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[str]]:
    """Enabled monitor inputs whose paths overlap on the same machines: this instance's own
    inputs, and deployment apps' inputs where the apps go to a common server class or
    client. Inputs with file filters (whitelist, blacklist) are left out: they may read
    different files under one path. Input id -> the names of the inputs it overlaps."""
    by_id = {e["id"]: e for e in entities}
    reach: dict[str, set[str]] = defaultdict(set)  # deployment app id -> classes, clients
    app_ids = {
        (e.get("instance"), e["name"]): e["id"] for e in entities if e["type"] == "deploymentApp"
    }
    for x in edges:
        f, t = by_id.get(x["from"]), by_id.get(x["to"])
        if x["type"] != "deploys" or not f or not t:
            continue
        if f["type"] == "serverClass" and t["type"] == "deploymentApp":
            reach[t["id"]].add(f["id"])
        elif f["type"] == "deploymentApp" and t["type"] == "deploymentClient":
            reach[f["id"]].add(t["id"])
    groups: dict[Any, list[tuple[dict[str, Any], str, str | None]]] = defaultdict(list)
    for e in entities:
        p = e.get("properties") or {}
        path = _monitor_path(e) if e["type"] == "input" else None
        if not path or e.get("disabled") or p.get("whitelist") or p.get("blacklist"):
            continue
        app = p.get("deploymentApp")
        groups[e.get("instance")].append(
            (e, path, app_ids.get((e.get("instance"), app)) if app else None)
        )
    out: dict[str, list[str]] = defaultdict(list)
    for items in groups.values():
        for i, (a, pa, da) in enumerate(items):
            for b, pb, db in items[i + 1 :]:
                same_hosts = (da is None and db is None) or (
                    da is not None
                    and db is not None
                    and (da == db or bool(reach.get(da, set()) & reach.get(db, set())))
                )
                if same_hosts and (_covers(pa, pb) or _covers(pb, pa)):
                    out[a["id"]].append(b.get("displayName") or b["name"])
                    out[b["id"]].append(a.get("displayName") or a["name"])
    return out


def _queue_checks(e: dict[str, Any], u: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Queues on this host that were blocked: data waits on the forwarder or indexer, is
    delayed, and is lost when the source does not wait (network inputs, rotated files)."""
    blocked = u.get("queueBlocked") or {}
    days = _days(u.get("queueWindow")) or HEALTH_WINDOW_DAYS
    samples = days * 86400 / QUEUE_SAMPLE_SECS  # one sample per queue every 30 seconds
    shares = {q: n / samples for q, n in blocked.items() if n}
    worst = max(shares.values(), default=0)
    if worst < QUEUE_BLOCKED_WARNING_RATIO:
        return
    # In pipeline order: a blocked queue backs up every queue before it, so the last one
    # blocked (furthest along) is where to look first.
    ordered = sorted(shares.items(), key=lambda x: (_queue_stage(x[0]), x[0]))
    detail = ", ".join(f"{q} {r:.0%}" if r >= 0.01 else f"{q} under 1%" for q, r in ordered)
    real = [q for q, r in ordered if r >= 0.01]
    cause = (
        f"; {real[-1]}, furthest along, is the likely bottleneck"
        f"{' (the receivers or the network)' if _queue_stage(real[-1]) >= 5 else ''}"
        if len(real) > 1
        else ""
    )
    _check(
        checks,
        "queueBlocked",
        "critical" if worst >= QUEUE_BLOCKED_CRITICAL_RATIO else "warning",
        f"Queues blocked part of the time in {_window(u.get('queueWindow') or '-7d')} "
        f"({detail}{cause}): data from here is delayed, and lost where the source cannot wait",
    )


_QUEUE_STAGES = ("parsing", "agg", "typing", "ruleset", "index")


def _queue_stage(name: str) -> int:
    """Where a queue sits in Splunk's pipeline: parsing, aggregation, typing, ruleset, index,
    then output (tcpout); unknown queues first."""
    n = name.lower()
    if n.startswith("tcpout") or "output" in n:
        return 5
    for i, stage in enumerate(_QUEUE_STAGES):
        if n.startswith(stage):
            return i
    return -1


def _gap_checks(e: dict[str, Any], obs: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A sourcetype that sends nearly every hour, with hours-long gaps that ended: data that
    stopped and came back (a forwarder restart, a full queue, a source that hung)."""
    g = obs.get("hourlyGaps") or {}
    active, span = g.get("activeHours") or 0, g.get("spanHours") or 0
    # The hours measured name the window when they cover more than the setting says.
    days = _days(g.get("window"))
    window = (
        f"the last {span / 24:.0f} days"
        if days and span > days * 24 + 1
        else _window(g.get("window") or "-7d")
    )
    if e["name"] in SUMMARY_SOURCETYPES or span < 24 or active < DATA_GAP_REGULAR_RATIO * span:
        return
    long = {int(h): n for h, n in (g.get("gaps") or {}).items() if int(h) >= DATA_GAP_HOURS}
    if not long:
        return
    n = sum(long.values())
    _check(
        checks,
        "dataGaps",
        "warning",
        f"Sends data in {active / span:.0%} of hours, yet stopped {n} time{'s' if n != 1 else ''} "
        f"for {DATA_GAP_HOURS} hours or more in {window} (longest "
        f"{max(long)} hours) and then resumed: events from those hours may be missing",
    )


def _null_queue_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    transforms: dict[tuple[Any, Any, str], dict[str, Any]],
    checks: list[dict[str, str]],
) -> None:
    """A sourcetype whose index-time rules send every event to nullQueue (a catch-all
    REGEX) and keep none back: it is read, sent and parsed, then thrown away. Only when
    the share dropped is known to be everything: no rule sends events back to the index
    queue and none of its events were indexed. Partial drops are not judged: how much they
    drop is not measured."""
    rules = (e.get("properties") or {}).get("indexTime") or []
    if not rules or obs.get("eventCount") or _typical_daily(obs):
        return
    if any("keep" in (r.get("actions") or []) for r in rules):
        return
    catch_all = {"", ".", ".*", "^", "^.*", "^.*$", "(.)", "(.*)", "[\\s\\S]"}
    for r in rules:
        if "drop" not in (r.get("actions") or []):
            continue
        t = transforms.get((e.get("instance"), r.get("app"), r.get("transform") or ""))
        tp = (t or {}).get("properties") or {}
        if t and not tp.get("INGEST_EVAL") and str(tp.get("REGEX") or "").strip() in catch_all:
            _check(
                checks,
                "nullQueued",
                "warning",
                f"Every event is thrown away at index time: {r['transform']} "
                f"({r.get('rule')}) sends all of them to nullQueue and no rule keeps any. "
                "The data is still read, sent and parsed",
            )
            return


def index_readers(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Who reads each object (enabled sources of reads and uses edges), and which searches
    write to each object (writes edges from searches)."""
    by_id = {e["id"]: e for e in entities}
    readers: dict[str, set[str]] = defaultdict(set)
    writers: dict[str, set[str]] = defaultdict(set)
    for x in edges:
        src = by_id.get(x["from"])
        if not src or src.get("disabled"):
            continue
        if x["type"] in ("reads", "uses"):
            readers[x["to"]].add(src["id"])
        elif x["type"] == "writes" and src["type"] in SEARCH_TYPES:
            writers[x["to"]].add(src["id"])
    return readers, writers


SEARCH_TYPES = ("savedSearch", "correlationSearch", "scheduledView", "adhocSearch")


def _index_unread_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    readers: dict[str, set[str]],
    sourcetype_ids: list[str],
    writers: set[str],
    checks: list[dict[str, str]],
) -> None:
    """An index that takes data every day that nothing reads: no search, dashboard,
    detection or data model in the catalog names it or its sourcetypes, and no one searched
    it in the usage window. Its license and storage buy nothing."""
    if e["name"].startswith("_") or writers or (e.get("usage") or {}).get("adhocSearches"):
        return
    daily = _recent_daily(obs)
    if not daily or readers.get(e["id"]):
        return
    if any(readers.get(s) for s in sourcetype_ids):
        return
    _check(
        checks,
        "indexUnread",
        "warning",
        f"Takes about {daily:,.0f} events a day, but nothing in the catalog reads it (no "
        "search, dashboard, detection or data model) and no one searched it in the usage "
        "window: its license and storage buy nothing",
    )


# --- scheduled searches: alerts nobody hears, failed actions, overlapping windows,
# duplicates, costly SPL, results nobody reads, disabled searches loaded, long-kept results


def _alert_no_action_checks(
    e: dict[str, Any], consumed: bool, checks: list[dict[str, str]]
) -> None:
    """An alert with no action that is not tracked in Triggered Alerts: when it fires,
    nothing happens and nothing shows it."""
    p = e.get("properties") or {}
    if e["type"] != "savedSearch" or not is_alert(e) or p.get("alertTrack") is not False:
        return
    if p.get("actions") or p.get("soarLabels") or p.get("soarPlaybooks") or consumed:
        return
    _check(
        checks,
        "alertNoAction",
        "warning",
        "An alert with no action (no email, webhook, script or other action) and not listed "
        "in Triggered Alerts (alert.track is off): when it fires, nobody is told",
    )


def _risk_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Risk-based alerting that cannot add to anyone's risk: a risk action naming no risk
    object, or a risk object with no score (or 0)."""
    p = e.get("properties") or {}
    if not p.get("createsRisk"):
        return
    objects = [r for r in p.get("riskObjects") or [] if isinstance(r, dict)]
    if not objects:
        _check(
            checks,
            "riskNoObject",
            "warning",
            "Creates risk events but names no risk object: the events are not attributed to "
            "any user or system, so no risk score builds up and no risk incident rule fires",
        )
        return
    unscored = [
        f"{r.get('field')}" + (f" ({r['type']})" if r.get("type") else "")
        for r in objects
        if not r.get("score")
    ]
    if unscored:
        _check(
            checks,
            "riskNoScore",
            "warning",
            "Risk object with no score (or 0): "
            + ", ".join(unscored)
            + "; its risk events add nothing to the object's risk score",
        )


# Alert actions by the name people know them by (the Splunk App for SOAR's).
_ACTION_NAMES = {
    "sendtophantom": "Send to SOAR",
    "runplaybook": "Run playbook in SOAR",
    "sendtophantom_cam": "Send to SOAR",
}


def _action_failure_checks(
    e: dict[str, Any], u: dict[str, Any], checks: list[dict[str, str]]
) -> None:
    window = _window(u.get("alertActionWindow") or f"-{HEALTH_WINDOW_DAYS}d")
    if e["type"] == "adaptiveResponseAction":
        n = u.get("actionFailures") or 0
        if not n:
            return
        k = u.get("actionFailedSearches") or 0
        named = (
            f" ({k} search{'' if k == 1 else 'es'} named in the log; each search's page counts "
            "the failures tied to it, so they can add up to fewer)"
            if k
            else " (the log does not name the searches)"
        )
        _check(
            checks,
            "alertActionFailed",
            "critical",
            f"Failed {n:,} time{'s' if n != 1 else ''} in {window}{named}: alerts fired but "
            "this action did not deliver them",
        )
        return
    failures = u.get("alertActionFailures") or {}
    if not failures:
        return
    detail = ", ".join(
        f"{_ACTION_NAMES.get(a, a)} {n:,} time{'s' if n != 1 else ''}"
        for a, n in sorted(failures.items(), key=lambda x: -x[1])
    )
    _check(
        checks,
        "alertActionFailed",
        "critical",
        f"Its alert actions failed in {window}: {detail}. It fired, but those who should "
        "have been told were not",
    )


# Splunk's error codes for a lookup, in words.
_UP_STATES = frozenset({"up", "healthy", "ok", "green"})


def _version_key(v: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4])


def _cluster_checks(
    e: dict[str, Any], peers: list[dict[str, Any]], checks: list[dict[str, str]]
) -> None:
    """An indexer cluster manager: replication and search factors not met (copies missing,
    so a peer lost loses data or searches miss it), and peers on different versions from
    each other or newer than the manager (Splunk needs the manager at or above its peers)."""
    state = ((e.get("properties") or {}).get("observed") or {}).get("indexerCluster") or {}
    if not state:
        return
    short = []
    if state.get("replicationFactorMet") is False:
        short.append(f"replication factor ({state.get('replicationFactor', '?')}) not met")
    if state.get("searchFactorMet") is False:
        short.append(f"search factor ({state.get('searchFactor', '?')}) not met")
    if short:
        _check(
            checks,
            "clusterFactorsNotMet",
            "critical",
            f"Indexer cluster {state.get('label') or ''}: ".replace(" :", ":")
            + " and ".join(short)
            + ": some buckets lack their copies, so losing a peer can lose data or leave "
            "searches short"
            + (" (maintenance mode is on)" if state.get("maintenanceMode") else ""),
        )
    versions = {
        str(p["name"]): str((p.get("properties") or {}).get("version"))
        for p in peers
        if (p.get("properties") or {}).get("version")
    }
    mine = (e.get("properties") or {}).get("version")
    distinct = sorted(set(versions.values()), key=_version_key)
    newer = [n for n, v in versions.items() if mine and _version_key(v) > _version_key(mine)]
    if len(distinct) > 1 or newer:
        listed = ", ".join(f"{n} {v}" for n, v in sorted(versions.items()))
        _check(
            checks,
            "peerVersionSkew",
            "warning",
            f"Peers run different Splunk versions ({listed}; manager {mine or 'unknown'})"
            + (": peers newer than the manager" if newer else "")
            + ": Splunk expects all peers on one version and the manager at or above them",
        )


def _server_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """A Splunk server as the stack that reached it sees it: down or not searchable as a
    search peer, indexer cluster peer or search head cluster member, and splunkd's own
    health report."""
    obs = (e.get("properties") or {}).get("observed") or {}
    down = []
    for key, what in (
        ("searchPeerStatus", "search peer"),
        ("clusterPeerStatus", "indexer cluster peer"),
        ("shcStatus", "search head cluster member"),
    ):
        state = obs.get(key)
        if state and str(state).lower() not in _UP_STATES:
            down.append(f"as a {what}: {state}")
    if obs.get("searchPeerDisabled"):
        down.append("as a search peer: disabled")
    if obs.get("searchable") is False:
        down.append("its indexer cluster copies are not searchable")
    if down:
        _check(
            checks,
            "serverDown",
            "critical",
            "Not working as the stack that reached it expects ("
            + "; ".join(down)
            + "): searches can miss its data, or its cluster runs short",
        )
    health = str(obs.get("health") or "").lower()
    features = obs.get("healthFeatures") or {}
    red = sorted(f for f, c in features.items() if c == "red")
    yellow = sorted(f for f, c in features.items() if c == "yellow")
    if health in ("red", "yellow") or red or yellow:
        named = "; ".join(
            [f"red: {', '.join(red)}"] * bool(red) + [f"yellow: {', '.join(yellow)}"] * bool(yellow)
        )
        _check(
            checks,
            "serverHealth",
            "critical" if health == "red" or red else "warning",
            # The features carry their colours; the overall colour only when none is named.
            f"splunkd's health report: {named}"
            if named
            else f"splunkd's health report is {health}: open the server's health report "
            "(Settings, Health report manager) for the feature that is not green",
        )


_FILE_REASONS = {
    "permission": ("Splunk may not read", "permission denied"),
    "checksum": (
        "left unread",
        "they start like a file already read: set crcSalt = <SOURCE> or a larger initCrcLength",
    ),
    "error": ("had read errors", None),
}


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _input_error_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Errors splunkd logged for an input's script or the files it reads (or, on the
    instance, for scripts and files no input in the catalog matched): the input feeds
    less than it should, or nothing."""
    obs = (e.get("properties") or {}).get("observed") or {}
    window = _window(obs.get("inputErrorsWindow") or f"-{HEALTH_WINDOW_DAYS}d")
    scripts = obs.get("scriptErrors") or []
    if scripts and not e.get("disabled"):
        stopped = any(r.get("notStarted") for r in scripts)
        if e["type"] == "instance":
            shown = [
                f"{r.get('app') + '/' if r.get('app') else ''}{r.get('script')} "
                f"({_plural(r.get('errors') or 0, 'error')})"
                for r in sorted(scripts, key=lambda r: -(r.get("errors") or 0))
            ]
            text = (
                f"Scripts no input in the catalog runs logged errors in {window}: "
                + ", ".join(shown[:5])
                + (f", and {len(shown) - 5} more" if len(shown) > 5 else "")
            )
        else:
            r = scripts[0]
            errors = sum(x.get("errors") or 0 for x in scripts)
            hosts = max(x.get("hosts") or 0 for x in scripts)
            text = (
                f"Its script {r.get('script')} "
                + ("could not be started" if stopped else "logged errors")
                + f" in {window}: {_plural(errors, 'error')}"
                + (f" on {_plural(hosts, 'host')}" if hosts else "")
                + ". It may be sending less than it should, or nothing"
            )
        _check(checks, "scriptErrors", "critical" if stopped else "warning", text)
    files = obs.get("fileErrors") or {}
    if files and not e.get("disabled"):
        parts = []
        for reason, (said, why) in _FILE_REASONS.items():
            if a := files.get(reason):
                parts.append(
                    f"{_plural(a.get('files') or 0, 'file')} {said}"
                    + (f" ({why})" if why else "")
                    + (f" on {_plural(a['hosts'], 'host')}" if a.get("hosts") else "")
                )
        where = "Files it reads" if e["type"] == "input" else "Files no input in the catalog reads"
        _check(
            checks,
            "fileErrors",
            "critical" if "permission" in files else "warning",
            f"{where} could not all be read in {window}: "
            + "; ".join(parts)
            + ". Their events are missing from its index",
        )
    _ms_addon_error_checks(e, checks, window)


# What each kind of Microsoft add-on error means, and whether it stops collection.
MS_ERROR_WORDS: dict[str, tuple[str, bool]] = {
    "auth": (
        "authentication (Entra ID sign-in failed: client secret or certificate "
        "expired or wrong, or the app registration removed)",
        True,
    ),
    "permission": (
        "permission (an API permission or admin consent missing, or no role on the resource)",
        True,
    ),
    "throttled": ("throttling (Microsoft limited the request rate)", False),
    "eventHub": (
        "Event Hub checkpoint or partition (a consumer group shared, a lease "
        "lost, or the checkpoint store unreachable)",
        False,
    ),
    "network": ("network (time-outs, proxy or TLS)", False),
    "other": ("other", False),
}


def _ms_addon_error_checks(e: dict[str, Any], checks: list[dict[str, str]], window: str) -> None:
    """Errors a Microsoft add-on logged for an input (or, on the instance, errors no
    catalogued input matched): authentication and permission errors stop collection."""
    obs = (e.get("properties") or {}).get("observed") or {}
    errs = obs.get("addOnErrors") or {}
    if not errs or e.get("disabled"):
        return
    if e["type"] == "instance":
        flat: dict[str, dict[str, Any]] = {}
        for kinds in errs.values():
            for k, a in kinds.items():
                f = flat.setdefault(k, {"errors": 0})
                f["errors"] += a.get("errors") or 0
        lead = (
            f"Microsoft add-ons ({', '.join(sorted(errs))}) logged errors "
            f"no catalogued input matched in {window}: "
        )
        kinds = flat
    else:
        lead = f"Its add-on logged errors for it in {window}: "
        kinds = errs
    stops = any(MS_ERROR_WORDS.get(k, ("", False))[1] for k in kinds)
    parts = [
        f"{_plural(a.get('errors') or 0, 'error')} of {MS_ERROR_WORDS.get(k, (k, False))[0]}"
        for k, a in sorted(kinds.items(), key=lambda kv: -(kv[1].get("errors") or 0))
    ]
    _check(
        checks,
        "addOnErrors",
        "critical" if stops else "warning",
        lead
        + "; ".join(parts)
        + (
            ". It collects nothing until this is fixed"
            if stops and e["type"] == "input"
            else ". It may be collecting less than it should"
        ),
    )


_LOOKUP_REASONS = {
    "LOOKUP:TABLE_NOT_EXIST_OR_NOT_AVAILABLE": "does not exist or is not available",
    "INPUT_CSV:INVALID_LOOKUP_TABLE_TYPE": "is not there (or is not a CSV or KV store lookup)",
    "LOOKUP:INVALID_LOOKUP": "could not be set up",
}


def _lookup_error_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    """Scheduled runs that failed on a lookup (Splunk's search messages log): the
    scheduler may count them as successes, yet the search returned nothing useful."""
    obs = (e.get("properties") or {}).get("observed") or {}
    errors = obs.get("lookupErrors") or []
    if not errors or e.get("disabled"):
        return
    # Per lookup: the most telling reason (a missing table also logs "could not be set
    # up"), and the most runs of any of its reasons.
    order = list(_LOOKUP_REASONS)
    runs: dict[str, int] = {}
    reason: dict[str, str] = {}
    for r in errors:
        name = r.get("lookup") or ""
        runs[name] = max(runs.get(name, 0), r.get("runs") or 0)
        key = r.get("reason") or ""
        rank = order.index(key) if key in order else len(order)
        if name not in reason or rank < (
            order.index(reason[name]) if reason[name] in order else len(order)
        ):
            reason[name] = key
    parts = []
    for name in sorted(runs, key=lambda n: -runs[n]):
        said = _LOOKUP_REASONS.get(reason[name]) or f"failed ({reason[name]})"
        n = runs[name]
        parts.append(
            f"{f'lookup {name}' if name else 'a lookup'} {said} ({n:,} run{'s' if n != 1 else ''})"
        )
    window = _window(obs.get("lookupErrorsWindow") or f"-{HEALTH_WINDOW_DAYS}d")
    detection = e["type"] == "correlationSearch"
    _check(
        checks,
        "lookupErrors",
        "critical" if detection else "warning",
        f"Scheduled runs failed on lookups in {window}: "
        + "; ".join(parts[:5])
        + (f"; and {len(parts) - 5} more" if len(parts) > 5 else "")
        + (
            ". It can stay quiet when it should fire"
            if detection
            else ". Its results and alerts are missing what the lookup adds, or the run stopped"
        ),
    )


def _ttl_secs(ttl: Any, interval: float | None) -> float | None:
    """dispatch.ttl in seconds: "600", or "2p" (two schedule periods)."""
    v = str(ttl or "").strip().lower()
    if v.endswith("p"):
        n = v[:-1]
        return float(n) * interval if n.isdigit() and interval else None
    return float(v) if v.isdigit() else None


def _dispatch_ttl_checks(
    e: dict[str, Any], interval: float | None, checks: list[dict[str, str]]
) -> None:
    """A search that runs often and keeps each run's results for long: many result sets
    sit on the search head's disk at once and count against the owner's disk quota."""
    p = e.get("properties") or {}
    ttl = p.get("dispatchTtl")
    rate = (runs_per_day(p.get("cronSchedule")) or 0) if ttl else 0
    secs = _ttl_secs(ttl, interval or (86400 / rate if rate else None))
    if not secs or rate < DISPATCH_TTL_MIN_RUNS_PER_DAY or secs <= DISPATCH_TTL_LONG_SECS:
        return
    kept = rate * secs / 86400
    _check(
        checks,
        "dispatchTtlLong",
        "warning",
        f"Keeps each run's results for {_dur(secs)} (dispatch.ttl = {ttl}) and runs about "
        f"{rate:,.0f} times a day: some {kept:,.0f} result sets are kept on disk at once, "
        "counting against the owner's disk quota",
    )


def _normal_spl(spl: str) -> str:
    from .spl import strip_comments

    return " ".join(strip_comments(spl or "").split())


def duplicate_scheduled(entities: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Enabled scheduled searches with the same SPL (comments and spacing aside), schedule
    and time range on one stack: search id -> the others."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        if e["type"] != "savedSearch" and e["type"] != "correlationSearch":
            continue
        p = e.get("properties") or {}
        if (
            e.get("disabled")
            or not p.get("isScheduled")
            or not (spl := _normal_spl(p.get("search") or ""))
        ):
            continue
        key = (
            e.get("instance"),
            spl,
            " ".join(str(p.get("cronSchedule") or "").split()),
            str(p.get("earliestTime") or ""),
            str(p.get("latestTime") or ""),
        )
        groups[key].append(e)
    return {
        e["id"]: [o for o in group if o is not e]
        for group in groups.values()
        if len(group) > 1
        for e in group
    }


def _duplicate_checks(others: list[dict[str, Any]], checks: list[dict[str, str]]) -> None:
    if not others:
        return
    names = "; ".join(
        f"{o['name']}" + (f" (app {o['app']})" if o.get("app") else "") for o in others[:3]
    )
    _check(
        checks,
        "duplicateScheduled",
        "warning",
        f"Runs the same search on the same schedule and time range as {names}: the work is "
        "done twice (and an alert fires twice)",
    )


def _costly_checks(e: dict[str, Any], checks: list[dict[str, str]]) -> None:
    from .spl import costly_patterns

    found = costly_patterns((e.get("properties") or {}).get("search") or "")
    if found:
        _check(
            checks,
            "costlySpl",
            "warning",
            "Costly SPL on every run: " + "; ".join(found),
        )


def _results_unread_checks(
    e: dict[str, Any],
    targets: list[dict[str, Any]],
    checks: list[dict[str, str]],
) -> None:
    if not targets:
        return
    what = ", ".join(
        f"{'index' if t['type'] == 'index' else 'lookup'} {t['name']}" for t in targets[:3]
    )
    _check(
        checks,
        "resultsUnread",
        "warning",
        f"Writes its results to {what} on every run, but nothing in the catalog reads "
        f"{'it' if len(targets) == 1 else 'them'} and no one searched "
        f"{'it' if len(targets) == 1 else 'them'} in the usage window",
    )


def _uses_disabled_checks(loaded: list[dict[str, Any]], checks: list[dict[str, str]]) -> None:
    if not loaded:
        return
    names = ", ".join(sorted({x["name"] for x in loaded})[:3])
    one = len(loaded) == 1
    _check(
        checks,
        "usesDisabledSearch",
        "warning",
        f"Loads the saved search{'' if one else 'es'} {names}, which "
        f"{'is' if one else 'are'} disabled: what it shows is empty or out of date",
    )


DESCRIPTION_COPY_MIN = 40


def detection_metadata_checks(
    entities: list[dict[str, Any]],
) -> dict[str, list[dict[str, str]]]:
    """Copy-paste slips in enabled detections' metadata: a finding title that names another
    detection (the analyst reads the wrong name), and a description shared word for word
    with another detection on the same stack (it says what the other one does)."""
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    dets = [e for e in entities if e["type"] == "correlationSearch" and not e.get("disabled")]
    names: dict[Any, list[str]] = defaultdict(list)
    for e in entities:
        if e["type"] == "correlationSearch":
            names[e.get("instance")].append(e["name"])
    for e in dets:
        title = str((e.get("properties") or {}).get("notableTitle") or "")
        if not title:
            continue
        low = title.lower()
        own = e["name"].lower()
        others = [
            n
            for n in names[e.get("instance")]
            if n.lower() != own and len(n) >= 8 and n.lower() in low and n.lower() not in own
        ]
        if others:
            _check(
                found[e["id"]],
                "notableTitleOther",
                "warning",
                f"Its finding title names another detection ({', '.join(sorted(others)[:3])}): "
                "analysts will read its findings as that one's",
            )
    by_text: dict[tuple[Any, str], list[dict[str, Any]]] = defaultdict(list)
    for e in dets:
        text = " ".join(str(e.get("description") or "").split()).lower()
        if len(text) >= DESCRIPTION_COPY_MIN:
            by_text[(e.get("instance"), text)].append(e)
    for group in by_text.values():
        if len(group) < 2:
            continue
        for e in group:
            # Not its own copies (the same detection cloned into another app).
            others = sorted({x["name"] for x in group if x["name"] != e["name"]})
            if not others:
                continue
            _check(
                found[e["id"]],
                "descriptionCopied",
                "warning",
                f"Same description as {', '.join(others[:3])}"
                + (f" and {len(others) - 3} more" if len(others) > 3 else "")
                + ": it may describe another detection",
            )
    return found


def _disabled_health(e: dict[str, Any]) -> None:
    """A disabled object gets no checks, except a disabled HEC token someone still sends
    to (their data is lost) and a disabled metric alert (its metrics are not watched)."""
    e.pop("health", None)
    sent = (e.get("usage") or {}).get("hecRequestsToDisabled")
    if sent:
        msg = f"{sent:,} requests sent to this disabled token were refused"
        e["health"] = {
            "status": "warning",
            "checks": [{"check": "hecDisabledInUse", "status": "warning", "message": msg}],
        }
    if e.get("type") == "metricAlert":
        _metric_alert_disabled(e)


def _forwarder_silent_checks(obs: dict[str, Any], as_of: datetime, checks: list) -> None:
    age = _age_hours(as_of, obs.get("lastSeen"))
    if age is not None and age > FORWARDER_SILENT_HOURS:
        _check(
            checks,
            "silent",
            "warning" if age < 24 else "critical",
            f"Last data {_fmt_age(age)} ago",
        )


def _deployment_client_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    as_of: datetime,
    app_sums: dict[tuple[Any, str], str],
    checks: list,
) -> None:
    """Phone-home age, apps that failed to install, and apps older than the deployment
    server's copy (``app_sums``: each deployment app's checksum there)."""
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
            f"{a} ({why[a]['reason']})" if (why.get(a) or {}).get("reason") else a for a in failed
        ]
        _check(checks, "deployment", "warning", f"Apps not installed: {', '.join(parts)}")
    behind = sorted(
        a
        for a, got in (obs.get("appChecksums") or {}).items()
        if a not in failed
        and (app_now := app_sums.get((e.get("instance"), a))) is not None
        and app_now != got
    )
    if behind:
        shown = ", ".join(behind[:8]) + (f" and {len(behind) - 8} more" if len(behind) > 8 else "")
        _check(
            checks,
            "clientAppOutdated",
            "warning",
            f"Runs an older copy of {len(behind)} app{'s' if len(behind) != 1 else ''} "
            f"than the deployment server has: {shown} (its checksum differs: not yet "
            "taken, or changed on the client)",
        )


def _input_index_checks(
    e: dict[str, Any],
    default_ix: dict[Any, dict[str, Any]],
    main_daily: dict[Any, float],
    overlaps: dict[str, list[str]],
    checks: list,
) -> None:
    """An input that sets no index (its data lands in the default index), and one that reads
    the files another monitor input reads."""
    if _sets_no_index(e) and main_daily.get(e.get("instance")):
        _check(
            checks,
            "defaultIndex",
            "warning",
            f"Sets no index: its data goes to {default_ix[e.get('instance')]['name']}, "
            "the default index, mixed with whatever else lands there and readable by "
            "every role that can search it",
        )
    if overlaps.get(e["id"]):
        others = sorted(set(overlaps[e["id"]]))
        _check(
            checks,
            "duplicateMonitor",
            "warning",
            f"Reads files another monitor input on the same machines also reads "
            f"({', '.join(others[:3])}): the same events can be indexed twice, or "
            "with the other input's index and sourcetype",
        )


def _deployment_app_checks(e: dict[str, Any], checks: list) -> None:
    dp = e.get("properties") or {}
    if dp.get("serverClassCount") == 0 and dp.get("clientCount") == 0:
        _check(
            checks,
            "deploymentAppUnused",
            "warning",
            "In no server class and on no client: nothing deploys it (remove it, or "
            "add it to a server class)",
        )
    workloads = (dp.get("manifest") or {}).get("targetWorkloads")
    if (
        workloads
        and dp.get("clientCount")
        and not {"_forwarders", "*"} & {str(w) for w in workloads}
    ):
        _check(
            checks,
            "deploymentAppWorkload",
            "warning",
            f"Its app.manifest says it is for {', '.join(workloads)}, not forwarders, "
            f"yet it goes to {dp['clientCount']} deployment client"
            f"{'s' if dp['clientCount'] != 1 else ''}",
        )


def _splunk_server_checks(
    e: dict[str, Any], entities: list[dict[str, Any]], searches_peers: set[Any], checks: list
) -> None:
    """A Splunk server's own checks, its indexer cluster's (against the other members on its
    stack) and, on a stack that searches peers, whether a search head indexes."""
    _server_checks(e, checks)
    obs_ = (e.get("properties") or {}).get("observed") or {}
    label = (obs_.get("indexerCluster") or {}).get("label")
    if label:
        _cluster_checks(
            e,
            [
                p
                for p in entities
                if p["type"] == "splunkServer"
                and p.get("instance") == e.get("instance")
                and p is not e
                and (p.get("properties") or {}).get("clusterLabel") == label
            ],
            checks,
        )
    if e.get("instance") in searches_peers:
        _search_head_indexing_checks(e, checks)


def _script_missing_checks(e: dict[str, Any], checks: list) -> None:
    _check(
        checks,
        "scriptMissing",
        "warning",
        f"Runs {e['properties']['scriptMissing']}, which its deployment app does not "
        "have: the input fails on every client",
    )


def _ari_source_checks(e: dict[str, Any], checks: list) -> None:
    """An Exposure Analytics source it marks Fail (the caller checks the verdict)."""
    p = e["properties"]
    window = p.get("complianceWindowSecs")
    _check(
        checks,
        "eaSourceStale",
        "warning",
        "Exposure Analytics marks it Fail: no data"
        + (f" within its {round(window / 86400, 1):g}-day compliance window" if window else "")
        + (f" (last at {p['lastSeen']})" if p.get("lastSeen") else ""),
    )


def _role_capability_checks(e: dict[str, Any], checks: list) -> None:
    risky = [c for c in (e.get("properties") or {}).get("capabilities") or [] if risk_of(c)]
    if risky:
        _check(
            checks,
            "riskyCapability",
            "warning",
            "Grants high-risk capabilities: " + ", ".join(sorted(risky)),
        )


def _metric_alert_checks(e: dict[str, Any], ctx: _HealthContext, checks: list) -> None:
    """A streaming metric alert's metric indexes (there, metric indexes, receiving data:
    the index's own data age) and whether it does anything when it fires."""
    from .resolve import splunk_wildcard_match

    p = e.get("properties") or {}
    inst = e.get("instance")
    named = [n for n in p.get("metricIndexes") or [] if isinstance(n, str) and n]
    if not named:
        unread = p.get("unreadIndexes")
        _check(
            checks,
            "metricAlertIndexMissing",
            "critical",
            "Names no metric index it can read"
            + (f" ({unread} value(s) of metric_indexes are not index names)" if unread else "")
            + ": it has nothing to evaluate and never fires",
        )
    elif inst in ctx.with_indexes:
        missing, quiet = [], []
        # Index names are compared without case, as lineage links them.
        here = {n.lower(): n for i, n in ctx.index_names if i == inst}
        for name in named:
            if "*" in name:
                if not any(splunk_wildcard_match(name, n, ignore_case=True) for n in here.values()):
                    missing.append(f"{name} (matches no index on this stack)")
                continue
            actual = here.get(name.lower())
            ix = ctx.by_id.get(fqn(inst, "index", actual)) if actual else None
            if ix is None:
                missing.append(f"{name} (not on this stack)")
                continue
            ip = ix.get("properties") or {}
            if ix.get("disabled"):
                missing.append(f"{name} (disabled)")
            elif ip.get("datatype") not in (None, "metric"):
                missing.append(f"{name} (an event index, not a metric index)")
            elif ix["id"] in ctx.empty:
                quiet.append((f"{name} has no data", "warning"))
            else:
                obs = ip.get("observed") or {}
                age = _age_hours(ctx.as_of, obs.get("lastSeen") or obs.get("latestEvent"))
                if age is not None and age > STALE_WARNING_HOURS:
                    level = "critical" if age > STALE_CRITICAL_HOURS else "warning"
                    quiet.append((f"{name} has had no new data for {_fmt_age(age)}", level))
        if missing:
            _check(
                checks,
                "metricAlertIndexMissing",
                "critical",
                f"Reads metric indexes it cannot evaluate: {', '.join(missing)}. "
                "It never fires on them",
            )
        if quiet:
            worst = "critical" if any(lv == "critical" for _, lv in quiet) else "warning"
            _check(
                checks,
                "metricAlertNoData",
                worst,
                "; ".join(m for m, _ in quiet) + ": the alert has nothing to evaluate",
            )
    if not p.get("actions"):
        _check(
            checks,
            "metricAlertNoAction",
            "warning",
            "A metric alert with no action (no email, webhook or other alert action): when "
            "it fires, nobody is told",
        )


def _metric_alert_disabled(e: dict[str, Any]) -> None:
    """A disabled metric alert: its metrics are not watched (any other check is left out,
    as for every disabled object)."""
    msg = "Disabled: Splunk does not evaluate it. Enable it, or delete it if it is not needed"
    e["health"] = {
        "status": "warning",
        "checks": [{"check": "metricAlertDisabled", "status": "warning", "message": msg}],
    }


def _field_filter_builder_checks(checks: list) -> None:
    _check(
        checks,
        "fieldFilterOnBuilder",
        "warning",
        "Applies to the account that built this catalog: its searches saw filtered "
        "data and Splunk restricts some commands for it, so the catalog may miss data",
    )


@dataclass
class _EdgeMaps:
    """What the health checks need from the relationships, gathered in one pass (a large
    catalog has millions)."""

    reads: dict[str, set[str]]
    index_reads: dict[str, list[str]]
    feeders: dict[str, list[dict[str, Any]]]
    readers: dict[str, list[dict[str, Any]]]
    uses: dict[str, list[str]]
    model_reads: dict[str, list[str]]
    accelerates: dict[str, str]
    linked: dict[str, set[str]]
    loads_disabled: dict[str, list[dict[str, Any]]]
    consumed: set[str]
    mapped: set[str]


def _edge_maps(
    edges: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    in_index: dict[tuple[Any, str], list[str]],
) -> _EdgeMaps:
    """``in_index``: the sourcetypes seen in each index, for what a search of an index
    reads."""
    reads: dict[str, set[str]] = defaultdict(set)
    # Indexes with no events; what each search reads of them; who feeds and reads them.
    index_reads: dict[str, list[str]] = defaultdict(list)
    feeders: dict[str, list[dict[str, Any]]] = defaultdict(list)
    readers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    uses: dict[str, list[str]] = defaultdict(list)  # to -> from, for lookups
    # What each data model reads, for how far its acceleration summary is behind its data.
    model_reads: dict[str, list[str]] = defaultdict(list)
    accelerates: dict[str, str] = {}
    # Lookups linked to each other (a definition and its file); disabled saved searches
    # others load; searches dashboards show.
    linked: dict[str, set[str]] = defaultdict(set)
    loads_disabled: dict[str, list[dict[str, Any]]] = defaultdict(list)
    consumed: set[str] = set()
    loaders = ("dashboard", "panel", "savedSearch", "correlationSearch", "scheduledView")
    # One pass over the relationships (millions in a large catalog) for all of these.
    find = by_id.get
    # Sourcetypes a tag, an event type or a data model is tied to (CIM mapping).
    mapped: set[str] = set()
    _maps = ("tag", "eventtype", "dataModel")
    for x in edges:
        kind = x["type"]
        a_, b_ = find(x["from"]), find(x["to"])
        if a_ and b_:
            if a_["type"] == "sourcetype" and b_["type"] in _maps:
                mapped.add(a_["id"])
            elif b_["type"] == "sourcetype" and a_["type"] in _maps:
                mapped.add(b_["id"])
        if kind == "accelerates":
            accelerates[x["from"]] = x["to"]
            continue
        if kind != "reads" and kind != "uses" and kind != "feeds":
            continue
        src, dst = find(x["from"]), find(x["to"])
        if not dst:
            continue
        dtype = dst["type"]
        if kind == "reads":
            if dtype == "sourcetype":
                reads[x["from"]].add(dst["id"])
            elif dtype == "index":
                reads[x["from"]].update(in_index.get((dst.get("instance"), dst["name"]), ()))
            if src and src["type"] == "dataModel":
                model_reads[x["from"]].append(x["to"])
        if not src:
            continue
        stype = src["type"]
        if kind == "uses" and stype == dtype == "lookup":
            linked[src["id"]].add(dst["id"])
            linked[dst["id"]].add(src["id"])
        if src.get("disabled"):
            continue
        if kind == "uses" and dtype == "lookup":
            uses[dst["id"]].append(src["id"])
        if dtype == "index":
            if kind == "reads":
                index_reads[src["id"]].append(dst["id"])
                if (src.get("properties") or {}).get("isScheduled"):
                    readers[dst["id"]].append(src)
            elif kind == "feeds" and stype == "input":
                feeders[dst["id"]].append(src)
        elif dtype == "savedSearch" and kind != "feeds":
            if stype in ("dashboard", "panel", "scheduledView"):
                consumed.add(dst["id"])
            if dst.get("disabled") and stype in loaders:
                loads_disabled[src["id"]].append(dst)
    return _EdgeMaps(
        reads=reads,
        index_reads=index_reads,
        feeders=feeders,
        readers=readers,
        uses=uses,
        model_reads=model_reads,
        accelerates=accelerates,
        linked=linked,
        loads_disabled=loads_disabled,
        consumed=consumed,
        mapped=mapped,
    )


@dataclass
class _HealthContext:
    """What the per-object checks share: worked out once from every object and relationship,
    so each object's checks look things up instead of scanning the catalog again."""

    accel_setting: dict[tuple[Any, str], bool]
    accelerates: dict[str, str]
    app_sums: dict[tuple[Any, str], str]
    as_of: datetime
    busy: dict[Any, dict[int, int]]
    by_id: dict[str, dict[str, Any]]
    consumed: set[str]
    db_names: dict[tuple[Any, str, str], dict[str, Any]]
    default_ix: dict[Any, dict[str, Any]]
    duplicates: dict[str, list[dict[str, Any]]]
    empty: set[str]
    entities: list[dict[str, Any]]
    feeders: dict[str, list[dict[str, Any]]]
    forwarders_only: set[Any]
    index_names: set[tuple[Any, str]]
    index_reads: dict[str, list[str]]
    indexing_stacks: dict[Any, set[str]]
    kv_collections: dict[Any, int]
    linked: dict[str, set[str]]
    loads_disabled: dict[str, list[dict[str, Any]]]
    main_daily: dict[Any, float]
    mapped: set[str]
    model_reads: dict[str, list[str]]
    models: dict[tuple[Any, str], bool]
    names_index: dict[Any, list[dict[str, Any]]]
    no_index: dict[Any, list[dict[str, Any]]]
    overlaps: dict[str, list[str]]
    owned_detections: dict[tuple[Any, str], list[str]]
    plain_indexes: dict[Any, int]
    providers: dict[tuple[Any, str], dict[str, Any]]
    read_by: dict[str, set[str]]
    readers: dict[str, list[dict[str, Any]]]
    reads: dict[str, set[str]]
    risky_custom: dict[tuple[Any, str], str]
    risky_roles: dict[tuple[Any, str], list[str]]
    role_names: set[tuple[Any, str]]
    roles_by: dict[tuple[Any, str], dict[str, Any]]
    scheduler_since: datetime | None
    searches_counted: bool
    searches_peers: set[Any]
    sourcetypes_in: dict[tuple[Any, str], list[str]]
    splunk_apps: set[tuple[Any, str]]
    transforms: dict[tuple[Any, Any, str], dict[str, Any]]
    user_names: set[tuple[Any, str]]
    users_by: dict[tuple[Any, str], dict[str, Any]]
    uses: dict[str, list[str]]
    with_indexes: set[Any]
    with_roles: set[Any]
    with_users: set[Any]
    written_by: dict[str, set[str]]
    # The checks other modules work out per object (RBA, drilldowns, ES 8, detection
    # metadata, SOAR, rsyslog), added after this module's own, in this order.
    found: tuple[dict[str, list[dict[str, str]]], ...]

    def delays_of(self, e: dict[str, Any]) -> list[tuple[str, float]]:
        out = []
        for sid in self.reads.get(e["id"], ()):
            st = self.by_id[sid]
            d = ((st.get("properties") or {}).get("observed") or {}).get("ingestDelaySecs")
            if isinstance(d, (int, float)) and st["name"] not in SUMMARY_SOURCETYPES:
                out.append((st["name"], float(d)))
        return out

    def automatic_on(self, file_id: str) -> list[str]:
        """Sourcetypes an automatic lookup applies this lookup file (or definition) to."""
        out: set[str] = set()
        for d in [file_id, *self.uses.get(file_id, [])]:
            for a in self.uses.get(d, []):
                ae = self.by_id.get(a)
                if ae and ae["type"] == "automaticLookup":
                    st = (ae.get("properties") or {}).get("stanza")
                    if st:
                        out.add(str(st))
        return sorted(out)

    def newest_source(self, summary_id: str) -> datetime | None:
        times = []
        for t in self.model_reads.get(self.accelerates.get(summary_id, ""), []):
            o = ((self.by_id.get(t) or {}).get("properties") or {}).get("observed") or {}
            if (ts := _parse(o.get("latestEvent") or o.get("lastSeen"))) is not None:
                times.append(ts)
        return max(times) if times else None

    def unread_targets(self, search: dict[str, Any]) -> list[dict[str, Any]]:
        """Indexes and lookups this scheduled search writes that nothing reads: no reads or
        uses edge from anything else, no ad-hoc search of them (lookups: of the definition
        or the file either)."""
        if not self.searches_counted:
            return []
        out = []
        for tid in sorted(t for t, ws in self.written_by.items() if search["id"] in ws):
            t = self.by_id.get(tid)
            if not t or t["type"] not in ("index", "lookup") or t["name"] in ("notable", "risk"):
                continue
            group = {tid} | self.linked.get(tid, set())
            readers = set().union(*(self.read_by.get(g, set()) for g in group)) - group
            readers.discard(search["id"])
            if t["type"] == "index":
                for st in self.sourcetypes_in.get((t.get("instance"), t["name"]), []):
                    readers |= self.read_by.get(st, set())
            if readers or any(
                (self.by_id[g].get("usage") or {}).get("adhocSearches") for g in group
            ):
                continue
            out.append(t)
        return out


def _health_context(
    entities: list[dict[str, Any]],
    as_of_iso: str | None,
    scheduler_since_iso: str | None,
    edges: list[dict[str, Any]] | None,
    available: set[str] | None,
    instances: list[dict[str, Any]] | None,
) -> _HealthContext:
    as_of = _parse(as_of_iso) or datetime.now().astimezone()
    rba_found = evaluate_rba(entities, edges or [], available)
    drill_found = evaluate_drilldowns(entities, edges or [])
    es8_found = evaluate_es8(entities, edges or [])
    meta_found = detection_metadata_checks(entities)
    from .tuning import evaluate_tuning  # it builds on this module

    tuning_found = evaluate_tuning(entities, edges or [], as_of, rba_found)
    soar_found = evaluate_soar(entities, edges or [])
    from .rsyslog_links import rsyslog_link_checks  # it builds on this module

    rsyslog_found = rsyslog_link_checks(entities, edges or [])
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
    em = _edge_maps(edges or [], by_id, in_index)

    # Empty: a count of 0 that the sourcetype inventory does not contradict (looks_empty).
    inventory, heads = _event_inventory(entities), _search_heads(entities)
    empty = {
        e["id"]
        for e in entities
        if e["type"] == "index"
        and not e.get("disabled")
        and ((e.get("properties") or {}).get("observed") or {}).get("totalEventCount") == 0
        and looks_empty(e, inventory, heads)
    }
    # Data models: accelerated (its setting, or a summary Splunk keeps for it) or not.
    summarised = {
        (e.get("instance"), (e.get("properties") or {}).get("dataModel"))
        for e in entities
        if e["type"] == "accelerationSummary"
    }
    # ... and what its own setting says, for summaries left after acceleration was turned off.
    accel_setting = {
        (e.get("instance"), e["name"]): bool((e.get("properties") or {}).get("accelerated"))
        for e in entities
        if e["type"] == "dataModel" and "accelerated" in (e.get("properties") or {})
    }
    # Stacks that search other Splunk servers (search peers): a search head.
    searches_peers = {
        e.get("instance")
        for e in entities
        if e["type"] == "splunkServer"
        and not (e.get("properties") or {}).get("thisServer")
        and ((e.get("properties") or {}).get("observed") or {}).get("searchPeerStatus")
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
    # Enabled scheduled detections by owner, for the idle-user finding: they stop when the
    # account goes (only worked out when some user exists).
    owned_detections: dict[tuple[Any, str], list[str]] = defaultdict(list)
    if any(e["type"] == "user" for e in entities):
        for e in entities:
            p = e.get("properties") or {}
            if (
                e.get("owner")
                and not e.get("disabled")
                and p.get("isScheduled", True)
                and e["type"] in ("correlationSearch", "savedSearch")
                and (e["type"] == "correlationSearch" or p.get("mitreAttack"))
            ):
                # A search's name is "app/name": the app adds nothing here.
                owned_detections[(e.get("instance"), e["owner"])].append(
                    str(e.get("displayName") or e["name"].split("/", 1)[-1])
                )
        for names in owned_detections.values():
            names.sort()
    # ... less what Splunk's own "user" role grants everyone (run_dump, run_sendalert and
    # the like): an idle account matters when it can do more than an ordinary user.
    ordinary = {inst: set(caps) for (inst, name), caps in risky_roles.items() if name == "user"}
    for (inst, name), caps in list(risky_roles.items()):
        risky_roles[(inst, name)] = [c for c in caps if c not in ordinary.get(inst, set())]
    kv_collections: dict[Any, int] = defaultdict(int)
    for e in entities:
        if e["type"] == "kvCollection":
            kv_collections[e.get("instance")] += 1

    scheduler_since = _parse(scheduler_since_iso)
    # Users per instance, for tokens; None where users were not collected.
    user_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "user"}
    index_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "index"}
    with_indexes = {i for i, _ in index_names}
    # Instances that forward everything and index nothing (heavy forwarders), and the index
    # names of every other stack, for where routed events land.
    forwarders_only = forward_only_instances(entities, instances)
    indexing_stacks: dict[Any, set[str]] = defaultdict(set)
    for inst, name in index_names:
        if inst not in forwarders_only:
            indexing_stacks[inst].add(name)
    with_users = {i for i, _ in user_names}
    role_names = {(e.get("instance"), e["name"]) for e in entities if e["type"] == "role"}
    # What each deployment app is now, by its checksum on the deployment server.
    app_sums = {
        (e.get("instance"), e["name"]): str(dep_sum)
        for e in entities
        if e["type"] == "deploymentApp"
        and (dep_sum := ((e.get("properties") or {}).get("observed") or {}).get("checksum"))
    }
    with_roles = {i for i, _ in role_names}
    # Users and roles by name, for what a scheduled search's owner may search.
    users_by = {(e.get("instance"), e["name"]): e for e in entities if e["type"] == "user"}
    roles_by = {(e.get("instance"), e["name"]): e for e in entities if e["type"] == "role"}
    plain_indexes: dict[Any, int] = defaultdict(int)
    for inst, name in index_names:
        if not name.startswith("_"):
            plain_indexes[inst] += 1
    # Custom commands commands.conf marks risky, or that run with the user's session.
    risky_custom = {
        (e.get("instance"), e["name"]): (
            "runs with the user's session" if p.get("passAuth") else "marked risky in commands.conf"
        )
        for e in entities
        if e["type"] == "searchCommand"
        and ((p := e.get("properties") or {}).get("risky") or p.get("passAuth"))
    }
    # Apps Splunk wrote (Monitoring Console and the like read REST endpoints by design).
    splunk_apps = {
        (e.get("instance"), e["name"])
        for e in entities
        if e["type"] == "app"
        and (
            "splunk" in str((e.get("properties") or {}).get("author", "")).lower()
            or (e.get("properties") or {}).get("builtin")
        )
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
    # Data sources: inputs that set no index, overlapping monitors, who reads what, the
    # transforms sourcetypes name, sourcetypes per index.
    no_index: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    names_index: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        if _sets_no_index(e):
            no_index[e.get("instance")].append(e)
        elif (
            e["type"] == "input"
            and not e.get("disabled")
            and (e.get("properties") or {}).get("kind") not in _NO_INDEX_KINDS
            and (e.get("properties") or {}).get("index")
        ):
            names_index[e.get("instance")].append(e)
    # The default index (indexes.conf defaultDatabase where known, else main) and its
    # events on a usual day, per stack.
    default_ix: dict[Any, dict[str, Any]] = {}
    for e in entities:
        if e["type"] == "index" and not e.get("disabled"):
            if (e.get("properties") or {}).get("defaultIndex"):
                default_ix[e.get("instance")] = e
            elif e["name"] == "main":
                default_ix.setdefault(e.get("instance"), e)
    main_daily = {
        inst: _recent_daily(((e.get("properties") or {}).get("observed")) or {})
        for inst, e in default_ix.items()
    }
    overlaps = duplicate_monitors(entities, edges or [])
    read_by, written_by = index_readers(entities, edges or [])
    transforms = {
        (e.get("instance"), e.get("app"), e["name"]): e
        for e in entities
        if e["type"] == "transform"
    }
    sourcetypes_in: dict[tuple[Any, str], list[str]] = defaultdict(list)
    for (inst, ix), sts in in_index.items():
        sourcetypes_in[(inst, ix)].extend(sts)
    # Scheduled searches with the same search, schedule and time range.
    duplicates = duplicate_scheduled(entities)
    return _HealthContext(
        accel_setting=accel_setting,
        accelerates=em.accelerates,
        app_sums=app_sums,
        as_of=as_of,
        busy=busy,
        by_id=by_id,
        consumed=em.consumed,
        db_names=db_names,
        default_ix=default_ix,
        duplicates=duplicates,
        empty=empty,
        entities=entities,
        feeders=em.feeders,
        forwarders_only=forwarders_only,
        index_names=index_names,
        index_reads=em.index_reads,
        indexing_stacks=indexing_stacks,
        kv_collections=kv_collections,
        linked=em.linked,
        loads_disabled=em.loads_disabled,
        main_daily=main_daily,
        mapped=em.mapped,
        model_reads=em.model_reads,
        models=models,
        names_index=names_index,
        no_index=no_index,
        overlaps=overlaps,
        owned_detections=owned_detections,
        plain_indexes=plain_indexes,
        providers=providers,
        read_by=read_by,
        readers=em.readers,
        reads=em.reads,
        risky_custom=risky_custom,
        risky_roles=risky_roles,
        role_names=role_names,
        roles_by=roles_by,
        scheduler_since=scheduler_since,
        searches_counted=searches_counted,
        searches_peers=searches_peers,
        sourcetypes_in=sourcetypes_in,
        splunk_apps=splunk_apps,
        transforms=transforms,
        user_names=user_names,
        users_by=users_by,
        uses=em.uses,
        with_indexes=with_indexes,
        with_roles=with_roles,
        with_users=with_users,
        written_by=written_by,
        found=(
            rba_found,
            drill_found,
            es8_found,
            meta_found,
            tuning_found,
            soar_found,
            rsyslog_found,
            support_checks(entities, instances, as_of, SUPPORT_ENDS_WARNING_DAYS),
            fleet_checks(entities),
            workload_checks(entities),
            model_checks(entities, edges or []),
        ),
    )


def _index_entity_checks(
    e: dict[str, Any], obs: dict[str, Any], ctx: _HealthContext, checks: list
) -> None:
    """An index's retention, disk, written-to, default-index and read-by checks."""
    _retention_checks(e, obs, ctx.as_of, checks)
    _disk_ingest_checks(e, obs, checks)
    _index_unwritten_checks(
        e,
        obs,
        ctx.feeders.get(e["id"], []),
        ctx.readers.get(e["id"], []),
        checks,
        e["id"] in ctx.empty,
    )
    if ctx.default_ix.get(e.get("instance")) is e and ctx.main_daily.get(e.get("instance")):
        _default_index_checks(
            e, ctx.main_daily[e.get("instance")], ctx.no_index, checks, ctx.names_index
        )
    if ctx.searches_counted:
        _index_unread_checks(
            e,
            obs,
            ctx.read_by,
            ctx.sourcetypes_in.get((e.get("instance"), e["name"]), []),
            ctx.written_by.get(e["id"], set()),
            checks,
        )


def _search_entity_checks(
    e: dict[str, Any],
    obs: dict[str, Any],
    usage: dict[str, Any],
    ctx: _HealthContext,
    checks: list,
) -> None:
    """A saved search's, correlation search's or scheduled view's checks: how it runs,
    what it reads and writes, and whether it ran."""
    props = e.get("properties") or {}
    interval = regular_interval(props.get("cronSchedule")) if props.get("isScheduled") else None
    _scheduler_checks(e, usage, checks, interval)
    _alert_checks(e, usage, checks)
    _alert_volume_checks(e, usage, ctx.as_of, checks)
    if props.get("isScheduled"):
        _schedule_checks(e, interval, ctx.delays_of(e), ctx.busy.get(e.get("instance"), {}), checks)
        _blind_checks(e, ctx.empty, ctx.index_reads.get(e["id"], []), ctx.models, ctx.by_id, checks)
        read_ix = [
            ctx.by_id[i] for i in dict.fromkeys(ctx.index_reads.get(e["id"], [])) if i in ctx.by_id
        ]
        _lookback_checks(
            e,
            _expected_indexes(e, read_ix, ctx.plain_indexes.get(e.get("instance"), 0)),
            ctx.as_of,
            checks,
        )
        owner = e.get("owner")
        if (
            e["type"] != "scheduledView"
            and owner
            and owner not in _SYSTEM_OWNERS
            and e.get("instance") in ctx.with_roles
        ):
            _owner_access_checks(
                e,
                read_ix,
                ctx.users_by.get((e.get("instance"), owner)),
                ctx.roles_by,
                checks,
                ctx.plain_indexes.get(e.get("instance"), 0),
            )
        _alert_no_action_checks(e, e["id"] in ctx.consumed, checks)
        _risk_checks(e, checks)
        _duplicate_checks(ctx.duplicates.get(e["id"], []), checks)
        _dispatch_ttl_checks(e, interval, checks)
        if e["type"] != "scheduledView":
            _costly_checks(e, checks)
        if e["type"] == "savedSearch":
            _results_unread_checks(e, ctx.unread_targets(e), checks)
    _uses_disabled_checks(ctx.loads_disabled.get(e["id"], []), checks)
    # Lookup errors, alert fires or risk events show it ran, whatever the scheduler
    # log missed.
    ran_anyway = bool(obs.get("lookupErrors") or usage.get("alertFires") or usage.get("riskEvents"))
    sched = usage.get("scheduler") or {}
    if props.get("isScheduled") and ctx.scheduler_since and not ran_anyway:
        _runs_checks(e, props, sched, ctx.scheduler_since, ctx.as_of, checks)


def _entity_checks(e: dict[str, Any], ctx: _HealthContext) -> list[dict[str, str]]:
    """The health checks of one enabled object, in the order they are shown."""
    checks: list[dict[str, str]] = []
    obs = (e.get("properties") or {}).get("observed") or {}
    usage = e.get("usage") or {}
    if e["type"] == "input":
        _input_ssl_checks(e, checks)
        _input_reading_checks(e, checks)
    if e["type"] == "outputGroup":
        _output_drop_checks(e, checks)
    if e["type"] in ("index", "sourcetype"):
        _data_checks(e, obs, ctx.as_of, checks)
    if e["type"] == "sourcetype":
        _unmapped_checks(e, obs, e["id"] in ctx.mapped, checks)
        _future_checks(e, obs, checks)
        _parsing_settings_checks(e, obs, checks)
        _unconfigured_checks(e, obs, checks)
        _gap_checks(e, obs, checks)
        _null_queue_checks(e, obs, ctx.transforms, checks)
    if e["type"] == "index":
        _index_entity_checks(e, obs, ctx, checks)
    elif e["type"] in ("savedSearch", "correlationSearch", "scheduledView"):
        _search_entity_checks(e, obs, usage, ctx, checks)
    elif e["type"] in ("forwarder", "streamForwarder"):
        _forwarder_silent_checks(obs, ctx.as_of, checks)
    elif e["type"] == "input" and (e.get("properties") or {}).get("kind") == "http":
        _hec_checks(e, usage, checks)
        if e.get("instance") in ctx.with_indexes:
            _hec_index_checks(e, ctx.index_names, checks)
    elif e["type"] == "outputGroup":
        _output_checks(e, checks)
    elif e["type"] == "transform" and e.get("instance") in ctx.with_indexes:
        _routing_checks(
            e,
            ctx.index_names,
            checks,
            e.get("instance") in ctx.forwarders_only,
            {i: ns for i, ns in ctx.indexing_stacks.items() if i != e.get("instance")},
        )
    elif e["type"] == "accelerationSummary":
        _summary_checks(e, ctx.as_of, checks, ctx.newest_source(e["id"]))
        _summary_left_checks(e, ctx.accel_setting, checks)
    elif e["type"] == "esSuppression":
        _suppression_checks(e, ctx.as_of, checks)
    elif e["type"] == "authToken":
        _token_checks(
            e, ctx.as_of, ctx.user_names if e.get("instance") in ctx.with_users else None, checks
        )
    elif e["type"] == "deploymentClient":
        _deployment_client_checks(e, obs, ctx.as_of, ctx.app_sums, checks)
    elif e["type"] in ("dashboard", "panel"):
        _uses_disabled_checks(ctx.loads_disabled.get(e["id"], []), checks)
    elif e["type"] == "instance":
        _platform_checks(e, obs, ctx.kv_collections[e.get("instance")], checks)
    elif e["type"] == "user":
        _inactive_user_checks(
            e, ctx.as_of, ctx.risky_roles, ctx.searches_counted, checks, ctx.owned_detections
        )
    elif e["type"] == "lookup":
        _lookup_size_checks(e, obs, ctx.automatic_on(e["id"]), checks)
        users = [ctx.by_id[u] for u in ctx.uses.get(e["id"], []) if u in ctx.by_id]
        _lookup_missing_checks(e, users, ctx.automatic_on(e["id"]), checks)
    elif e["type"] == "automaticLookup":
        _automatic_lookup_missing_checks(e, checks)
    if e["type"] == "input":
        _input_index_checks(e, ctx.default_ix, ctx.main_daily, ctx.overlaps, checks)
    if e["type"] in ("forwarder", "host"):
        _queue_checks(e, usage, checks)
    if e["type"] in ("savedSearch", "correlationSearch", "adaptiveResponseAction"):
        _action_failure_checks(e, usage, checks)
    if e["type"] in _RUN_TYPES:
        _lookup_error_checks(e, checks)
    if e["type"] in ("searchCommand", "input", "adaptiveResponseAction"):
        _python2_checks(e, checks)
    if e["type"] in ("authStrategy", "authGroup"):
        _auth_checks(e, ctx.role_names if e.get("instance") in ctx.with_roles else None, checks)
    if e["type"] == "deploymentApp":
        _deployment_app_checks(e, checks)
    if e["type"] in ("input", "instance"):
        _input_error_checks(e, checks)
    if e["type"] == "splunkServer":
        _splunk_server_checks(e, ctx.entities, ctx.searches_peers, checks)
    if e["type"] == "input" and (e.get("properties") or {}).get("scriptMissing"):
        _script_missing_checks(e, checks)
    if e["type"] in ("streamDefinition", "streamGroup", "streamForwarder"):
        _stream_checks(e, checks)
    if e["type"] in ("rsyslogConfig", "rsyslogDestination"):
        _rsyslog_checks(e, checks)
    if e["type"] in ("dbConnection", "dbInput", "dbOutput", "dbLookup"):
        _db_checks(e, ctx.db_names, checks)
    if e["type"] == "dmPipeline":
        _pipeline_checks(e, checks)
    if e["type"] in ("dmCatalogObject", "spl2Dataset"):
        _catalog_dataset_checks(e, checks)
    if e["type"] == "soarAsset":
        _soar_asset_checks(e, checks)
    if e["type"] == "ariSource" and (e.get("properties") or {}).get("healthVerdict") == "Fail":
        _ari_source_checks(e, checks)
    if e["type"] in ("federatedProvider", "federatedIndex"):
        _federated_checks(e, ctx.providers, checks)
    if e["type"] in ("app", "deploymentApp"):
        _splunkbase_checks(e, ctx.as_of, checks)
    _command_checks(e, ctx.risky_custom, checks)
    _rest_checks(e, ctx.splunk_apps, checks)
    _secret_checks(e, checks)
    _orphan_checks(e, ctx.user_names if e.get("instance") in ctx.with_users else None, checks)
    if e["type"] == "role" and e["name"] not in SPLUNK_ROLES:
        _role_capability_checks(e, checks)
    if e["type"] == "metricAlert":
        _metric_alert_checks(e, ctx, checks)
    if e["type"] == "fieldFilter" and (e.get("properties") or {}).get("appliesToBuilder"):
        _field_filter_builder_checks(checks)
    for found in ctx.found:
        checks.extend(found.get(e["id"], []))
    return checks


def evaluate_health(
    entities: list[dict[str, Any]],
    as_of_iso: str | None,
    scheduler_since_iso: str | None = None,
    edges: list[dict[str, Any]] | None = None,
    available: set[str] | None = None,
    instances: list[dict[str, Any]] | None = None,
) -> None:
    """``available``: the usage parts that ran (as for ``mark_unused``): a user with no
    searches is idle only where searches were counted. ``instances``: the bundle's
    instances (their outputs.conf forwarding settings)."""
    ctx = _health_context(entities, as_of_iso, scheduler_since_iso, edges, available, instances)
    for e in entities:
        if e.get("disabled"):
            _disabled_health(e)
            continue
        checks = _entity_checks(e, ctx)
        if checks:
            worst = max(checks, key=lambda c: SEVERITY[c["status"]])["status"]
            e["health"] = {"status": worst, "checks": checks}
        else:
            e.pop("health", None)


IMPORT_STALE = "importStale"


def _copy_time(mark: dict[str, Any]) -> datetime | None:
    """When what is shown of an imported stack was made: for a stack relayed by another,
    when its own stack sent it (``origin``); else when its copy was sent, or sent again
    unchanged (``confirmedAt``: the stack is alive, its catalog the same); else when it was
    imported."""

    def aware(ts: Any) -> datetime | None:
        t = _parse(ts)
        return t.replace(tzinfo=UTC) if t is not None and t.tzinfo is None else t

    origin = mark.get("origin") if isinstance(mark.get("origin"), dict) else {}
    if t := aware(origin.get("sentAt")):
        return t
    times = [t for t in (aware(mark.get("sentAt")), aware(mark.get("confirmedAt"))) if t]
    return max(times) if times else aware(mark.get("at"))


def imported_stack_checks(bundle: dict[str, Any], as_of: datetime | None = None) -> int:
    """Flag each imported stack whose copy is older than ``IMPORT_STALE_DAYS``, on its
    "Splunk platform" object (type instance): an imported stack changes only when a newer
    copy is taken, so nothing else says that what is shown of it may be out of date.
    Measured from when the copy was sent (``sentAt``, index imports), else from when it
    was imported (``at``): a refresh that takes the same old copy again does not make it
    new. Called on the imported stacks a build or a scheduled import keeps, so the finding
    is as current as the last of those; the Imports tab measures it live. A stack with no
    platform object (that part did not run there) gets none. Returns how many were flagged."""
    as_of = as_of or datetime.now().astimezone()
    # Changed objects are copies in a list of its own: the bundle's objects can be those of
    # the catalog it was made from (rebuild keeps them), whose findings the merge compares
    # with (a finding put there too would look old, and one cleared would never be resolved).
    entities = list(bundle.get("entities", []))
    platform = {e.get("instance"): n for n, e in enumerate(entities) if e.get("type") == "instance"}
    flagged = 0
    for inst in bundle.get("instances", []):
        mark = inst.get("imported")
        n = platform.get(inst.get("id"))
        if not isinstance(mark, dict) or n is None:
            continue
        e = entities[n]
        health = e.get("health") or {"status": "ok", "checks": []}
        old = next((c for c in health.get("checks", []) if c.get("check") == IMPORT_STALE), None)
        # Worked out again each time: the copy may have been refreshed since.
        checks = [c for c in health.get("checks", []) if c.get("check") != IMPORT_STALE]
        t = _copy_time(mark)
        age = (as_of - t).total_seconds() / 3600 if t else None
        if age is not None and age > IMPORT_STALE_DAYS * 24:
            index, host = str(mark.get("index") or ""), str(mark.get("host") or "")
            origin = mark.get("origin") if isinstance(mark.get("origin"), dict) else {}
            if origin.get("sentAt"):
                # Relayed: the relay may send every day; what counts is when it was made.
                own_host = f" ({origin['host']})" if origin.get("host") else ""
                via = origin.get("via") or "another stack"
                message = (
                    f"Its catalog was sent by its own stack{own_host} {_fmt_age(age)} ago and "
                    f"relayed here through {via}: what is shown of this stack may be out of "
                    "date. Check that its own "
                    "scheduled build still sends, and that the relay still takes it"
                )
            elif index:
                message = (
                    f"Its catalog is the copy {host or 'its host'} sent to index {index} "
                    f"{_fmt_age(age)} ago, and no newer one was taken since: what is shown of "
                    f"this stack may be out of date. Check that {host or 'its host'}'s "
                    f"scheduled build still runs and sends to {index}, that its forwarding "
                    "carries the index here, and that builds or the scheduled import "
                    "refresh from it"
                )
            else:
                source = str(mark.get("from") or "").strip()
                message = (
                    f"Imported {_fmt_age(age)} ago{f' ({source})' if source else ''} and not "
                    "since: what is shown of this stack may be out of date. Import it again "
                    "(Build, Imports), or send it through an index to have it refreshed"
                )
            c = {"check": IMPORT_STALE, "status": "warning", "message": message}
            if old and old.get("since"):
                c["since"] = old["since"]  # the merge carries it on otherwise
            checks.append(c)
            flagged += 1
        if checks:
            status = max((c["status"] for c in checks), key=SEVERITY.get, default="ok")
            entities[n] = {**e, "health": {**health, "status": status, "checks": checks}}
        elif "health" in e:
            entities[n] = {k: v for k, v in e.items() if k != "health"}
    if "entities" in bundle:
        bundle["entities"] = entities
    return flagged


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
    # An index is "empty" only where the sourcetype inventory agrees (looks_empty).
    inventory, heads = _event_inventory(entities), _search_heads(entities)
    applied = applied_models(entities, edges)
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
            if (
                not obs.get("totalEventCount")
                and not searched
                and not e["name"].startswith("_")
                and looks_empty(e, inventory, heads)
            ):
                reason = "Empty, never searched, and nothing writes to it"
        elif t == "authToken" and (
            stale := [
                c
                for c in (e.get("health") or {}).get("checks", [])
                if c["check"] in ("tokenExpired", "tokenStale", "tokenNoOwner")
            ]
        ):
            reason = f"Authentication token: {stale[0]['message']}"
        elif t == "mltkModel" and audit and e["id"] not in applied and not u.get("adhocSearches"):
            reason = MLTK_UNUSED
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
