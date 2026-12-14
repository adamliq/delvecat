"""Forwarding outputs (outputs.conf) and acceleration summaries.

Outputs: where this instance sends data. ``tcpout:<group>`` (indexers, or indexer
discovery), ``syslog:<group>``, ``httpout`` (HTTP Event Collector), and ``rfs:<name>``
(Ingest Actions destinations such as S3). SSL passwords, pass4SymmKey and tokens are
never read.

Acceleration summaries: data model and report acceleration (``admin/summarization``),
with size, completeness, time range and last use, linked to what they accelerate.
"""

from __future__ import annotations

import re
from typing import Any

from ...model import ExtractResult
from ...splunk_rest import as_bool, iter_entries
from ...transport import EndpointForbidden, EndpointNotFound
from .common import NS, Ctx, add_global, content, epoch_to_iso, ref, split_list, to_int
from .data import object_store

_SECRET = re.compile(r"(password|pass4symmkey|token|secret|key$|privatekey)", re.I)


def output_name(kind: str, group: str | None = None) -> str:
    """The catalog name of an output group: "tcpout:indexers", "syslog:siem", "httpout"."""
    return f"{kind}:{group}" if group else kind


def _uses_ssl(group: dict[str, Any], tcpout: dict[str, Any]) -> bool:
    """outputs.conf ``useSSL``: true, false, or legacy (the default: SSL when a client
    certificate is set). A group without a setting of its own takes the [tcpout] one."""

    def setting(*keys: str) -> Any:
        for c in (group, tcpout):
            for key in keys:
                if c.get(key) not in (None, ""):
                    return c[key]
        return None

    mode = setting("useSSL")
    if mode is None or str(mode).strip().lower() == "legacy":
        return bool(setting("clientCert", "sslCertPath"))
    return as_bool(mode)


def server_checks(group: dict[str, Any], tcpout: dict[str, Any]) -> dict[str, Any]:
    """Whether a tcpout group over SSL checks who it sends to: ``sslVerifyServerCert``
    (the indexer's certificate is signed by a trusted authority; Splunk's default is
    false) and whether the certificate's name is matched (``sslCommonNameToCheck`` or
    ``sslAltNameToCheck``). The names themselves are not kept. A group without a setting
    of its own takes the [tcpout] one."""

    def setting(key: str) -> Any:
        for c in (group, tcpout):
            if c.get(key) not in (None, ""):
                return c[key]
        return None

    return {
        "verifyServerCert": as_bool(setting("sslVerifyServerCert") or False),
        "checksServerName": bool(setting("sslCommonNameToCheck") or setting("sslAltNameToCheck")),
    }


def group_tuning(group: dict[str, Any], tcpout: dict[str, Any]) -> dict[str, Any]:
    """How a tcpout group balances and queues (only what is set, in the group or [tcpout]):
    autoLBFrequency (seconds between indexer switches), forceTimebasedAutoLB,
    maxQueueSize, dropEventsOnQueueFull (seconds a full queue waits before events are
    dropped; -1, the default, never drops) and sendCookedData = false (raw data, for a
    receiver that is not Splunk)."""

    def setting(key: str) -> Any:
        for c in (group, tcpout):
            if str(c.get(key) or "").strip():
                return c[key]
        return None

    cooked = setting("sendCookedData")
    lb = setting("forceTimebasedAutoLB")
    out = {
        "autoLBFrequency": to_int(setting("autoLBFrequency")),
        "forceTimebasedAutoLB": as_bool(lb) if lb is not None else None,
        "maxQueueSize": str(setting("maxQueueSize")).strip() if setting("maxQueueSize") else None,
        "dropEventsOnQueueFull": to_int(setting("dropEventsOnQueueFull")),
        "sendsRaw": True if cooked is not None and not as_bool(cooked) else None,
    }
    return {k: v for k, v in out.items() if v is not None}


def index_and_forward(stanzas: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Whether a Splunk instance indexes what it forwards, from its outputs.conf stanzas:
    ``indexAndForward`` (only in the top [tcpout] stanza), and the [indexAndForward]
    stanza's ``index`` (which supersedes it) and ``selectiveIndexing`` (only events routed
    with _INDEX_AND_FORWARD_ROUTING = local). ``indexesLocally`` is the outcome where
    either is set; unset, it depends on the instance (a forwarder does not index)."""
    tcpout, iaf = stanzas.get("tcpout") or {}, stanzas.get("indexAndForward") or {}

    def flag(c: dict[str, Any], key: str) -> bool | None:
        return as_bool(c[key]) if c.get(key) not in (None, "") else None

    out = {
        "indexAndForward": flag(tcpout, "indexAndForward"),
        "localIndexing": flag(iaf, "index"),
        "selectiveIndexing": flag(iaf, "selectiveIndexing"),
    }
    local = out["localIndexing"] if out["localIndexing"] is not None else out["indexAndForward"]
    out["indexesLocally"] = local
    return {k: v for k, v in out.items() if v is not None}


def extract_outputs(ctx: Ctx, out: ExtractResult) -> int:
    stanzas = list(iter_entries(ctx.transport, f"{NS}/configs/conf-outputs"))
    discovery = {
        e["name"].split(":", 1)[1]: content(e)
        for e in stanzas
        if e["name"].startswith("indexer_discovery:")
    }
    defaults: dict[str, list[str]] = {}
    for e in stanzas:
        if e["name"] in ("tcpout", "syslog"):
            defaults[e["name"]] = split_list(content(e).get("defaultGroup"))
    tcpout = next((content(e) for e in stanzas if e["name"] == "tcpout"), {})  # global settings
    forwarding = {
        "tcpoutDefaultGroups": defaults.get("tcpout") or None,
        "syslogDefaultGroups": defaults.get("syslog") or None,
        # The first stanza of each name that sets these (several apps may define them).
        **index_and_forward(
            {
                name: next(
                    (
                        content(e)
                        for e in stanzas
                        if e["name"] == name
                        and any(
                            content(e).get(k) not in (None, "")
                            for k in ("indexAndForward", "index", "selectiveIndexing")
                        )
                    ),
                    {},
                )
                for name in ("tcpout", "indexAndForward")
            }
        ),
    }
    # Every Splunk has a bare [tcpout]; forwarding is configured only with a default group,
    # and whether it indexes too only where outputs.conf says so.
    if any(v is not None for v in forwarding.values()):
        out.instance_facts.setdefault("properties", {})["forwarding"] = {
            k: v for k, v in forwarding.items() if v is not None
        }
    n = 0
    seen: set[str] = set()
    for e in stanzas:
        stanza = e["name"]
        kind, _, group = stanza.partition(":")
        if kind not in ("tcpout", "syslog", "httpout", "rfs") or (kind != "httpout" and not group):
            continue
        name = output_name(kind, group or None)
        if name in seen:
            continue
        seen.add(name)
        c = content(e)
        props: dict[str, Any] = {"kind": kind, "group": group or None}
        if kind == "tcpout":
            disc = c.get("indexerDiscovery") or None
            dc = discovery.get(disc or "", {})
            props.update(
                {
                    "servers": split_list(c.get("server")) or None,
                    "indexerDiscovery": disc,
                    "clusterManager": dc.get("manager_uri") or dc.get("master_uri") or None,
                    # A group without a setting of its own takes the [tcpout] one.
                    "useAck": as_bool(
                        c.get("useACK")
                        if c.get("useACK") not in (None, "")
                        else tcpout.get("useACK", False)
                    ),
                    "compressed": as_bool(c.get("compressed", False)),
                    "ssl": _uses_ssl(c, tcpout),
                    **(server_checks(c, tcpout) if _uses_ssl(c, tcpout) else {}),
                    **group_tuning(c, tcpout),
                    "default": group in (defaults.get("tcpout") or []),
                }
            )
        elif kind == "syslog":
            props.update(
                {
                    "servers": split_list(c.get("server")) or None,
                    "protocol": c.get("type") or None,
                    "default": group in (defaults.get("syslog") or []),
                }
            )
        elif kind == "httpout":
            uri = c.get("uri") or None
            props.update(
                {
                    "uri": uri,
                    "batchSize": to_int(c.get("batchSize")),
                    # HTTP output over SSL: an https:// URI.
                    "ssl": str(uri).strip().lower().startswith("https://") if uri else None,
                }
            )
        else:  # rfs: Ingest Actions destination (S3 and the like)
            path = c.get("path") or None
            props.update({"path": path, **object_store(path)})
        props = {k: v for k, v in props.items() if not _SECRET.search(k)}
        add_global(
            ctx,
            out,
            "outputGroup",
            name,
            app=(e.get("acl") or {}).get("app"),
            displayName=group or kind,
            disabled=as_bool(c.get("disabled", False)),
            properties=props,
        )
        n += 1
    return n


# --- acceleration summaries --------------------------------------------------------------


def _mb(value: Any) -> float | None:
    try:
        return round(float(value) / 1048576, 2)
    except (TypeError, ValueError):
        return None


def _summary_props(c: dict[str, Any], kind: str) -> dict[str, Any]:
    complete = c.get("summary.complete")
    try:
        pct = float(complete)
        pct = round(pct * 100 if pct <= 1 else pct, 1)
    except (TypeError, ValueError):
        pct = None
    return {
        "kind": kind,
        "summaryId": c.get("summary.id") or None,
        "sizeMB": _mb(c.get("summary.size")),
        "completePercent": pct,
        "earliest": epoch_to_iso(c.get("summary.earliest_time")),
        "latest": epoch_to_iso(c.get("summary.latest_time")),
        "timeRangeSecs": to_int(c.get("summary.time_range")),
        "lastAccess": epoch_to_iso(c.get("summary.access_time")),
        "accessCount": to_int(c.get("summary.access_count")),
        "buckets": to_int(c.get("summary.buckets")),
        "lastBuilt": epoch_to_iso(c.get("summary.mod_time")),
        "lastRunSecs": c.get("summary.latest_run_duration") or None,
        "inProgress": as_bool(c.get("summary.is_inprogress", False)),
        "suspended": as_bool(c.get("summary.is_suspended", False)),
        "lastError": c.get("summary.last_error") or None,
    }


def _data_model_of(summary_id: str, apps: list[str]) -> tuple[str | None, str]:
    """DM_<app>_<model> -> (app, model); app names may contain underscores."""
    rest = summary_id.removeprefix("DM_")
    for app in sorted(apps, key=len, reverse=True):
        if rest.startswith(app + "_"):
            return app, rest[len(app) + 1 :]
    app, _, model = rest.partition("_")
    return (app or None), model


def extract_acceleration_summaries(ctx: Ctx, out: ExtractResult) -> int:
    apps = [e["name"] for e in out.entities if e["type"] == "app"]
    n = 0
    for e in iter_entries(ctx.transport, "/services/admin/summarization", {"by_tstats": "true"}):
        if not e["name"].startswith("tstats:"):
            continue
        c = content(e)
        sid = str(c.get("summary.id") or e["name"].removeprefix("tstats:"))
        app, model = _data_model_of(sid, apps)
        ent = add_global(
            ctx,
            out,
            "accelerationSummary",
            sid,
            displayName=f"Data model acceleration: {model}",
            properties={**_summary_props(c, "dataModel"), "dataModel": model},
        )
        out.refs.append(ref(ent["id"], "dataModel", model, "accelerates", app=app))
        n += 1
    try:
        reports = list(
            iter_entries(ctx.transport, "/services/admin/summarization", {"by_tstats": "false"})
        )
    except (EndpointNotFound, EndpointForbidden):
        reports = []
    for e in reports:
        if e["name"].startswith("tstats:"):
            continue  # a data model summary, read above
        c = content(e)
        sid = str(c.get("summary.id") or e["name"])
        searches = list((c.get("saved_searches") or {}).values())
        names = [s.get("name") for s in searches if isinstance(s, dict) and s.get("name")]
        ent = add_global(
            ctx,
            out,
            "accelerationSummary",
            sid,
            displayName="Report acceleration: " + (", ".join(names) or sid),
            properties={**_summary_props(c, "report"), "reports": names or None},
        )
        for s in searches:
            if isinstance(s, dict) and s.get("name"):
                out.refs.append(
                    ref(ent["id"], "savedSearch", s["name"], "accelerates", app=s.get("app"))
                )
        n += 1
    return n
