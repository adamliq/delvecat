"""Indexes, observed data inventory (sourcetypes, hosts, sources), inputs and forwarders."""

from __future__ import annotations

import fnmatch
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ...feedurl import source_url
from ...fingerprint import fingerprint
from ...model import ExtractResult, edge, fqn
from ...splunk_rest import as_bool, iter_entries
from ...transport import EndpointForbidden, EndpointNotFound, SearchError
from .common import NS, Ctx, add_global, add_ko, content, epoch_to_iso, ref, split_list, to_int
from .meraki import APP as MERAKI_APP
from .meraki import meraki_input
from .microsoft import ADD_ONS as MICROSOFT_ADD_ONS
from .microsoft import event_hub_source, link_subscriptions, link_tenant, microsoft_input

ALL_INDEXES = "(index=* OR index=_*)"
INDEX_PATTERN = re.compile(r"^[A-Za-z0-9_*-]+$")  # index names, with * wildcards


def parse_index_list(text: str | None) -> tuple[str, ...] | None:
    """'web, main , app_*' -> ('web', 'main', 'app_*'); empty -> None (all indexes)."""
    names = tuple(dict.fromkeys(p.strip() for p in (text or "").split(",") if p.strip()))
    if bad := [n for n in names if not INDEX_PATTERN.match(n)]:
        raise ValueError(f"invalid index name(s): {', '.join(bad)} (letters, digits, _ - and *)")
    return names or None


MAX_SAMPLE_INDEXES = 50  # beyond this, a field sample searches all indexes instead


def _mb(value: Any) -> float | None:
    """A size in MB as Splunk writes it ("0.082", 12, "") -> 0.08; 0 caps mean none."""
    try:
        return round(float(value), 2)
    except (TypeError, ValueError):
        return None


def _cap(value: Any) -> int | None:
    """A size limit: 0 or empty means no limit of its own."""
    n = to_int(value)
    return n if n else None


def _bucket_dirs(ctx: Ctx) -> dict[str, dict[str, Any]]:
    """Actual size and buckets per tier (data/indexes-extended), when Splunk offers it."""
    try:
        entries = iter_entries(
            ctx.transport, "/services/data/indexes-extended", {"datatype": "all"}
        )
        return {e["name"]: content(e).get("bucket_dirs") or {} for e in entries}
    except (EndpointNotFound, EndpointForbidden):
        return {}


def _dir_stats(d: Any) -> dict[str, Any]:
    """{'bucket_count': '3', 'bucket_size': '12.5'} (or cold_/warm_ prefixed) -> numbers."""
    if not isinstance(d, dict):
        return {}
    buckets = sum(to_int(v) or 0 for k, v in d.items() if k.endswith("bucket_count"))
    size = sum(_mb(v) or 0 for k, v in d.items() if k.endswith("bucket_size") or k == "size")
    return {"buckets": buckets, "sizeMB": round(size, 2)}


# Object stores an index can keep data in: SmartStore volumes, Splunk Cloud Self Storage.
_STORE_SCHEMES = {
    "s3": "Amazon S3",
    "gs": "Google Cloud Storage",
    "azure": "Azure Blob Storage",
}
_AZURE_ACCOUNT = re.compile(
    r"^https?://([^.]+)\.blob\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)", re.I
)


def object_store(path: str | None, settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """s3://bucket/prefix, gs://bucket/..., azure://container/... -> provider, bucket or
    container, and for Azure the storage account (from remote.azure.endpoint)."""
    scheme, sep, rest = str(path or "").partition("://")
    provider = _STORE_SCHEMES.get(scheme.lower()) if sep else None
    if not provider:
        return {}
    out: dict[str, Any] = {"provider": provider, "bucket": rest.split("/", 1)[0] or None}
    if scheme.lower() == "azure":
        endpoint = str((settings or {}).get("remote.azure.endpoint") or "")
        if m := _AZURE_ACCOUNT.match(endpoint):
            out["storageAccount"] = m.group(1)
    return out


def _volumes(ctx: Ctx) -> dict[str, dict[str, Any]]:
    """indexes.conf [volume:NAME] stanzas with a remote path (SmartStore), by name."""
    if "volumes" not in ctx.cache:
        vols: dict[str, dict[str, Any]] = {}
        try:
            for e in iter_entries(ctx.transport, f"{NS}/configs/conf-indexes"):
                if e["name"].startswith("volume:"):
                    c = content(e)
                    if store := object_store(c.get("path"), c):
                        vols[e["name"][len("volume:") :]] = {"path": c.get("path"), **store}
        except (EndpointNotFound, EndpointForbidden):
            pass
        ctx.cache["volumes"] = vols
    return ctx.cache["volumes"]


def index_storage(
    c: dict[str, Any], dirs: dict[str, Any], volumes: dict[str, dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Where an index keeps its data, tier by tier, and what happens to it when it
    freezes. Tiers use Splunk Enterprise's names (hot, warm, cold, frozen, thawed);
    the web app also shows Splunk Cloud's (searchable storage, Active Archive, Self
    Storage)."""
    remote = c.get("remotePath") or None
    home, cold, thawed = (_dir_stats(dirs.get(k)) for k in ("home", "cold", "thawed"))
    home_raw = dirs.get("home") if isinstance(dirs.get("home"), dict) else {}
    tiers: list[dict[str, Any]] = [
        {
            "tier": "hot",
            "path": c.get("homePath") or None,
            "buckets": to_int(home_raw.get("hot_bucket_count")),
            "maxBuckets": to_int(c.get("maxHotBuckets")),  # "auto" -> None
        },
        {
            "tier": "warm",
            # SmartStore: warm buckets live in the remote store, cached locally.
            "path": remote or c.get("homePath") or None,
            "remote": True if remote else None,
            **_remote_store(remote, volumes or {}),
            "buckets": to_int(home_raw.get("warm_bucket_count")),
            "sizeMB": _mb(home_raw.get("warm_bucket_size")),
            "maxBuckets": to_int(c.get("maxWarmDBCount")),
        },
    ]
    # hot + warm share homePath and its cap
    tiers[0]["maxSizeMB"] = tiers[1]["maxSizeMB"] = _cap(c.get("homePath.maxDataSizeMB"))
    if not remote:  # SmartStore has no cold tier of its own
        tiers.append(
            {
                "tier": "cold",
                "path": c.get("coldPath") or None,
                "maxSizeMB": _cap(c.get("coldPath.maxDataSizeMB")),
                **({k: v for k, v in cold.items()} if cold else {}),
            }
        )
    frozen = frozen_action(c)
    tiers.append({"tier": "frozen", **frozen})
    tiers.append({"tier": "thawed", "path": c.get("thawedPath") or None, **thawed})
    return {
        "model": "smartStore" if remote else "classic",
        "tiers": [{k: v for k, v in t.items() if v is not None} for t in tiers],
        "maxDataSize": c.get("maxDataSize") or None,  # bucket size: auto, auto_high_volume, MB
        "oldestEventInHome": epoch_to_iso(home_raw.get("event_min_time")),
        "homeSizeMB": home.get("sizeMB"),
    }


def _remote_store(remote: str | None, volumes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A SmartStore remotePath ("volume:NAME/$_index_name" or a direct URI) -> its store."""
    if not remote:
        return {}
    if remote.startswith("volume:"):
        name = remote[len("volume:") :].split("/", 1)[0]
        vol = volumes.get(name) or {}
        return {k: v for k, v in vol.items() if k != "path"} | ({"volume": name} if name else {})
    return object_store(remote)


def frozen_action(c: dict[str, Any]) -> dict[str, Any]:
    """What happens to data older than the retention period (or over the size limit):
    deleted, archived to a directory or by a script, or, in Splunk Cloud, kept in
    Dynamic Data Active Archive (DDAA) or the customer's own Self Storage (DDSS)."""
    if c.get("archiver.selfStorageProvider") or c.get("archiver.selfStorageBucketPath"):
        path = c.get("archiver.selfStorageBucketPath") or None
        store = object_store(path)
        return {
            "action": "selfStorage",
            "provider": c.get("archiver.selfStorageProvider") or store.get("provider"),
            "path": path,
            "bucket": store.get("bucket"),
        }
    if as_bool(c.get("archiver.enableDataArchive", False)) or c.get("archiver.coldStorageProvider"):
        days = to_int(c.get("archiver.coldStorageRetentionPeriod")) or to_int(
            c.get("archiver.maxDataArchiveRetentionPeriod")
        )
        return {
            "action": "activeArchive",
            "provider": c.get("archiver.coldStorageProvider") or None,
            "archiveRetentionDays": days,
        }
    if c.get("coldToFrozenDir"):
        return {"action": "archiveDir", "path": c["coldToFrozenDir"]}
    if c.get("coldToFrozenScript"):
        return {"action": "archiveScript", "path": c["coldToFrozenScript"]}
    return {"action": "delete"}


# The metrics catalog: metric names and dimensions a metric index holds, as seen over this
# window. Capped (a metric index can hold tens of thousands of names); a capped list says so.
# Splunk lists dimensions per metric only, so they are gathered from the first metrics.
METRIC_WINDOW = "-24h"
MAX_METRICS = 1000
MAX_DIMENSIONS = 200
DIMENSION_METRICS = 25


def _catalog_names(ctx: Ctx, kind: str, params: dict[str, Any]) -> list[str] | None:
    """Names from catalog/metricstore/<kind>; None when Splunk does not answer. Any error
    is taken as no answer: this is an optional extra, never a reason to fail the part."""
    try:
        body = ctx.transport.get(f"/services/catalog/metricstore/{kind}", params)
    except Exception:  # noqa: BLE001 - optional enrichment (404, 403, 400 alike)
        return None
    return sorted({str(e["name"]) for e in (body or {}).get("entry") or [] if e.get("name")})


def _metric_catalog(ctx: Ctx, index: str) -> dict[str, Any]:
    """Metric names, and dimensions of the first of them, of one metric index."""
    window = {"filter": f"index={index}", "earliest": METRIC_WINDOW}
    names = _catalog_names(ctx, "metrics", {**window, "count": MAX_METRICS + 1})
    if not names:
        return {}
    found: dict[str, Any] = {"metricNames": names[:MAX_METRICS]}
    if len(names) > MAX_METRICS:
        found["metricNamesPartial"] = True
    dims: set[str] = set()
    for name in names[:DIMENSION_METRICS]:
        got = _catalog_names(
            ctx, "dimensions", {**window, "metric_name": name, "count": MAX_DIMENSIONS + 1}
        )
        if got is None:
            break  # not answering: do not ask for every metric
        dims.update(got)
    if dims:
        found["metricDimensions"] = sorted(dims)[:MAX_DIMENSIONS]
        if len(dims) > MAX_DIMENSIONS or len(names) > DIMENSION_METRICS:
            found["metricDimensionsPartial"] = True
    return found


def extract_indexes(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    dirs = _bucket_dirs(ctx)
    volumes = _volumes(ctx)
    for e in iter_entries(ctx.transport, "/services/data/indexes", {"datatype": "all"}):
        if e["name"].startswith("federated:"):
            continue  # a federated index (federated search), catalogued by extract_federated
        c = content(e)
        frozen_secs = to_int(c.get("frozenTimePeriodInSecs"))
        metrics = _metric_catalog(ctx, e["name"]) if c.get("datatype") == "metric" else {}
        storage = index_storage(c, dirs.get(e["name"]) or {}, volumes)
        add_global(
            ctx,
            out,
            "index",
            e["name"],
            app=(e.get("acl") or {}).get("app"),
            disabled=as_bool(c.get("disabled", False)),
            updatedAt=e.get("updated"),
            properties={
                "datatype": c.get("datatype", "event"),
                # Retention: data freezes when it is older than retentionDays or the index
                # is over maxTotalDataSizeMB, whichever comes first. Splunk Cloud calls the
                # first "searchable retention".
                "retentionDays": round(frozen_secs / 86400, 1) if frozen_secs else None,
                "maxTotalDataSizeMB": to_int(c.get("maxTotalDataSizeMB")),
                "maxGlobalDataSizeMB": _cap(c.get("maxGlobalDataSizeMB")),  # SmartStore
                # SmartStore: the cap on the raw (uncompressed) data of the index across
                # the cluster; over it, the oldest buckets freeze, as for the size cap.
                "maxGlobalRawDataSizeMB": _cap(c.get("maxGlobalRawDataSizeMB")),
                "frozenTimePeriodInSecs": frozen_secs,
                "frozenAction": storage["tiers"][-2]["action"],
                "homePath": c.get("homePath") or None,
                "coldPath": c.get("coldPath") or None,
                "remotePath": c.get("remotePath") or None,
                "coldToFrozenDir": c.get("coldToFrozenDir") or None,
                "storage": storage,
                "internal": e["name"].startswith("_"),
                # Where events of inputs that set no index go (indexes.conf defaultDatabase).
                "defaultIndex": True if e["name"] == (c.get("defaultDatabase") or "main") else None,
            },
            observed={
                "currentDBSizeMB": to_int(c.get("currentDBSizeMB")),
                "totalEventCount": to_int(c.get("totalEventCount")),
                "earliestEvent": c.get("minTime") or None,
                "latestEvent": c.get("maxTime") or None,
                # Metric indexes: what the metrics catalog saw in the last 24 hours.
                **metrics,
            },
        )
        n += 1
    return n


def _mv(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return [value] if value else []


def extract_inventory(ctx: Ctx, out: ExtractResult) -> int:
    """Observed sourcetypes per index over the inventory window (tstats, cheap)."""
    rows = ctx.transport.search(
        "inventory_sourcetypes",
        f"| tstats count min(_time) as firstSeen max(_time) as lastSeen "
        f"where {ALL_INDEXES} by index, sourcetype",
        earliest=ctx.options.inventory_window,
    )
    per_st: dict[str, dict[str, Any]] = {}
    for r in rows:
        st, idx = r.get("sourcetype"), r.get("index")
        if not st or not idx:
            continue
        agg = per_st.setdefault(st, {"count": 0, "indexes": {}, "first": None, "last": None})
        count = to_int(r.get("count")) or 0
        agg["count"] += count
        agg["indexes"][idx] = agg["indexes"].get(idx, 0) + count
        first, last = to_int(r.get("firstSeen")), to_int(r.get("lastSeen"))
        if first is not None:
            agg["first"] = first if agg["first"] is None else min(agg["first"], first)
        if last is not None:
            agg["last"] = last if agg["last"] is None else max(agg["last"], last)
    for st, agg in per_st.items():
        ent = add_global(
            ctx,
            out,
            "sourcetype",
            st,
            observed={
                "eventCount": agg["count"],
                "eventsByIndex": agg["indexes"],
                "firstSeen": epoch_to_iso(agg["first"]),
                "lastSeen": epoch_to_iso(agg["last"]),
                "window": ctx.options.inventory_window,
            },
        )
        out.refs.extend(ref(ent["id"], "index", i, "feeds") for i in agg["indexes"])
    return len(per_st)


def _observed_dimension(
    ctx: Ctx, out: ExtractResult, dim: str, limit: int
) -> int | tuple[int, str]:
    rows = ctx.transport.search(
        f"inventory_{dim}s",
        f"| tstats count max(_time) as lastSeen where {ALL_INDEXES} by {dim}, index "
        f"| stats sum(count) as count max(lastSeen) as lastSeen values(index) as indexes by {dim} "
        f"| sort 0 - count | head {limit}",
        earliest=ctx.options.inventory_window,
    )
    n = 0
    for r in rows:
        name = r.get(dim)
        if not name:
            continue
        indexes = _mv(r.get("indexes"))
        ent = add_global(
            ctx,
            out,
            dim,
            name,
            observed={
                "eventCount": to_int(r.get("count")),
                "lastSeen": epoch_to_iso(r.get("lastSeen")),
                "indexes": indexes,
                "window": ctx.options.inventory_window,
            },
        )
        out.refs.extend(ref(ent["id"], "index", i, "feeds") for i in indexes)
        n += 1
    if n >= limit:
        # The search stops at the limit: there are probably more, left out without a trace
        # unless the report says so (Coverage and the Build page show it).
        return n, (
            f"only the {limit:,} {dim}s with the most events in the window were kept; there may "
            f"be more (raise the {dim} limit, --max-{dim}s, to keep them)"
        )
    return n


def extract_hosts(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    return _observed_dimension(ctx, out, "host", ctx.options.max_hosts)


def extract_sources(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    return _observed_dimension(ctx, out, "source", ctx.options.max_sources)


def extract_host_sourcetypes(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Which hosts send which sourcetypes: ``host feeds sourcetype``, from one tstats search
    over the inventory window (index metadata only, no events read).

    A sourcetype keeps links to the hosts that sent it the most events, up to
    ``max_hosts_per_sourcetype``; how many hosts sent it in all is kept as
    ``observed.hostCount``, and on each host how many sourcetypes it sent
    (``observed.sourcetypeCount``). Links go only to hosts and sourcetypes this build kept
    (the hosts and inventory parts), so a host left out by the host limit gets none.
    """
    limit = ctx.options.max_hosts_per_sourcetype
    if limit <= 0:
        return 0
    rows = ctx.transport.search(
        "inventory_host_sourcetypes",
        f"| tstats count where {ALL_INDEXES} by host, sourcetype "
        "| eventstats dc(host) as hostCount by sourcetype "
        "| eventstats dc(sourcetype) as sourcetypeCount by host "
        "| sort 0 +sourcetype -count +host "
        "| streamstats count as rank by sourcetype "
        f"| where rank <= {int(limit)} "
        "| fields host, sourcetype, count, hostCount, sourcetypeCount",
        earliest=ctx.options.inventory_window,
    )
    observed_of: dict[tuple[str, str], dict[str, Any]] = {}
    for e in out.entities:
        if e["type"] in ("host", "sourcetype") and e.get("instance") == ctx.instance:
            obs = (e.get("properties") or {}).get("observed")
            if isinstance(obs, dict):
                observed_of[(e["type"], e["name"])] = obs
    links = 0
    cut: set[str] = set()
    seen_st: set[str] = set()
    for r in rows:
        host, st = r.get("host"), r.get("sourcetype")
        if not host or not st:
            continue
        st_obs, host_obs = observed_of.get(("sourcetype", st)), observed_of.get(("host", host))
        if st_obs is not None and st not in seen_st:
            seen_st.add(st)
            if (n := to_int(r.get("hostCount"))) is not None:
                st_obs["hostCount"] = n
                if n > limit:
                    cut.add(st)
        if host_obs is not None and (n := to_int(r.get("sourcetypeCount"))) is not None:
            host_obs["sourcetypeCount"] = n
        if st_obs is None or host_obs is None:
            continue  # one of them was not kept (a limit, or its part did not run)
        out.edges.append(
            edge(fqn(ctx.instance, "host", host), fqn(ctx.instance, "sourcetype", st), "feeds")
        )
        links += 1
    if cut:
        return links, (
            f"{len(cut):,} sourcetypes were sent by more than {limit:,} hosts; each links to "
            f"the {limit:,} that sent it the most events (raise --max-hosts-per-sourcetype "
            "to keep more)"
        )
    return links


# The most (index, sourcetype, source, host) combinations a build reads, those with the
# most events (a few hundred bytes each while the build runs; none are kept).
STREAMS_KEY = "observedStreams"


def extract_streams(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Which (index, sourcetype, source, host) combinations carried events in the inventory
    window, from one tstats search (index metadata only). They confirm the source and host
    each input's events carry (health.link_input_sources, link_input_hosts) and are then
    taken off the instance: the combinations themselves are not kept. Each source this
    build kept gets the sourcetypes it was seen with (``observed.sourcetypes``), and the
    instance's install folder ($SPLUNK_HOME, for input paths) is read for the same use."""
    limit = ctx.options.max_streams
    if limit <= 0:
        return 0
    rows = ctx.transport.search(
        "inventory_streams",
        f"| tstats count where {ALL_INDEXES} by index, sourcetype, source, host "
        f"| sort 0 - count | head {int(limit) + 1}",
        earliest=ctx.options.inventory_window,
    )
    streams: list[list[str]] = []
    for r in rows:
        row = [str(r.get(k) or "") for k in ("index", "sourcetype", "source", "host")]
        if all(row):
            streams.append(row)
    complete = len(streams) <= limit
    streams = streams[:limit]
    props = out.instance_facts.setdefault("properties", {})
    props[STREAMS_KEY] = {"rows": streams, "complete": complete}
    try:
        home = content((ctx.transport.get("/services/server/settings").get("entry") or [{}])[0])
        if home.get("SPLUNK_HOME"):
            props[STREAMS_KEY]["splunkHome"] = str(home["SPLUNK_HOME"])
    except (EndpointNotFound, EndpointForbidden):
        pass
    by_source: dict[str, set[str]] = {}
    for _, st, source, _ in streams:
        by_source.setdefault(source, set()).add(st)
    for e in out.entities:
        if e["type"] == "source" and e.get("instance") == ctx.instance:
            sts = by_source.get(e["name"])
            obs = (e.get("properties") or {}).get("observed")
            if sts and isinstance(obs, dict):
                obs["sourcetypes"] = sorted(sts)[:SOURCE_SOURCETYPES]
    if not complete:
        return len(streams), (
            f"only the {limit:,} index, sourcetype, source and host combinations with the most "
            "events were read; inputs whose data is in the rest are linked to their source and "
            "host by their settings alone (raise --max-streams to read more)"
        )
    return len(streams)


# The most sourcetypes kept on a source (a file read as several is rare).
SOURCE_SOURCETYPES = 20


# Input endpoints on this instance (search heads usually have few; heavy forwarders many).
INPUT_ENDPOINTS = {
    "monitor": "data/inputs/monitor",
    "tcp": "data/inputs/tcp/raw",
    "splunktcp": "data/inputs/tcp/cooked",
    "udp": "data/inputs/udp",
    "script": "data/inputs/script",
    "http": "data/inputs/http",
}


def _hec_global(ctx: Ctx, out: ExtractResult) -> bool:
    """HTTP Event Collector's own settings (the [http] stanza): on or off for the whole
    instance, port and SSL. Recorded on the instance; returns whether HEC is on."""
    try:
        entries = list(iter_entries(ctx.transport, "/services/data/inputs/http/http"))
    except (EndpointNotFound, EndpointForbidden):
        return True  # unknown: judge each token by its own setting only
    if not entries:
        return True
    c = content(entries[0])
    enabled = not as_bool(c.get("disabled", False))
    out.instance_facts.setdefault("properties", {})["httpEventCollector"] = {
        "enabled": enabled,
        "port": to_int(c.get("port")),
        "ssl": as_bool(c.get("enableSSL", True)),
        **ssl_input_settings(c),
        # How HEC handles connections: its I/O threads, the most threads and sockets
        # (0: Splunk decides), acknowledgement cleanup and back-pressure.
        "dedicatedIoThreads": to_int(c.get("dedicatedIoThreads")),
        "maxThreads": to_int(c.get("maxThreads")),
        "maxSockets": to_int(c.get("maxSockets")),
        "ackIdleCleanup": as_bool(c["ackIdleCleanup"]) if "ackIdleCleanup" in c else None,
        "backpressure": c.get("backpressureState") or None,
        "maxEventSize": c.get("jsonParserMaxEventSize") or None,
    }
    return enabled


def _listener_ssl(ctx: Ctx, kind: str, hec: dict[str, Any]) -> dict[str, Any]:
    """An SSL input's client certificate, versions and ciphers: HEC's for a token, the
    [SSL] stanza's for TCP."""
    if kind == "http":
        return {k: hec.get(k) for k in ("requireClientCert", "sslVersions", "cipherSuite")}
    return _ssl_stanza(ctx)


def _not_recursive(c: dict[str, Any]) -> bool | None:
    """False when a file input says ``recursive = false``; None (Splunk's default, true)
    otherwise."""
    value = c.get("recursive")
    return False if str(value or "").strip() and not as_bool(value) else None


# Network input kinds, whose events take their host from the sender (connection_host).
NETWORK_INPUT_KINDS = ("splunktcp", "splunktcp-ssl", "tcp", "tcp-ssl", "udp")


def connection_host(kind: str, c: dict[str, Any]) -> str | None:
    """A network input's ``connection_host`` (ip, dns or none): how its events' host is set
    from the sender when ``host`` is not. None for other kinds, or when not set."""
    return (c.get("connection_host") or None) if kind in NETWORK_INPUT_KINDS else None


def _flag(c: dict[str, Any], key: str) -> bool | None:
    return as_bool(c[key]) if str(c.get(key) or "").strip() else None


def _text(c: dict[str, Any], key: str) -> str | None:
    return str(c[key]).strip() or None if c.get(key) not in (None, "") else None


QUEUE_INPUT_KINDS = (*NETWORK_INPUT_KINDS, "http", "script", "fifo")


def input_tuning(kind: str, c: dict[str, Any]) -> dict[str, Any]:
    """Settings that decide what an input reads or loses, by kind (only those set):
    network, script and HEC inputs' queues (an in-memory queueSize, and a
    persistentQueueSize on disk that keeps data while the pipeline is blocked); a file
    input's ignoreOlderThan, followTail, crcSalt and initCrcLength; a Windows event log
    input's current_only, start_from, evt_resolve_ad_obj and checkpointInterval."""
    out: dict[str, Any] = {}
    if kind in QUEUE_INPUT_KINDS:
        out = {
            "queueSize": _text(c, "queueSize"),
            "persistentQueueSize": _text(c, "persistentQueueSize"),
        }
    elif kind in ("monitor", "batch"):
        out = {
            "ignoreOlderThan": _text(c, "ignoreOlderThan"),
            "followTail": _flag(c, "followTail"),
            "crcSalt": _text(c, "crcSalt"),
            "initCrcLength": to_int(c.get("initCrcLength")),
        }
    elif kind == "WinEventLog":
        out = {
            "currentOnly": _flag(c, "current_only"),
            "startFrom": _text(c, "start_from"),
            "evtResolveAdObj": _flag(c, "evt_resolve_ad_obj"),
            "checkpointInterval": to_int(c.get("checkpointInterval")),
        }
    return {k: v for k, v in out.items() if v is not None}


# Input kinds that can take data over SSL (TLS): True when the stanza kind is the SSL one,
# False for its plain form. HEC tokens follow the [http] stanza's enableSSL (default on).
SSL_INPUT_KINDS = {"splunktcp-ssl": True, "tcp-ssl": True, "splunktcp": False, "tcp": False}


def input_ssl(kind: str, hec_ssl: bool | None = True) -> bool | None:
    """Whether an input of this kind takes data over SSL; None for kinds without SSL."""
    if kind == "http":
        return hec_ssl
    return SSL_INPUT_KINDS.get(kind)


# Splunk's sslVersions words, and the old versions a check warns of.
_TLS_ALL = ("ssl3", "tls1.0", "tls1.1", "tls1.2", "tls1.3")
OLD_TLS = ("ssl3", "tls1.0", "tls1.1")


def allowed_tls(versions: str | None) -> list[str] | None:
    """The protocol versions an ``sslVersions`` value allows, in order: "*" is every one,
    "tls" every TLS version, and "-x" takes one away ("*,-ssl2", "tls1.2"). None when not
    set (Splunk's default: TLS 1.2 and later)."""
    if not versions or not str(versions).strip():
        return None
    allowed: set[str] = set()
    for word in (w.strip().lower() for w in str(versions).split(",")):
        drop = word.startswith("-")
        word = word.lstrip("-")
        names = _TLS_ALL if word == "*" else _TLS_ALL[1:] if word == "tls" else (word,)
        allowed = allowed - set(names) if drop else allowed | set(names)
    return [v for v in _TLS_ALL if v in allowed]


def ssl_input_settings(c: dict[str, Any]) -> dict[str, Any]:
    """What an SSL listener asks of its senders, from the [SSL] stanza (TCP over SSL) or
    the [http] stanza (HEC): whether a client certificate is required, the protocol
    versions and cipher suite. Never passwords or certificate files."""
    return {
        "requireClientCert": as_bool(c.get("requireClientCert", False)),
        "sslVersions": c.get("sslVersions") or None,
        "cipherSuite": c.get("cipherSuite") or None,
    }


def _ssl_stanza(ctx: Ctx) -> dict[str, Any]:
    """inputs.conf's [SSL] stanza (read with the ports' SSL), as ssl_input_settings."""
    _ssl_by_port(ctx)
    return ctx.cache.get("ssl-stanza") or ssl_input_settings({})


def _ssl_by_port(ctx: Ctx) -> dict[str, bool] | None:
    """{"splunktcp://9997": True, "tcp://514": False}: whether each TCP port in inputs.conf
    is an SSL one ([splunktcp-ssl:9997], [tcp-ssl:514]) or a plain one. None when
    inputs.conf cannot be read: then a REST-listed TCP input's SSL is unknown."""
    if "ssl-ports" in ctx.cache:
        return ctx.cache["ssl-ports"]
    try:  # read here, not from the inputs.conf part's copy: either part may run alone
        entries = list(iter_entries(ctx.transport, f"{NS}/configs/conf-inputs"))
    except (EndpointNotFound, EndpointForbidden):
        ctx.cache["ssl-ports"] = None
        return None
    found: dict[str, bool] = {}
    ctx.cache["ssl-ports"] = found
    for e in entries:
        stanza = e["name"]
        if stanza == "SSL":
            ctx.cache["ssl-stanza"] = ssl_input_settings(content(e))
            continue
        kind, sep, port = stanza.partition("://")
        if not sep:
            kind, _, port = stanza.partition(":")
        if port and kind in SSL_INPUT_KINDS:
            plain = kind[: -len("-ssl")] if kind.endswith("-ssl") else kind
            key = f"{plain}://{port}"
            found[key] = found.get(key, False) or SSL_INPUT_KINDS[kind]
    return found


def _not_read(failed: list[tuple[str, Exception]], of: int, what: str) -> str:
    """'2 of 6 input lists not readable: monitor (permission denied), ...'."""
    reasons = ", ".join(
        f"{name} ({'permission denied' if isinstance(exc, EndpointForbidden) else 'not available'})"
        for name, exc in failed
    )
    return f"{len(failed)} of {of} {what} not readable: {reasons}"


def extract_inputs(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Inputs of the kinds Splunk lists over REST. Lists the account cannot read are
    reported: all of them, the part is skipped; some, it is partial."""
    n = 0
    hec_on = _hec_global(ctx, out)
    hec = (out.instance_facts.get("properties") or {}).get("httpEventCollector") or {}
    hec_ssl = hec.get("ssl", True)
    failed: list[tuple[str, Exception]] = []
    for kind, path in INPUT_ENDPOINTS.items():
        try:
            entries = list(iter_entries(ctx.transport, f"{NS}/{path}"))
        except (EndpointNotFound, EndpointForbidden) as exc:
            failed.append((kind, exc))
            continue
        for e in entries:
            c = content(e)
            name = e["name"]
            if kind == "http" and name == "http":
                continue  # the global [http] stanza, read above
            if kind == "http" and name.startswith("http://"):
                name = name[len("http://") :]
            if kind in ("tcp", "splunktcp"):
                ports = _ssl_by_port(ctx)
                ssl = None if ports is None else ports.get(f"{kind}://{name}", False)
            else:
                ssl = input_ssl(kind, hec_ssl)
            ent = add_ko(
                ctx,
                out,
                "input",
                e,
                name=f"{kind}://{name}",
                properties={
                    "kind": kind,
                    "index": c.get("index") or None,
                    "allowedIndexes": split_list(c.get("indexes")),
                    "sourcetype": c.get("sourcetype") or None,
                    "host": c.get("host") or None,
                    # How the host is set when not by "host": from the sender (tcp/udp),
                    # or from the file path (monitor).
                    "connectionHost": c.get("connection_host") or None,
                    "hostSegment": c.get("host_segment") or None,
                    "hostRegex": c.get("host_regex") or None,
                    # recursive = false: a monitored folder's own files only
                    "recursive": _not_recursive(c),
                    "source": c.get("source") or None,
                    "interval": c.get("interval") or None,
                    # Takes data over SSL (TCP inputs; HEC tokens follow HEC's enableSSL).
                    "ssl": ssl,
                    # Queues, file reading and Windows event log settings, where set.
                    **input_tuning(kind, c),
                    # What it asks of senders over SSL ([SSL] or [http] stanza).
                    **(_listener_ssl(ctx, kind, hec) if ssl else {}),
                    # A monitor input's file filters (which files under its path it reads).
                    "whitelist": c.get("whitelist") or None,
                    "blacklist": c.get("blacklist") or None,
                    "pythonVersion": c.get("python.version") or None,
                    "useAck": as_bool(c.get("useACK", False)) if kind == "http" else None,
                    # HEC tokens: where events go, and whether HEC itself is on. The token
                    # value is never read into the catalog.
                    "outputGroup": (c.get("outputgroup") or None) if kind == "http" else None,
                    "hecEnabled": hec_on if kind == "http" else None,
                },
            )
            # A disabled input, or a token while HEC is off, feeds nothing.
            if not ent.get("disabled") and (kind != "http" or hec_on):
                if kind == "http" and c.get("outputgroup"):
                    out.refs.append(
                        ref(ent["id"], "outputGroup", f"tcpout:{c['outputgroup']}", "feeds")
                    )
                index = c.get("index")
                targets = {index if index and index != "default" else "main"}
                targets.update(split_list(c.get("indexes")))
                out.refs.extend(ref(ent["id"], "index", i, "feeds") for i in sorted(targets))
                if c.get("sourcetype"):
                    out.refs.append(ref(ent["id"], "sourcetype", c["sourcetype"], "feeds"))
            n += 1
    if len(failed) == len(INPUT_ENDPOINTS):  # none readable: skipped, with the reason
        raise next((x for _, x in failed if isinstance(x, EndpointForbidden)), failed[0][1])
    if failed:
        return n, _not_read(failed, len(INPUT_ENDPOINTS), "input lists")
    return n


# Input kinds Splunk has no REST endpoint list for (or only on Windows): read from
# inputs.conf itself.
CONF_INPUT_KINDS = (
    "batch",
    "WinEventLog",
    "perfmon",
    "WinRegMon",
    "admon",
    "WinHostMon",
    "WinNetMon",
    "WinPrintMon",
    "powershell",
    "powershell2",
    "splunktcp-ssl",
    "tcp-ssl",
    "fschange",
)
# Kinds whose stanzas are written with one colon: [fschange:<path>],
# [splunktcp-ssl:<port>], [tcp-ssl:<port>].
_ONE_COLON_KINDS = ("fschange", "splunktcp-ssl", "tcp-ssl")


def _conf_inputs(ctx: Ctx) -> list[dict[str, Any]]:
    # Unreadable: raised, so the part is reported as skipped rather than empty.
    if "conf-inputs" not in ctx.cache:
        ctx.cache["conf-inputs"] = list(iter_entries(ctx.transport, f"{NS}/configs/conf-inputs"))
    return ctx.cache["conf-inputs"]


_FILTER_KEY = re.compile(r"^(whitelist|blacklist)([1-9])?$")
_FILTER_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def event_filters(c: dict[str, Any]) -> dict[str, list[str]] | None:
    """A Windows event log input's event filters: ``whitelist`` and ``blacklist`` and their
    numbered forms (``whitelist1`` to ``whitelist9``), in Splunk's order: a list of event
    codes (``4624,4625``) or ``key=regex`` pairs (``EventCode="4662" Message="..."``).
    Email addresses in them are replaced with ``<user>``."""
    got: dict[str, list[tuple[int, str]]] = {}
    for k, v in c.items():
        m = _FILTER_KEY.match(k)
        if m and isinstance(v, str) and v.strip():
            got.setdefault(m[1], []).append(
                (int(m[2] or 0), _FILTER_EMAIL.sub("<user>", v.strip()))
            )
    return {k: [v for _, v in sorted(vs)] for k, vs in sorted(got.items())} or None


def extract_conf_inputs(ctx: Ctx, out: ExtractResult) -> int:
    """Batch, Windows (event logs, perfmon, registry, AD, host, network, print),
    PowerShell, SSL and file-change inputs, from inputs.conf."""
    n = 0
    seen: set[tuple[str | None, str]] = set()
    for e in _conf_inputs(ctx):
        stanza = e["name"]
        kind, sep, target = stanza.partition("://")
        if not sep:
            kind, _, target = stanza.partition(":")
            if kind not in _ONE_COLON_KINDS:
                continue
        if kind not in CONF_INPUT_KINDS or not target:
            continue
        name = f"{kind}://{target}"
        app = (e.get("acl") or {}).get("app")
        if (app, name) in seen:
            continue
        seen.add((app, name))
        c = content(e)
        ent = add_ko(
            ctx,
            out,
            "input",
            e,
            name=name,
            properties={
                "kind": kind,
                "index": c.get("index") or None,
                "sourcetype": c.get("sourcetype") or None,
                "host": c.get("host") or None,
                "hostSegment": c.get("host_segment") or None,
                "hostRegex": c.get("host_regex") or None,
                "recursive": _not_recursive(c),
                "source": c.get("source") or None,
                "interval": c.get("interval") or None,
                # batch inputs delete each file once read ("sinkhole")
                "deletesFilesAfterReading": (c.get("move_policy") == "sinkhole")
                if kind == "batch"
                else None,
                # Which files under a batch input's path it reads.
                "whitelist": (c.get("whitelist") or None) if kind == "batch" else None,
                "blacklist": (c.get("blacklist") or None) if kind == "batch" else None,
                "renderXml": as_bool(c.get("renderXml", False)) if kind == "WinEventLog" else None,
                # Which events a Windows event log input keeps or drops.
                "eventFilters": event_filters(c) if kind == "WinEventLog" else None,
                "counters": (c.get("counters") or None) if kind == "perfmon" else None,
                # [splunktcp-ssl:<port>] and [tcp-ssl:<port>] take data over SSL, and set
                # their events' host from the sender as connection_host says.
                "ssl": input_ssl(kind),
                **(_ssl_stanza(ctx) if input_ssl(kind) else {}),
                "connectionHost": connection_host(kind, c),
                **input_tuning(kind, c),
            },
        )
        if not ent.get("disabled"):
            index = c.get("index")
            out.refs.append(
                ref(ent["id"], "index", index if index and index != "default" else "main", "feeds")
            )
            if c.get("sourcetype"):
                out.refs.append(ref(ent["id"], "sourcetype", c["sourcetype"], "feeds"))
        n += 1
    return n


# Settings every input has; the rest of a modular input's settings are its own.
STANDARD_INPUT_KEYS = _STANDARD_INPUT_KEYS = frozenset(
    {
        "index",
        "sourcetype",
        "host",
        "source",
        "interval",
        "disabled",
        "host_resolved",
        "python.version",
        "python.required",
        "run_only_one",
        "start_by_shell",
        "passAuth",
        "_rcvbuf",
    }
)


# A modular input's setting naming the add-on account it reads with (account = Account).
_ACCOUNT_KEY = re.compile(r"^(account|global_account|account_name|accountname|.+_account)$", re.I)
_ACCOUNT_NAME = re.compile(r"^[\w][\w .:-]{0,99}$")


def input_accounts(c: dict[str, Any]) -> list[str]:
    """The add-on accounts a modular input names: the values of its account settings
    (``account``, ``global_account``, ``<x>_account``). Names only, as the add-on's account
    configuration calls them; a value that is not a plain name (an address, a key) is not
    one."""
    names: list[str] = []
    for k, v in c.items():
        if not isinstance(v, str) or not _ACCOUNT_KEY.match(k) or "email" in k.lower():
            continue
        for name in (x.strip() for x in v.split(",")):
            if name and "@" not in name and _ACCOUNT_NAME.match(name) and name not in names:
                names.append(name)
    return names


# Never kept, whatever a build asks for: settings named like secrets.
_SECRET_SETTING = re.compile(
    r"(^|_)(pass|passwd|password|secret|token|key|apikey|credential|credentials|cert|certificate|"
    r"private|pem|signature|cookie|session)($|_)",
    re.I,
)
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_MASKED = re.compile(r"^(\*+|\$\d+\$.*|<encrypted>|encrypted)$", re.I)


def _safe_setting(key: str, value: Any) -> Any:
    """A setting's value fit to keep, else None: no secrets (by name), no email addresses
    (users' emails are not collected), no masked or encrypted values; a URL without
    credentials, query or fragment."""
    if _SECRET_SETTING.search(key) or value is None:
        return None
    if isinstance(value, (bool, int, float)):
        return value
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or _MASKED.match(v):
        return None
    if "://" in v:
        # A URL: without the user and password it may carry, its query or fragment.
        try:
            u = urlsplit(v)
            host = u.hostname or ""
            if u.port:
                host = f"{host}:{u.port}"
            v = urlunsplit((u.scheme, host, u.path, "", ""))
        except ValueError:
            return None
    if _EMAIL.search(v):
        return None
    return v[:300]


def addon_setting_values(ctx: Ctx, app: str | None, c: dict[str, Any]) -> dict[str, Any] | None:
    """The values of the settings a build keeps for this app (Options.addon_settings)."""
    keys = ctx.options.addon_settings.get(app or "") if app else None
    if not keys:
        return None
    out = {k: v for k in keys if k in c and (v := _safe_setting(k, c[k])) not in (None, "")}
    return out or None


def _addon_settings_conf(ctx: Ctx, out: ExtractResult, app: str) -> int:
    """The add-on's own settings stanzas (``<app>_settings.conf``: proxy, logging, additional
    parameters), as objects of the add-on holding the values a build keeps."""
    n = 0
    for conf in dict.fromkeys((f"{app.lower()}_settings", f"{app}_settings")):
        try:
            entries = list(
                iter_entries(ctx.transport, f"/servicesNS/nobody/{app}/configs/conf-{conf}")
            )
        except (EndpointNotFound, EndpointForbidden):
            continue
        for e in entries:
            if e["name"] == "default":
                continue
            values = addon_setting_values(ctx, app, content(e))
            if not values:
                continue
            add_ko(
                ctx,
                out,
                "addOnAccount",
                {
                    "name": f"settings: {e['name']}",
                    "acl": {"app": app, "owner": "nobody", "sharing": "app"},
                },
                properties={"addOn": app, "accountKind": "settings", "addOnSettings": values},
                fingerprinted=False,
            )
            n += 1
        break
    return n


def _addon_accounts(ctx: Ctx, out: ExtractResult, wanted: dict[str, set[str]]) -> None:
    """Accounts of the add-ons whose inputs name one, as objects (Microsoft add-ons are
    read on their own): the stanzas of ``<app>_account.conf`` (the convention of add-ons
    built with Splunk's UCC framework), names only; else those the inputs name."""
    for app, names in sorted(wanted.items()):
        if app in MICROSOFT_ADD_ONS:
            continue
        stanzas: list[str] = []
        values: dict[str, dict[str, Any]] = {}
        for conf in dict.fromkeys((f"{app.lower()}_account", f"{app}_account")):
            try:
                path = f"/servicesNS/nobody/{app}/configs/conf-{conf}"
                entries = list(iter_entries(ctx.transport, path))
                stanzas = [e["name"] for e in entries]
                # The values a build keeps for this add-on (e.g. its admin URL, user name).
                values = {
                    e["name"]: v
                    for e in entries
                    if (v := addon_setting_values(ctx, app, content(e)))
                }
                break
            except (EndpointNotFound, EndpointForbidden):
                continue
        listed = bool(stanzas)
        for name in sorted(set(stanzas) - {"default"} | names):
            add_ko(
                ctx,
                out,
                "addOnAccount",
                {"name": name, "acl": {"app": app, "owner": "nobody", "sharing": "app"}},
                properties={
                    "addOn": app,
                    "accountKind": "account",
                    # Not among the add-on's configured accounts: named by an input only.
                    "configured": (name in stanzas) if listed else None,
                    "addOnSettings": values.get(name),
                },
                fingerprinted=False,
            )


# ES "Intelligence Downloads" (threatlist://): the settings kept, and where each goes.
_THREATLIST_KEEP = {
    "type": "type",
    "taxii2_version": "taxii2Version",
    "is_threatintel": "isThreatIntel",
    "site_user": "siteUser",
    "site_user_realm": "siteUserRealm",
}
_REALM = re.compile(r"^[\w][\w .:@/-]{0,199}$")


def threatlist_sources(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """An ES intelligence download (``threatlist://<name>``) feeds the threat intelligence
    source of its name on its instance, where the build has that source (the ES part)."""
    sources = {e["id"] for e in entities if e["type"] == "threatIntelSource"}
    out: list[dict[str, Any]] = []
    for e in entities:
        if e["type"] != "input" or (e.get("properties") or {}).get("kind") != "threatlist":
            continue
        name = e["name"].removeprefix("threatlist://")
        target = fqn(e["instance"], "threatIntelSource", name)
        if target in sources:
            out.append(edge(e["id"], target, "feeds"))
    return out


def threatlist_input(c: dict[str, Any]) -> dict[str, Any] | None:
    """What an ES intelligence download (``threatlist://``) is: its type, TAXII 2 version,
    whether it is threat intelligence, and the user and realm of the stored credential it
    downloads with (never the password; a user that is an email address is not kept)."""
    out: dict[str, Any] = {}
    for key, prop in _THREATLIST_KEEP.items():
        v = c.get(key)
        if v in (None, ""):
            continue
        if key == "is_threatintel":
            out[prop] = as_bool(v)
            continue
        v = str(v).strip()
        if key == "site_user" and _EMAIL.search(v):
            continue
        if key == "site_user_realm" and (not _REALM.match(v) or _EMAIL.search(v)):
            continue
        out[prop] = v[:200]
    return out or None


# The Splunk Add-on for Microsoft Cloud Services and its input kinds, each with a handler of
# its own (/servicesNS/nobody/<app>/splunk_ta_mscs_<kind>, as the add-on's Inputs page reads them).
MSCS_APP = "Splunk_TA_microsoft-cloudservices"
MSCS_INPUT_KINDS = (
    "mscs_azure_event_hub",
    "mscs_storage_table",
    "mscs_storage_blob",
    "mscs_azure_audit",
    "mscs_azure_resource",
    "mscs_azure_metrics",
    "mscs_azure_kql",
    "mscs_azure_consumption",
)


STREAM_APP_LOCATION = "splunk_stream_app_location"


def stream_app_location(scheme: str, c: dict[str, Any]) -> str | None:
    """Where a Stream forwarder (``streamfwd://``, Splunk_TA_stream) takes its configuration
    from: ``splunk_stream_app_location``, the Stream app on a search head
    (``https://<host>:8000/en-us/custom/splunk_app_stream/``), as scheme, host and path."""
    if scheme != "streamfwd":
        return None
    url = source_url(c.get(STREAM_APP_LOCATION))
    return url if url and urlsplit(url).hostname else None


def extract_modular_inputs(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Inputs of the kinds add-ons define (modular inputs: cloud services, APIs, journald,
    ...): one per configured stanza, feeding its index and sourcetype like other inputs.
    Their own settings are listed by name only: values may be URLs or keys; but the add-on
    account an input reads with (``account = Account``) is kept by name, and linked to
    that account (an ``addOnAccount``, from the add-on's account configuration).
    Kinds the account may not read make the part partial (an unreadable list of kinds,
    skipped); a kind with no inputs endpoint of its own has nothing to read."""
    kinds = list(iter_entries(ctx.transport, "/services/data/modular-inputs"))
    n = 0
    forbidden: list[tuple[str, Exception]] = []
    accounts: dict[str, set[str]] = {}
    credentials: dict[str, set[str]] = {}  # app -> realms of stored credentials
    seen: set[tuple[str, str]] = set()

    def add_input(scheme: str, title: str | None, e: dict[str, Any]) -> None:
        nonlocal n
        c = content(e)
        acl_app = (e.get("acl") or {}).get("app")
        named = input_accounts(c)
        # The Cisco Meraki add-on's inputs do not name their sourcetype: its reference does.
        mk = meraki_input(scheme, title) if acl_app == MERAKI_APP else None
        sourcetype = c.get("sourcetype") or (mk.sourcetype if mk else None) or None
        own = sorted(
            k
            for k, v in c.items()
            if not k.startswith("eai:") and k not in _STANDARD_INPUT_KEYS and v not in (None, "")
        )
        ent = add_ko(
            ctx,
            out,
            "input",
            e,
            name=f"{scheme}://{e['name']}",
            properties={
                "kind": scheme,
                "modular": True,
                "pythonVersion": c.get("python.version") or None,
                "modularInputTitle": title,
                "index": c.get("index") or None,
                "sourcetype": sourcetype,
                "sourcetypeFrom": "add-on reference"
                if mk and not c.get("sourcetype") and sourcetype
                else None,
                # What the add-on's reference says of this input: its API call, the OAuth
                # scopes it needs, its group, default interval and the version it came in.
                "addOnInput": {
                    "title": mk.title,
                    "group": mk.group,
                    "apiOperation": mk.operation,
                    "oauthScopes": mk.scopes or None,
                    "defaultInterval": mk.interval,
                    "sinceVersion": mk.ta_version,
                }
                if mk
                else None,
                "host": c.get("host") or None,
                "source": c.get("source") or None,
                "interval": c.get("interval") or None,
                "settingNames": own or None,
                # The add-on account(s) it reads with, by name.
                "account": named[0] if len(named) == 1 else None,
                "accounts": named if len(named) > 1 else None,
                "microsoft": (ms := microsoft_input(scheme, acl_app, c)),
                # The source an Event Hub input's events carry (see health.link_inputs).
                "calculated_source": event_hub_source(scheme, ms),
                # ES intelligence downloads: where from (without keys) and how.
                "threatlist": (tl := threatlist_input(c) if scheme == "threatlist" else None),
                "url": source_url(c.get("url")) if scheme == "threatlist" else None,
                # Splunk Stream's forwarder: the Stream app it takes its configuration from
                # (scheme, host and path; no credentials or query), and that server's name.
                "streamAppLocation": (sal := stream_app_location(scheme, c)),
                "streamServer": urlsplit(sal).hostname if sal else None,
                # Values of the settings a build keeps for this add-on.
                "addOnSettings": (kept := addon_setting_values(ctx, acl_app, c)),
            },
            fingerprinted=False,
        )
        # Its own settings by name only, as the catalog lists them: values only of
        # the settings the catalog stores.
        stored = {"index", "sourcetype", "source", "interval", *(ms or {}).get("settings", {})}
        stored |= {k for k in c if _ACCOUNT_KEY.match(k) and "email" not in k.lower()}
        stored |= set(kept or {})
        if ms and ms.get("resourceGraphQuery"):
            stored.add("resource_graph_query")
        if ms and ms.get("startTime"):
            stored.add("start_time")
        fp_content = c
        if sal:
            stored.add(STREAM_APP_LOCATION)
            fp_content = {**c, STREAM_APP_LOCATION: sal}
        if scheme == "threatlist":
            stored |= {"url", *_THREATLIST_KEEP}
            # Compared by what the catalog keeps: a key in the URL or a user that is an
            # email address changes nothing (a new feed key is no configuration change).
            fp_content = {
                **c,
                "url": source_url(c.get("url")) or "",
                **{k: (tl or {}).get(prop, "") for k, prop in _THREATLIST_KEEP.items()},
            }
            # It uses the stored credential of its realm; the ES threat intelligence source
            # of the same name is linked when the build assembles (threatlist_sources).
            if tl and tl.get("siteUserRealm"):
                credentials.setdefault(acl_app or "", set()).add(tl["siteUserRealm"])
                out.refs.append(
                    ref(ent["id"], "addOnAccount", tl["siteUserRealm"], "uses", app=acl_app)
                )
        if fp := fingerprint("input", fp_content, values=stored):
            ent["fingerprint"] = fp
        # The Entra ID tenant it names (its account's tenant is added when the build
        # assembles: tenant_via_account).
        if ms and ms.get("subscriptionIds"):
            link_subscriptions(
                ctx, out, ent["id"], ",".join(ms["subscriptionIds"]), add_on=ms.get("addOn")
            )
        if ms and (ms.get("settings") or {}).get("tenant_id"):
            link_tenant(ctx, out, ent["id"], ms["settings"]["tenant_id"], add_on=ms.get("addOn"))
        for account in dict.fromkeys(
            [*([ms["account"]] if ms and ms.get("account") else []), *named]
        ):
            out.refs.append(ref(ent["id"], "addOnAccount", account, "uses", app=acl_app))
        if named and acl_app:
            accounts.setdefault(acl_app, set()).update(named)
        if not ent.get("disabled"):
            index = c.get("index")
            target = index if index and index != "default" else "main"
            out.refs.append(ref(ent["id"], "index", target, "feeds"))
            if sourcetype:
                out.refs.append(ref(ent["id"], "sourcetype", sourcetype, "feeds"))
        n += 1
        seen.add((scheme, e["name"]))

    for kind in kinds:
        scheme = kind["name"]
        title = content(kind).get("title") or None
        try:
            entries = list(iter_entries(ctx.transport, f"{NS}/data/inputs/{scheme}"))
        except EndpointNotFound:
            continue
        except EndpointForbidden as exc:
            forbidden.append((scheme, exc))
            continue
        for e in entries:
            add_input(scheme, title, e)
    # The Microsoft Cloud Services add-on's own input handlers (as its Inputs page reads them):
    # stanzas the inputs endpoints did not give (a kind not listed, or not readable there).
    titles = {k["name"]: content(k).get("title") or None for k in kinds}
    for scheme in MSCS_INPUT_KINDS:
        try:
            entries = list(
                iter_entries(
                    ctx.transport, f"/servicesNS/nobody/{MSCS_APP}/splunk_ta_mscs_{scheme}"
                )
            )
        except (EndpointNotFound, EndpointForbidden):
            continue
        forbidden = [(k, x) for k, x in forbidden if k != scheme]
        for e in entries:
            if e.get("name") in (None, "", "default") or (scheme, e["name"]) in seen:
                continue
            e = {
                **e,
                "acl": {**(e.get("acl") or {}), "app": (e.get("acl") or {}).get("app") or MSCS_APP},
            }
            add_input(scheme, titles.get(scheme), e)
    # The add-ons a build keeps settings of: their accounts and settings stanzas too.
    for app in ctx.options.addon_settings:
        accounts.setdefault(app, set())
        _addon_settings_conf(ctx, out, app)
    _addon_accounts(ctx, out, accounts)
    for app, realms in sorted(credentials.items()):
        for realm in sorted(realms):
            add_ko(
                ctx,
                out,
                "addOnAccount",
                {"name": realm, "acl": {"app": app or None, "owner": "nobody", "sharing": "app"}},
                properties={
                    "addOn": app or None,
                    "accountKind": "Stored credential (realm)",
                    "realm": realm,
                },
                fingerprinted=False,
            )
    if forbidden:
        return n, _not_read(forbidden, len(kinds), "modular input kinds")
    return n


def extract_forwarders(ctx: Ctx, out: ExtractResult) -> int:
    """Forwarders seen connecting to this instance's indexers (from _internal metrics), and
    the hops data takes: who each forwarder sent to (the receiver's ``tcpin_connections``,
    whose ``host`` is the receiver) and where it says it sent (its own
    ``tcpout_connections``). Forwarders send their ``_internal`` on, so one search from
    the top tier sees every hop: a universal forwarder to heavy forwarders to indexers or
    Splunk Cloud."""
    rows = ctx.transport.search(
        "forwarders",
        "index=_internal sourcetype=splunkd group=tcpin_connections "
        "| stats latest(_time) as lastSeen latest(fwdType) as fwdType latest(version) as version "
        "latest(os) as os latest(arch) as arch sum(kb) as kb by hostname "
        f"| sort 0 - kb | head {ctx.options.max_forwarders}",
        earliest="-24h",
    )
    found: dict[str, dict[str, Any]] = {}
    n = 0
    for r in rows:
        if not r.get("hostname"):
            continue
        found[r["hostname"].lower()] = add_global(
            ctx,
            out,
            "forwarder",
            r["hostname"],
            properties={
                "fwdType": r.get("fwdType"),
                "version": r.get("version"),
                "os": r.get("os"),
                "arch": r.get("arch"),
            },
            observed={
                "lastSeen": epoch_to_iso(r.get("lastSeen")),
                "kbReceived24h": to_int(r.get("kb")),
            },
        )
        n += 1
    _forwarding_hops(ctx, out, found)
    return n


MAX_HOPS = 50  # receivers or destinations kept per forwarder


def _forwarding_hops(ctx: Ctx, out: ExtractResult, found: dict[str, dict[str, Any]]) -> None:
    """Each forwarder's receivers (seen by them) and destinations (reported by it)."""
    try:
        received = ctx.transport.search(
            "forwarderReceivers",
            "index=_internal sourcetype=splunkd group=tcpin_connections "
            "| stats latest(_time) as lastSeen sum(kb) as kb latest(sourceIp) as sourceIp "
            "latest(destPort) as destPort latest(ssl) as ssl latest(ack) as ack by hostname host "
            f"| sort 0 - kb | head {ctx.options.max_forwarders * 20}",
            earliest="-24h",
        )
        sent = ctx.transport.search(
            "forwarderDestinations",
            "index=_internal sourcetype=splunkd group=tcpout_connections "
            "| stats latest(_time) as lastSeen sum(kb) as kb latest(name) as name "
            "by host destIp destPort "
            f"| head {ctx.options.max_forwarders * 20}",
            earliest="-24h",
        )
    except (EndpointNotFound, EndpointForbidden, SearchError):
        return

    def forwarder(name: str) -> dict[str, Any]:
        """The forwarder of that name, added when only seen sending (the build's own
        instance, or one whose receivers are not searchable from here)."""
        key = name.lower()
        if key not in found:
            found[key] = add_global(ctx, out, "forwarder", name, properties={"seenSending": True})
        return found[key]

    def flag(v: Any) -> bool | None:
        return None if v in (None, "") else str(v).lower() in ("1", "true")

    for r in received:
        if not r.get("hostname") or not r.get("host"):
            continue
        f = found.get(r["hostname"].lower())
        if f is None:
            continue  # beyond the forwarders kept
        props = f.setdefault("properties", {})
        if r.get("sourceIp"):
            props["sourceIp"] = r["sourceIp"]
        hops = props.setdefault("receivers", [])
        if len(hops) < MAX_HOPS:
            hops.append(
                {
                    "host": r["host"],
                    "port": to_int(r.get("destPort")),
                    "ssl": flag(r.get("ssl")),
                    "ack": flag(r.get("ack")),
                    "kb24h": to_int(r.get("kb")),
                    "lastSeen": epoch_to_iso(r.get("lastSeen")),
                }
            )
    for r in sent:
        if not r.get("host") or not (r.get("destIp") or r.get("name")):
            continue
        props = forwarder(r["host"]).setdefault("properties", {})
        hops = props.setdefault("destinations", [])
        group = (r.get("name") or "").split(":")[0] or None
        if len(hops) < MAX_HOPS:
            hops.append(
                {
                    "group": group,
                    "ip": r.get("destIp"),
                    "port": to_int(r.get("destPort")),
                    "kb24h": to_int(r.get("kb")),
                    "lastSeen": epoch_to_iso(r.get("lastSeen")),
                }
            )


_SKIP_FIELDS = frozenset(
    {
        "date_hour",
        "date_mday",
        "date_minute",
        "date_month",
        "date_second",
        "date_wday",
        "date_year",
        "date_zone",
        "timestartpos",
        "timeendpos",
        "linecount",
        "punct",
        "splunk_server",
        "splunk_server_group",
        # default metadata fields: present on every event, so coverage says nothing
        "host",
        "index",
        "source",
        "sourcetype",
    }
)


def extract_fields(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Opt-in: sample events per observed sourcetype and summarize their fields."""
    if not ctx.options.fields:
        return 0

    def rank(e: dict[str, Any]) -> tuple[bool, int]:
        obs = e["properties"]["observed"]
        internal_only = all(i.startswith("_") for i in obs.get("eventsByIndex", {}))
        return (internal_only, -obs["eventCount"])  # customer data first, then by volume

    wanted = ctx.options.field_indexes
    if wanted and (bad := [p for p in wanted if not INDEX_PATTERN.match(p)]):
        raise ValueError(f"invalid index name(s) for field discovery: {', '.join(bad)}")

    def sample_indexes(e: dict[str, Any]) -> list[str]:
        """Where to sample a sourcetype: the indexes it was seen in (and that were asked for)."""
        seen = sorted(e["properties"]["observed"].get("eventsByIndex") or {})
        if wanted:
            seen = [i for i in seen if any(fnmatch.fnmatchcase(i, p) for p in wanted)]
        return seen

    sourcetypes = sorted(
        (
            e
            for e in out.entities
            if e["type"] == "sourcetype"
            and (e.get("properties", {}).get("observed") or {}).get("eventCount")
            and (not wanted or sample_indexes(e))
        ),
        key=rank,
    )[: ctx.options.max_field_sourcetypes]
    if wanted and not sourcetypes:
        return 0, f"no sourcetype was seen in the indexes asked for ({', '.join(wanted)})"
    n = 0
    failed: list[str] = []
    for st in sourcetypes:
        name = st["name"].replace('"', '\\"')
        # Only the indexes the sourcetype is in: far cheaper than all of them on a big Splunk.
        indexes = sample_indexes(st)
        where = (
            "(" + " OR ".join(f'index="{i}"' for i in indexes) + ")"
            if indexes and len(indexes) <= MAX_SAMPLE_INDEXES
            else ALL_INDEXES
        )
        try:
            rows = ctx.transport.search(
                f"fieldsummary/{st['name']}",
                f'{where} sourcetype="{name}" | head {ctx.options.field_sample_events} '
                "| fieldsummary maxvals=0 | fields field count distinct_count numeric_count",
                earliest=ctx.options.inventory_window,
            )
        except (EndpointNotFound, EndpointForbidden, SearchError) as exc:
            failed.append(f"{st['name']} ({type(exc).__name__})")
            continue
        sampled = max((to_int(r.get("count")) or 0 for r in rows), default=0) or 1
        for r in rows:
            fname = r.get("field")
            if not fname or fname in _SKIP_FIELDS or fname.startswith("_"):
                continue
            count = to_int(r.get("count")) or 0
            if count == 0:
                continue
            ent = add_global(
                ctx,
                out,
                "field",
                f"{st['name']}/{fname}",
                displayName=fname,
                properties={
                    "sourcetype": st["name"],
                    "field": fname,
                    "numeric": count > 0 and to_int(r.get("numeric_count")) == count,
                },
                observed={
                    "coverage": round(count / sampled, 3),
                    "distinctCount": to_int(r.get("distinct_count")),
                },
            )
            out.edges.append(edge(st["id"], ent["id"], "contains", "connector"))
            n += 1
    if failed:
        shown = ", ".join(failed[:5]) + (f" and {len(failed) - 5} more" if len(failed) > 5 else "")
        return n, f"{len(failed)} of {len(sourcetypes)} sourcetypes could not be sampled: {shown}"
    return n


# --- federated search ------------------------------------------------------------------


def extract_federated(ctx: Ctx, out: ExtractResult) -> int:
    """Federated search: providers (a remote Splunk deployment, or Amazon S3 through
    AWS Glue) and federated indexes, the local names searches use for a remote dataset
    (index=federated:<name>). The provider's password is never listed by Splunk."""
    n = 0
    providers = list(iter_entries(ctx.transport, f"{NS}/data/federated/provider"))
    for e in providers:
        c = content(e)
        kind = c.get("type") or None
        add_global(
            ctx,
            out,
            "federatedProvider",
            e["name"],
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "providerType": kind,  # splunk or aws_s3
                "mode": c.get("mode") or None,  # standard or transparent
                "hostPort": c.get("hostPort") or None,
                "serviceAccount": c.get("serviceAccount") or None,
                "appContext": c.get("appContext") or None,
                "indexesAllowed": split_list(c.get("fedSrchIndexesAllowed")),
                "connectivityStatus": c.get("connectivityStatus") or None,
                # Amazon S3 (Splunk Cloud): where the data is and which tables may be read
                "awsRegion": c.get("aws_region") or None,
                "awsAccountId": c.get("aws_account_id") or None,
                "glueDatabase": c.get("database") or None,
                "glueTablesAllowed": split_list(c.get("aws_glue_tables_allowlist")),
                "s3PathsAllowed": split_list(c.get("aws_s3_paths_allowlist")),
            },
        )
        n += 1
    for e in iter_entries(ctx.transport, f"{NS}/data/federated/index"):
        c = content(e)
        provider = c.get("federated.provider") or None
        dataset = str(c.get("federated.dataset") or "")
        kind, _, name = dataset.partition(":")
        ent = add_ko(
            ctx,
            out,
            "federatedIndex",
            e,
            display_name=e["name"].removeprefix("federated:"),
            properties={
                "provider": provider,
                # what it reads on the remote side: index, savedsearch, lastjob,
                # datamodel, metricindex, or aws_glue_table
                "datasetType": kind if name else None,
                "dataset": name or dataset or None,
                # Amazon S3 (Glue table): the column that holds the event time, and its format
                "timeField": c.get("federated.timefield") or None,
                "timeFormat": c.get("federated.timeformat") or None,
            },
        )
        if provider:
            out.refs.append(ref(ent["id"], "federatedProvider", provider, "uses"))
        n += 1
    return n
