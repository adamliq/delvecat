"""Instance facts from /services/server/info."""

from __future__ import annotations

from typing import Any, Callable

from ...model import ExtractResult
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, add_global, as_bool, content, epoch_to_iso, split_list, to_int
from .outputs import index_and_forward


def extract_server_info(ctx: Ctx, out: ExtractResult) -> int:
    body = ctx.transport.get("/services/server/info")
    entries = body.get("entry") or [{}]
    c = content(entries[0])
    cloud = (
        str(c.get("instance_type", "")).lower() == "cloud"
        or "cloud" in str(c.get("product_type", "")).lower()
    )
    out.instance_facts.update(
        {
            "version": c.get("version"),
            "roles": split_list(c.get("server_roles")),
            "kind": "splunkCloud" if cloud else "splunkEnterprise",
            "properties": {
                "serverName": c.get("serverName"),
                "guid": c.get("guid"),
                "productType": c.get("product_type"),
                "build": c.get("build"),
                "os": c.get("os_name"),
                "licenseState": c.get("licenseState"),
            },
        }
    )
    if limits := _search_limits(ctx):
        out.instance_facts["properties"]["searchLimits"] = limits
    return 1


# limits.conf settings that size the search scheduler: how many searches may run at once
# (base_max_searches + max_searches_per_cpu x cores), the scheduler's share of that, and
# the share of the scheduler's left for summaries. Numbers only.
_LIMIT_KEYS = {
    "search": {"base_max_searches": "baseMaxSearches", "max_searches_per_cpu": "maxSearchesPerCpu"},
    "scheduler": {"max_searches_perc": "maxSearchesPerc", "auto_summary_perc": "autoSummaryPerc"},
}


def _search_limits(ctx: Ctx) -> dict[str, float] | None:
    got: dict[str, float] = {}
    for stanza, keys in _LIMIT_KEYS.items():
        body = _optional(ctx, f"/services/configs/conf-limits/{stanza}")
        if body is None:
            continue
        c = content((body.get("entry") or [{}])[0])
        for key, name in keys.items():
            if (v := _num(c.get(key))) is not None:
                got[name] = v
    return got or None


SPLUNKD_HEALTH = "/services/server/health/splunkd/details"
SPLUNKD_HEALTH_OVERALL = "/services/server/health/splunkd"
LICENSE_MESSAGES = "/services/licenser/messages"
LICENSE_POOLS = "/services/licenser/pools"
LICENSE_GROUPS = "/services/licenser/groups"
KVSTORE_STATUS = "/services/kvstore/status"


def _features(tree: dict[str, Any], path: str = "") -> dict[str, str]:
    """Each feature of splunkd's health report that is not green, by its path ("Index
    Processor / Disk Space"), and its colour. The report's messages are left out: they
    name file paths, hosts and addresses."""
    out: dict[str, str] = {}
    for name, node in (tree or {}).items():
        if not isinstance(node, dict):
            continue
        here = f"{path} / {name}" if path else name
        children = _features(node.get("features") or {}, here)
        out.update(children)
        colour = str(node.get("health") or "").lower()
        if colour in ("red", "yellow") and not children and not node.get("disabled"):
            out[here] = colour
    return out


def _flat_features(row: dict[str, Any]) -> dict[str, str]:
    """``_features`` of a ``| rest`` row, where the report's tree comes flattened into
    fields such as ``features.Index Processor.features.Disk Space.health``."""
    tree: dict[str, Any] = {}
    for key, value in row.items():
        if not key.startswith("features.") or not key.endswith((".health", ".disabled")):
            continue
        path, leaf = key[len("features.") :].rsplit(".", 1)
        node = tree
        parts = path.split(".features.")
        for i, part in enumerate(parts):
            node = node.setdefault(part, {})
            if i < len(parts) - 1:
                node = node.setdefault("features", {})
        v = _first(value)
        node[leaf] = v in ("1", "true", True) if leaf == "disabled" else v
    return _features(tree)


def _optional(ctx: Ctx, path: str) -> dict[str, Any] | None:
    """A response, or None where this Splunk does not offer it or the build user may not
    read it (Splunk Cloud keeps the license to itself)."""
    try:
        return ctx.transport.get(path)
    except (EndpointNotFound, EndpointForbidden):
        return None


def extract_platform_health(ctx: Ctx, out: ExtractResult) -> int:
    """The Splunk platform's own health: features splunkd's health report marks red or
    yellow, license warnings and violations, license use against the quota today, and
    whether the KV store is ready. Recorded on one object for the instance."""
    observed: dict[str, Any] = {}
    read = 0
    if (body := _optional(ctx, SPLUNKD_HEALTH)) is not None:
        read += 1
        c = content((body.get("entry") or [{}])[0])
        observed["splunkdHealth"] = str(c.get("health") or "").lower() or None
        observed["splunkdFeatures"] = _features(c.get("features") or {}) or None
    elif (body := _optional(ctx, SPLUNKD_HEALTH_OVERALL)) is not None:
        # The details not readable: the overall colour alone.
        read += 1
        c = content((body.get("entry") or [{}])[0])
        observed["splunkdHealth"] = str(c.get("health") or "").lower() or None
    if (body := _optional(ctx, LICENSE_MESSAGES)) is not None:
        read += 1
        counts: dict[str, int] = {}
        for e in body.get("entry") or []:
            m = content(e)
            severity = str(m.get("severity") or "INFO").upper()
            if severity in ("WARN", "ERROR"):
                key = f"{severity} {m.get('category') or 'other'}"
                counts[key] = counts.get(key, 0) + 1
        observed["licenseMessages"] = counts or None
    groups = _optional(ctx, LICENSE_GROUPS)
    active = {
        str(s)
        for g in (groups or {}).get("entry") or []
        if as_bool(content(g).get("is_active", False))
        for s in content(g).get("stack_ids") or []
    }
    if active and (body := _optional(ctx, LICENSE_POOLS)) is not None:
        read += 1
        used = quota = 0
        for e in body.get("entry") or []:
            p = content(e)
            if str(p.get("stack_id")) not in active:
                continue
            if as_bool(p.get("is_unlimited", False)):
                quota = 0
                break
            used += to_int(p.get("used_bytes")) or 0
            quota += to_int(p.get("effective_quota")) or 0
        if quota and used:
            observed["licenseUsedMB"] = round(used / 1048576, 1)
            observed["licenseQuotaMB"] = round(quota / 1048576, 1)
    if (body := _optional(ctx, KVSTORE_STATUS)) is not None:
        read += 1
        current = content((body.get("entry") or [{}])[0]).get("current") or {}
        status = str(current.get("status") or "").lower() or None
        off = as_bool(current.get("disabled", False))
        observed["kvStoreStatus"] = "disabled" if off else status
        # wiredTiger (or mmapv1): MongoDB. Splunk 10.6 moves the KV store to PostgreSQL;
        # the engine's name is kept as Splunk reports it.
        observed["kvStoreEngine"] = str(current.get("storageEngine") or "").strip() or None
    if (body := _optional(ctx, "/services/server/info")) is not None:
        observed["splunkVersion"] = content((body.get("entry") or [{}])[0]).get("version")
    if not read:
        raise EndpointNotFound("no platform health endpoint was readable")
    add_global(
        ctx,
        out,
        "instance",
        ctx.instance,
        displayName="Splunk platform",
        description="The Splunk instance itself: splunkd's health report, the license "
        "and the KV store.",
        observed=observed,
    )
    return 1


# The other Splunk servers this one can reach, from its own view of the deployment.
SERVER_INFO_FIELDS = (
    "splunk_server serverName host_fqdn version server_roles os_name cpu_arch numberOfCores "
    "numberOfVirtualCores physicalMemoryMB startup_time product_type cluster_label health_info"
)
# splunkd's health report of each server: colours and disabled flags only, never the
# messages (they name file paths, hosts and addresses).
HEALTH_FIELDS = 'splunk_server health "features*.health" "features*.disabled"'
# Whether each server indexes what it forwards (outputs.conf [tcpout] and [indexAndForward]).
OUTPUTS_FIELDS = "splunk_server title indexAndForward index selectiveIndexing defaultGroup"
HOSTWIDE_FIELDS = (
    "splunk_server cpu_count virtual_cpu_count cpu_idle_pct mem mem_used normalized_load_avg_1min"
)
_MANAGER_ROLES = {"cluster_master", "cluster_manager"}
_SHC_ROLES = {"shc_member", "shc_captain"}
_LICENSE_ROLES = {"license_master", "license_manager"}
# What a status of a peer or member counts as: up, or not.
_UP = {"up", "healthy", "ok", "green"}


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _first(v: Any) -> str | None:
    if isinstance(v, list):
        v = v[0] if v else None
    s = str(v).strip() if v is not None else ""
    return s or None


def _host_of_uri(uri: Any) -> str | None:
    """The host of a management URI ("https://idx1.example:8089"), without the port."""
    s = str(uri or "")
    _, sep, rest = s.partition("://")
    host = (rest if sep else s).split("/")[0].rsplit(":", 1)[0].strip("[]")
    return host or None


def _cluster_state(
    entries: Callable[[str, str], list[dict[str, Any]]], missed: list[str]
) -> dict[str, Any] | None:
    """The indexer cluster as its manager sees it: its replication and search factors,
    whether both are met, and whether it is in maintenance mode or not ready to index.
    Read on a cluster manager (manager paths, or the older master ones)."""

    def first(part: str, what: str) -> dict[str, Any]:
        for base in ("/services/cluster/manager/", "/services/cluster/master/"):
            got = entries(base + part, what)
            if got:
                return content(got[0])
            if missed and missed[-1].startswith(what):
                missed.pop()
        return {}

    def flag(v: Any) -> bool | None:
        return None if v is None else v in (True, 1, "1", "true", "True")

    config = first("config", "indexer cluster settings")
    generation = first("generation", "indexer cluster generation")
    info = first("info", "indexer cluster state")
    state = {
        "label": _first(config.get("cluster_label")),
        "replicationFactor": to_int(config.get("replication_factor")),
        "searchFactor": to_int(config.get("search_factor")),
        "replicationFactorMet": flag(generation.get("replication_factor_met")),
        "searchFactorMet": flag(generation.get("search_factor_met")),
        "maintenanceMode": flag(info.get("maintenance_mode")),
        "indexingReady": flag(info.get("indexing_ready_flag")),
    }
    state = {k: v for k, v in state.items() if v is not None}
    return state or None


def extract_servers(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """Every Splunk server this one can reach, one ``splunkServer`` each: itself and its
    search peers from ``| rest splunk_server=* /services/server/info`` (roles, version, OS,
    CPU cores, memory, start time, indexer cluster label, splunkd health), their CPU and
    memory use (server/status/resource-usage/hostwide), and their state as this server
    sees them: search peers (search/distributed/peers), indexer cluster peers (on a cluster
    manager: site, searchable, buckets), search head cluster members (on a member: status,
    captain) and license peers (on a license manager: warnings). Settings, counts and
    states only: no GUIDs, addresses, ports, URIs or credentials are kept."""
    from ...splunk_rest import iter_entries

    servers: dict[str, dict[str, Any]] = {}
    read: list[str] = []
    missed: list[str] = []

    def server(name: Any) -> dict[str, Any] | None:
        n = _first(name)
        if not n:
            return None
        key = n.lower()
        return servers.setdefault(key, {"name": n, "properties": {}, "observed": {}})

    def find(name: Any) -> dict[str, Any] | None:
        n = _first(name)
        if not n:
            return None
        n = n.lower()
        if n in servers:
            return servers[n]
        short = n.split(".")[0]
        for k, s in servers.items():
            if k.split(".")[0] == short or (s["properties"].get("hostname") or "").lower() == n:
                return s
        return server(name)

    def entries(path: str, what: str) -> list[dict[str, Any]]:
        try:
            got = list(iter_entries(ctx.transport, path))
        except (EndpointNotFound, EndpointForbidden) as exc:
            why = "permission denied" if isinstance(exc, EndpointForbidden) else "not available"
            missed.append(f"{what} ({why})")
            return []
        except Exception as exc:  # noqa: BLE001 (a node not in that role answers 503)
            missed.append(f"{what} ({type(exc).__name__})")
            return []
        read.append(what)
        return got

    try:
        rows = ctx.transport.search(
            "servers_info",
            f"| rest splunk_server=* /services/server/info | fields {SERVER_INFO_FIELDS}",
        )
        read.append("server info")
    except Exception as exc:  # noqa: BLE001
        rows = []
        missed.append(f"server info ({type(exc).__name__})")
    for r in rows:
        s = server(r.get("serverName") or r.get("splunk_server"))
        if s is None:
            continue
        p, o = s["properties"], s["observed"]
        fqdn = _first(r.get("host_fqdn"))
        p.update(
            {
                "hostname": fqdn if fqdn and "." in fqdn else s["name"],
                "roles": sorted(split_list(r.get("server_roles"))) or None,
                "version": _first(r.get("version")),
                "os": _first(r.get("os_name")),
                "arch": _first(r.get("cpu_arch")),
                "cpuCores": to_int(_first(r.get("numberOfVirtualCores")))
                or to_int(_first(r.get("numberOfCores"))),
                "memoryMB": to_int(_first(r.get("physicalMemoryMB"))),
                "productType": _first(r.get("product_type")),
                "clusterLabel": _first(r.get("cluster_label")),
            }
        )
        o["startedAt"] = epoch_to_iso(_first(r.get("startup_time")))
        o["health"] = (_first(r.get("health_info")) or "").lower() or None
        own_name = str((out.instance_facts.get("properties") or {}).get("serverName") or "")
        if own_name.lower() == s["name"].lower() or len(rows) == 1:
            p["thisServer"] = True
    try:
        usage = ctx.transport.search(
            "servers_hostwide",
            "| rest splunk_server=* /services/server/status/resource-usage/hostwide "
            f"| fields {HOSTWIDE_FIELDS}",
        )
    except Exception:  # noqa: BLE001 (resource use is a bonus)
        usage = []
    try:
        health = ctx.transport.search(
            "servers_health",
            f"| rest splunk_server=* {SPLUNKD_HEALTH} | fields {HEALTH_FIELDS}",
        )
        read.append("health reports")
    except Exception as exc:  # noqa: BLE001
        health = []
        missed.append(f"health reports ({type(exc).__name__})")
    for r in health:
        s = find(r.get("splunk_server"))
        if s is None:
            continue
        if colour := str(_first(r.get("health")) or "").lower():
            s["observed"]["health"] = colour
        s["observed"]["healthFeatures"] = _flat_features(r) or None
    try:
        conf = ctx.transport.search(
            "servers_outputs",
            "| rest splunk_server=* /services/configs/conf-outputs "
            '| search title IN ("tcpout", "indexAndForward") '
            f"| fields {OUTPUTS_FIELDS}",
        )
        read.append("outputs.conf")
    except Exception as exc:  # noqa: BLE001
        conf = []
        missed.append(f"outputs.conf ({type(exc).__name__})")
    by_server: dict[str, dict[str, dict[str, Any]]] = {}
    for r in conf:
        name, title = _first(r.get("splunk_server")), _first(r.get("title"))
        if name and title:
            by_server.setdefault(name, {})[title] = {k: _first(v) for k, v in r.items()}
    for name, stanzas in by_server.items():
        s = find(name)
        if s is None:
            continue
        p = s["properties"]
        p.update(index_and_forward(stanzas))
        if groups := split_list((stanzas.get("tcpout") or {}).get("defaultGroup")):
            p["tcpoutDefaultGroups"] = groups
    for r in usage:
        s = find(r.get("splunk_server"))
        if s is None:
            continue
        o = s["observed"]
        idle, mem, used = _num(r.get("cpu_idle_pct")), _num(r.get("mem")), _num(r.get("mem_used"))
        if idle is not None:
            o["cpuUsedPct"] = round(100 - idle, 1)
        if mem and used is not None:
            o["memUsedPct"] = round(100 * used / mem, 1)
        if (load := _num(r.get("normalized_load_avg_1min"))) is not None:
            o["load1m"] = round(load, 2)

    for e in entries("/services/search/distributed/peers", "search peers"):
        c = content(e)
        s = find(c.get("peerName") or _host_of_uri(e.get("name")))
        if s is None:
            continue
        s["observed"]["searchPeerStatus"] = _first(c.get("status"))
        if c.get("disabled") in (True, "1", "true"):
            s["observed"]["searchPeerDisabled"] = True
        s["properties"].setdefault("version", _first(c.get("version")))
        if not s["properties"].get("roles") and c.get("server_roles"):
            s["properties"]["roles"] = sorted(split_list(c.get("server_roles")))
    own = set(out.instance_facts.get("roles") or [])
    if own & _MANAGER_ROLES:
        peers = entries("/services/cluster/manager/peers", "indexer cluster peers")
        if not peers and missed and missed[-1].startswith("indexer cluster peers"):
            missed.pop()
            peers = entries("/services/cluster/master/peers", "indexer cluster peers")
        for e in peers:
            c = content(e)
            s = find(c.get("label") or _host_of_uri(c.get("host_port_pair")))
            if s is None:
                continue
            o = s["observed"]
            o["clusterPeerStatus"] = _first(c.get("status"))
            o["searchable"] = c.get("is_searchable") in (True, "1", "true", 1)
            o["buckets"] = to_int(c.get("bucket_count"))
            s["properties"]["site"] = _first(c.get("site"))
            roles = set(s["properties"].get("roles") or []) | {"cluster_peer"}
            s["properties"]["roles"] = sorted(roles)
        if state := _cluster_state(entries, missed):
            out.instance_facts.setdefault("properties", {})["indexerCluster"] = state
            # On the manager's own server too, where the health checks judge it.
            me = next((x for x in servers.values() if x["properties"].get("thisServer")), None)
            if me is not None:
                me["observed"]["indexerCluster"] = {
                    k: state[k]
                    for k in (
                        "label",
                        "replicationFactor",
                        "searchFactor",
                        "replicationFactorMet",
                        "searchFactorMet",
                        "maintenanceMode",
                    )
                    if k in state
                }
    if own & _SHC_ROLES:
        for e in entries("/services/shcluster/member/members", "search head cluster members"):
            c = content(e)
            s = find(c.get("label") or _host_of_uri(c.get("mgmt_uri")))
            if s is None:
                continue
            s["observed"]["shcStatus"] = _first(c.get("status"))
            s["properties"]["site"] = s["properties"].get("site") or _first(c.get("site"))
            roles = set(s["properties"].get("roles") or []) | {"shc_member"}
            s["properties"]["roles"] = sorted(roles)
        for e in entries("/services/shcluster/captain/info", "search head cluster captain"):
            if s := find(content(e).get("label")):
                s["observed"]["shcCaptain"] = True
                s["properties"]["roles"] = sorted(
                    set(s["properties"].get("roles") or []) | {"shc_captain"}
                )
    if own & _LICENSE_ROLES:
        for e in entries("/services/licenser/peers", "license peers"):
            c = content(e)
            s = find(c.get("label"))
            if s is None:
                continue
            s["observed"]["licenseWarnings"] = to_int(c.get("warning_count")) or 0
            s["properties"]["licensePools"] = len(c.get("active_pool_ids") or []) or None

    if not read:
        raise EndpointNotFound("no server list was readable: " + "; ".join(missed))
    for s in servers.values():
        add_global(
            ctx,
            out,
            "splunkServer",
            s["name"],
            properties={k: v for k, v in s["properties"].items() if v is not None},
            observed={k: v for k, v in s["observed"].items() if v is not None},
        )
    unread = [m for m in missed if "permission" in m or "server info" in m]
    if unread:
        return len(servers), "not read: " + "; ".join(unread)
    return len(servers)
