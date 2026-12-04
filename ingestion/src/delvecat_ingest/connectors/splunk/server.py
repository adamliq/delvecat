"""Instance facts from /services/server/info."""

from __future__ import annotations

from typing import Any

from ...model import ExtractResult
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, add_global, as_bool, content, split_list, to_int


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
    return 1


SPLUNKD_HEALTH = "/services/server/health/splunkd/details"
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


def _optional(ctx: Ctx, path: str) -> dict[str, Any] | None:
    """A response, or None where this Splunk does not offer it or the build user may not
    read it (Splunk Cloud keeps the licence to itself)."""
    try:
        return ctx.transport.get(path)
    except (EndpointNotFound, EndpointForbidden):
        return None


def extract_platform_health(ctx: Ctx, out: ExtractResult) -> int:
    """The Splunk platform's own health: features splunkd's health report marks red or
    yellow, licence warnings and violations, licence use against the quota today, and
    whether the KV store is ready. Recorded on one object for the instance."""
    observed: dict[str, Any] = {}
    read = 0
    if (body := _optional(ctx, SPLUNKD_HEALTH)) is not None:
        read += 1
        c = content((body.get("entry") or [{}])[0])
        observed["splunkdHealth"] = str(c.get("health") or "").lower() or None
        observed["splunkdFeatures"] = _features(c.get("features") or {}) or None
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
        description="The Splunk instance itself: splunkd's health report, the licence "
        "and the KV store.",
        observed=observed,
    )
    return 1
