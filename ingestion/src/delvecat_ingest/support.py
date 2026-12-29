"""Splunk's support lifecycle: when each Splunk Enterprise and Universal Forwarder release
(major.minor) stops being supported, and the versionEndOfSupport health check.

The dates are a static table shipped with this package (``splunk_support.json``), so a
build needs no network. A site can replace or extend it without upgrading (an air-gapped
one, when Splunk publishes new dates): ``--support-table FILE`` on the command line, the
``DELVECAT_SUPPORT_TABLE`` environment variable, or, in the Splunk app,
``local/splunk_support.json``. The file has the same shape; its entries win over the
shipped ones, version by version, and its ``asOf`` says how current it is.

Splunk Cloud stacks are left out: Splunk upgrades them. The forwarders that send to them
are not (they are the customer's).
"""

from __future__ import annotations

import json
import os
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

ENV = "DELVECAT_SUPPORT_TABLE"
SHIPPED = Path(__file__).with_name("splunk_support.json")
PRODUCTS = ("enterprise", "universalForwarder")
PRODUCT_LABEL = {"enterprise": "Splunk Enterprise", "universalForwarder": "Universal Forwarder"}
CHECK = "versionEndOfSupport"

_VERSION = re.compile(r"^\d+\.\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_override: str | None = None
_cache: dict[str, Any] | None = None


def configure(path: str | os.PathLike[str] | None) -> None:
    """Use this file over the shipped table (None: back to the environment / shipped one)."""
    global _override, _cache
    _override = str(path) if path else None
    _cache = None


def _clean(raw: Any) -> dict[str, dict[str, str]]:
    """The table's entries that are well formed (major.minor to YYYY-MM-DD)."""
    out: dict[str, dict[str, str]] = {p: {} for p in PRODUCTS}
    if not isinstance(raw, dict):
        return out
    for p in PRODUCTS:
        entries = raw.get(p)
        if not isinstance(entries, dict):
            continue
        for v, d in entries.items():
            if isinstance(v, str) and _VERSION.match(v) and isinstance(d, str) and _DATE.match(d):
                try:
                    date.fromisoformat(d)
                except ValueError:
                    continue
                out[p][v] = d
    return out


def load_table(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """The shipped table, with ``path`` (or the configured / environment file) laid over it.

    Returns ``{"asOf", "source", "origin": "shipped"|"override", "enterprise": {...},
    "universalForwarder": {...}}``. An override that cannot be read
    raises ValueError (a site that asked for its own dates must not silently get older ones).
    """
    shipped = json.loads(SHIPPED.read_text(encoding="utf-8"))
    table: dict[str, Any] = {
        "asOf": shipped.get("asOf"),
        "source": shipped.get("source"),
        "origin": "shipped",
        **_clean(shipped),
    }
    extra = path or _override or os.environ.get(ENV) or None
    if extra:
        try:
            raw = json.loads(Path(extra).read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            raise ValueError(f"support table {extra} cannot be read: {err}") from err
        if not isinstance(raw, dict):
            raise ValueError(f"support table {extra} is not a JSON object")
        for p, entries in _clean(raw).items():
            table[p] = {**table[p], **entries}
        table["origin"] = "override"
        if isinstance(raw.get("asOf"), str):
            table["asOf"] = raw["asOf"]
        if isinstance(raw.get("source"), str):
            table["source"] = raw["source"]
    return table


def table() -> dict[str, Any]:
    """The table this process uses (loaded once)."""
    global _cache
    if _cache is None:
        _cache = load_table()
    return _cache


def major_minor(version: Any) -> str | None:
    m = re.match(r"\s*(\d+)\.(\d+)", str(version or ""))
    return f"{int(m[1])}.{int(m[2])}" if m else None


def older_than_table(tbl: dict[str, Any], product: str, version: Any) -> tuple[str, str] | None:
    """When a version is older than every release the table lists: that oldest release and
    its date (support for anything older ended no later). None otherwise."""
    mm = major_minor(version)
    entries = tbl.get(product) or {}
    if not mm or not entries or mm in entries:
        return None
    oldest = min(entries, key=_vkey)
    return (oldest, entries[oldest]) if _vkey(mm) < _vkey(oldest) else None


def end_of_support(tbl: dict[str, Any], product: str, version: Any) -> str | None:
    """The end-of-support date (YYYY-MM-DD) of a version, None when the table has none. A
    release older than the oldest listed one gets that one's date (it ended no later)."""
    mm = major_minor(version)
    if not mm:
        return None
    ends = (tbl.get(product) or {}).get(mm)
    if ends:
        return ends
    older = older_than_table(tbl, product, version)
    return older[1] if older else None


def _product_and_version(e: dict[str, Any]) -> tuple[str, Any] | None:
    """Which table an object's version is looked up in, and the version."""
    p = e.get("properties") or {}
    t = e.get("type")
    if t == "instance":
        return "enterprise", (p.get("observed") or {}).get("splunkVersion")
    if t == "splunkServer":
        if str(p.get("productType") or "").lower() == "cloud":
            return None
        return "enterprise", p.get("version")
    if t == "forwarder":
        kind = str(p.get("fwdType") or "").lower()
        return ("universalForwarder" if kind == "uf" else "enterprise"), p.get("version")
    if t == "deploymentClient":
        uf = str(p.get("package") or "").lower() == "universal_forwarder"
        return ("universalForwarder" if uf else "enterprise"), p.get("splunkVersion")
    return None


def support_checks(
    entities: list[dict[str, Any]],
    instances: list[dict[str, Any]] | None,
    as_of: datetime,
    warning_days: float,
    tbl: dict[str, Any] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """versionEndOfSupport on the platform object, Splunk servers, forwarders and deployment
    clients: critical once their release's support has ended, a warning within
    ``warning_days``. Not on Splunk Cloud stacks (their platform and servers)."""
    tbl = tbl if tbl is not None else table()
    cloud = {i.get("id") for i in instances or [] if i.get("kind") == "splunkCloud"}
    today = as_of.date()
    as_of_note = f"support table as of {tbl.get('asOf')}" if tbl.get("asOf") else "support table"
    found: dict[str, list[dict[str, str]]] = {}
    for e in entities:
        if e.get("disabled"):
            continue
        pv = _product_and_version(e)
        if pv is None:
            continue
        product, version = pv
        if e.get("type") in ("instance", "splunkServer") and e.get("instance") in cloud:
            continue
        ends = end_of_support(tbl, product, version)
        if not ends:
            continue
        days = (date.fromisoformat(ends) - today).days
        label = f"{PRODUCT_LABEL[product]} {major_minor(version)}"
        older = older_than_table(tbl, product, version)
        if older:
            status = "critical"
            message = (
                f"{label} (this runs {version}) is older than {older[0]}, the oldest release "
                f"in the support table, whose support ended on {older[1]}: no more fixes or "
                f"security updates. Upgrade to a supported release ({as_of_note})"
            )
        elif days < 0:
            status = "critical"
            message = (
                f"{label} (this runs {version}) reached the end of Splunk's support on {ends}: "
                f"no more fixes or security updates. Upgrade to a supported release "
                f"({as_of_note})"
            )
        elif days <= warning_days:
            status = "warning"
            message = (
                f"{label} (this runs {version}) reaches the end of Splunk's support on {ends}, "
                f"in {days} day{'s' if days != 1 else ''}: plan the upgrade ({as_of_note})"
            )
        else:
            continue
        found.setdefault(e["id"], []).append({"check": CHECK, "status": status, "message": message})
    return found


def report_table(tbl: dict[str, Any] | None = None) -> dict[str, Any]:
    """The table as the health report carries it (the web shows the same dates)."""
    tbl = tbl if tbl is not None else table()
    # Not the override file's path: where a site keeps its files is not the catalog's business.
    out = {k: tbl[k] for k in ("asOf", "origin") if tbl.get(k)}
    for p in PRODUCTS:
        out[p] = dict(sorted(tbl.get(p, {}).items(), key=lambda kv: _vkey(kv[0])))
    return out


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))
