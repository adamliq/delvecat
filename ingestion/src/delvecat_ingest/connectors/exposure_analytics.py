# ruff: noqa: E501 - the app's search is kept as the app writes it
"""Exposure Analytics (Enterprise Security 8, formerly Asset and Risk Intelligence): the data
sources it builds its asset and identity inventory from, and how each is set.

Read with the search the app's own Data sources page runs, in the app's context (its
lookups ``ea_priority``, ``ea_overwrite`` and ``ea_sources_lastseen``, its macros and its
``conf-tags`` eventtypes): read-only (``inputlookup``, ``rest``, ``lookup``). Without the
app (``exposure-analytics``), the search is refused and the part is skipped.

Each data source becomes an ``ariSource`` object (product ``assetRiskIntelligence``):
its id, name (the app's ``nickname``, else its ``label``), type, category and vendor, whether it is active or passive, its status (an ``ea_disabled`` tag makes it
inactive), the inventories it feeds (network, IP, user, MAC, software, cloud app,
vulnerability) each with its priority, how many field priorities overwrite the defaults,
its compliance window, when data last arrived, the app's health verdict (Pass: within
the compliance window, Fail: not) and the app's limit on data sources (``max_sources``).
The app writes an inventory's tag as ``enabled`` (older releases ``1``); when a column the
search joins is empty, the tag and priority columns it was made from are read instead. It ``uses`` its eventtype (``ea_source_<id>``).
A source that fails is reported as ``eaSourceStale``.
"""

from __future__ import annotations

from typing import Any

from ..model import ExtractResult
from ..splunk_rest import as_bool
from ..transport import search_in_app
from .splunk import run_extractors
from .splunk.common import Ctx, add_global, epoch_to_iso, ref, to_int

APP = "exposure-analytics"
PRODUCT = "assetRiskIntelligence"
SEARCH_NAME = "exposure_analytics_sources"

# The Data sources page's search, as the app runs it.
SPL = r"""| inputlookup ea_priority
| search id!="RESERVED"
| sort id
| eval max_sources=`ea_max_datasources`
| eval passive=if(active=1,"","1")
| eval eventtype="ea_source_".id
| eval tagStanza="eventtype=".eventtype
| join type=outer tagStanza [
    | rest `ea_splunk_server` /servicesNS/-/exposure-analytics/configs/conf-tags/
    | table title ea_*
    | search title=eventtype\=ea_source_*
    | rename title AS tagStanza
    | eval status=if(isnull(ea_disabled),"Active","Inactive")
]
| join type=outer id [
    | inputlookup ea_overwrite
    | stats count as field_priorities by id
]
| fillnull value="Active" status
| fillnull value="Other" vendor
| eval actions=id+"|"+type
| eval asset=ea_network."|".if(isnull(ea_priority_nw) OR ea_priority_nw=="","default",ea_priority_nw)
| eval ip=ea_ip."|".if(isnull(ea_priority_ip) OR ea_priority_ip=="","default",ea_priority_ip)
| eval user=ea_user."|".if(isnull(ea_priority_usr) OR ea_priority_usr=="","default",ea_priority_usr)
| eval mac=ea_mac."|".if(isnull(ea_priority_mac) OR ea_priority_mac=="","default",ea_priority_mac)
| eval software=ea_software."|".if(isnull(ea_priority_sw) OR ea_priority_sw=="","default",ea_priority_sw)
| eval cloudapp=ea_cloudapp."|".if(isnull(ea_priority_ca) OR ea_priority_ca=="","default",ea_priority_ca)
| eval vulnerability=ea_vulnerability."|".if(isnull(ea_priority_vln) OR ea_priority_vln=="","default",ea_priority_vln)
| lookup ea_sources_lastseen id OUTPUT lastseen
| eval health=if(isnull(lastseen),"--",if(now()-lastseen<=compliance_window,"Pass","Fail"))"""

# The inventories a source can feed: the search's column, the name kept, and the tag and
# priority columns the search builds that column from.
INVENTORIES = (
    ("asset", "network", "ea_network", "ea_priority_nw"),
    ("ip", "ip", "ea_ip", "ea_priority_ip"),
    ("user", "user", "ea_user", "ea_priority_usr"),
    ("mac", "mac", "ea_mac", "ea_priority_mac"),
    ("software", "software", "ea_software", "ea_priority_sw"),
    ("cloudapp", "cloudApp", "ea_cloudapp", "ea_priority_ca"),
    ("vulnerability", "vulnerability", "ea_vulnerability", "ea_priority_vln"),
)
ON = ("enabled", "enable", "1", "true", "yes", "on")


def _text(v: Any) -> str | None:
    if isinstance(v, list):
        v = v[0] if v else None
    return str(v).strip() if v not in (None, "") and str(v).strip() else None


def _inventory(r: dict[str, Any], col: str, tag: str, prio: str) -> dict[str, Any] | None:
    """``"<tag>|<priority>"`` as {feeds, priority}; None when the source does not say.
    Splunk leaves the joined column empty when the tag is missing; the tag and priority
    columns themselves are read when it is."""
    text = _text(r.get(col))
    flag, _, priority = text.partition("|") if text and "|" in text else ("", "", "")
    if not flag.strip():
        flag, priority = _text(r.get(tag)) or "", _text(r.get(prio)) or ""
    if not flag.strip():
        return None  # no ea_<inventory> tag: not set for this source
    return {"feeds": flag.strip().lower() in ON, "priority": priority.strip() or "default"}


def extract_sources(ctx: Ctx, out: ExtractResult) -> int:
    rows = search_in_app(ctx.transport, APP, SEARCH_NAME, SPL, "0", "now")
    n = 0
    for r in rows:
        sid = _text(r.get("id"))
        if not sid:
            continue
        inventories = {
            name: inv
            for col, name, tag, prio in INVENTORIES
            if (inv := _inventory(r, col, tag, prio)) is not None
        }
        label = _text(r.get("label"))
        name = _text(r.get("nickname")) or label or _text(r.get("name")) or _text(r.get("title"))
        status = _text(r.get("status"))
        active = _text(r.get("active"))
        last = to_int(_text(r.get("lastseen")))
        health = _text(r.get("health"))
        ent = add_global(
            ctx,
            out,
            "ariSource",
            sid,
            product=PRODUCT,
            displayName=name,
            description=_text(r.get("description")),
            # Inactive: its ea_disabled tag. active=0 is a passive source, still used.
            disabled=status == "Inactive",
            properties={
                "sourceType": _text(r.get("type")),
                "category": _text(r.get("category")),
                "vendor": _text(r.get("vendor")),
                # The source's own label, when it has been given another name.
                "label": label if label and label != name else None,
                "active": as_bool(active) if active is not None else None,
                "status": status,
                "inventories": inventories or None,
                "feeds": sorted(k for k, v in inventories.items() if v["feeds"]) or None,
                "fieldPriorities": to_int(_text(r.get("field_priorities"))),
                "complianceWindowSecs": to_int(_text(r.get("compliance_window"))),
                "lastSeen": epoch_to_iso(last) if last else None,
                "healthVerdict": None if health in (None, "--") else health,
                "eventtype": _text(r.get("eventtype")),
                # The app's limit on data sources (its ea_max_datasources macro).
                "appMaxSources": to_int(_text(r.get("max_sources"))),
            },
        )
        if et := _text(r.get("eventtype")):
            out.refs.append(ref(ent["id"], "eventtype", et, "uses"))
        n += 1
    return n


EXTRACTORS = {"sources": extract_sources}


def extract(transport, instance: str) -> ExtractResult:
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), EXTRACTORS, "exposureAnalytics", out)
    return out
