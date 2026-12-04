"""What changes around ES 8 and Splunk 10.6 that the catalog can see.

- Links to pages that are not here: app menus and workflow actions naming a view (a
  dashboard or page) that no app on the stack has. ES 8 replaced its Investigation
  Workbench, investigation bar and investigation dashboards with Mission Control pages,
  so menus and workflow actions written for ES 7 can point at pages that are gone.
- The Splunk MCP Server app: marked, and whether ES registers its read-only ``es_`` tools
  with it (ES 8.7 or later with MCP Server 1.3 or later).

Run after relationships are resolved; returns the checks found, by object id.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

# Pages Splunk Web serves itself, not views in an app: a menu may name them freely.
BUILTIN_PAGES = {
    "search",
    "datasets",
    "reports",
    "alerts",
    "dashboards",
    "dashboard",
    "report",
    "analytics_workspace",
    "home",
    "data_models",
    "pivot",
    "job_manager",
    "field_extractor",
    "launcher",
    "flashtimeline",
    "_admin",
    "manager",
    "modules",
}
_APP_VIEW = re.compile(r"(?:^|/)app/([^/?#$]+)/([^/?#$]+)")
_MCP_APP = re.compile(r"\bmcp\b|mcp[_ -]?server", re.I)
_SHOWN = 6


def _version(v: Any) -> tuple[int, ...]:
    """1.3.2, 8.7.0.1 (four parts from Splunk 10.6) as numbers; () when unknown."""
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4])


def _check(found: dict[str, list[dict[str, str]]], id_: str, check: str, message: str) -> None:
    found[id_].append({"check": check, "status": "warning", "message": message})


def evaluate_es8(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    views: dict[Any, set[str]] = defaultdict(set)  # instance -> view names
    apps: dict[Any, dict[str, dict[str, Any]]] = defaultdict(dict)
    for e in entities:
        if e["type"] == "dashboard":
            views[e.get("instance")].add(e["name"])
        elif e["type"] == "app":
            apps[e.get("instance")][e["name"]] = e
    for e in entities:
        if e.get("disabled"):
            continue
        inst = e.get("instance")
        p = e.get("properties") or {}
        missing: list[str] = []
        if e["type"] == "navMenu":
            for v in p.get("views") or []:
                if v not in BUILTIN_PAGES and v not in views[inst] and v not in missing:
                    missing.append(v)
        elif e["type"] == "workflowAction" and p.get("linkUri"):
            m = _APP_VIEW.search(str(p["linkUri"]))
            if (
                m
                and m.group(1) in apps[inst]
                and m.group(2) not in BUILTIN_PAGES
                and m.group(2) not in views[inst]
            ):
                missing.append(f"{m.group(1)}/{m.group(2)}")
        if missing:
            shown = ", ".join(missing[:_SHOWN]) + (
                f" and {len(missing) - _SHOWN} more" if len(missing) > _SHOWN else ""
            )
            _check(
                found,
                e["id"],
                "linksToMissingPage",
                f"Links to {'pages' if len(missing) != 1 else 'a page'} no app here has: "
                f"{shown}. Removed, renamed or retired (ES 8 replaced its investigation "
                "pages with Mission Control)",
            )
    # The MCP Server app, and whether ES gives AI tools its investigation context.
    for by_name in apps.values():
        es = by_name.get("SplunkEnterpriseSecuritySuite")
        for a in by_name.values():
            label = f"{a['name']} {a.get('displayName') or ''}"
            if not _MCP_APP.search(label) or a["name"].startswith(("TA-", "TA_")):
                continue
            p = a.setdefault("properties", {})
            p["mcpServer"] = True
            if es is not None:
                p["esTools"] = bool(
                    not es.get("disabled")
                    and not a.get("disabled")
                    and _version((es.get("properties") or {}).get("version")) >= (8, 7)
                    and _version(p.get("version")) >= (1, 3)
                )
    return found
