"""Find the searches inside Splunk dashboards (Simple XML and Dashboard Studio)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET  # dashboards are user content: parse defensively

# Lineage analyses the stored query, so a panel's search is kept whole; this only guards
# against absurdly large ones (a query cut here is marked "truncated").
MAX_QUERY_CHARS = 100_000


@dataclass
class DashboardSearch:
    kind: str  # "inline" | "savedSearch" | "postProcess"
    title: str | None = None
    query: str | None = None
    ref: str | None = None  # saved search name (kind savedSearch)
    base: str | None = None  # id of the base search (kind postProcess)
    id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if v is not None}
        if "query" in d and len(d["query"]) > MAX_QUERY_CHARS:
            d["query"] = d["query"][:MAX_QUERY_CHARS]
            d["truncated"] = True
        return d


def parse_dashboard(source: str) -> tuple[str, list[DashboardSearch], list[str]]:
    """Return (framework, searches, warnings)."""
    source = source or ""
    if not source.strip():
        return "other", [], []
    try:
        root = SafeET.fromstring(source)
    except Exception as exc:  # malformed XML, entity tricks rejected by defusedxml, ...
        return "other", [], [f"could not parse dashboard XML: {type(exc).__name__}"]
    if root.get("version") == "2":
        return "dashboardStudio", *_studio(root)
    if root.tag in ("dashboard", "form"):
        framework = "simpleXmlForm" if root.tag == "form" else "simpleXml"
        return framework, _simple_xml(root), []
    return ("html" if root.tag == "view" else "other"), [], []


def _text(el: Element | None) -> str | None:
    if el is None or el.text is None:
        return None
    return el.text.strip() or None


def _simple_xml(root: Element) -> list[DashboardSearch]:
    found: list[DashboardSearch] = []
    seen: set[int] = set()

    def visit(el: Element, title: str | None) -> None:
        if el.tag in ("panel", "chart", "table", "event", "single", "map", "viz", "input"):
            title = _text(el.find("title")) or _text(el.find("label")) or title
        if el.tag == "search" and id(el) not in seen:
            seen.add(id(el))
            ref, base = el.get("ref"), el.get("base")
            query = _text(el.find("query"))
            if ref:
                found.append(DashboardSearch("savedSearch", title, ref=ref, id=el.get("id")))
            elif base:
                found.append(
                    DashboardSearch("postProcess", title, query=query, base=base, id=el.get("id"))
                )
            elif query:
                found.append(DashboardSearch("inline", title, query=query, id=el.get("id")))
        for child in el:
            visit(child, title)

    visit(root, None)
    return found


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _studio(root: Element) -> tuple[list[DashboardSearch], list[str]]:
    definition = _text(root.find("definition"))
    if not definition:
        return [], []
    try:
        data = json.loads(definition)
    except ValueError:
        return [], ["could not parse Dashboard Studio JSON definition"]
    # Anything not shaped as Studio expects (null items, a non-object definition) is
    # skipped rather than failing every dashboard.
    data = _obj(data)
    titles: dict[str, str] = {}
    for viz in _obj(data.get("visualizations")).values():
        if not isinstance(viz, dict):
            continue
        ds = _obj(viz.get("dataSources")).get("primary")
        if ds and isinstance(ds, str) and viz.get("title"):
            titles.setdefault(ds, viz["title"])
    found = []
    for ds_id, ds in _obj(data.get("dataSources")).items():
        if not isinstance(ds, dict):
            continue
        options = _obj(ds.get("options"))
        title = ds.get("name") or titles.get(ds_id)
        kind = ds.get("type")
        if kind == "ds.search" and options.get("query"):
            found.append(DashboardSearch("inline", title, query=options["query"], id=ds_id))
        elif kind == "ds.savedSearch" and options.get("ref"):
            found.append(DashboardSearch("savedSearch", title, ref=options["ref"], id=ds_id))
        elif kind == "ds.chain":
            found.append(
                DashboardSearch(
                    "postProcess",
                    title,
                    query=options.get("query"),
                    base=options.get("extend"),
                    id=ds_id,
                )
            )
    return found, []


def parse_panel(source: str) -> tuple[list[DashboardSearch], list[str]]:
    """The searches of a prebuilt panel (a Simple XML <panel> on its own)."""
    try:
        root = SafeET.fromstring(source or "")
    except Exception as exc:  # noqa: BLE001 - user content
        return [], [f"could not parse panel XML: {type(exc).__name__}"]
    return _simple_xml(root), []


def dashboard_references(source: str) -> dict[str, list[Any]]:
    """Prebuilt panels (name, app) and visualization types a dashboard uses."""
    try:
        root = SafeET.fromstring(source or "")
    except Exception:  # noqa: BLE001 - reported by parse_dashboard
        return {"panels": [], "visualizations": []}
    panels: list[tuple[str, str | None]] = []
    viz: set[str] = set()
    if root.get("version") == "2":
        try:
            data = json.loads(_text(root.find("definition")) or "{}")
        except ValueError:
            data = {}
        for v in _obj(_obj(data).get("visualizations")).values():
            if isinstance(v, dict) and v.get("type"):
                viz.add(str(v["type"]))
    else:
        for el in root.iter("panel"):
            if el.get("ref"):
                panels.append((el.get("ref") or "", el.get("app")))
        for el in root.iter("viz"):
            if el.get("type"):
                viz.add(str(el.get("type")))
    return {"panels": panels, "visualizations": sorted(viz)}


_TOKEN = re.compile(r"\$[^$\s]+\$")


def has_tokens(query: str | None) -> bool:
    return bool(query and _TOKEN.search(query))
