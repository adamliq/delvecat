"""Enterprise Security drilldown searches: the searches an analyst runs from a finding
(notable) to see the events behind it. Checks whether each can work: the fields its
tokens need, what its SPL reads, and its time range.

Run after relationships are resolved (it reads ``drillsInto`` edges) and before health is
worked out; returns the checks it found, by object id.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .model import edge
from .rba import _matches_output

SEARCH_TYPES = ("savedSearch", "correlationSearch")
# $dest$, $user|s$, $@field_value$ (ES 7.3+), $result.src$.
_TOKEN = re.compile(r"\$(?:result\.)?([A-Za-z_@][A-Za-z0-9_.@]*)(?:\|[a-z]+)?\$")
# Fields every finding has, whatever the search outputs.
_FINDING_FIELDS = {
    "_time",
    "event_id",
    "search_name",
    "source",
    "security_domain",
    "severity",
    "urgency",
    "owner",
    "status",
    "status_label",
    "notable_type",
    "earliest",
    "latest",
    "time",
}
_FINDING_PREFIXES = ("info_", "orig_", "drilldown_", "rule_", "@")
_EARLIEST = re.compile(r"\bearliest\s*=|\$info_min_time\$|\binfo_min_time\b", re.I)
_SHOWN = 5


def _is_finding_field(name: str) -> bool:
    low = name.lower()
    return low in _FINDING_FIELDS or low.startswith(_FINDING_PREFIXES)


def drilldown_tokens(d: dict[str, Any]) -> list[str]:
    """The result fields a drilldown's name and SPL take values from."""
    out: list[str] = []
    for text in (d.get("name") or "", d.get("search") or ""):
        for t in _TOKEN.findall(text):
            low = t.lower()
            if low in _FINDING_FIELDS or low.startswith(_FINDING_PREFIXES):
                continue
            if t not in out:
                out.append(t)
    return out


DRILLDOWN_TYPE = "drilldownSearch"


def drilldown_id(e: dict[str, Any], i: int) -> str:
    """The id of the ``i``-th (from 0) drilldown search of detection ``e``: its place in the
    list, as ES and the detection's page number it."""
    return f"{e['instance']}:{DRILLDOWN_TYPE}:{e['id'].split(':', 2)[2]}/{i + 1}"


def drilldown_objects(
    entities: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Each ES drilldown search of a detection as an object of its own (so it can be
    filtered, searched and drawn by type), which the detection ``contains``. Its name is the
    drilldown's (else "Drilldown N"); it keeps its SPL, time offsets, the result fields its
    tokens take and the detection it belongs to. What its SPL reads is linked by lineage
    (``drillsInto``, as for the detection)."""
    have = {e["id"] for e in entities}
    made: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    for e in entities:
        if e["type"] not in SEARCH_TYPES:
            continue
        p = e.get("properties") or {}
        for i, d in enumerate(p.get("drilldowns") or []):
            if not isinstance(d, dict) or not d.get("search"):
                continue
            did = drilldown_id(e, i)
            if did in have:
                continue
            have.add(did)
            tokens = drilldown_tokens(d)
            made.append(
                {
                    "id": did,
                    "type": DRILLDOWN_TYPE,
                    "name": d.get("name") or f"Drilldown {i + 1}",
                    "product": e.get("product") or "splunk",
                    "instance": e["instance"],
                    **{k: e[k] for k in ("app", "owner", "sharing") if e.get(k)},
                    **({"disabled": True} if d.get("disabled") or e.get("disabled") else {}),
                    "description": f"Drilldown search {i + 1} of the detection {e['name']}.",
                    "properties": {
                        "detection": e["name"],
                        "position": i + 1,
                        "search": d["search"],
                        **{k: d[k] for k in ("earliestOffset", "latestOffset") if d.get(k)},
                        **({"tokens": tokens} if tokens else {}),
                        **({"drilldownDisabled": True} if d.get("disabled") else {}),
                    },
                }
            )
            links.append(edge(e["id"], did, "contains", None))
    return made, links


def _label(d: dict[str, Any], i: int) -> str:
    return f'"{d["name"]}"' if d.get("name") else f"drilldown {i + 1}"


def _check(found: dict[str, list[dict[str, str]]], id_: str, check: str, message: str) -> None:
    found[id_].append({"check": check, "status": "warning", "message": message})


def evaluate_drilldowns(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    """Checks on the drilldown searches of enabled searches that make findings."""
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_id = {e["id"]: e for e in entities}
    drills: dict[str, list[str]] = defaultdict(list)
    for x in edges:
        if x["type"] == "drillsInto":
            drills[x["from"]].append(x["to"])
    for e in entities:
        p = e.get("properties") or {}
        # A drilldown marked disabled is not offered to the analyst: it is not checked.
        # Each keeps its place in the list, so a message numbers it as the page does.
        drilldowns = [
            (i, d) for i, d in enumerate(p.get("drilldowns") or []) if not d.get("disabled")
        ]
        artifacts = p.get("artifactFields") or {}
        if e["type"] not in SEARCH_TYPES or e.get("disabled"):
            continue
        if not drilldowns and not artifacts:
            continue
        if not p.get("createsNotable"):
            continue
        fields = ((e.get("lineage") or {}).get("fields")) or {}
        outputs = (
            {o.get("name") for o in fields["outputs"] if o.get("name")}
            if fields.get("outputs") is not None
            else None
        )
        if outputs is not None:
            gaps = []
            for i, d in drilldowns:
                missing = [t for t in drilldown_tokens(d) if not _matches_output(t, outputs)]
                if missing:
                    gaps.append(f"{_label(d, i)} needs {', '.join(missing)}")
            # ES lists the usual fields of a kind (asset: src, dest, dvc...) and extracts
            # those a finding has: only a kind none of whose fields is output gets nothing.
            absent = [
                f"{kind} ({', '.join(names)})"
                for kind, names in sorted(artifacts.items())
                if (own := [f for f in names if not _is_finding_field(f)])
                and not any(_matches_output(f, outputs) for f in own)
            ]
            if absent:
                _check(
                    found,
                    e["id"],
                    "artifactFieldNotOutput",
                    "No field of these artifact kinds is in its results: "
                    + "; ".join(absent[:_SHOWN])
                    + (f" and {len(absent) - _SHOWN} more" if len(absent) > _SHOWN else "")
                    + " (ES extracts no such artifact for the investigation)",
                )
            if gaps:
                _check(
                    found,
                    e["id"],
                    "drilldownTokenNotOutput",
                    "Drilldown tokens name fields its results do not have: "
                    + "; ".join(gaps[:_SHOWN])
                    + " (the drilldown runs with an empty value and finds the wrong events, "
                    "or none)",
                )
        broken = list((e.get("lineage") or {}).get("drilldownUnresolved") or [])
        for t in drills.get(e["id"], []):
            o = by_id.get(t)
            if o and o.get("disabled"):
                label = f"{o['type']}:{o['name']} (disabled)"
                if label not in broken:
                    broken.append(label)
        if broken:
            shown = ", ".join(broken[:_SHOWN]) + (
                f" and {len(broken) - _SHOWN} more" if len(broken) > _SHOWN else ""
            )
            _check(
                found,
                e["id"],
                "drilldownBroken",
                f"Its drilldown searches use what is missing or disabled here: {shown}",
            )
        open_ended = [
            _label(d, i)
            for i, d in drilldowns
            if not d.get("earliestOffset") and not _EARLIEST.search(d.get("search") or "")
        ]
        if open_ended:
            _check(
                found,
                e["id"],
                "drilldownNoTime",
                "No earliest offset and no earliest= in the SPL of "
                + ", ".join(open_ended[:_SHOWN])
                + ": it may search all time when an analyst opens it",
            )
    return found
