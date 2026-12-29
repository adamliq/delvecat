"""ESCU filter-macro tuning: which detections were tuned, and which filter drops everything.

ESCU detections end in a call to their own ``<detection name in snake case>_filter`` macro,
which ships as ``search *``: tuning a detection means editing that macro. Each detection
whose SPL calls such a macro gets ``properties.filterMacro`` (its name and state), and two
health checks follow from it: a noisy detection whose filter was never changed, and a filter
that drops every result. Everything here reads the catalog only (macro definitions and the
lineage links from detections to the macros they call).
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from typing import Any

# A filter macro's state: as shipped (keeps everything), changed, drops every result, or
# called but not in the catalog.
DEFAULT, TUNED, DROPS_ALL, MISSING = "default", "tuned", "dropsAll", "missing"

_WS = re.compile(r"\s+")
# Definitions that keep everything: what ESCU ships, and the same said another way.
_KEEPS_ALL = {"", "*", "search", "search *", "where true()", "search true()"}
# Definitions that drop everything: NOT *, a condition that is never true, head 0.
_DROPS_ALL = [
    re.compile(r"^(search\s+)?not\s*\(?\s*\*\s*\)?$"),
    re.compile(r"^where\s+(false\(\)|not\s+true\(\)|0|false)$"),
    re.compile(r"^(search|where)\s+(1\s*==?\s*0|0\s*==?\s*1|1\s*!=\s*1|0\s*!=\s*0)$"),
    re.compile(r"^(1\s*==?\s*0|0\s*==?\s*1)$"),
    re.compile(r"^head\s+(limit\s*=\s*)?0$"),
]

# Checks that say a detection fires too much: the fixed daily limit, a spike against its
# usual day, and a risk rule's risk events.
NOISY_CHECKS = ("alertNoisy", "alertVolumeChange", "riskRuleNoisy")


def _normal(definition: str) -> str:
    text = _WS.sub(" ", definition or "").strip().lower()
    # A leading pipe changes nothing: "| where false()" is "where false()".
    while text.startswith("|"):
        text = text[1:].strip()
    return text


def classify_filter(definition: str | None) -> str:
    """``default`` (keeps everything, as ESCU ships it), ``dropsAll`` (``search NOT *``,
    ``where false()``, ``search 1=0`` and the like) or ``tuned``."""
    text = _normal(definition or "")
    if text in _KEEPS_ALL:
        return DEFAULT
    if any(p.match(text) for p in _DROPS_ALL):
        return DROPS_ALL
    return TUNED


def snake_name(name: str) -> str:
    """A detection's name as ESCU names its filter macro: without the ``ESCU - `` prefix and a
    `` - Rule`` suffix, in lower case, with every run of other characters an underscore."""
    n = name.strip()
    for prefix in ("ESCU - ", "ESCU-"):
        if n.startswith(prefix):
            n = n[len(prefix) :]
    if n.lower().endswith(" - rule"):
        n = n[: -len(" - rule")]
    out: list[str] = []
    gap = False
    for ch in n.lower():
        if ch.isascii() and ch.isalnum():
            if gap and out:
                out.append("_")
            out.append(ch)
            gap = False
        else:
            gap = True
    return "".join(out)


def pick_filter(detection_name: str, called: list[str]) -> str | None:
    """The filter macro among the macros a detection calls: the one named after it (the ESCU
    convention), else the only ``*_filter`` macro whose stem is part of its name."""
    filters = [m for m in dict.fromkeys(called) if m.lower().endswith("_filter")]
    if not filters:
        return None
    own = snake_name(detection_name)
    for m in filters:
        if m.lower() == f"{own}_filter":
            return m
    stems = {m: m.lower()[: -len("_filter")] for m in filters}
    near = [m for m, stem in stems.items() if stem and stem in own]
    return near[0] if len(near) == 1 else None


def _is_detection(e: dict[str, Any]) -> bool:
    p = e.get("properties") or {}
    return e["type"] == "correlationSearch" or bool(p.get("mitreAttack"))


def annotate_filter_macros(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Set ``properties.filterMacro`` ({name, state}) on each detection that calls a filter
    macro, and return them by detection id. A detection that calls none is left as it is."""
    by_id = {e["id"]: e for e in entities}
    called: dict[str, list[str]] = defaultdict(list)
    macro_of: dict[tuple[str, str], dict[str, Any]] = {}
    for x in edges:
        if x.get("type") != "uses":
            continue
        dst = by_id.get(x["to"])
        if dst and dst["type"] == "macro":
            called[x["from"]].append(dst["name"])
            macro_of[(x["from"], dst["name"])] = dst
    out: dict[str, dict[str, Any]] = {}
    for e in entities:
        if not _is_detection(e):
            continue
        names = list(called.get(e["id"], []))
        missing = [
            u[len("macro:") :]
            for u in (e.get("lineage") or {}).get("unresolved") or []
            if isinstance(u, str) and u.startswith("macro:")
        ]
        name = pick_filter(e["name"], names + missing)
        props = e.setdefault("properties", {})
        if not name:
            props.pop("filterMacro", None)
            continue
        macro = macro_of.get((e["id"], name))
        if macro is None:
            state = MISSING
        else:
            state = classify_filter(str((macro.get("properties") or {}).get("definition") or ""))
        props["filterMacro"] = {"name": name, "state": state}
        out[e["id"]] = props["filterMacro"]
    return out


def _noisy(e: dict[str, Any], as_of: datetime, rba_checks: list[dict[str, str]]) -> str | None:
    """The first noisy finding the detection gets, as health words it (None: not noisy)."""
    from .health import _alert_checks, _alert_volume_checks  # health builds on this module

    found: list[dict[str, str]] = []
    usage = e.get("usage") or {}
    _alert_checks(e, usage, found)
    _alert_volume_checks(e, usage, as_of, found)
    found.extend(c for c in rba_checks if c.get("check") == "riskRuleNoisy")
    return next((c["check"] for c in found if c.get("check") in NOISY_CHECKS), None)


_NOISE_WORDS = {
    "alertNoisy": "fires more often than anyone can act on",
    "alertVolumeChange": "fired far more than usual yesterday",
    "riskRuleNoisy": "makes more risk events than its risk can mean",
}


def evaluate_tuning(
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    as_of: datetime,
    rba_found: dict[str, list[dict[str, str]]] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Filter macros on detections (annotate_filter_macros), and their checks:
    ``filterDropsAll`` (critical: the filter of an enabled detection drops every result) and
    ``noisyUntuned`` (a noisy enabled detection whose filter is still as ESCU ships it)."""
    filters = annotate_filter_macros(entities, edges)
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_id = {e["id"]: e for e in entities}
    for eid, f in filters.items():
        e = by_id[eid]
        if e.get("disabled"):
            continue
        if f["state"] == DROPS_ALL:
            found[eid].append(
                {
                    "check": "filterDropsAll",
                    "status": "critical",
                    "message": f"Its filter macro {f['name']} drops every result: this "
                    "detection can never make a finding",
                }
            )
        elif f["state"] == DEFAULT:
            noisy = _noisy(e, as_of, (rba_found or {}).get(eid, []))
            if noisy:
                found[eid].append(
                    {
                        "check": "noisyUntuned",
                        "status": "warning",
                        "message": f"It {_NOISE_WORDS[noisy]}, and its filter macro "
                        f"{f['name']} is still as shipped (search *): it was never tuned",
                    }
                )
    return found
