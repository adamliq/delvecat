"""Workload management checks (Splunk Enterprise), worked out per stack from its workload
pools and rules (the workloads build part) and the saved searches, roles and data model
accelerations whose workload_pool setting names a pool. A stack with no pools in the
catalog (the part did not run, or the feature is not there) gets none of these.

- ``workloadPoolMissing``: a search, role or data model acceleration names a pool the
  stack does not have.
- ``workloadRulePoolMissing``: a rule places or moves searches into a pool the stack does
  not have.
- ``workloadManagementOff``: workload management is turned off, yet searches, roles or
  rules name this pool: none of it applies.
- ``workloadAbortsDetections``: an abort rule can match correlation searches: it names
  their app (a wildcard such as ``DA-ESS-*`` counts) or no app at all, does not exclude
  their app, and its search types (if any) include scheduled, as detections run.
"""

from __future__ import annotations

from collections import defaultdict
from fnmatch import fnmatchcase
from typing import Any

from .connectors.splunk.workloads import named_pool

POOL_MISSING = "workloadPoolMissing"
RULE_POOL_MISSING = "workloadRulePoolMissing"
MANAGEMENT_OFF = "workloadManagementOff"
ABORTS_DETECTIONS = "workloadAbortsDetections"
CHECKS = (POOL_MISSING, RULE_POOL_MISSING, MANAGEMENT_OFF, ABORTS_DETECTIONS)

_WHAT = {
    "savedSearch": "Its workload_pool setting",
    "correlationSearch": "Its workload_pool setting",
    "role": "The role's default workload pool",
    "dataModel": "Its acceleration's workload_pool setting",
}
_KIND = {
    "savedSearch": "search",
    "correlationSearch": "detection",
    "role": "role",
    "dataModel": "data model",
}
_MAX_NAMES = 5


def _names(items: list[str]) -> str:
    shown = ", ".join(sorted(items)[:_MAX_NAMES])
    return shown + (f" and {len(items) - _MAX_NAMES} more" if len(items) > _MAX_NAMES else "")


def _check(found: dict[str, list[dict[str, str]]], eid: str, check: str, message: str) -> None:
    found[eid].append({"check": check, "status": "warning", "message": message})


def workload_checks(entities: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    pools: dict[Any, dict[str, dict[str, Any]]] = defaultdict(dict)
    for e in entities:
        if e["type"] == "workloadPool":
            pools[e.get("instance")][e["name"]] = e
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    if not pools:
        return found
    # Who names each pool, per stack (for the management-off check).
    named_by: dict[tuple[Any, str], list[str]] = defaultdict(list)
    detection_apps: dict[Any, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for e in entities:
        inst = e.get("instance")
        if inst not in pools or e.get("disabled"):
            continue
        if e["type"] == "correlationSearch" and e.get("app"):
            detection_apps[inst][str(e["app"])] += 1
        if e["type"] == "workloadRule":
            p = e.get("properties") or {}
            pool = p.get("pool")
            if isinstance(pool, str) and pool:
                named_by[(inst, pool)].append(f"rule {e['name']}")
                placing = p.get("action") in (None, "move") and not p.get("unknownAction")
                if pool not in pools[inst] and placing:
                    verb = "moves" if p.get("action") == "move" else "places"
                    _check(
                        found,
                        e["id"],
                        RULE_POOL_MISSING,
                        f"It {verb} matching searches into the workload pool {pool}, which "
                        "this stack does not have: the rule does nothing until the pool is "
                        "made or the rule points at a pool that exists",
                    )
            continue
        pool = named_pool(e)
        if not pool:
            continue
        label = str(e.get("displayName") or e["name"].split("/", 1)[-1])
        named_by[(inst, pool)].append(f"{_KIND[e['type']]} {label}")
        if pool not in pools[inst]:
            _check(
                found,
                e["id"],
                POOL_MISSING,
                f"{_WHAT[e['type']]} names the workload pool {pool}, which this stack does "
                "not have: its searches run where the workload rules or the default pool "
                "put them instead",
            )
    for inst, by_name in pools.items():
        for name, pool in by_name.items():
            p = pool.get("properties") or {}
            users = named_by.get((inst, name)) or []
            if p.get("managementEnabled") is False and users:
                _check(
                    found,
                    pool["id"],
                    MANAGEMENT_OFF,
                    f"Workload management is turned off on this stack, yet {len(users)} "
                    f"object{'s' if len(users) != 1 else ''} name this pool ({_names(users)}): "
                    "none of it applies until workload management is turned on",
                )
    for e in entities:
        inst = e.get("instance")
        if e["type"] != "workloadRule" or e.get("disabled") or inst not in pools:
            continue
        p = e.get("properties") or {}
        if p.get("action") != "abort":
            continue
        hit = _aborted_apps(p, detection_apps[inst])
        if hit:
            n = sum(hit.values())
            where = f"in {_names(list(hit))}" if p.get("apps") else "in any app"
            _check(
                found,
                e["id"],
                ABORTS_DETECTIONS,
                f"Can abort searches {where}, where {n} enabled correlation "
                f"search{'es' if n != 1 else ''} run: a detection it stops part-way finds "
                "nothing. Narrow its predicate (search_type, runtime) or exempt the "
                "detections",
            )
    return found


def _aborted_apps(p: dict[str, Any], detection_apps: dict[str, int]) -> dict[str, int]:
    """The apps (with their enabled correlation searches) whose detections an abort rule's
    predicate can match: none when its search types leave out scheduled searches."""
    types = [str(t).lower() for t in p.get("searchTypes") or []]
    excludes = [str(x) for x in p.get("excludes") or []]
    if (types and "scheduled" not in types) or "search_type=scheduled" in excludes:
        return {}
    apps = [str(a) for a in p.get("apps") or []]
    not_apps = [x.split("=", 1)[1] for x in excludes if x.startswith("app=")]
    return {
        a: n
        for a, n in detection_apps.items()
        if n
        and (not apps or any(fnmatchcase(a, pat) for pat in apps))
        and not any(fnmatchcase(a, pat) for pat in not_apps)
    }
