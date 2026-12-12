"""SOAR across a catalog: which SOAR instance a detection sends to, and one SOAR read both
through ES's Mission Control and over its own REST API.

- **Send to SOAR target**: a detection's ``soarServer`` (the Splunk App for SOAR's server
  configuration name) is matched to a SOAR instance of the catalog by its id, name or the
  host of its web URL; ``soarInstance`` records it, and references to SOAR labels and
  playbooks from that detection resolve on that SOAR only (resolve.Resolver ``scopes``).
- **Mission Control and REST**: Mission Control on a search head shows the SOAR paired with
  ES. When a SOAR instance of the catalog has the same playbooks (same SOAR id and name),
  it is that SOAR: the search head's copies of its playbooks, labels, assets, apps and
  custom functions are folded into the SOAR instance's own (REST wins; facts only Mission
  Control has are kept), their relationships moved, and references from the search head
  prefer that SOAR.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any
from urllib.parse import urlsplit

from .bundle import _merge_value

# What a folded copy does not bring: its identity and what each build works out again.
_NOT_FOLDED = frozenset(
    {"id", "instance", "app", "health", "version", "firstSeenAt", "contentHash", "fingerprint"}
)
FOLD_TYPES = ("soarPlaybook", "soarLabel", "soarAsset", "soarApp", "soarCustomFunction")


def _names_of(inst: dict[str, Any]) -> set[str]:
    names = {str(inst.get("id") or "").lower(), str(inst.get("name") or "").lower()}
    name = str(inst.get("name") or "")
    if name.endswith(")") and "(" in name:  # "SOAR (soar-prod)"
        names.add(name[name.rindex("(") + 1 : -1].lower())
    url = inst.get("webUrl")
    if url:
        try:
            host = (urlsplit(str(url)).hostname or "").lower()
        except ValueError:
            host = ""
        if host:
            names.update({host, host.split(".")[0]})
    return {n for n in names if n}


def soar_instance_for(server: Any, instances: list[dict[str, Any]]) -> str | None:
    """The catalog's SOAR instance a Send to SOAR server name (or URL) means, if one
    matches by id, name or web URL host (or that host's first label)."""
    if not isinstance(server, str) or not server.strip():
        return None
    s = server.strip().lower()
    host = s
    if "://" in s:
        try:
            host = (urlsplit(s).hostname or "").lower()
        except ValueError:
            host = ""
    else:
        host = s.split(":")[0]
    wanted = {x for x in (s, host, host.split(".")[0] if host else "") if x}
    matches = [i["id"] for i in instances if i.get("kind") == "soar" and wanted & _names_of(i)]
    return matches[0] if len(matches) == 1 else None


def _rest_instances(instances: list[dict[str, Any]]) -> set[str]:
    return {i["id"] for i in instances if i.get("kind") == "soar"}


def soar_pairs(entities: list[dict[str, Any]], instances: list[dict[str, Any]]) -> dict[str, str]:
    """Mission Control instance -> the SOAR instance it shows: the one with the most
    playbooks of the same SOAR id and name."""
    rest = _rest_instances(instances)
    on_rest = {
        (e["instance"], str((e.get("properties") or {}).get("id")), e["name"])
        for e in entities
        if e["type"] == "soarPlaybook" and e.get("instance") in rest
    }
    votes: dict[str, Counter] = defaultdict(Counter)
    for e in entities:
        p = e.get("properties") or {}
        if e["type"] != "soarPlaybook" or not p.get("viaMissionControl") or p.get("id") is None:
            continue
        for r in rest:
            if (r, str(p["id"]), e["name"]) in on_rest:
                votes[e["instance"]][r] += 1
    return {mc: c.most_common(1)[0][0] for mc, c in votes.items() if mc not in rest}


def fold_mission_control(
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    instances: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str], dict[str, str]]:
    """Fold a search head's Mission Control copies of a SOAR's objects into the SOAR
    instance's own. Returns (entities, edges, id map of folded objects, pairs)."""
    pairs = soar_pairs(entities, instances)
    if not pairs:
        return entities, edges, {}, pairs
    by_id = {e["id"]: e for e in entities}
    rest_playbooks: dict[tuple[str, str], dict[str, Any]] = {}
    for e in entities:
        if e["type"] == "soarPlaybook" and e.get("instance") in pairs.values():
            rest_playbooks[(e["instance"], str((e.get("properties") or {}).get("id")))] = e
    id_map: dict[str, str] = {}
    for e in entities:
        target_inst = pairs.get(e.get("instance"))
        if target_inst is None or e["type"] not in FOLD_TYPES:
            continue
        rest = by_id.get(target_inst + e["id"][len(e["instance"]) :])
        p = e.get("properties") or {}
        if rest is None and e["type"] == "soarPlaybook" and p.get("id") is not None:
            same = rest_playbooks.get((target_inst, str(p["id"])))
            rest = same if same is not None and same["name"] == e["name"] else None
        if rest is None:
            continue
        mc = {k: v for k, v in e.items() if k not in _NOT_FOLDED}
        mc_props = {k: v for k, v in p.items() if k != "viaMissionControl"}
        merged = _merge_value(rest, {**mc, "properties": mc_props})
        merged.setdefault("properties", {})["alsoInMissionControl"] = e["instance"]
        rest.clear()
        rest.update(merged)
        id_map[e["id"]] = rest["id"]
    if not id_map:
        return entities, edges, id_map, pairs
    entities = [e for e in entities if e["id"] not in id_map]
    seen: set[tuple[str, str, str]] = set()
    kept = []
    for x in edges:
        x["from"] = id_map.get(x["from"], x["from"])
        x["to"] = id_map.get(x["to"], x["to"])
        key = (x["from"], x["to"], x["type"])
        if x["from"] == x["to"] or key in seen:
            continue
        seen.add(key)
        kept.append(x)
    return entities, kept, id_map, pairs


def soar_scopes(
    entities: list[dict[str, Any]],
    instances: list[dict[str, Any]],
    pairs: dict[str, str] | None = None,
) -> dict[str, str]:
    """The SOAR instance references prefer: by object id (its Send to SOAR server, which
    also sets its ``soarInstance``), and by instance (a search head whose Mission Control
    shows that SOAR)."""
    scopes: dict[str, str] = dict(pairs or {})
    if not any(i.get("kind") == "soar" for i in instances):
        for e in entities:
            (e.get("properties") or {}).pop("soarInstance", None)
        return scopes
    for e in entities:
        p = e.get("properties")
        if not p or not p.get("soarServer"):
            continue
        inst = soar_instance_for(p["soarServer"], instances)
        if inst:
            p["soarInstance"] = inst
            scopes[e["id"]] = inst
        else:
            p.pop("soarInstance", None)
    return scopes


def link_soar(
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    instances: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str], dict[str, str]]:
    """Fold Mission Control copies and work out the SOAR scopes. Returns (entities, edges,
    id map of folded objects, scopes for resolve.Resolver)."""
    entities, edges, id_map, pairs = fold_mission_control(entities, edges, instances)
    return entities, edges, id_map, soar_scopes(entities, instances, pairs)
