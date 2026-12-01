"""Federated search across stacks in one catalog: a federated index on a Splunk provider
reads a dataset (an index, a saved search, a data model) on the remote deployment. When
that deployment is in the catalog too (imported, or merged), the federated index is
linked to the object it reads there, so lineage runs from a search on one stack to the
data on the other.

The remote deployment is found by the provider's host (hostPort): the instance whose
server name, host or web address is that host, by the same name rules as machines (two
full names only when equal; a short name only when one instance has it). Links are
``reads`` with origin ``inferred``, worked out again on every build and merge.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from .machines import machine_name

# Remote dataset kinds (federated.dataset "<kind>:<name>") and the type each names.
DATASET_TYPES = {
    "index": "index",
    "metricindex": "index",
    "savedsearch": "savedSearch",
    "lastjob": "savedSearch",
    "datamodel": "dataModel",
}


def _instance_names(inst: dict[str, Any]) -> set[str]:
    p = inst.get("properties") or {}
    names = {p.get("serverName"), p.get("host")}
    if inst.get("webUrl"):
        names.add(urlparse(str(inst["webUrl"])).hostname)
    return {n for x in names if (n := machine_name(x))}


def _remote_instance(host: str, own: str, instances: list[dict[str, Any]]) -> str | None:
    """The instance (other than ``own``) whose name is ``host``, by machine name rules."""
    h = machine_name(host)
    if not h:
        return None
    full = [i["id"] for i in instances if i["id"] != own and h in _instance_names(i)]
    if full:
        return full[0] if len(full) == 1 else None
    short = h.split(".")[0]
    by_short = [
        i["id"]
        for i in instances
        if i["id"] != own and any(n.split(".")[0] == short for n in _instance_names(i))
    ]
    # A full provider host matches a short instance name only when one instance has it.
    return by_short[0] if len(by_short) == 1 else None


def link_federated(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """``reads`` edges from federated indexes to what they read on another stack in the
    catalog; marks each such index with ``remoteInstance`` (cleared first)."""
    providers: dict[tuple[str, str], dict[str, Any]] = {}
    by_name: dict[tuple[str, str, str], list[str]] = {}
    for e in entities:
        if e["type"] == "federatedProvider":
            providers[(e["instance"], e["name"])] = e
        elif e["type"] in ("index", "savedSearch", "dataModel"):
            by_name.setdefault((e["instance"], e["type"], e["name"].lower()), []).append(e["id"])
    edges: list[dict[str, Any]] = []
    for e in entities:
        if e["type"] != "federatedIndex":
            continue
        p = e.setdefault("properties", {})
        p.pop("remoteInstance", None)
        prov = providers.get((e["instance"], str(p.get("provider") or "")))
        if not prov:
            continue
        pp = prov.get("properties") or {}
        host = str(pp.get("hostPort") or "").rsplit(":", 1)[0]
        target_type = DATASET_TYPES.get(str(p.get("datasetType") or "").lower())
        if pp.get("providerType") != "splunk" or not host or not target_type:
            continue
        remote = _remote_instance(host, e["instance"], instances)
        if not remote:
            continue
        p["remoteInstance"] = remote
        for tid in by_name.get((remote, target_type, str(p.get("dataset") or "").lower()), []):
            edges.append({"from": e["id"], "to": tid, "type": "reads", "origin": "inferred"})
    return edges


def is_federated_link(edge: dict[str, Any], types: dict[str, str]) -> bool:
    """A link this module makes (dropped and made again on each merge)."""
    return (
        edge.get("origin") == "inferred"
        and edge["type"] == "reads"
        and types.get(edge["from"]) == "federatedIndex"
    )
