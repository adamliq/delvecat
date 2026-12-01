"""Connect machines seen by different products to the ``host`` values in the data.

A deployment client, a forwarder seen by the indexers, and a Stream forwarder
are the same machine as the ``host`` its events carry (Splunk's default). This
step adds ``<machine> feeds host`` edges by hostname, which lets lineage answer
"which forwarders send data into index X" through ``host feeds index``.
Matching is case-insensitive and accepts a short name against an FQDN, and stays
within one stack (``machines.stack_of``): the instances built and merged here are one
stack, each imported catalog is its own, so a ``web01`` of another stack is not this
one's.
"""

from __future__ import annotations

from typing import Any

MACHINE_TYPES = ("deploymentClient", "forwarder", "streamForwarder")


def stacks_of(instances: list[dict[str, Any]] | None) -> dict[str, str]:
    """Each instance's stack (see ``machines.stack_of``)."""
    from .machines import stack_of

    return {i["id"]: stack_of(i) for i in instances or []}


def _keys(name: str) -> set[str]:
    n = name.strip().lower()
    return {n, n.split(".")[0]} if n else set()


def link_hosts(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    stack = stacks_of(instances)

    def stack_of(e: dict[str, Any]) -> str:
        return stack.get(e.get("instance") or "", "")

    hosts: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for e in entities:
        if e["type"] == "host":
            for k in _keys(e["name"]):
                hosts.setdefault((stack_of(e), k), []).append(e)
    edges, seen = [], set()
    for m in entities:
        if m["type"] not in MACHINE_TYPES:
            continue
        s = stack_of(m)
        hostname = ((m.get("properties") or {}).get("hostname") or m["name"]).lower()
        matches = hosts.get((s, hostname)) or hosts.get((s, hostname.split(".")[0])) or []
        for h in matches:
            key = (m["id"], h["id"])
            if key not in seen:
                seen.add(key)
                edges.append(
                    {"from": m["id"], "to": h["id"], "type": "feeds", "origin": "connector"}
                )
    return edges


def crosses_stacks(
    edge: dict[str, Any], by_id: dict[str, dict[str, Any]], stack: dict[str, str]
) -> bool:
    """A machine-to-host link of an earlier merge between two stacks (no longer made)."""
    a, b = by_id.get(edge["from"]), by_id.get(edge["to"])
    if edge["type"] != "feeds" or not a or not b:
        return False
    if a["type"] not in MACHINE_TYPES or b["type"] != "host":
        return False
    return stack.get(a.get("instance") or "", "") != stack.get(b.get("instance") or "", "")
