"""Link the objects of one stack that are the same machine, by name.

A host seen in the data, the forwarder that sends it, the deployment client a deployment
server manages and a Stream forwarder can all be one machine. Splunk does not say so; the
names do. ``link.py`` already links a forwarder or client to the host it feeds; this step
links every role of one machine to the others (``sameMachine``), and marks a host or
forwarder that is a Splunk server of the stack itself (``splunkServerOf``).

Matching stays within one stack: the instances built here and merged together (a search
head and its deployment server) are one stack; each imported catalog is a stack of its
own. Within a stack, names match regardless of case:

- two full names (with a domain) are one machine only when they are the same name
  (``srv.site1.example`` and ``srv.site2.example`` are two);
- a short name is the machine of the one full name that has it, else of itself; when
  several full names have it, it could be any of them and is linked to none: the object
  gets ``ambiguousMachineName`` (how many full names have it);
- IP addresses and loopback names are left out: an address is not a name, and many
  machines can report the same one.
"""

from __future__ import annotations

import re
from typing import Any

MACHINE_TYPES = ("host", "forwarder", "deploymentClient", "streamForwarder")
# What this step writes on objects' properties: worked out again by every build and merge.
SAME_MACHINE_PROPERTIES = frozenset({"splunkServerOf", "ambiguousMachineName"})
# More objects than this under one name are not one machine's roles: none are linked.
MAX_GROUP = 12

_IP = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)$", re.I)
_LOOPBACK = frozenset({"localhost", "localhost.localdomain", "127.0.0.1", "::1"})
# Linked from the role towards the host.
_ORDER = {"forwarder": 0, "deploymentClient": 1, "streamForwarder": 2, "host": 3}


def machine_name(name: Any) -> str | None:
    """A machine name to match, lower case; None for one that is not a name."""
    if not isinstance(name, str):
        return None
    n = name.strip().lower().rstrip(".")
    if not n or n in _LOOPBACK or _IP.match(n):
        return None
    return n


def stack_of(instance: dict[str, Any]) -> str:
    """The stack an instance is part of: the local one, or the catalog it was imported
    from (all the instances of one imported catalog are one stack)."""
    imp = instance.get("imported")
    if not imp:
        return ""
    return "\x00".join(str(imp.get(k) or "") for k in ("from", "index", "host"))


def _clear(e: dict[str, Any]) -> None:
    p = e.get("properties")
    if p and not SAME_MACHINE_PROPERTIES.isdisjoint(p):
        e["properties"] = {k: v for k, v in p.items() if k not in SAME_MACHINE_PROPERTIES}


def machine_groups(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]]
) -> tuple[list[list[dict[str, Any]]], list[tuple[dict[str, Any], int]], dict[int, list[str]]]:
    """The objects that are one machine, by the rules above (``link.py`` builds its
    machine-to-host links from these too). Returns the groups of one machine (one object
    or more, within one stack), the objects whose short name several full names have (and
    how many), and for each group (by its position) the Splunk servers whose own name it
    is."""
    stack = {i["id"]: stack_of(i) for i in instances}
    objects: dict[str, list[tuple[dict[str, Any], str]]] = {}
    servers: dict[str, list[tuple[str, str]]] = {}
    fulls: dict[str, dict[str, set[str]]] = {}  # stack -> short name -> full names

    def full(s: str, n: str) -> None:
        if "." in n:
            fulls.setdefault(s, {}).setdefault(n.split(".")[0], set()).add(n)

    for e in entities:
        if e["type"] not in MACHINE_TYPES:
            continue
        hostname = (e.get("properties") or {}).get("hostname")
        n = machine_name(hostname if isinstance(hostname, str) and hostname else e["name"])
        if not n:
            continue
        s = stack.get(e.get("instance") or "", "")
        objects.setdefault(s, []).append((e, n))
        full(s, n)
    for inst in instances:
        p = inst.get("properties") or {}
        for name in {p.get("serverName"), p.get("host")}:
            if n := machine_name(name):
                s = stack[inst["id"]]
                servers.setdefault(s, []).append((inst["id"], n))
                full(s, n)

    groups: list[list[dict[str, Any]]] = []
    ambiguous: list[tuple[dict[str, Any], int]] = []
    server_of: dict[int, list[str]] = {}
    for s, objs in objects.items():
        names = fulls.get(s, {})

        def resolve(n: str, names: dict[str, set[str]] = names) -> str | None:
            if "." in n:
                return n
            f = names.get(n)
            if not f:
                return n
            return next(iter(f)) if len(f) == 1 else None

        by_machine: dict[str, list[dict[str, Any]]] = {}
        for e, n in objs:
            m = resolve(n)
            if m is None:
                ambiguous.append((e, len(names[n])))
            else:
                by_machine.setdefault(m, []).append(e)
        index = {m: len(groups) + i for i, m in enumerate(by_machine)}
        groups.extend(by_machine.values())
        for inst_id, n in servers.get(s, []):
            m = resolve(n)
            if m in index and inst_id not in server_of.setdefault(index[m], []):
                server_of[index[m]].append(inst_id)
    return groups, ambiguous, server_of


def link_same_machine(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Mark objects in place; returns the ``sameMachine`` edges. What an earlier build or
    merge marked is cleared first."""
    for e in entities:
        if e["type"] in MACHINE_TYPES:
            _clear(e)
    groups, ambiguous, server_of = machine_groups(entities, instances)
    for e, count in ambiguous:
        e["properties"] = {**(e.get("properties") or {}), "ambiguousMachineName": count}
    edges: list[dict[str, Any]] = []
    for i, group in enumerate(groups):
        for inst_id in server_of.get(i, []):
            for e in group:
                if e["type"] in ("host", "forwarder"):
                    p = e.setdefault("properties", {})
                    if inst_id not in p.setdefault("splunkServerOf", []):
                        p["splunkServerOf"].append(inst_id)
        if not 1 < len(group) <= MAX_GROUP:
            continue
        group = sorted(group, key=lambda e: (_ORDER[e["type"]], e["id"]))
        for j, a in enumerate(group):
            for b in group[j + 1 :]:
                edges.append(
                    {"from": a["id"], "to": b["id"], "type": "sameMachine", "origin": "connector"}
                )
    return edges
