"""Connect machines seen by different products to the ``host`` values in the data.

A deployment client, a forwarder seen by the indexers, and a Stream forwarder
are the same machine as the ``host`` its events carry (Splunk's default). This
step adds ``<machine> feeds host`` edges by hostname, which lets lineage answer
"which forwarders send data into index X" through ``host feeds index``.
Which objects are one machine is decided by the same rules as the ``sameMachine``
links (``machines.machine_groups``): names match regardless of case; two full names
only when they are the same name (``web01.site2`` is not ``web01.site3``); a short name
is the machine of the one full name that has it, and of none when several do; IP
addresses and loopback names are left out; and matching stays within one stack.
"""

from __future__ import annotations

from typing import Any

MACHINE_TYPES = ("deploymentClient", "forwarder", "streamForwarder")


def stacks_of(instances: list[dict[str, Any]] | None) -> dict[str, str]:
    """Each instance's stack (see ``machines.stack_of``)."""
    from .machines import stack_of

    return {i["id"]: stack_of(i) for i in instances or []}


def link_hosts(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    from .machines import MAX_GROUP, machine_groups

    known = {i["id"] for i in instances or []}
    # Objects on an instance not listed are matched as this stack's (an older caller).
    extra = [
        {"id": e["instance"]} for e in entities if e.get("instance") and e["instance"] not in known
    ]
    insts = [*(instances or []), *{x["id"]: x for x in extra}.values()]
    groups, _, _ = machine_groups(entities, insts)
    edges = []
    for group in groups:
        if len(group) > MAX_GROUP:
            continue  # not one machine's roles
        hosts = [e for e in group if e["type"] == "host"]
        for m in group:
            if m["type"] in MACHINE_TYPES:
                for h in hosts:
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
