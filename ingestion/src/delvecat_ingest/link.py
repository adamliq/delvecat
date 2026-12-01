"""Connect machines seen by different products to the ``host`` values in the data.

A deployment client, a forwarder seen by the indexers, and a Stream forwarder
are the same machine as the ``host`` its events carry (Splunk's default). This
step adds ``<machine> feeds host`` edges by hostname, which lets lineage answer
"which forwarders send data into index X" through ``host feeds index``.
Which objects are one machine is decided by the same rules as the ``sameMachine``
links (``machines.machine_groups``): names match regardless of case; two full names
only when they are the same name (``web01.site2`` is not ``web01.site3``); a short name
is the machine of the one full name that has it, and of none when several do; IP
addresses and loopback names are left out.
"""

from __future__ import annotations

from typing import Any

MACHINE_TYPES = ("deploymentClient", "forwarder", "streamForwarder")


def link_hosts(
    entities: list[dict[str, Any]], instances: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    from .machines import MAX_GROUP, machine_groups

    groups, _, _ = machine_groups(entities, instances or [])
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
