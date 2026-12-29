"""Forwarder fleet hygiene on a deployment server: server classes that match no client.

``clientCount`` on a server class is set by the deployment server connector only when its
clients were read, so a class is never called empty because that part did not run. The
other fleet flags (clients in no class, machines two deployment servers list, forwarders
no deployment server built here manages, client counts per server) need the whole
catalog and are worked out by the web app's Fleet tab.
"""

from __future__ import annotations

from typing import Any

CHECK = "serverClassNoClients"


def fleet_checks(entities: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    found: dict[str, list[dict[str, str]]] = {}
    for e in entities:
        if e.get("type") != "serverClass" or e.get("disabled"):
            continue
        p = e.get("properties") or {}
        if p.get("clientCount") != 0:
            continue
        # How many rules, never the rules: they name hosts (exact names, FQDNs, addresses),
        # and a finding's text is not rewritten by redaction as the class's own lists are.
        n = len(p.get("whitelist") or [])
        rule = f" (allow list of {n} rule{'s' if n != 1 else ''})" if n else ""
        found[e["id"]] = [
            {
                "check": CHECK,
                "status": "warning",
                "message": f"Matches no deployment client{rule}: its apps reach no machine. "
                "A rename of hosts or of the class often leaves this behind: fix its "
                "allow and deny lists, or remove the class",
            }
        ]
    return found
