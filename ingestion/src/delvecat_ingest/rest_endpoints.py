"""Splunk REST endpoints: what ``| rest`` searches call and what is called over the API.

An endpoint is named by its collection, the same whatever owner, app or object a call
names: ``/servicesNS/nobody/search/saved/searches/My%20search/history`` and
``| rest /services/saved/searches`` are both ``/services/saved/searches``. So object names
(users, searches, tokens...) in a path are never kept, and the number of endpoints stays
small however many objects are called.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

# Collections one level deeper: data/inputs/monitor, deployment/server/clients...
_THREE = frozenset(
    {
        ("data", "inputs"),
        ("data", "transforms"),
        ("data", "props"),
        ("data", "ui"),
        ("deployment", "server"),
        ("deployment", "client"),
        ("cluster", "master"),
        ("cluster", "manager"),
        ("cluster", "slave"),
        ("cluster", "peer"),
        ("cluster", "searchhead"),
        ("shcluster", "member"),
        ("shcluster", "captain"),
        ("search", "distributed"),
        ("storage", "collections"),
        ("server", "status"),
    }
)
# Collections of one level: /services/messages/<name> is /services/messages.
_ONE = frozenset({"messages"})
_SEGMENT = re.compile(r"^[A-Za-z0-9_.:\-]+$")

# Admin handlers for credentials and authentication (most admin/* handlers are not).
_SENSITIVE_ADMIN = frozenset(
    {
        "admin/passwords",
        "admin/ldap-groups",
        "admin/saml-groups",
        "admin/splunk-auth",
        "admin/auth-tokens",
        "admin/tokens",
        "admin/authentication-providers",
    }
)

# Configuration files whose settings include credentials or who may do what.
_SENSITIVE_CONF = frozenset(
    {"authentication", "authorize", "server", "outputs", "web", "passwords", "alert_actions"}
)


def endpoint_key(path: str | None) -> str | None:
    """The endpoint a path calls, as ``/services/<collection>``; None when the path is not
    a Splunk REST path, or is made at run time ($token$, a macro or a field)."""
    if not path:
        return None
    p = path.strip().strip("\"'").strip()
    if not p or any(c in p for c in "$`"):
        return None
    p = re.sub(r"^[a-z]+://[^/]+", "", p, flags=re.IGNORECASE)  # a full URL
    p = p.split("?", 1)[0].split("#", 1)[0]
    parts = [unquote(s) for s in p.split("/") if s]
    if parts and parts[0].lower() == "servicesns":
        parts = parts[3:]  # owner and app
    elif parts and parts[0].lower() == "services":
        parts = parts[1:]
    elif p.startswith("/"):
        return None  # not under /services: not splunkd's REST API (e.g. Splunk Web pages)
    if not parts:
        return None
    first = parts[0].lower()
    if not _SEGMENT.match(first):
        return None
    if first in _ONE:
        keep = 1
    elif len(parts) >= 3 and (first, parts[1].lower()) in _THREE:
        keep = 3
    else:
        keep = 2
    kept = [s.lower() for s in parts[:keep]]
    if not all(_SEGMENT.match(s) for s in kept):
        return None
    return "/services/" + "/".join(kept)


def sensitivity(key: str) -> tuple[str, str] | None:
    """(what it exposes, "critical" | "warning") for endpoints that expose credentials, who
    may do what or server settings; None for the rest."""
    rest = key.removeprefix("/services/")
    if rest == "storage/passwords":
        return "stored credentials, in clear text to those allowed to list them", "critical"
    if rest == "authorization/tokens":
        return "authentication tokens", "warning"
    if rest == "data/inputs/http":
        return "HTTP Event Collector tokens", "warning"
    if rest == "authentication/users":
        return "user accounts and their roles", "warning"
    if rest == "authentication/providers":
        return "authentication provider settings (LDAP, SAML)", "warning"
    if rest == "authorization/roles":
        return "roles, their capabilities and the indexes they may search", "warning"
    if rest == "server/settings":
        return "the server's own settings", "warning"
    if rest in _SENSITIVE_ADMIN:
        return "authentication settings or credentials (admin handler)", "warning"
    conf = ""
    if rest.startswith("configs/conf-"):
        conf = rest.removeprefix("configs/conf-")
    elif rest.startswith("properties/"):
        conf = rest.removeprefix("properties/")
    if conf in _SENSITIVE_CONF:
        return f"the settings in {conf}.conf", "warning"
    return None


# Who made a call over the API, from its user agent; the agent itself is not kept.
def client_kind(agent: str | None) -> str:
    a = (agent or "").lower()
    if not a or a == "-":
        return "unknown"
    if "splunkweb" in a or "splunk web" in a or a.startswith("splunk/"):
        return "splunk"
    if any(x in a for x in ("mozilla", "chrome", "safari")):
        return "browser"
    return "script"
