"""Microsoft add-ons: Splunk Add-on for Microsoft Cloud Services, Microsoft Office 365,
Microsoft Azure and Microsoft Security.

- Their inputs (read with the other modular inputs) are recognised: which add-on, which
  Microsoft service they read, the account or tenant they use, and the values of
  settings that only name things.
- Their accounts and tenants (the add-ons' Configuration pages) are catalogued as
  ``addOnAccount``: tenant id, client (application) id, cloud environment. Client
  secrets, passwords, certificates and tokens are never read.
- The Entra ID (Azure) tenants they name, by tenant id, are ``azureTenant`` objects: the
  inputs and accounts that name one use it, and an input uses the tenant of its account.

Endpoints are the add-ons' own REST handlers (UCC), as their setup pages use them.
"""

from __future__ import annotations

import re
from typing import Any

from ...fingerprint import fingerprint
from ...model import ExtractResult, edge
from ...splunk_rest import iter_entries
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, add_global, add_ko, content
from .security import scrub_text

# app -> (add-on name, its account/tenant configuration endpoint, what it calls one)
ADD_ONS: dict[str, tuple[str, str, str]] = {
    "Splunk_TA_microsoft-cloudservices": (
        "Splunk Add-on for Microsoft Cloud Services",
        "splunk_ta_mscs_azureaccount",
        "Azure App Account",
    ),
    "splunk_ta_o365": (
        "Splunk Add-on for Microsoft Office 365",
        "splunk_ta_o365_tenants",
        "Tenant",
    ),
    "TA-MS-AAD": ("Splunk Add-on for Microsoft Azure", "TA_MS_AAD_account", "Account"),
    "Splunk_TA_MS_Security": (
        "Splunk Add-on for Microsoft Security",
        "Splunk_TA_MS_Security_account",
        "Account",
    ),
}
_KINDS = re.compile(
    r"^(mscs_|azure_|ms_aad_|ms_graph_|o365_|splunk_ta_o365|microsoft_|ms_security)", re.I
)

# Service an input reads, by words in its kind; the first match wins (specific first).
SERVICES: tuple[tuple[str, str], ...] = (
    ("event_hub", "Event Hubs"),
    ("storage_blob", "Azure Storage (Blob)"),
    ("storage_table", "Azure Storage (Table)"),
    ("365_defender", "Microsoft 365 Defender incidents"),
    ("defender_endpoint_atp", "Defender for Endpoint alerts"),
    ("defender_endpoint_machines", "Defender for Endpoint devices"),
    ("defender_endpoint_simulations", "Attack simulation training"),
    ("threat_intelligence", "Defender Threat Intelligence"),
    ("cloud_application_security", "Defender for Cloud Apps"),
    ("security_center", "Defender for Cloud"),
    ("ms_graph_security", "Microsoft Graph security alerts"),
    ("identity_protection", "Entra ID Identity Protection"),
    ("signins", "Entra ID sign-ins"),
    ("aad_audit", "Entra ID audit logs"),
    ("audit_logs", "Entra ID audit logs (Graph)"),
    ("entra_id", "Entra ID"),
    ("aad_user", "Entra ID users"),
    ("aad_group", "Entra ID groups"),
    ("aad_app", "Entra ID applications"),
    ("aad_device", "Entra ID devices"),
    ("mgmt_activity", "Office 365 Management Activity (audit)"),
    ("management_activity", "Office 365 Management Activity (audit)"),
    ("servicehealth", "Service health and communications"),
    ("msg_trace", "Exchange Online message trace"),
    ("message_trace", "Exchange Online message trace"),
    ("mailbox", "Mailbox usage reports"),
    ("one_drive", "OneDrive usage reports"),
    ("sharepoint", "SharePoint usage reports"),
    ("teams", "Teams usage reports"),
    ("yammer", "Viva Engage (Yammer) usage reports"),
    ("office_365", "Office 365 usage reports"),
    ("kql", "Log Analytics (KQL)"),
    ("metrics", "Azure Monitor metrics"),
    ("azure_audit", "Azure activity log"),
    ("consumption", "Azure cost and usage"),
    ("reservation_recommendation", "Azure reservation recommendations"),
    ("resource_graph", "Azure Resource Graph"),
    ("topology", "Azure topology"),
    ("subscription", "Azure subscriptions"),
    ("resource_group", "Azure resource groups"),
    ("virtual_network", "Azure virtual networks"),
    ("azure_comp", "Azure compute (virtual machines)"),
    ("azure_resource", "Azure resources"),
)

# Input settings that name the account or tenant used.
ACCOUNT_SETTINGS = ("account", "azure_app_account", "tenant_name", "azure_account")
# Input settings whose values only name things (no keys or secrets).
NAMING_SETTINGS = (
    *ACCOUNT_SETTINGS,
    "storage_account",
    "event_hub_namespace",
    "event_hub_name",
    "consumer_group",
    # Bits (1 system properties, 2 partition id, 4 consumer group) of what the Event Hub
    # input adds to its events' source: a number.
    "event_format_flags",
    "container_name",
    "table_list",
    "blob_list",
    "prefix",
    "environment",
    "resource_type",
    "resource_group_list",
    "namespaces",
    "metric_namespace",
    "subscription_id",
    "tenant_id",
    "workspace_id",
    "content_type",
    "endpoint",
)
# Account settings kept (identifiers, not secrets). TA-MS-AAD stores the client id as
# "username" and the client secret as "password".
ACCOUNT_KEEP = {
    "tenant_id": "tenantId",
    "client_id": "clientId",
    "username": "clientId",
    "account_class_type": "cloudEnvironment",
    "environment": "cloudEnvironment",
    "azure_environment": "cloudEnvironment",
    "endpoint": "cloudEnvironment",
    "tenant_subdomain": "tenantSubdomain",
    "tenant_data_center": "tenantDataCenter",
    "auth_type": "authType",
    "login_type": "authType",
}
_SECRET = re.compile(r"(secret|password|passwd|token|key|certificate|cert_|private)", re.I)
# Splunk Add-on for Microsoft Cloud Services: account_class_type values.
_MSCS_CLASS = {"1": "Azure Public Cloud", "2": "Azure Government", "3": "Azure China"}


# A tenant id: a GUID, or the tenant's domain (contoso.onmicrosoft.com).
_TENANT = re.compile(r"^[a-z0-9][a-z0-9.-]{1,252}$")


def add_azure_tenant(
    ctx: Ctx,
    out: ExtractResult,
    tenant_id: Any,
    *,
    add_on: str | None = None,
    cloud: str | None = None,
) -> str | None:
    """The ``azureTenant`` a Microsoft add-on input or account names (its tenant id), once
    per id (the build merges the copies); its id, or None for a value that is no tenant id."""
    tid = str(tenant_id or "").strip().lower()
    if not _TENANT.match(tid):
        return None
    ent = add_global(
        ctx,
        out,
        "azureTenant",
        tid,
        displayName=f"Azure tenant {tid}",
        properties={
            "tenantId": tid,
            "addOns": [add_on] if add_on else None,
            "cloudEnvironment": cloud or None,
        },
    )
    return str(ent["id"])


_SUBSCRIPTION = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def link_subscriptions(
    ctx: Ctx, out: ExtractResult, from_id: str, value: Any, *, add_on: str | None = None
) -> int:
    """``from_id`` (an input) uses each Azure subscription it names by id (one, or several
    separated by commas), as ``azureSubscription`` objects (the build merges the copies)."""
    n = 0
    for sid in dict.fromkeys(s.strip().lower() for s in str(value or "").split(",")):
        if not _SUBSCRIPTION.match(sid):
            continue
        ent = add_global(
            ctx,
            out,
            "azureSubscription",
            sid,
            displayName=f"Azure subscription {sid}",
            properties={"addOns": [add_on] if add_on else None},
        )
        out.edges.append(edge(from_id, str(ent["id"]), "uses"))
        n += 1
    return n


def subscription_tenants(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """An Azure subscription is a member of the tenant the inputs that read it use
    (inferred; run after tenant_via_account, so a tenant through an account counts)."""
    types = {e["id"]: e["type"] for e in entities}
    uses: dict[str, set[str]] = {}
    for x in edges:
        if x["type"] == "uses" and types.get(x["from"]) == "input":
            uses.setdefault(x["from"], set()).add(x["to"])
    have = {(x["from"], x["to"]) for x in edges if x["type"] == "memberOf"}
    out: list[dict[str, Any]] = []
    for targets in uses.values():
        subs = sorted(t for t in targets if types.get(t) == "azureSubscription")
        tenants = sorted(t for t in targets if types.get(t) == "azureTenant")
        for s in subs:
            for t in tenants:
                if (s, t) not in have:
                    have.add((s, t))
                    out.append(edge(s, t, "memberOf", "inferred"))
    return out


def tenant_services(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> int:
    """Each Azure tenant's ``collectedServices``: the Microsoft services enabled add-on
    inputs read from it (directly, or through their account: run after tenant_via_account).
    Part of the tenant's content, so a build that starts or stops collecting a service from
    a tenant shows as a change of the tenant. Diagnostic settings imported in the app are
    not known here. Returns the number of tenants given services."""
    by_id = {e["id"]: e for e in entities if e["type"] in ("input", "azureTenant")}
    services: dict[str, set[str]] = {}
    for x in edges:
        if x["type"] != "uses":
            continue
        i, t = by_id.get(x["from"]), by_id.get(x["to"])
        if not i or not t or i["type"] != "input" or t["type"] != "azureTenant":
            continue
        svc = ((i.get("properties") or {}).get("microsoft") or {}).get("service")
        if svc and not i.get("disabled"):
            services.setdefault(t["id"], set()).add(str(svc))
    for tid, svcs in services.items():
        by_id[tid].setdefault("properties", {})["collectedServices"] = sorted(svcs)
    return len(services)


def link_tenant(
    ctx: Ctx, out: ExtractResult, from_id: str, tenant_id: Any, **kw: str | None
) -> None:
    """``from_id`` (an input or account) uses the tenant it names."""
    if tid := add_azure_tenant(ctx, out, tenant_id, **kw):
        out.edges.append(edge(from_id, tid, "uses"))


def tenant_via_account(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Inputs that read with an add-on account use that account's tenant too (inferred):
    an input of the Microsoft Cloud Services add-on names its account, not its tenant."""
    types = {e["id"]: e["type"] for e in entities}
    tenant_of: dict[str, set[str]] = {}
    for x in edges:
        if (
            x["type"] == "uses"
            and types.get(x["from"]) == "addOnAccount"
            and types.get(x["to"]) == "azureTenant"
        ):
            tenant_of.setdefault(x["from"], set()).add(x["to"])
    have = {(x["from"], x["to"]) for x in edges if x["type"] == "uses"}
    out: list[dict[str, Any]] = []
    for x in edges:
        if x["type"] != "uses" or types.get(x["from"]) != "input":
            continue
        for t in sorted(tenant_of.get(x["to"], ())):
            if (x["from"], t) not in have:
                have.add((x["from"], t))
                out.append(edge(x["from"], t, "uses", "inferred"))
    return out


_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$")
_QUERY_MAX = 8000
# A full Azure resource id (/subscriptions/<id>/resourceGroups/...): identifies the customer.
_RESOURCE_ID = re.compile(r"/subscriptions/[^\s'\"|)]+", re.I)
_KEYED = re.compile(
    r"SharedAccessKey|AccountKey=|SharedAccessSignature|[?&]sig=|password|secret", re.I
)
_TABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNION = re.compile(r"\bunion\b([^|]*)", re.I)
# join / lookup, its options (kind=..., hint.x=...), then "(subquery" or a bare table.
_JOIN = re.compile(
    r"\b(?:join|lookup)\b(?:\s+[\w.]+\s*=\s*[\w.]+)*\s*(?:\(\s*)?([A-Za-z_][A-Za-z0-9_]*)",
    re.I,
)
_LET = re.compile(r"\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", re.I)
_COMMENT = re.compile(r"//[^\n]*")
# KQL keywords that can start a statement but name no table.
_NOT_TABLES = {"let", "set", "declare", "print", "datatable", "range", "union", "evaluate"}


def resource_graph_query(text: Any) -> str | None:
    """An Azure Resource Graph input's query (KQL) as written, with email addresses,
    credential-like values and full resource ids replaced, cut to 8,000 characters."""
    if not isinstance(text, str) or not text.strip():
        return None
    out = _RESOURCE_ID.sub("<resource id>", scrub_text(text.strip()))
    return out[:_QUERY_MAX].rstrip() + " …" if len(out) > _QUERY_MAX else out


def resource_graph_tables(query: str | None) -> list[str]:
    """The Resource Graph tables a query reads (``resources``, ``resourcechanges``...):
    the table each statement starts with, the tables it unions and those it joins or looks
    up (a bare table or the first table of a subquery). Comments and names bound with
    ``let`` are left out."""
    if not query:
        return []
    text = _COMMENT.sub("", query)
    bound = {m.group(1).lower() for m in _LET.finditer(text)}
    found: list[str] = []

    def add(name: str) -> None:
        n = name.strip().strip("()").strip().lower()
        if _TABLE.match(n) and n not in _NOT_TABLES and n not in bound and n not in found:
            found.append(n)

    for statement in text.split(";"):  # let x = ...; Resources | ...
        first = statement.split("|", 1)[0].strip()
        if first.lower().startswith("let "):
            # let x = Resources | ...: the table its value starts with.
            first = first.split("=", 1)[1].strip() if "=" in first else ""
        if first.split()[:1] and not first.lower().startswith("union"):
            add(first.split()[0])
    for m in _UNION.finditer(text):
        for part in m.group(1).split(","):
            words = [w for w in part.split() if "=" not in w]
            if words:
                add(words[0])
    for m in _JOIN.finditer(text):
        add(m.group(1))
    return found


_GUID_TEXT = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GUID = re.compile(_GUID_TEXT, re.I)
# /subscriptions/<id> in a resource id or scope.
_SUB_PATH = re.compile(rf"/subscriptions/({_GUID_TEXT})", re.I)
# A KQL test on the subscription id (==, =~, in (...)), up to the next |.
_SUB_TEST = re.compile(r"\bsubscription_?id\b[^|]*", re.I)


def subscription_ids(c: dict[str, Any]) -> list[str]:
    """The Azure subscriptions a Microsoft add-on input names, by id (lower case, sorted):
    in a setting named for subscriptions (``subscription_id``, ``subscription_ids``,
    ``subscriptions``...; several separated by commas, semicolons or spaces), in a resource
    id or scope (``/subscriptions/<id>/...``) in any other setting that is no secret, and
    in its Resource Graph query (``/subscriptions/<id>`` or a test on ``subscriptionId``)."""
    found: set[str] = set()
    for k, v in c.items():
        if not isinstance(v, str) or not v or _SECRET.search(str(k)):
            continue
        key = str(k).lower()
        if "subscription" in key:
            found.update(g.lower() for g in _GUID.findall(v))
        elif key == "resource_graph_query":
            found.update(g.lower() for g in _SUB_PATH.findall(v))
            for m in _SUB_TEST.finditer(v):
                found.update(g.lower() for g in _GUID.findall(m.group(0)))
        else:
            found.update(g.lower() for g in _SUB_PATH.findall(v))
    return sorted(found)


def event_hub_source(kind: str, ms: dict[str, Any] | None) -> str | None:
    """The source an Event Hub input (mscs_azure_event_hub) gives its events, from its
    namespace and hub, lower case: eventhub://<namespace>/<hub>; (the ";" is part of it)."""
    if kind != "mscs_azure_event_hub" or not ms:
        return None
    st = ms.get("settings") or {}
    ns = str(st.get("event_hub_namespace") or "").strip().lower()
    hub = str(st.get("event_hub_name") or "").strip().lower()
    return f"eventhub://{ns}/{hub};" if ns and hub else None


def microsoft_input(kind: str, app: str | None, c: dict[str, Any]) -> dict[str, Any] | None:
    """A Microsoft add-on input: the add-on, the service it reads, the account it uses,
    the values of settings that only name things and, for an Azure Resource Graph input,
    its query and the tables it reads."""
    if app not in ADD_ONS and not _KINDS.match(kind):
        return None
    low = kind.lower()
    # An Azure resource input names what it reads in resource_type.
    rtype = str(c.get("resource_type") or "").lower() if "azure_resource" in low else ""
    service = next((label for key, label in SERVICES if key in (rtype or low)), None) or next(
        (label for key, label in SERVICES if key in low), None
    )
    account_key = next((k for k in ACCOUNT_SETTINGS if c.get(k)), None)
    account = str(c[account_key]) if account_key else None
    # The setting read as the account is shown as the account, not again among the settings.
    # Values that carry a key (an Event Hub connection string in "endpoint") are refused, and
    # full resource ids (a blob prefix "resourceId=/SUBSCRIPTIONS/...") are cut down.
    names = {
        k: _RESOURCE_ID.sub("<resource id>", str(c[k])) if isinstance(c[k], str) else c[k]
        for k in NAMING_SETTINGS
        if k != account_key and c.get(k) not in (None, "") and not _KEYED.search(str(c[k]))
    }
    query = resource_graph_query(c.get("resource_graph_query"))
    start = str(c.get("start_time") or "").strip()
    subs = subscription_ids(c)
    return {
        "addOn": ADD_ONS[app][0] if app in ADD_ONS else None,
        "service": service,
        "account": account,
        # Where an activity log, metrics or cost input starts reading from (a date).
        **({"startTime": start} if _DATE.match(start) else {}),
        **({"settings": names} if names else {}),
        # Every subscription it names, wherever (searchable, and linked as objects).
        **({"subscriptionIds": subs} if subs else {}),
        **(
            {"resourceGraphQuery": query, "resourceGraphTables": resource_graph_tables(query)}
            if query
            else {}
        ),
    }


def account_properties(app: str, c: dict[str, Any]) -> dict[str, Any]:
    props: dict[str, Any] = {"addOn": ADD_ONS[app][0], "accountKind": ADD_ONS[app][2]}
    for key, prop in ACCOUNT_KEEP.items():
        v = c.get(key)
        if v in (None, "") or prop in props:
            continue
        if key == "username" and app != "TA-MS-AAD":
            continue
        if key == "account_class_type":
            v = _MSCS_CLASS.get(str(v), v)
        props[prop] = v
    return {k: v for k, v in props.items() if not _SECRET.search(k)}


def extract_microsoft_accounts(ctx: Ctx, out: ExtractResult) -> int:
    """The accounts and tenants configured in the Microsoft add-ons installed here."""
    n, found = 0, False
    for app, (_, endpoint, _kind) in ADD_ONS.items():
        try:
            entries = list(iter_entries(ctx.transport, f"/servicesNS/nobody/{app}/{endpoint}"))
        except (EndpointNotFound, EndpointForbidden):
            continue  # add-on not installed, or not visible to this account
        found = True
        for e in entries:
            if e["name"] == "default":
                continue
            ent = add_ko(
                ctx,
                out,
                "addOnAccount",
                {
                    **e,
                    "acl": {**(e.get("acl") or {}), "app": (e.get("acl") or {}).get("app") or app},
                },
                properties=(props := account_properties(app, content(e))),
                fingerprinted=False,
            )
            # Values only of the settings the catalog stores; the others by name (they
            # may hold credentials).
            stored = {k for k, prop in ACCOUNT_KEEP.items() if prop in props}
            if fp := fingerprint("addOnAccount", content(e), values=stored):
                ent["fingerprint"] = fp
            link_tenant(
                ctx,
                out,
                ent["id"],
                props.get("tenantId"),
                add_on=ADD_ONS[app][0],
                cloud=props.get("cloudEnvironment"),
            )
            n += 1
    if not found:
        raise EndpointNotFound("no Microsoft add-on (Cloud Services, Office 365, Azure, Security)")
    return n
