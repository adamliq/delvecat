"""Enterprise Security connector: threat intelligence sources, asset & identity sources,
analytic stories, risk factors, review statuses and suppressions, and (ES 8, Mission
Control) finding aggregation and suppression rules, automation rules, queues and the
SOAR apps configured for ES. Detections themselves come from the saved-search extractor.

All three are ordinary Splunk configuration (``inputs.conf`` modular inputs
``threatlist://`` and ``identity_manager://``, ESCU's ``analyticstories.conf``),
read through the generic ``configs/conf-*`` endpoints.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from ..feedurl import KEY_PLACEHOLDER, source_url  # noqa: F401 (re-exported)
from ..model import ExtractResult, edge
from ..splunk_rest import as_bool, iter_entries
from ..transport import EndpointForbidden, EndpointNotFound, SearchError
from .soar import (
    SCHEMA_CACHE,
    SECRET_CACHE,
    add_repo_object,
    app_secret_settings,
    app_settings_schema,
    app_versions,
    asset_endpoint,
    asset_polling,
    asset_settings,
    asset_webhook,
    ensure_label,
    link_labels,
    link_playbooks,
    playbook_details,
    playbook_metadata,
    playbook_state,
    repository_of,
    scrub_doc,
    soar_key,
)
from .splunk import run_extractors
from .splunk.common import (
    NS,
    Ctx,
    acl,
    add_global,
    content,
    epoch_to_iso,
    permissions,
    ref,
    split_list,
    to_int,
)
from .splunk.security import scrub_text

PRODUCT = "enterpriseSecurity"


def _inputs(ctx: Ctx, scheme: str):
    # One read of inputs.conf serves every modular-input scheme (and keeps recordings simple).
    if "conf-inputs" not in ctx.cache:
        ctx.cache["conf-inputs"] = list(iter_entries(ctx.transport, f"{NS}/configs/conf-inputs"))
    for e in ctx.cache["conf-inputs"]:
        if e["name"].startswith(f"{scheme}://"):
            yield e, e["name"][len(scheme) + 3 :], content(e)


def extract_threat_intel(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e, name, c in _inputs(ctx, "threatlist"):
        add_global(
            ctx,
            out,
            "threatIntelSource",
            name,
            product=PRODUCT,
            app=acl(e)[0],
            description=c.get("description") or None,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "url": source_url(c.get("url")),
                "type": c.get("type") or None,
                "weight": c.get("weight") or None,
                "intervalSecs": c.get("interval") or None,
                "category": c.get("category") or None,
            },
        )
        n += 1
    return n


# TIM Cloud (Threat Intelligence Management in ES 8.5 and later): indicators reach ES in the
# tim_iocs lookup. Only counts are read, by feed and indicator type: never an indicator.
TIM_LOOKUP = "tim_iocs"
TIM_SEARCH = (
    f"| inputlookup {TIM_LOOKUP} "
    '| eval threat_key=coalesce(threat_key, source, "(no feed)"), '
    'indicator_type=coalesce(indicator_type, type, "unknown") '
    "| stats count as indicators, dc(indicator) as unique by threat_key, indicator_type"
)


def extract_tim_cloud(ctx: Ctx, out: ExtractResult) -> int:
    """TIM Cloud feeds as threat intelligence sources, with how many indicators of each
    type each holds (observed). Skipped where ES has no tim_iocs lookup."""
    try:
        rows = ctx.transport.search("tim_iocs_summary", TIM_SEARCH, earliest="0")
    except (SearchError, EndpointNotFound, EndpointForbidden) as err:
        raise EndpointNotFound(f"{TIM_LOOKUP} (TIM Cloud not enabled?): {err}") from err
    feeds: dict[str, dict[str, Any]] = {}
    for r in rows:
        key = str(r.get("threat_key") or "(no feed)")
        f = feeds.setdefault(key, {"indicators": 0, "unique": 0, "byType": {}})
        n = to_int(r.get("indicators")) or 0
        f["indicators"] += n
        f["unique"] += to_int(r.get("unique")) or 0
        kind = str(r.get("indicator_type") or "unknown")
        f["byType"][kind] = f["byType"].get(kind, 0) + n
    for key, f in feeds.items():
        eid = add_global(
            ctx,
            out,
            "threatIntelSource",
            key,
            product=PRODUCT,
            properties={"source": "TIM Cloud", "lookup": TIM_LOOKUP},
            observed={
                "indicators": f["indicators"],
                "uniqueIndicators": f["unique"],
                "indicatorTypes": dict(sorted(f["byType"].items())),
            },
        )["id"]
        out.refs.append(ref(eid, "lookup", TIM_LOOKUP, "feeds"))
    return len(feeds)


# TIM subscriptions: the intelligence sources (NIST, CISA...) the ES Threat Intelligence
# Management service is subscribed to, read through ES's own proxy to it (DA-ESS-TIM).
TIM_APP = "DA-ESS-TIM"
TIM_SUBSCRIPTIONS = f"/servicesNS/nobody/{TIM_APP}/v1/xapiproxy/sint-station-api/v2/subscriptions"
_TIM_STATUS_ACTIVE = {"SUBSCRIBED"}


def _id_list(value: Any) -> list[str]:
    """Ids as a list: "a", "a,b", ["a", "b"]."""
    items = value if isinstance(value, list) else str(value or "").split(",")
    return [s for s in (str(v).strip() for v in items) if s]


def extract_tim_subscriptions(ctx: Ctx, out: ExtractResult) -> int:
    """Each TIM subscription, on the threat intelligence source it subscribes to (by
    source name, so it meets that source's indicator counts from TIM Cloud): its name,
    status, id, enclaves and TIM tenant, and when it was made and last changed.
    Credentials are never read; who made or changed it (opaque user ids) is not kept.
    Skipped where ES has no Threat Intelligence Management."""
    try:
        body = ctx.transport.get(TIM_SUBSCRIPTIONS, {"ignore_segments": "True"})
    except (EndpointNotFound, EndpointForbidden) as err:
        raise EndpointNotFound(f"{TIM_APP} subscriptions (TIM not enabled?): {err}") from err
    items = body if isinstance(body, list) else _mc_items(body)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for s in items:
        if not isinstance(s, dict):
            continue
        # A subscription goes on its source; one naming no source has nowhere to go.
        source = str(s.get("sourceName") or "").strip()
        if not source:
            continue
        status = str(s.get("subscriptionStatus") or "").strip().upper() or None
        by_source.setdefault(source, []).append(
            {
                "name": str(s.get("name") or "").strip() or None,
                "id": str(s.get("id") or "").strip() or None,
                "status": status,
                "active": status in _TIM_STATUS_ACTIVE if status else None,
                "enclaveIds": _id_list(s.get("enclaveIds") or s.get("enclaveId")) or None,
                "tenant": str(s.get("tenant") or "").strip() or None,
                "createdAt": _iso(s.get("createdAt")),
                "updatedAt": _iso(s.get("updatedAt")),
            }
        )
    names: dict[str, int] = {}
    for subs in by_source.values():
        for x in subs:
            n = x["name"] or x["id"] or ""
            names[n] = names.get(n, 0) + 1
    for source, subs in by_source.items():
        subs.sort(key=lambda x: (x["name"] or "", x["id"] or ""))
        src = add_global(
            ctx,
            out,
            "threatIntelSource",
            source,
            product=PRODUCT,
            app=TIM_APP,
            properties={
                "source": "TIM Cloud",
                "timSubscriptions": [{k: v for k, v in x.items() if v is not None} for x in subs],
                "timSubscribed": any(x["active"] for x in subs),
            },
        )
        # Each subscription as an object of its own: its source feeds it, and it feeds the
        # enclaves it names (linked when the enclaves are read).
        for x in subs:
            n = x["name"] or x["id"]
            if not n:
                continue
            label = f"{n} ({x['id'][:8]})" if names[n] > 1 and x["id"] else n
            sub = add_global(
                ctx,
                out,
                "timSubscription",
                label,
                product=PRODUCT,
                app=TIM_APP,
                disabled=x["active"] is False,
                updatedAt=x["updatedAt"],
                properties={
                    "source": "TIM Cloud",
                    "sourceName": source,
                    "subscriptionId": x["id"],
                    "status": x["status"],
                    "enclaveIds": x["enclaveIds"],
                    "tenant": x["tenant"],
                    "created": x["createdAt"],
                },
            )
            out.refs.append(ref(src["id"], sub["type"], label, "feeds", app=TIM_APP))
    return len(by_source)


# TIM enclaves: where TIM keeps intelligence (a marketplace source's indicators, a workflow's
# prioritized ones), read through the same proxy.
TIM_ENCLAVES = f"/servicesNS/nobody/{TIM_APP}/v1/xapiproxy/sint-station-api/v1alpha1/enclaves"
_TIM_TEXT_MAX = 500


def _tim_text(value: Any, max_len: int = 200) -> str | None:
    text = " ".join(str(value or "").split())
    return scrub_text(text)[:max_len] or None


def extract_tim_enclaves(ctx: Ctx, out: ExtractResult) -> int:
    """Each TIM enclave: its name, description, content type (INDICATOR,
    PRIORITIZED_INDICATOR...), enclave type (MARKETPLACE, WORKFLOW_DESTINATION...),
    whether it is active, its id and TIM tenant. A threat intelligence source whose
    subscription names the enclave ``feeds`` it. Its icon is not kept. Skipped where ES has
    no Threat Intelligence Management."""
    try:
        body = ctx.transport.get(TIM_ENCLAVES, {"ignore_segments": "True"})
    except (EndpointNotFound, EndpointForbidden) as err:
        raise EndpointNotFound(f"{TIM_APP} enclaves (TIM not enabled?): {err}") from err
    items = [
        x for x in (body if isinstance(body, list) else _mc_items(body)) if isinstance(x, dict)
    ]
    rows = []
    for x in items:
        eid = str(x.get("id") or "").strip()
        name = _tim_text(x.get("name")) or eid
        if name:
            rows.append((name, eid, x))
    # Two enclaves of one name (in two tenants) are told apart by their id.
    counts: dict[str, int] = {}
    for name, _, _ in rows:
        counts[name] = counts.get(name, 0) + 1
    by_id: dict[str, str] = {}
    for name, eid, x in rows:
        label = f"{name} ({eid[:8]})" if counts[name] > 1 and eid else name
        active = x.get("isActive")
        add_global(
            ctx,
            out,
            "timEnclave",
            label,
            product=PRODUCT,
            app=TIM_APP,
            description=_tim_text(x.get("description"), _TIM_TEXT_MAX),
            disabled=not as_bool(active) if active is not None else False,
            properties={
                "source": "TIM Cloud",
                "enclaveId": eid or None,
                "tenant": _tim_text(x.get("tenant")),
                "contentType": _tim_text(x.get("contentType"), 100),
                "enclaveType": _tim_text(x.get("enclaveType"), 100),
            },
        )
        if eid:
            by_id[eid] = label
    # The subscriptions that put intelligence in these enclaves (by their enclave ids).
    for e in out.entities:
        if e.get("type") != "timSubscription":
            continue
        ids = (e.get("properties") or {}).get("enclaveIds") or []
        for label in sorted({by_id[i] for i in ids if i in by_id}):
            out.refs.append(ref(e["id"], "timEnclave", label, "feeds", app=TIM_APP))
    return len(rows)


# TIM workflows: indicator prioritization, from source enclaves (each with a weight) to
# destination enclaves (Splunk ES...), read through the same proxy.
TIM_WORKFLOWS = (
    f"/servicesNS/nobody/{TIM_APP}/v1/xapiproxy/sint-station-api/v1alpha1/workflows/"
    "indicator-prioritization"
)


def _words(value: Any, max_items: int = 50) -> list[str] | None:
    items = value if isinstance(value, list) else []
    out = [w for w in (_tim_text(v, 100) for v in items) if w][:max_items]
    return out or None


def extract_tim_workflows(ctx: Ctx, out: ExtractResult) -> int:
    """Each TIM indicator prioritization workflow: its type, the observable types and
    priority scores it keeps, how many safelists it applies, its source enclaves (with their
    weights) and destinations (with their kind, such as SPLUNK_ES), id, and when it was made
    and last changed. It ``reads`` its source enclaves and ``feeds`` its destination ones.
    Skipped where ES has no Threat Intelligence Management."""
    try:
        body = ctx.transport.get(TIM_WORKFLOWS, {"ignore_segments": "True"})
    except (EndpointNotFound, EndpointForbidden) as err:
        raise EndpointNotFound(f"{TIM_APP} workflows (TIM not enabled?): {err}") from err
    items = [
        x for x in (body if isinstance(body, list) else _mc_items(body)) if isinstance(x, dict)
    ]
    enclaves = {
        (e.get("properties") or {}).get("enclaveId"): e["name"]
        for e in out.entities
        if e.get("type") == "timEnclave" and (e.get("properties") or {}).get("enclaveId")
    }
    seen: dict[str, int] = {}
    n = 0
    for x in items:
        wid = str(x.get("id") or "").strip()
        name = _tim_text(x.get("name")) or wid
        if not name:
            continue
        seen[name] = seen.get(name, 0) + 1
        label = f"{name} ({wid[:8]})" if seen[name] > 1 and wid else name
        conf = x.get("workflowConfig") if isinstance(x.get("workflowConfig"), dict) else {}
        src = conf.get("workflowSource") if isinstance(conf.get("workflowSource"), dict) else {}
        dst = (
            conf.get("workflowDestination")
            if isinstance(conf.get("workflowDestination"), dict)
            else {}
        )
        sources = []
        for c in src.get("enclaveSourceConfig") or []:
            if isinstance(c, dict) and c.get("enclaveId"):
                eid = str(c["enclaveId"]).strip()
                weight = c.get("weight")
                sources.append(
                    {
                        "enclave": enclaves.get(eid),
                        "enclaveId": eid,
                        "weight": weight if isinstance(weight, (int, float)) else None,
                    }
                )
        destinations = []
        for c in dst.get("enclaveDestinationConfigs") or []:
            if isinstance(c, dict) and c.get("enclaveId"):
                eid = str(c["enclaveId"]).strip()
                destinations.append(
                    {
                        "enclave": enclaves.get(eid),
                        "enclaveId": eid,
                        "destinationType": _tim_text(c.get("destinationType"), 100),
                    }
                )
        safelists = x.get("safelistIds")
        ent = add_global(
            ctx,
            out,
            "timWorkflow",
            label,
            product=PRODUCT,
            app=TIM_APP,
            updatedAt=_iso(x.get("updated")),
            properties={
                "source": "TIM Cloud",
                "workflowId": wid or None,
                "workflowType": _tim_text(conf.get("type"), 100),
                "created": _iso(x.get("created")),
                "observableTypes": _words(conf.get("observableTypes")),
                "priorityScores": _words(conf.get("priorityScores")),
                "safelists": len(safelists) if isinstance(safelists, list) else None,
                "sourceEnclaves": [{k: v for k, v in s.items() if v is not None} for s in sources]
                or None,
                "destinations": [
                    {k: v for k, v in d.items() if v is not None} for d in destinations
                ]
                or None,
            },
        )
        for s in sources:
            if s["enclave"]:
                out.refs.append(ref(ent["id"], "timEnclave", s["enclave"], "reads", app=TIM_APP))
        for d in destinations:
            if d["enclave"]:
                out.refs.append(ref(ent["id"], "timEnclave", d["enclave"], "feeds", app=TIM_APP))
        n += 1
    return n


# Threat matching: the searches ES runs to find threat intelligence in data model data
# (threatmatch:// inputs of DA-ESS-ThreatIntelligence), read from the inputs already read.
def _match_spec(text: Any) -> dict[str, Any] | None:
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        spec = json.loads(text)
    except ValueError:
        return None
    return spec if isinstance(spec, dict) else None


def extract_threat_matching(ctx: Ctx, out: ExtractResult) -> int:
    """Each threat matching search (``threatmatch://``): its schedule, time range, the data
    models and objects it searches, the field it matches indicators against, the fields it
    keeps, whether it uses summaries only, and the roles that may read and change it. It
    ``reads`` the data models it searches. The host it reports is not kept."""
    n = 0
    for e, name, c in _inputs(ctx, "threatmatch"):
        spec = _match_spec(c.get("threat_search_spec")) or {}
        datasets = []
        for d in spec.get("datasets") or []:
            if not isinstance(d, dict):
                continue
            aggregates = [
                a.get("attribute")
                for a in d.get("aggregates") or []
                if isinstance(a, dict) and isinstance(a.get("attribute"), str)
            ]
            datasets.append(
                {
                    k: v
                    for k, v in {
                        "dataModel": _tim_text(d.get("datamodel")),
                        "object": _tim_text(d.get("object")),
                        "matchField": _tim_text(d.get("match_field")),
                        "keeps": aggregates[:50] or None,
                        "summariesOnly": as_bool(d["summariesonly"])
                        if "summariesonly" in d
                        else None,
                    }.items()
                    if v is not None
                }
            )
        app = acl(e)[0]
        ent = add_global(
            ctx,
            out,
            "threatMatch",
            name,
            product=PRODUCT,
            app=app,
            disabled=as_bool(c.get("disabled", False)),
            permissions=permissions(e),
            properties={
                "interval": str(c.get("interval") or "").strip() or None,
                "earliestTime": str(c.get("earliest_time") or "").strip() or None,
                "latestTime": str(c.get("latest_time") or "").strip() or None,
                "matchSource": _tim_text(spec.get("source")),
                "datasets": datasets or None,
                "maxAggregateValues": to_int(spec.get("max_aggregate_values")),
            },
        )
        for model in sorted({d["dataModel"] for d in datasets if d.get("dataModel")}):
            out.refs.append(ref(ent["id"], "dataModel", model, "reads", app=app))
        n += 1
    return n


def extract_asset_identity(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e, name, c in _inputs(ctx, "identity_manager"):
        url = c.get("url") or ""
        ent = add_global(
            ctx,
            out,
            "assetIdentitySource",
            name,
            product=PRODUCT,
            app=acl(e)[0],
            description=c.get("description") or None,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "target": c.get("target") or c.get("category") or None,
                "category": c.get("category") or None,
                "url": source_url(url),
            },
        )
        if url.startswith("lookup://"):
            out.refs.append(
                ref(ent["id"], "lookup", url[len("lookup://") :], "reads", app=acl(e)[0])
            )
        n += 1
    return n


def extract_analytic_stories(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, f"{NS}/configs/conf-analyticstories"):
        name = e["name"]
        if name == "default":
            continue
        if name.startswith("analytic_story://"):
            name = name[len("analytic_story://") :]
        c = content(e)
        add_global(
            ctx,
            out,
            "analyticStory",
            name,
            product=PRODUCT,
            app=acl(e)[0],
            description=c.get("description") or None,
            properties={
                "category": split_list(c.get("category")),
                "narrative": c.get("narrative") or None,
                "references": split_list(c.get("references")),
            },
        )
        n += 1
    return n


# --- risk factors (risk-based alerting) -------------------------------------------------

_ADDRESS = re.compile(r"[^\s\"'=@]+@[^\s\"'@]+\.[A-Za-z]{2,}")
# Field names in a condition written as an expression: user_category="privileged",
# like(src, "10.%"), match(dest, "..."), isnotnull(user_bunit).
_COND_FIELD = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*(?:==?|!=|<=?|>=?|\s+(?:IN|LIKE)\b(?!\s*\())"
    r"|\b(?:like|match|isnull|isnotnull|cidrmatch|searchmatch)\(\s*(?:\"[^\"]*\"\s*,\s*)?"
    r"([A-Za-z_][A-Za-z0-9_.]*)",
    re.I,
)
_NOT_FIELDS = {"if", "case", "and", "or", "not", "true", "false", "null"}


def _number(value: Any) -> float | int | None:
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    return int(n) if n.is_integer() else n


def _condition_fields(conditions: Any, text: str) -> list[str]:
    """The fields a risk factor's conditions test: from a list of {field, comparator,
    value} conditions, or from an expression."""
    found: list[str] = []

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if k.lower() in ("field", "field_name", "fieldname") and isinstance(v, str):
                    found.append(v)
                else:
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(conditions)
    for m in _COND_FIELD.finditer(re.sub(r'"[^"]*"', '""', text)):
        name = m.group(1) or m.group(2)
        if name and name.lower() not in _NOT_FIELDS:
            found.append(name)
    return sorted({f for f in found if f})


def extract_risk_factors(ctx: Ctx, out: ExtractResult) -> int:
    """ES risk factors (risk_factors.conf): rules that add to or multiply the score of a
    risk event when its conditions hold (a privileged user, a critical asset...). Kept:
    the operation, the factor, the fields the conditions test and the conditions as
    written (email addresses taken out), whether it is on."""
    n = 0
    for e in iter_entries(ctx.transport, f"{NS}/configs/conf-risk_factors"):
        name = e["name"]
        if name == "default":
            continue
        c = content(e)
        raw_conditions = c.get("conditions") or c.get("condition")
        conditions = raw_conditions
        if isinstance(raw_conditions, str) and raw_conditions.strip()[:1] in "[{":
            try:
                conditions = json.loads(raw_conditions)
            except ValueError:
                conditions = raw_conditions
        expression = next(
            (
                str(c[k])
                for k in ("factor_expression", "expression", "calculation", "search")
                if c.get(k)
            ),
            raw_conditions if isinstance(conditions, str) else "",
        )
        op = str(c.get("operation") or c.get("factor_operation") or c.get("type") or "").lower()
        operation = "multiply" if op.startswith("mult") else "add" if op.startswith("add") else None
        factor = c.get("factor", c.get("value"))
        text = expression or (json.dumps(conditions) if conditions else "")
        add_global(
            ctx,
            out,
            "riskFactor",
            name,
            product=PRODUCT,
            app=acl(e)[0],
            displayName=c.get("label") or c.get("title") or None,
            description=c.get("description") or None,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "operation": operation,
                "factor": _number(factor) if _number(factor) is not None else (factor or None),
                "riskObjectType": c.get("risk_object_type") or None,
                "conditionFields": _condition_fields(conditions, expression),
                "conditions": _ADDRESS.sub("<address>", text)[:2000] or None,
            },
        )
        n += 1
    return n


# --- triage: review statuses and suppressions ------------------------------------------


def extract_review_statuses(ctx: Ctx, out: ExtractResult) -> int:
    """Statuses a finding (notable) or investigation moves through; "end" ones close it."""
    n = 0
    for e in iter_entries(ctx.transport, "/services/alerts/reviewstatuses", {"count": -1}):
        c = content(e)
        add_global(
            ctx,
            out,
            "esReviewStatus",
            e["name"],
            product=PRODUCT,
            app=acl(e)[0],
            displayName=c.get("label") or None,
            description=c.get("description") or None,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "statusType": c.get("status_type") or None,
                "default": as_bool(c.get("default", False)),
                "closes": as_bool(c.get("end", False)),
                "hidden": as_bool(c.get("hidden", False)),
            },
        )
        n += 1
    return n


_SOURCE = re.compile(r'\bsource\s*=\s*(?:"([^"]+)"|(\S+))', re.I)
_TIME = re.compile(r"\b_time\s*(<=?|>=?)\s*(\d+(?:\.\d+)?)")


def suppression_scope(search: str) -> dict[str, Any]:
    """What a suppression search covers: the detections (source=) it names, its time
    window (_time bounds), and whether anything else narrows it."""
    detections = [a or b for a, b in _SOURCE.findall(search or "")]
    start = end = None
    for op, value in _TIME.findall(search or ""):
        if op.startswith("<"):
            end = epoch_to_iso(value)
        else:
            start = epoch_to_iso(value)
    rest = _TIME.sub(" ", _SOURCE.sub(" ", search or ""))
    rest = re.sub(r"\b(AND|OR)\b|[()]", " ", rest, flags=re.I).strip()
    return {
        "detections": detections,
        "start": start,
        "end": end,
        "conditions": bool(rest),
    }


def extract_suppressions(ctx: Ctx, out: ExtractResult) -> int:
    """Finding (notable event) suppressions: eventtypes "notable_suppression-<name>"."""
    n = 0
    path = "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/alerts/suppressions"
    for e in iter_entries(ctx.transport, path, {"count": -1}):
        c = content(e)
        name = e["name"].removeprefix("notable_suppression-")
        search = str(c.get("search") or "")
        scope = suppression_scope(search)
        ent = add_global(
            ctx,
            out,
            "esSuppression",
            name,
            product=PRODUCT,
            app=acl(e)[0],
            description=c.get("description") or None,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "kind": "notable",
                "search": search or None,
                "detections": scope["detections"],
                "start": scope["start"],
                "end": scope["end"],
                "wholeDetection": bool(scope["detections"]) and not scope["conditions"],
            },
        )
        out.refs.extend(ref(ent["id"], "correlationSearch", d, "uses") for d in scope["detections"])
        n += 1
    return n


# --- Mission Control (ES 8): aggregation, automation, queues, SOAR apps ----------------

MC = "/servicesNS/nobody/missioncontrol"
_SECRET = re.compile(r"(secret|password|passwd|token|api_?key|credential|auth)", re.I)
_MC_SCALARS = (str, int, float, bool)
# Kept apart from an object's plain settings: its name, state and times.
_MC_NOT_SETTINGS = {
    "name", "title", "label", "description", "enabled", "is_enabled", "is_active", "active",
    "disabled", "create_time", "update_time", "updated_time", "updatedAt",
}  # fmt: skip


def _mc_items(body: Any) -> list[dict[str, Any]]:
    """Mission Control answers a list, or an object holding one (items, results, data...)."""
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    if isinstance(body, dict):
        for key in ("items", "results", "data", "rules", "queues", "apps", "entry", "records"):
            if isinstance(body.get(key), list):
                return [x for x in body[key] if isinstance(x, dict)]
        lists = [v for v in body.values() if isinstance(v, list)]
        if len(lists) == 1:
            return [x for x in lists[0] if isinstance(x, dict)]
    return []


def _keyed(body: Any) -> list[dict[str, Any]]:
    """Objects keyed by name, as automation rules come: {"data": {"<rule>": {...}}}; or
    a list, as other releases may answer."""
    data = body.get("data") if isinstance(body, dict) else None
    if isinstance(data, dict) and data and all(isinstance(v, dict) for v in data.values()):
        return [{"name": k, **v} for k, v in data.items()]
    return _mc_items(body)


def _mc_get(ctx: Ctx, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    page = 0
    while True:
        query = {"page_size": 100, "page": page, **(params or {})}
        batch = _mc_items(ctx.transport.get(f"{MC}/{path}", query))
        # A server that ignores paging answers the same page again: that ends it.
        if page and batch and batch == items[-len(batch) :]:
            return items
        items.extend(batch)
        if len(batch) < 100 or page >= 200:
            return items
        page += 1


def _names(value: Any) -> list[str]:
    """Names in a value: "a", ["a", "b"], {"name": "a"}, [{"name": "a"}, ...]."""
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, dict):
        v = value.get("name") or value.get("title") or value.get("label")
        return [str(v)] if v else []
    if isinstance(value, list):
        return [n for x in value for n in _names(x)]
    return []


def _refs_by_key(item: dict[str, Any], words: tuple[str, ...]) -> list[str]:
    """Names under keys containing any of words (e.g. "playbook"), one level deep."""
    out: list[str] = []
    for k, v in item.items():
        if any(w in k.lower() for w in words) and not k.lower().endswith("_id"):
            out.extend(n for n in _names(v) if n not in out)
        elif isinstance(v, dict):
            out.extend(n for n in _refs_by_key(v, words) if n not in out)
    return out


_WRITE_OPS = ("create", "update", "delete", "execute")


def _mc_permissions(item: dict[str, Any]) -> dict[str, list[str]] | None:
    if as_bool(item.get("wildcard_role_access", False)):
        return {"read": ["*"], "write": ["*"]}  # every role, whatever role_permissions says
    rp = item.get("role_permissions")
    if isinstance(rp, dict):  # ES 8.7: {role: {create, read, update, execute, delete}}
        perms: dict[str, set[str]] = {}
        for role, ops in rp.items():
            if not isinstance(ops, dict):
                continue
            if as_bool(ops.get("read", False)):
                perms.setdefault("read", set()).add(str(role))
            if any(as_bool(ops.get(op, False)) for op in _WRITE_OPS):
                perms.setdefault("write", set()).add(str(role))
        return {k: sorted(v) for k, v in perms.items()} or None
    p = item.get("permissions")
    if isinstance(p, dict):
        out = {k: sorted(set(_names(p.get(k)))) for k in ("read", "write") if p.get(k)}
        return out or None
    if isinstance(p, list):
        perms: dict[str, set[str]] = {}
        for x in p:
            if not isinstance(x, dict):
                continue
            role = x.get("role") or x.get("name")
            for op in _names(x.get("operations") or x.get("permissions") or x.get("access")):
                if role and op in ("read", "write"):
                    perms.setdefault(op, set()).add(str(role))
        return {k: sorted(v) for k, v in perms.items()} or None
    return None


def _mc_entity(
    ctx: Ctx,
    out: ExtractResult,
    type_: str,
    item: dict[str, Any],
    product: str = PRODUCT,
    **extra,
):
    """One Mission Control object: its name, state and plain settings (never secrets)."""
    name = str(item.get("name") or item.get("title") or item.get("label") or item.get("id"))
    enabled = next(
        (item[k] for k in ("enabled", "is_enabled", "is_active", "active") if k in item), None
    )
    disabled = (
        (not as_bool(enabled)) if enabled is not None else as_bool(item.get("disabled", False))
    )
    settings = {
        k: v
        for k, v in item.items()
        if isinstance(v, _MC_SCALARS)
        and not _SECRET.search(k)
        and k not in _MC_NOT_SETTINGS
        and not (isinstance(v, str) and len(v) > 500)
    }
    return add_global(
        ctx,
        out,
        type_,
        name,
        product=product,
        description=item.get("description") or None,
        disabled=disabled,
        updatedAt=_iso(
            item.get("updated_time") or item.get("update_time") or item.get("updatedAt")
        ),
        permissions=_mc_permissions(item),
        properties={**settings, "created": _iso(item.get("create_time")), **extra},
    )


def extract_aggregation_rules(ctx: Ctx, out: ExtractResult) -> int:
    """Finding aggregation rules (grouping findings into finding groups) and finding
    suppression rules (ES 8)."""
    n = 0
    seen: set[str] = set()
    for rule_type, params in (("aggregation", {}), ("suppression", {"rule_type": "suppression"})):
        try:
            items = _mc_get(ctx, "v2/finding_aggregation", params)
        except EndpointNotFound:
            if rule_type == "aggregation":
                raise
            continue
        for item in items:
            key = str(item.get("id") or item.get("_key") or item.get("name"))
            if key in seen:  # the unfiltered list may hold suppression rules too
                continue
            seen.add(key)
            kind = str(item.get("rule_type") or rule_type)
            ent = _mc_entity(
                ctx,
                out,
                "esSuppression" if kind == "suppression" else "esAggregationRule",
                item,
                kind="findingRule" if kind == "suppression" else None,
                ruleType=kind,
            )
            for d in _refs_by_key(item, ("detection", "rule_name", "search_name", "source")):
                out.refs.append(ref(ent["id"], "correlationSearch", d, "uses"))
            n += 1
    return n


def _named(value: Any, key: str) -> list[dict[str, Any]]:
    """The entries of a list that name something by ``key`` (detection_name...), or by name."""
    out = []
    for x in value if isinstance(value, list) else []:
        if isinstance(x, dict) and (x.get(key) or x.get("name")):
            out.append(x)
    return out


def extract_automation_rules(ctx: Ctx, out: ExtractResult) -> int:
    """Automation rules: run SOAR playbooks on findings of the detections they name, when
    a finding is created (the trigger). Mission Control answers them keyed by name
    ({"data": {"<rule>": {...}}}); each lists its detections (detection_name, app_name),
    playbooks (playbook_name, repo), aggregation rules and SOAR assets."""
    n = 0
    # The whole list at once, keyed by name (no paging to follow).
    body = ctx.transport.get(f"{MC}/v1/automation_rule", {"page_size": 100, "page": 0})
    for item in _keyed(body):
        detections = _named(item.get("detections"), "detection_name")
        playbooks = _named(item.get("playbooks"), "playbook_name")
        ingest = item.get("ingestions") if isinstance(item.get("ingestions"), dict) else {}
        assets = _names(ingest.get("soar_assets"))
        aggregations = _names(item.get("aggregation_rule"))
        status = str(item.get("status") or "").lower()
        ent = _mc_entity(
            ctx,
            out,
            "esAutomationRule",
            {**item, **({"disabled": status == "off"} if status in ("on", "off") else {})},
            detections=len(detections) if detections else None,
            # The detections by name (and app): "uses" relationships link them too.
            detectionNames=[
                {
                    "name": str(d.get("detection_name") or d["name"]),
                    **({"app": str(d["app_name"])} if d.get("app_name") else {}),
                }
                for d in detections
            ]
            or None,
            playbooks=[
                f"{p['repo']}/{p.get('playbook_name') or p.get('name')}"
                if p.get("repo")
                else str(p.get("playbook_name") or p.get("name"))
                for p in playbooks
            ]
            or None,
            soarAssets=assets or None,
        )
        for p in playbooks:  # repo/name when the rule gives the repository, else the name
            name = soar_key(str(p.get("playbook_name") or p["name"]), p.get("repo") or None)
            out.refs.append(ref(ent["id"], "soarPlaybook", name, "uses"))
        for d in detections:  # in the app the rule names: one name may be in several apps
            name = str(d.get("detection_name") or d["name"])
            app = d.get("app_name") or None
            out.refs.append(ref(ent["id"], "correlationSearch", name, "uses", app=app))
        for a in assets:
            out.refs.append(ref(ent["id"], "soarAsset", a, "uses"))
        for g in aggregations:
            out.refs.append(ref(ent["id"], "esAggregationRule", g, "uses"))
        if not (detections or playbooks):  # an earlier shape: {"playbook": ..., "detection": ...}
            for p in _refs_by_key(item, ("playbook",)):
                out.refs.append(ref(ent["id"], "soarPlaybook", p, "uses"))
            for d in _refs_by_key(item, ("detection",)):
                out.refs.append(ref(ent["id"], "correlationSearch", d, "uses"))
        n += 1
    return n


def extract_queues(ctx: Ctx, out: ExtractResult) -> int:
    """Queues findings and investigations are worked in, with who may see them."""
    try:  # ES 8.7 documents this one; it answers every queue at once ({"queues": [...]})
        items = _mc_items(ctx.transport.get(f"{MC}/public/v2/queues"))
    except EndpointNotFound:  # earlier ES 8 releases
        items = _mc_get(ctx, "v2/queues", {"include_permissions": "true"})
    n = 0
    for item in items:
        rules = item.get("rules")
        _mc_entity(
            ctx,
            out,
            "esQueue",
            item,
            assignmentRules=len(rules) if isinstance(rules, list) else None,
        )
        n += 1
    return n


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def extract_soar_apps(ctx: Ctx, out: ExtractResult) -> int:
    """SOAR apps configured for ES (the connectors automation runs actions through): the
    product, version (and the newest SOAR knows), publisher, actions and how many assets
    use it. The app's configuration lists the settings an asset needs, never their values."""
    n = 0
    items = _mc_get(ctx, "v1/soar/app", {"configured": "true", "sort": "name", "order": "asc"})
    secrets = ctx.cache.setdefault(SECRET_CACHE, {})
    schemas = ctx.cache.setdefault(SCHEMA_CACHE, {})
    for item in items:
        secrets[str(item.get("id"))] = app_secret_settings(item)
        schemas[str(item.get("id"))] = app_settings_schema(item)
        version = item.get("app_version")
        known = [str(v) for v in item.get("known_versions") or [] if v]
        newest = max(known, key=_version_key) if known else None
        actions = sorted(
            str(a["name"])
            for a in item.get("_pretty_actions") or []
            if isinstance(a, dict) and a.get("name")
        )
        assets = item.get("_pretty_asset_count", item.get("asset_count"))
        _mc_entity(
            ctx,
            out,
            "soarApp",
            # Only these: the rest is display detail (logos, paths) or the settings schema.
            {
                k: item[k]
                for k in ("id", "name", "description", "disabled", "app_version")
                if k in item
            },
            product="soar",
            configuredInES=True,
            vendor=item.get("product_vendor") or None,
            productName=item.get("product_name") or None,
            publisher=item.get("publisher") or None,
            appId=item.get("appid") or None,
            appType=item.get("type") or None,
            newestKnownVersion=newest if newest and newest != version else None,
            **app_versions(item),  # latestVersion, updateAvailable (as over SOAR's REST)
            pythonVersion=item.get("python_version") or None,
            actions=actions or None,
            assets=assets if isinstance(assets, int) else None,
            installed=_iso(item.get("install_time")),
            firstParty=as_bool(item["first_party"]) if "first_party" in item else None,
            customMade=as_bool(item["custom_made"]) if "custom_made" in item else None,
            webhooks=as_bool(item["supports_webhooks"]) if "supports_webhooks" in item else None,
        )
        n += 1
    return n


def _soar_labels(value: Any) -> list[str]:
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    return _names(value) if isinstance(value, list) else []


def extract_soar_assets(ctx: Ctx, out: ExtractResult) -> int:
    """SOAR assets as Mission Control shows them (the connection SOAR actions run through):
    name, product, the SOAR app they belong to, whether they are configured, and where
    they connect and as whom (host, URL, account: soar.asset_endpoint). Passwords, keys
    and the rest of their configuration are never read into the catalog."""
    apps = {
        str((e.get("properties") or {}).get("id")): e
        for e in out.entities
        if e["type"] == "soarApp" and (e.get("properties") or {}).get("id") is not None
    }
    n = 0
    for a in _mc_get(ctx, "v1/soar/asset", {"sort": "name", "order": "asc"}):
        app_key = str(a.get("app") or a.get("app_id"))
        app = apps.get(app_key)
        polling = asset_polling(a.get("configuration"))
        ent = add_global(
            ctx,
            out,
            "soarAsset",
            str(a.get("name") or a.get("id")),
            product="soar",
            description=a.get("description") or None,
            disabled=as_bool(a.get("disabled", False)),
            properties={
                "vendor": a.get("product_vendor") or None,
                "productName": a.get("product_name") or None,
                # The app by name as Mission Control shows it, when it is not configured for ES.
                "app": app["name"] if app else (a.get("_pretty_app") or None),
                "type": a.get("type") or None,
                "runsAs": a.get("_pretty_effective_user") or None,
                "automationBroker": a.get("_pretty_automation_broker") or None,
                "brokerType": a.get("broker_type") or None,
                "concurrencyLimit": to_int(a.get("concurrency_limit")),
                "provenance": a.get("provenance") or None,
                # Its webhook: whether it is on, asks for authentication, and who may call
                # it (soar.asset_webhook). Never its URL.
                "webhook": asset_webhook(a.get("webhook")),
                **polling,
                "tags": _soar_labels(a.get("tags")) or None,
                "configured": bool(a.get("configuration")) if "configuration" in a else None,
                **asset_endpoint(a.get("configuration")),
                # Every setting but the secrets (see asset_settings).
                "settings": asset_settings(
                    a.get("configuration"),
                    ctx.cache.get(SECRET_CACHE, {}).get(app_key, set()),
                    schema=ctx.cache.get(SCHEMA_CACHE, {}).get(app_key),
                )
                or None,
                "id": a.get("id"),
                "viaMissionControl": True,
            },
        )
        if app:
            out.edges.append(edge(ent["id"], app["id"], "uses"))
        if polling.get("pollLabel"):
            label = ensure_label(ctx, out, polling["pollLabel"], viaMissionControl=True)
            out.edges.append(edge(ent["id"], label["id"], "feeds"))
        n += 1
    return n


def extract_soar_playbooks(ctx: Ctx, out: ExtractResult) -> int:
    """SOAR playbooks as Mission Control shows them: what automation rules and response
    plans name, so those link to them without reading SOAR itself; each linked to the
    assets, apps and playbooks its metadata says it uses, with its type, trigger,
    repository, docstring, and who committed and last edited it (see playbook_details)."""
    n = 0
    links = []
    for p in _mc_get(ctx, "v1/soar/playbook", {"sort": "name", "order": "asc"}):
        active, disabled = playbook_state(p)
        labels = _soar_labels(p.get("labels") or p.get("label"))
        ent = add_repo_object(
            ctx,
            out,
            "soarPlaybook",
            str(p.get("name") or p.get("id")),
            repository_of(p),
            product="soar",
            description=scrub_doc(p.get("description")),
            disabled=disabled,
            updatedAt=_iso(p.get("update_time")),
            properties={
                "id": p.get("id"),
                "active": active,
                "category": p.get("category") or None,
                "labels": [x for x in labels if x != "*"] or None,
                "runsOnAllLabels": True if "*" in labels else None,
                "tags": _soar_labels(p.get("tags")) or None,
                "pythonVersion": p.get("python_version") or None,
                "version": p.get("version"),
                "modern": as_bool(p["is_modern"]) if "is_modern" in p else None,
                **playbook_details(p),
                "viaMissionControl": True,
            },
        )
        if (uses := playbook_metadata(p)) is not None:
            links.append((ent, uses))
        for label in labels:
            if label != "*":
                ensure_label(ctx, out, label, product="soar", viaMissionControl=True)
        link_labels(ctx, out, ent, labels, product="soar")
        n += 1
    link_playbooks(out, links)  # once every playbook is known (playbooks call playbooks)
    return n


RESPONSE_PLAN_FIELDS = (
    "id,_key,name,description,creator,create_time,update_time,updated_by,"
    "template_status,template_id,version,is_default,active,used,origin,phases"
)
_PLAN_PAGE = 100


def _plan_suggestions(phases: Any) -> dict[str, Any]:
    """What a plan's phases hold: their names, how many tasks, and the SOAR playbooks,
    saved searches and SOAR actions its tasks suggest. Never a task's notes, files, owner
    or summary (those are case work)."""
    names: list[str] = []
    tasks = 0
    found: dict[str, list[str]] = {"playbooks": [], "searches": [], "actions": []}
    for phase in sorted(
        (x for x in phases if isinstance(x, dict)) if isinstance(phases, list) else [],
        key=lambda x: x.get("order") if isinstance(x.get("order"), (int, float)) else 0,
    ):
        if phase.get("name"):
            names.append(str(phase["name"]))
        for task in phase.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            tasks += 1
            sug = task.get("suggestions") if isinstance(task.get("suggestions"), dict) else {}
            for key in found:
                for x in sug.get(key) or []:
                    name = x.get("name") if isinstance(x, dict) else None
                    if name and str(name) not in found[key]:
                        found[key].append(str(name))
    return {"phaseNames": names, "tasks": tasks, **found}


_PLAN_DETAILS = 500  # plans whose phases are fetched one by one when the list lacks them


def _plan_pages(ctx: Ctx, path: str) -> list[dict[str, Any]]:
    """Response plans page by page (skip / limit): a page that brings nothing new ends it."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for page in range(100):
        query = {"fields": RESPONSE_PLAN_FIELDS, "sort": "update_time:-1", "type": "orgPlans"}
        query.update(skip=page * _PLAN_PAGE, limit=_PLAN_PAGE)
        batch = _mc_items(ctx.transport.get(f"{MC}/{path}", query))
        new = [x for x in batch if _plan_key(x) not in seen]
        seen.update(_plan_key(x) for x in new)
        items.extend(new)
        if len(batch) < _PLAN_PAGE or not new:
            break
    return items


def _plan_key(x: dict[str, Any]) -> str:
    return str(x.get("id") or x.get("_key") or x.get("name"))


def extract_response_plans(ctx: Ctx, out: ExtractResult) -> int:
    """ES 8 response plans (formerly response templates): the organisation's plans, with
    their phases and the playbooks, saved searches and actions their tasks suggest."""
    try:
        items, path = _plan_pages(ctx, "public/v2/responseplans"), "public/v2/responseplans"
    except EndpointNotFound:  # Mission Control before ES 8.7 named them response templates
        items, path = _plan_pages(ctx, "v1/responsetemplates"), "v1/responsetemplates"
    n = 0
    details = 0
    for item in items:
        name = item.get("name") or item.get("_key") or item.get("id")
        if not name:
            continue
        plan_id = item.get("id") or item.get("_key")
        if "phases" not in item and plan_id and details < _PLAN_DETAILS:
            details += 1
            try:  # the list may leave the phases out: the plan itself has them
                one = ctx.transport.get(f"{MC}/{path}/{quote(str(plan_id), safe='')}")
                if isinstance(one, dict):
                    item = {**one, **{k: v for k, v in item.items() if v is not None}}
            except (EndpointNotFound, EndpointForbidden):
                pass
        origin = item.get("origin") if isinstance(item.get("origin"), dict) else {}
        phases = item.get("phases")
        sug = _plan_suggestions(phases)
        active = item.get("active")
        ent = add_global(
            ctx,
            out,
            "responseTemplate",
            str(name),
            product=PRODUCT,
            description=item.get("description") or None,
            updatedAt=_iso(item.get("update_time")),
            disabled=(not as_bool(active)) if active is not None else False,
            properties={
                "planId": plan_id or None,
                "version": item.get("version"),
                "isDefault": as_bool(item["is_default"]) if "is_default" in item else None,
                "used": as_bool(item["used"]) if "used" in item else None,
                "phases": len(phases) if isinstance(phases, list) else None,
                "phaseNames": sug["phaseNames"] or None,
                "tasks": sug["tasks"] if isinstance(phases, list) else None,
                "soarActions": sug["actions"] or None,
                "fromPlan": origin.get("name") or None,
                "fromPlanVersion": origin.get("version"),
                "creator": item.get("creator") or None,
                "created": _iso(item.get("create_time")),
                "updatedBy": item.get("updated_by") or None,
                "status": item.get("template_status") or None,
                "templateId": item.get("template_id") or None,
            },
        )
        for pb in sug["playbooks"]:
            out.refs.append(ref(ent["id"], "soarPlaybook", pb, "uses"))
        for search in sug["searches"]:
            out.refs.append(ref(ent["id"], "savedSearch", search, "uses"))
        n += 1
    return n


def extract_splunk_response_plans(ctx: Ctx, out: ExtractResult) -> int:
    """The response plans Splunk publishes for ES (its library, from Splunk Cloud
    Services): name, versions and when the latest was published. A plan of the
    organisation made from one is linked to it."""
    body = ctx.transport.get(f"{MC}/public/v2/responseplans/splunk-owned")
    manifests = body.get("response_templates") if isinstance(body, dict) else body
    own = {e["name"]: e for e in out.entities if e["type"] == "responseTemplate"}
    n = 0
    for m in manifests if isinstance(manifests, list) else []:
        if not isinstance(m, dict) or not m.get("name"):
            continue
        versions = [v for v in m.get("versions") or [] if isinstance(v, dict)]
        latest = max(
            versions,
            key=lambda v: v.get("version") if isinstance(v.get("version"), (int, float)) else 0,
            default={},
        )
        name = str(m["name"])
        # An organisation's plan may keep the name of the Splunk plan it was made from.
        entity_name = f"{name} (Splunk)" if name in own else name
        ent = add_global(
            ctx,
            out,
            "responseTemplate",
            entity_name,
            product=PRODUCT,
            updatedAt=_iso(latest.get("update_time")),
            properties={
                "splunkOwned": True,
                "latestVersion": latest.get("version"),
                "versions": len(versions),
            },
        )
        for plan in own.values():
            if plan["properties"].get("fromPlan") == name:
                out.edges.append(edge(plan["id"], ent["id"], "uses"))
        n += 1
    return n


# --- UEBA in ES (DA-ESS-UEBA): detection data classes and the pipelines that fill them -----

UEBA = "/servicesNS/nobody/DA-ESS-UEBA/v1"
# The most attributes kept per class, and characters of a pipeline's SPL.
UEBA_MAX_ATTRIBUTES = 500
UEBA_MAX_SPL = 20_000
_UEBA_COMMENT = re.compile(r"```.*?```", re.S)
_UEBA_EVAL = re.compile(r"^eval\s+([A-Za-z_][\w.]*)\s*=\s*(.+)$", re.S)
_UEBA_NULL = re.compile(r"^\s*null\(\s*\)\s*$")
_UEBA_DATAMODEL = re.compile(
    r"(?:^|[|\s])(?:datamodel|from\s+datamodel)[\s:=]+\"?([A-Za-z_]\w*)", re.I
)
_UEBA_SECRET = re.compile(r"password|passwd|secret|api[_ -]?key|token\s*=|authorization:", re.I)


def _ueba_list(ctx: Ctx, path: str) -> list[dict[str, Any]]:
    return _mc_items(ctx.transport.get(f"{UEBA}/{path}"))


def _ueba_detail(ctx: Ctx, path: str) -> dict[str, Any]:
    try:
        body = ctx.transport.get(f"{UEBA}/{path}")
    except (EndpointNotFound, EndpointForbidden):
        return {}
    return body if isinstance(body, dict) else {}


def ueba_mapped_fields(spl: str) -> dict[str, bool]:
    """The fields a UEBA pipeline's SPL sets with ``eval``: True when given a value, False
    when set to null() (named but not mapped). Comments (```...```) are left out."""
    out: dict[str, bool] = {}
    for cmd in re.split(r"\n\s*\|\s*|^\s*\|\s*", _UEBA_COMMENT.sub("", spl)):
        m = _UEBA_EVAL.match(cmd.strip())
        if m:
            out[m[1]] = not _UEBA_NULL.match(m[2])
    return out


def extract_ueba_classes(ctx: Ctx, out: ExtractResult) -> int:
    """UEBA detection data classes (DA-ESS-UEBA udd-classes): each class's platforms and,
    from its schema, its OCSF class, version and attributes (name, requirement, type)."""
    n = 0
    for c in _ueba_list(ctx, "udd-classes"):
        name = str(c.get("udd_classname") or "").strip()
        if not name:
            continue
        detail = _ueba_detail(ctx, f"udd-classes/{quote(name, safe='')}")
        schema = (
            detail.get("schema_payload") if isinstance(detail.get("schema_payload"), dict) else {}
        )
        attrs = schema.get("attributes") if isinstance(schema.get("attributes"), dict) else {}
        rows = [
            {"name": str(k), "requirement": v.get("requirement"), "type": v.get("type")}
            for k, v in list(attrs.items())[:UEBA_MAX_ATTRIBUTES]
            if isinstance(v, dict)
        ]
        add_global(
            ctx,
            out,
            "uebaDataClass",
            name,
            product=PRODUCT,
            app="DA-ESS-UEBA",
            displayName=_tim_text(schema.get("title")) or None,
            description=_tim_text(schema.get("description"), 500),
            properties={
                "supportedPlatforms": [str(x) for x in c.get("supported_platforms") or []] or None,
                "uddVersion": detail.get("udd_version"),
                "ocsfClass": schema.get("class_name"),
                "ocsfClassUid": schema.get("class_uid"),
                "ocsfCategory": schema.get("category_name"),
                "ocsfVersion": schema.get("ocsf_version"),
                "profiles": [str(x) for x in schema.get("profiles") or []] or None,
                "attributes": rows or None,
                "requiredAttributes": sum(r["requirement"] == "required" for r in rows)
                if rows
                else None,
                "recommendedAttributes": sum(r["requirement"] == "recommended" for r in rows)
                if rows
                else None,
            },
        )
        n += 1
    return n


def extract_ueba_pipelines(ctx: Ctx, out: ExtractResult) -> int:
    """UEBA detection data pipelines (DA-ESS-UEBA udd-pipelines): the class each fills, its
    macros, status and the searches that materialise it; from its detail, its SPL (with
    email addresses replaced; SPL holding a credential-like value is not kept), the data
    models it reads, and which of its class's attributes it maps (required ones missing)."""
    classes = {
        e["name"]: e
        for e in out.entities
        if e["type"] == "uebaDataClass" and e.get("instance") == ctx.instance
    }
    n = 0
    for p in _ueba_list(ctx, "udd-pipelines"):
        pid = str(p.get("pipeline_id") or "").strip()
        name = str(p.get("name") or pid).strip()
        if not name:
            continue
        detail = _ueba_detail(ctx, f"udd-pipelines/{quote(pid, safe='')}") if pid else {}
        raw = detail.get("macro_spl")
        spl = raw if isinstance(raw, str) and raw.strip() and not _UEBA_SECRET.search(raw) else None
        klass = str(p.get("udd_classname") or "").strip()
        author = str(p.get("author") or "").strip()
        status = str(p.get("status") or "").strip().lower() or None
        props: dict[str, Any] = {
            "pipelineId": pid or None,
            "uddClass": klass or None,
            "sourceMacro": p.get("source_macro_name") or None,
            "macro": p.get("macro_name") or None,
            "status": status,
            "validMapping": p["is_valid_mapping"]
            if isinstance(p.get("is_valid_mapping"), bool)
            else None,
            "immutable": p["immutable"] if isinstance(p.get("immutable"), bool) else None,
            "materializedSearches": [str(x) for x in p.get("materialized_search_names") or []]
            or None,
            "author": "<user>" if "@" in author else author or None,
            "createdAt": _iso(p.get("created_at")),
            "spl": scrub_text(spl)[:UEBA_MAX_SPL] if spl else None,
            "splNotKept": True if isinstance(raw, str) and raw.strip() and spl is None else None,
        }
        if spl:
            mapped = ueba_mapped_fields(spl)
            props["mappedFields"] = sum(mapped.values())
            props["nullFields"] = sum(not v for v in mapped.values()) or None
            attrs = (classes.get(klass) or {}).get("properties", {}).get("attributes") or []
            required = [a["name"] for a in attrs if a.get("requirement") == "required"]
            if required:
                props["requiredMapped"] = sum(bool(mapped.get(a)) for a in required)
                props["requiredTotal"] = len(required)
                props["requiredMissing"] = [a for a in required if not mapped.get(a)] or None
        ent = add_global(
            ctx,
            out,
            "uebaPipeline",
            name,
            product=PRODUCT,
            app="DA-ESS-UEBA",
            disabled=status not in (None, "active"),
            updatedAt=_iso(p.get("updated_at")),
            properties=props,
        )
        if klass in classes:
            out.edges.append(edge(ent["id"], classes[klass]["id"], "mapsTo"))
        for macro in dict.fromkeys(
            x for x in (p.get("source_macro_name"), p.get("macro_name")) if x
        ):
            out.refs.append(ref(ent["id"], "macro", str(macro), "uses", app="DA-ESS-UEBA"))
        for search in props["materializedSearches"] or []:
            out.refs.append(ref(ent["id"], "savedSearch", search, "uses", app="DA-ESS-UEBA"))
        for dm in dict.fromkeys(_UEBA_DATAMODEL.findall(_UEBA_COMMENT.sub("", spl or ""))):
            out.refs.append(ref(ent["id"], "dataModel", dm, "reads"))
        n += 1
    return n


def _iso(value: Any) -> str | None:
    """Epoch seconds (or milliseconds) or an ISO string -> ISO."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) or str(value).replace(".", "", 1).isdigit():
        v = float(value)
        return epoch_to_iso(v / 1000 if v > 1e11 else v)
    return str(value)


EXTRACTORS = {
    "threatIntel": extract_threat_intel,
    "timCloud": extract_tim_cloud,
    "timSubscriptions": extract_tim_subscriptions,
    "timEnclaves": extract_tim_enclaves,  # after the subscriptions: they link to it
    "timWorkflows": extract_tim_workflows,  # after the enclaves: it links to them
    "threatMatching": extract_threat_matching,
    "assetIdentity": extract_asset_identity,
    "analyticStories": extract_analytic_stories,
    "riskFactors": extract_risk_factors,
    "reviewStatuses": extract_review_statuses,
    "suppressions": extract_suppressions,
    "aggregationRules": extract_aggregation_rules,
    "automationRules": extract_automation_rules,
    "queues": extract_queues,
    "responsePlans": extract_response_plans,
    "splunkResponsePlans": extract_splunk_response_plans,
    "uebaClasses": extract_ueba_classes,
    "uebaPipelines": extract_ueba_pipelines,  # after the classes: it maps to them
}


# SOAR as Enterprise Security's Mission Control shows it: a part of its own (Build page:
# SOAR), so it can be read or left out apart from the rest of ES.
def extract_soar_role_mapping(ctx: Ctx, out: ExtractResult) -> int:
    """The SOAR roles Splunk roles are paired with (Mission Control's SOAR pairing): each
    SOAR role, with its id and whether it can be changed; each Splunk role ``mapsTo`` the
    SOAR roles it is given."""
    items = _mc_get(ctx, "v1/soar_pairing/role-mapping")
    roles: dict[str, dict[str, Any]] = {}
    maps: list[tuple[str, str]] = []
    for m in items:
        splunk_role = str(m.get("splunk_role") or "").strip()
        for r in m.get("soar_role_info") or []:
            if not isinstance(r, dict):
                continue
            name = str(r.get("soar_role_name") or "").strip()
            if not name:
                continue
            roles.setdefault(
                name,
                {
                    "soarRoleId": to_int(r.get("soar_role_id")),
                    "immutable": r["immutable"] if isinstance(r.get("immutable"), bool) else None,
                },
            )
            if splunk_role:
                maps.append((splunk_role, name))
    ids = {
        name: add_global(
            ctx, out, "soarRole", name, product="soar", app="missioncontrol", properties=props
        )["id"]
        for name, props in roles.items()
    }
    for splunk_role, name in dict.fromkeys(maps):
        out.refs.append(ref(ids[name], "role", splunk_role, "mapsTo", known_is_from=False))
    return len(roles)


SOAR_EXTRACTORS = {
    "apps": extract_soar_apps,
    "assets": extract_soar_assets,  # after the apps: an asset links to its app
    "playbooks": extract_soar_playbooks,
    "roleMapping": extract_soar_role_mapping,
}


def extract(transport, instance: str) -> ExtractResult:
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), EXTRACTORS, "enterpriseSecurity", out)  # shared cache
    return out


def extract_soar(transport, instance: str) -> ExtractResult:
    """SOAR apps, assets and playbooks through Mission Control (ES 8)."""
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), SOAR_EXTRACTORS, "soar", out)
    return out


__all__ = ["edge", "extract", "extract_soar"]
