"""REST definitions and Splunk Web exposure: the restmap.conf stanzas this stack has, the
web.conf ``[expose:*]`` rules, and which rules match which routes (see
:mod:`delvecat_ingest.rest_exposure`).

Only two configuration endpoints are read, with GET and explicit pagination:
``/servicesNS/-/-/configs/conf-restmap`` and ``/servicesNS/-/-/configs/conf-web``. web.conf
entries other than ``[expose:*]`` are dropped as they are read, and of those only
``pattern``, ``methods`` and ``disabled`` are kept. No discovered route is ever requested.

Each source's coverage (complete, empty, partial, denied, unavailable or failed, with when,
which search head answered, rows, pages and warnings) goes on the instance as
``properties.restExposure``; when a source fails, the build keeps the previous successful
snapshot (see :func:`carry_previous`).
"""

from __future__ import annotations

import re
from typing import Any

from ...model import ExtractResult, edge, entity, fqn
from ...model import merge_facts as _merge_facts
from ...rest_exposure import WEB_KEYS, evaluate, rest_settings, stanza_type
from ...splunk_rest import PAGE_SIZE, as_bool
from ...transport import EndpointForbidden, EndpointNotFound
from .common import NS, Ctx, app_edge

REST_TYPE = "restDefinition"
WEB_TYPE = "webExposeRule"
SOURCES = {
    "restmap": f"{NS}/configs/conf-restmap",
    "web": f"{NS}/configs/conf-web",
}
SCOPE = "visible to the build account (/servicesNS/-/-)"
MAX_PAGES = 200
RELIABLE = ("complete", "empty")
_ADDRESS = re.compile(r"[^\s/@%]+(?:@|%40)[^\s/@%]+\.[A-Za-z]{2,}")


def _owner(value: Any) -> str | None:
    """An owner name, without an email address (people's addresses are not collected)."""
    if not value:
        return None
    return "<user>" if _ADDRESS.search(str(value)) else str(value)


def collect(
    transport: Any, path: str, keep: Any = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Every entry of a configuration endpoint, page by page, with its coverage. ``keep``
    filters entries as they are read (nothing else of a dropped entry is kept)."""
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_pages: set[tuple[str, ...]] = set()
    offset = pages = 0
    status = "complete"
    error = None
    total = None
    try:
        while True:
            body = transport.get(
                path, {"output_mode": "json", "count": PAGE_SIZE, "offset": offset}
            )
            pages += 1
            for m in body.get("messages") or []:
                if str(m.get("type", "")).upper() in ("WARN", "WARNING", "ERROR", "FATAL"):
                    warnings.append(f"{m.get('type')}: {str(m.get('text', ''))[:300]}")
            entries = body.get("entry") or []
            paging = body.get("paging") or {}
            total = paging.get("total", offset + len(entries))
            names = tuple(str(e.get("name")) for e in entries)
            if entries and names in seen_pages:
                warnings.append(f"page at offset {offset} repeats an earlier page: stopped")
                status = "partial"
                break
            seen_pages.add(names)
            rows.extend(e for e in entries if keep is None or keep(e))
            offset += len(entries)
            if not entries:
                if offset < total:
                    warnings.append(f"an empty page at offset {offset} of {total}: stopped")
                    status = "partial"
                break
            if offset >= total:
                break
            if pages >= MAX_PAGES:
                warnings.append(f"stopped after {MAX_PAGES} pages ({offset} of {total})")
                status = "partial"
                break
    except EndpointForbidden:
        status, error = (
            ("partial" if pages else "denied"),
            "HTTP 403: the build account may not read it",
        )
    except EndpointNotFound:
        status, error = (
            ("partial" if pages else "unavailable"),
            "HTTP 404: not available here (endpoint or namespace)",
        )
    except Exception as exc:  # report it (never the response body) and go on
        status, error = (
            ("partial" if pages else "failed"),
            f"{type(exc).__name__}: {str(exc)[:300]}",
        )
    if status == "complete" and not rows and not warnings:
        status = "empty"
    if status == "complete" and any(w.startswith(("ERROR", "FATAL")) for w in warnings):
        status = "partial"
    cov: dict[str, Any] = {
        "status": status,
        "endpoint": path,
        "scope": SCOPE,
        "rows": len(rows),
        "pages": pages,
    }
    if warnings:
        cov["warnings"] = warnings
    if error:
        cov["error"] = _ADDRESS.sub("<user>", error)
    return rows, cov


def _responder(transport: Any) -> str | None:
    """The search head that answers (its serverName), when it can be read."""
    try:
        entries = transport.get("/services/server/info", {"output_mode": "json"}).get("entry") or []
        return (entries[0].get("content") or {}).get("serverName") if entries else None
    except Exception:  # noqa: BLE001 - only evidence; the collection goes on
        return None


def _is_expose(entry: dict[str, Any]) -> bool:
    return str(entry.get("name", "")).startswith("expose:")


def extract_rest_exposure(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    observed_at = getattr(ctx.transport, "as_of", None) or _now()
    snapshot = f"{ctx.instance}@{observed_at}"
    responder = _responder(ctx.transport)
    rest_entries, rest_cov = collect(ctx.transport, SOURCES["restmap"])
    web_entries, web_cov = collect(ctx.transport, SOURCES["web"], keep=_is_expose)
    rest = [_record(e, rest_settings(e.get("content") or {})) for e in rest_entries]
    web = []
    for e in web_entries:
        c = e.get("content") or {}
        r = _record(e, {})
        r.update({k: c.get(k) for k in WEB_KEYS if c.get(k) not in (None, "")})
        web.append(r)
    for cov in (rest_cov, web_cov):
        cov["observedAt"] = observed_at
        if responder:
            cov["respondedBy"] = responder
    result = evaluate(rest, web, rest_cov["status"], web_cov["status"])
    count = add_entities(
        ctx.instance, out, result, snapshot, observed_at, app_edges=lambda a, i: app_edge(ctx, a, i)
    )
    _merge_facts(
        out.instance_facts,
        {
            "properties": {
                "restExposure": {
                    "snapshotId": snapshot,
                    "observedAt": observed_at,
                    "sourceKind": "rest",
                    "sources": {"restmap": rest_cov, "web": web_cov},
                }
            }
        },
    )
    statuses = (rest_cov["status"], web_cov["status"])
    if all(s == "denied" for s in statuses):
        raise EndpointForbidden("conf-restmap and conf-web")
    if all(s == "unavailable" for s in statuses):
        raise EndpointNotFound("conf-restmap and conf-web")
    if any(s not in RELIABLE for s in statuses):
        return count, f"restmap.conf {rest_cov['status']}, web.conf {web_cov['status']}"
    return count


def _record(e: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    a = e.get("acl") or {}
    return {
        "app": a.get("app") or "unknown",
        "owner": _owner(a.get("owner")),
        "sharing": a.get("sharing"),
        "stanza": str(e.get("name")),
        "settings": settings,
    }


def _now() -> str:
    from datetime import datetime

    from ...compat import UTC

    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def rest_id(instance: str, r: dict[str, Any]) -> str:
    return fqn(
        instance,
        REST_TYPE,
        r["stanza"],
        app=r["app"],
        owner=r.get("owner"),
        sharing=r.get("sharing"),
    )


def web_id(instance: str, r: dict[str, Any]) -> str:
    return fqn(
        instance,
        WEB_TYPE,
        r["stanza"],
        app=r["app"],
        owner=r.get("owner"),
        sharing=r.get("sharing"),
    )


def add_entities(
    instance: str,
    out: ExtractResult,
    result: dict[str, Any],
    snapshot: str,
    observed_at: str,
    *,
    app_edges: Any = None,
    source_kind: str = "rest",
) -> int:
    """The evaluated records as catalog objects: a REST definition per restmap.conf stanza
    (its routes and the rows of its relationships) and a Web rule per expose stanza (its
    methods, and the rows of what it matches no route of), linked rule → definition
    (grantsAccess, inferred) and admin group → handler (uses)."""
    ids: dict[tuple[str, str], str] = {}
    for d in result["definitions"]:
        ids[(d["app"], d["stanza"])] = rest_id(instance, d)
    web_ids = {(w["app"], w["stanza"]): web_id(instance, w) for w in result["rules"]}
    by_rest: dict[str, list[dict[str, Any]]] = {}
    by_web: dict[str, list[dict[str, Any]]] = {}
    for row in result["rows"]:
        rid = (
            ids.get((row.get("restApp"), row.get("restStanza"))) if row.get("restStanza") else None
        )
        wid = (
            web_ids.get((row.get("webApp"), row.get("webStanza"))) if row.get("webStanza") else None
        )
        r = {k: v for k, v in row.items() if v is not None}
        if rid:
            r["restId"] = rid
        if wid:
            r["webId"] = wid
        if r.get("handler"):
            h = r["handler"]
            r["handler"] = {**h, "id": ids.get((h["app"], h["stanza"]))}
        if rid:
            by_rest.setdefault(rid, []).append(r)
        elif wid:
            by_web.setdefault(wid, []).append(r)
        if rid and wid:
            by_web.setdefault(wid, []).append(r)
    count = 0
    for d in result["definitions"]:
        eid = ids[(d["app"], d["stanza"])]
        s = d.get("settings") or {}
        routes = []
        for rt in d["routes"]:
            x = {k: v for k, v in rt.items() if v not in (None, [], "")}
            if rt.get("handler"):
                x["handler"] = {
                    **rt["handler"],
                    "id": ids.get((rt["handler"]["app"], rt["handler"]["stanza"])),
                }
            routes.append(x)
        paths = [r["path"] for r in routes if r.get("path")]
        out.entities.append(
            entity(
                id=eid,
                type=REST_TYPE,
                name=d["stanza"],
                displayName=f"{d['stanza']} ({_paths_text(paths)})" if paths else None,
                instance=instance,
                app=d["app"],
                owner=d.get("owner"),
                sharing=d.get("sharing"),
                disabled=as_bool(s.get("disabled", False)),
                description=_rest_description(d, paths),
                properties={
                    "stanzaType": d["kind"]
                    if d["kind"] != "unclassified"
                    else stanza_type(d["stanza"]),
                    "classified": d["kind"] != "unclassified",
                    "sourceKind": source_kind,
                    **{k: v for k, v in s.items()},
                    "routes": routes or None,
                    "unresolvedMembers": d["unresolvedMembers"] or None,
                    "warnings": d["warnings"] or None,
                    "exposure": by_rest.get(eid),
                },
                observed={"snapshotId": snapshot, "observedAt": observed_at},
            )
        )
        count += 1
        if app_edges and (e := app_edges(d["app"], eid)):
            out.edges.append(e)
        for rt in d["routes"]:
            if rt.get("handler") and (
                hid := ids.get((rt["handler"]["app"], rt["handler"]["stanza"]))
            ):
                out.edges.append(edge(eid, hid, "uses"))
    for w in result["rules"]:
        wid = web_ids[(w["app"], w["stanza"])]
        rows = by_web.get(wid) or []
        out.entities.append(
            entity(
                id=wid,
                type=WEB_TYPE,
                name=w["stanza"],
                displayName=f"{w['stanza']} ({w.get('pattern') or 'no pattern'})",
                instance=instance,
                app=w["app"],
                owner=w.get("owner"),
                sharing=w.get("sharing"),
                disabled=as_bool(w.get("disabled", False)),
                description=f"Splunk Web proxy rule: pattern {w.get('pattern') or '(none)'}, "
                f"methods {', '.join(w['methodsNormalised']) or '(none valid)'}"
                + (" (GET by default)" if w["methodSource"] == "default" else "")
                + ".",
                properties={
                    "pattern": w.get("pattern"),
                    "methods": w.get("methods"),
                    "methodsNormalised": w["methodsNormalised"],
                    "methodSource": w["methodSource"],
                    "valid": w["valid"],
                    "warnings": w["warnings"] or None,
                    "sourceKind": source_kind,
                    "exposure": rows or None,
                },
                observed={"snapshotId": snapshot, "observedAt": observed_at},
            )
        )
        count += 1
        if app_edges and (e := app_edges(w["app"], wid)):
            out.edges.append(e)
        for r in rows:
            if r.get("restId"):
                out.edges.append(edge(wid, r["restId"], "grantsAccess", "inferred"))
    return count


def _paths_text(paths: list[str]) -> str:
    shown = ", ".join("/" + p for p in paths[:3])
    return shown + (", …" if len(paths) > 3 else "")


def _rest_description(d: dict[str, Any], paths: list[str]) -> str:
    if d["kind"] == "admin_external":
        return (
            "REST handler (restmap.conf admin_external): reached through the admin groups "
            "that name it."
        )
    if d["kind"] == "unclassified":
        return f"restmap.conf stanza of type {stanza_type(d['stanza'])}: not resolved to routes."
    if not paths:
        return "REST definition (restmap.conf) with no resolved route."
    return (
        f"REST definition (restmap.conf {d['kind']}): {', '.join('/services/' + p for p in paths)}."
    )


# --- keeping the previous snapshot -----------------------------------------------------------


def carry_previous(
    instances: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    previous: dict[str, Any] | None,
) -> None:
    """When a source of a stack failed (denied, unavailable or failed) this build, keep that
    stack's previous successful snapshot (its definitions, rules and their links) in place of
    what this build read, and note both on the instance (the attempt and the snapshot shown)."""
    if not previous:
        return
    prev_instances = {i["id"]: i for i in previous.get("instances") or []}
    for inst in instances:
        props = inst.get("properties") or {}
        now = props.get("restExposure")
        if not now:
            continue
        failed = [
            k
            for k, v in (now.get("sources") or {}).items()
            if v.get("status") in ("denied", "unavailable", "failed")
        ]
        if not failed:
            continue
        before = ((prev_instances.get(inst["id"]) or {}).get("properties") or {}).get(
            "restExposure"
        )
        if not before or any(
            v.get("status") not in RELIABLE for v in (before.get("sources") or {}).values()
        ):
            continue
        kinds = (REST_TYPE, WEB_TYPE)
        keep = [
            e
            for e in previous.get("entities") or []
            if e.get("type") in kinds and e.get("instance") == inst["id"]
        ]
        keep_ids = {e["id"] for e in keep}
        entities[:] = [
            e for e in entities if not (e.get("type") in kinds and e.get("instance") == inst["id"])
        ]
        entities.extend(keep)
        drop = {(e["from"], e["to"]) for e in edges if e["from"] in keep_ids or e["to"] in keep_ids}
        edges[:] = [e for e in edges if (e["from"], e["to"]) not in drop]
        edges.extend(
            e for e in previous.get("edges") or [] if e["from"] in keep_ids or e["to"] in keep_ids
        )
        props["restExposure"] = {
            **{k: v for k, v in before.items() if k != "lastAttempt"},
            "carried": True,
            "lastAttempt": {
                "snapshotId": now.get("snapshotId"),
                "observedAt": now.get("observedAt"),
                "sources": now.get("sources"),
                "failed": failed,
            },
        }
        inst["properties"] = props
