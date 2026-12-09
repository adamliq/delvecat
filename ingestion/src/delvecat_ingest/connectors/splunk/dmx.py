"""Splunk Cloud Data Management inventory (Edge Processor and Ingest Processor): the
destinations data is sent to, the Edge Processors and their default destination, and the
pipelines (SPL2) with where each is applied and whether it runs there.

Served at /servicesNS/<user>/dmx/v1/data on Splunk Cloud's management port. Splunk
Enterprise has no such service (404: the part is skipped). GET only. Names, kinds and
status are kept; no TLS material, token or certificate is read or stored.

Written from Splunk's published request and response shapes and tested with recorded
responses only: field names are read defensively, so a field Splunk names otherwise is
simply left out.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ...model import ExtractResult, entity, fqn
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, ref

PAGE = 100
MAX_PAGES = 200
# Pipeline and processor states that mean "working".
APPLIED = frozenset({"APPLIED", "DEPLOYED", "ACTIVE"})
RUNNING = frozenset({"RUNNING", "HEALTHY", "OK", "ACTIVE"})
# A destination of one of these kinds keeps the data in Splunk; others send it out.
SPLUNK_KINDS = frozenset({"INDEXER", "SPLUNK", "SPLUNK_INDEX", "SPLUNK_CLOUD", "S2S", "HEC"})
# What a source filter reads: `sourcetype=access_*`, `host=web01`, `index=netfw` (* is a wildcard).
_FILTER = {
    field: re.compile(rf"\b{field}\s*=\s*\"?([^\s\"|()]+)\"?", re.I)
    for field in ("sourcetype", "host", "index")
}


def _items(body: Any) -> list[dict[str, Any]]:
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    if isinstance(body, dict):
        for key in ("items", "results", "data", "entry"):
            if isinstance(body.get(key), list):
                return [x for x in body[key] if isinstance(x, dict)]
    return []


def _user(ctx: Ctx) -> str:
    """The account the build runs as (the API sits under its namespace)."""
    if "dmx-user" not in ctx.cache:
        name = None
        try:
            entry = ctx.transport.get("/services/authentication/current-context")["entry"][0]
            name = (entry.get("content") or {}).get("username")
        except (EndpointNotFound, EndpointForbidden, KeyError, IndexError, TypeError):
            pass
        ctx.cache["dmx-user"] = str(name) if name else "nobody"
    return ctx.cache["dmx-user"]


def _base(ctx: Ctx) -> str:
    return f"/servicesNS/{quote(_user(ctx), safe='')}/dmx/v1/data"


def _list(
    ctx: Ctx, path: str, params: dict[str, Any] | None = None, *, first: bool = False
) -> list[dict[str, Any]]:
    """Every item of a list, page by page. ``first``: a 404 means the service is not here
    (raised, so the part is skipped); otherwise a missing list is empty."""
    out: list[dict[str, Any]] = []
    for page in range(MAX_PAGES):
        try:
            body = ctx.transport.get(path, {**(params or {}), "count": PAGE, "offset": page * PAGE})
        except EndpointNotFound:
            if first and page == 0:
                raise
            break
        items = _items(body)
        out.extend(items)
        if len(items) < PAGE:
            break
    return out


def _get(ctx: Ctx, path: str) -> dict[str, Any] | None:
    try:
        body = ctx.transport.get(path, {})
    except (EndpointNotFound, EndpointForbidden):
        return None
    return body if isinstance(body, dict) else None


def _text(v: Any) -> str | None:
    return str(v) if v not in (None, "") else None


def extract_data_management(ctx: Ctx, out: ExtractResult) -> int:
    base = _base(ctx)
    n = 0
    # Destinations, and which runtime can send to each.
    destinations = _list(ctx, f"{base}/destinations", first=True)
    runtimes: dict[str, set[str]] = {}
    for runtime in ("EDGE", "INGEST"):
        for d in _list(ctx, f"{base}/destinations", {"runtime": runtime}):
            if d.get("id"):
                runtimes.setdefault(str(d["id"]), set()).add(runtime)
    # A runtime listing that returned every destination says nothing (it ignored the filter).
    if all(len(r) == 2 for r in runtimes.values()) and len(runtimes) == len(destinations):
        runtimes = {}
    dest_name: dict[str, str] = {}
    for d in destinations:
        name = _text(d.get("name")) or _text(d.get("id"))
        if not name:
            continue
        if d.get("id"):
            dest_name[str(d["id"])] = name
        kind = (_text(d.get("kind")) or "").upper() or None
        out.entities.append(
            entity(
                id=fqn(ctx.instance, "dmDestination", name),
                type="dmDestination",
                name=name,
                instance=ctx.instance,
                description=_text(d.get("description")),
                properties={
                    "destinationId": _text(d.get("id")),
                    "kind": kind,
                    # Data sent here leaves Splunk (S3, another system).
                    "leavesSplunk": None if not kind else kind not in SPLUNK_KINDS,
                    "runtimes": sorted(runtimes.get(str(d.get("id")), ())) or None,
                },
            )
        )
        n += 1

    # Edge Processors, with their default destination.
    proc_name: dict[str, str] = {}
    for p in _list(ctx, f"{base}/edge-processors"):
        pid = _text(p.get("id"))
        full = (_get(ctx, f"{base}/edge-processors/{quote(pid, safe='')}") if pid else None) or p
        name = _text(full.get("name")) or pid
        if not name:
            continue
        if pid:
            proc_name[pid] = name
        sources = full.get("sourceConfigs") if isinstance(full.get("sourceConfigs"), dict) else {}
        hec = sources.get("hec") if isinstance(sources.get("hec"), dict) else {}
        s2s = sources.get("s2s") if isinstance(sources.get("s2s"), dict) else {}
        default = dest_name.get(str(full.get("defaultDestinationId") or "")) or _text(
            full.get("defaultDestinationId")
        )
        eid = fqn(ctx.instance, "dmEdgeProcessor", name)
        out.entities.append(
            entity(
                id=eid,
                type="dmEdgeProcessor",
                name=name,
                instance=ctx.instance,
                description=_text(full.get("description")),
                updatedAt=_text(full.get("updatedAt")),
                properties={
                    "processorId": pid,
                    "defaultDestination": default,
                    "hecEnabled": hec.get("enabled")
                    if isinstance(hec.get("enabled"), bool)
                    else None,
                    # The TLS mode only (no certificate or key is read).
                    "s2sTls": _text(s2s.get("tlsOption")),
                    "created": _text(full.get("createdAt")),
                },
            )
        )
        if default:
            out.refs.append(ref(eid, "dmDestination", default, "feeds"))
        n += 1

    # Pipelines: what each reads, where it sends, where it is applied and whether it runs.
    for p in _list(ctx, f"{base}/pipelines"):
        pid = _text(p.get("id"))
        full = (_get(ctx, f"{base}/pipelines/{quote(pid, safe='')}") if pid else None) or p
        name = _text(full.get("name")) or pid
        if not name:
            continue
        status = (
            _get(ctx, f"{base}/pipelines/{quote(pid, safe='')}/status") if pid else None
        ) or {}
        procs = []
        for s in status.get("processors") or []:
            if not isinstance(s, dict):
                continue
            sid = _text(s.get("processorId"))
            procs.append(
                {
                    "processor": proc_name.get(sid or "", sid),
                    "status": (_text(s.get("status")) or "").upper() or None,
                    "lastUpdated": _text(s.get("lastUpdated")),
                }
            )
        state = (_text(status.get("status")) or "").upper() or None
        source_filter = _text(full.get("sourceFilter"))
        body = _text(full.get("body") or full.get("spl2") or full.get("definition"))
        dest = dest_name.get(str(full.get("destinationId") or "")) or _text(
            full.get("destination") if isinstance(full.get("destination"), str) else None
        )
        eid = fqn(ctx.instance, "dmPipeline", name)
        filters = {f: rx.findall(source_filter or "") for f, rx in _FILTER.items()}
        sourcetypes = filters["sourcetype"]
        out.entities.append(
            entity(
                id=eid,
                type="dmPipeline",
                name=name,
                instance=ctx.instance,
                description=_text(full.get("description") or p.get("description")),
                updatedAt=_text(full.get("updatedAt")),
                disabled=True if state in ("DISABLED", "INACTIVE") else None,
                properties={
                    "pipelineId": pid,
                    "runtime": (_text(full.get("runtime") or p.get("runtime")) or "").upper()
                    or None,
                    "sourceFilter": source_filter,
                    "sourcetypes": sourcetypes or None,
                    "hosts": filters["host"] or None,
                    "indexes": filters["index"] or None,
                    "definition": body,
                    "destination": dest,
                    "status": state,
                    "processors": procs or None,
                    "notRunningOn": [
                        x["processor"] for x in procs if x["status"] and x["status"] not in RUNNING
                    ]
                    or None,
                    "created": _text(full.get("createdAt")),
                },
            )
        )
        for field, values in filters.items():  # a wildcard links every one it matches
            for v in values:
                out.refs.append(ref(eid, field, v, "reads", pattern="*" in v))
        if dest:
            out.refs.append(ref(eid, "dmDestination", dest, "feeds"))
        for x in procs:
            if x["processor"]:
                out.refs.append(
                    ref(
                        fqn(ctx.instance, "dmEdgeProcessor", x["processor"]),
                        "dmPipeline",
                        name,
                        "deploys",
                    )
                )
        n += 1
    return n
