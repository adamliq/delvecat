"""Assemble, version, validate and write catalog bundles."""

from __future__ import annotations

import hashlib
import json
import os
from array import array
from dataclasses import replace
from datetime import datetime
from itertools import chain
from operator import itemgetter
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION, __version__
from .attribute import attribute_products
from .bulk import bulk
from .compat import UTC
from .connectors.splunk.access import drop_disallowed
from .connectors.splunk.data import threatlist_sources
from .connectors.splunk.microsoft import subscription_tenants, tenant_services, tenant_via_account
from .connectors.splunk.rest_exposure import carry_previous
from .drilldown import drilldown_objects
from .federated import link_federated
from .fields import define_fields, fill_lookup_fields, link_fields
from .health import (
    apply_health_history,
    apply_usage,
    attach_event_hub_data,
    attach_input_errors,
    attach_lookup_errors,
    evaluate_health,
    fill_alert_fires,
    link_inputs,
    mark_unused,
    thresholds,
)
from .lineage import declared_sourcetypes, derive, record_unresolved, runtime_lookups
from .link import link_hosts
from .machines import SAME_MACHINE_PROPERTIES, link_same_machine
from .mltk import fill_algorithms, runtime_models
from .model import GLOBAL_TYPES, ExtractResult, Ref, Target
from .model import edge as make_edge
from .resolve import Resolver
from .risk import risk_table
from .rsyslog_links import link_rsyslog
from .support import report_table
from .tiers import TIER_PROPERTIES

# Bookkeeping and human annotations never count as a change to the Splunk object, nor
# what is derived from them or from other objects once versioned.
CHURN_TYPES = frozenset({"adhocSearch"})
_VERSION_FIELDS = (
    "version",
    "firstSeenAt",
    "contentHash",
    "annotations",
    "lineage",
    "usage",
    "health",
    "quality",
    # Worked out from annotations and access after the objects are versioned, again by
    # every merge (a stack imported or refreshed): it is not what the object is.
    "governance",
    # Compared between stacks; versions follow what the catalog stores (the first build
    # with fingerprints would otherwise count every object as modified).
    "fingerprint",
)


# Measurements, the tiers a merge links deployment servers in (``tiers``), and what
# matching machines by name marks (``machines``).
_DERIVED_PROPERTIES = frozenset(
    {"observed", "remoteInstance", *TIER_PROPERTIES, *SAME_MACHINE_PROPERTIES}
)


def find_schema(start: Path | None = None, name: str = "catalog.schema.json") -> Path:
    """Locate ``schemas/<name>`` by walking up from cwd and this file."""
    relative = Path("schemas") / name
    for base in (start or Path.cwd(), Path(__file__).resolve()):
        for parent in (base, *base.parents):
            candidate = parent / relative
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(f"could not find {relative}")


# --- references kept for cross-instance merging ----------------------------------------


def ref_to_json(ref: Ref) -> dict[str, Any]:
    t = ref.target
    target: dict[str, Any] = {"type": t.type, "name": t.name}
    if t.app:
        target["app"] = t.app
    if t.pattern:
        target["pattern"] = True
    return {
        "known": ref.known,
        "edgeType": ref.edge_type,
        "target": target,
        "knownIsFrom": ref.known_is_from,
        "origin": ref.origin,
    }


def ref_from_json(d: dict[str, Any]) -> Ref:
    t = d["target"]
    return Ref(
        d["known"],
        Target(t["type"], t["name"], t.get("app"), t.get("pattern", False)),
        d["edgeType"],
        d.get("knownIsFrom", True),
        d.get("origin", "config"),
    )


def cross_instance_refs(refs: list[Ref], unresolved: list[Ref]) -> list[dict[str, Any]]:
    """References another instance may satisfy: unresolved ones, and every wildcard pattern
    (a role's ``web*`` should also match indexes on other indexers). Only global object
    types, where names mean the same thing across instances."""
    keep = {id(r) for r in unresolved}
    out, seen = [], set()
    for r in refs:
        if r.target.type not in GLOBAL_TYPES or r.target.visible_only:
            continue
        if id(r) in keep or r.target.pattern:
            j = ref_to_json(r)
            key = json.dumps(j, sort_keys=True)
            if key not in seen:
                seen.add(key)
                out.append(j)
    return out


# --- merging --------------------------------------------------------------------------


def _merge_value(a: Any, b: Any) -> Any:
    if a in (None, "", [], {}):
        return b
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = _merge_value(a.get(k), v) if k in a else v
        return out
    if isinstance(a, list) and isinstance(b, list):
        return a + [x for x in b if x not in a]
    return a


def merge_entities(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Combine entities that share an id (e.g. a sourcetype from props.conf and from tstats,
    or an index from REST and from ACS). The first non-empty value wins; dicts and lists merge.
    """
    merged: dict[str, dict[str, Any]] = {}
    for e in entities:
        if e["id"] in merged:
            merged[e["id"]] = _merge_value(merged[e["id"]], e)
        else:
            merged[e["id"]] = e
    return list(merged.values())


# --- versioning -----------------------------------------------------------------------


def content_hash(entity: dict[str, Any]) -> str:
    """Hash of what an entity *is*, ignoring run-to-run measurements and bookkeeping."""
    core = {k: v for k, v in entity.items() if k not in (*_VERSION_FIELDS, "updatedAt")}
    if isinstance(core.get("properties"), dict):
        core["properties"] = {
            k: v for k, v in core["properties"].items() if k not in _DERIVED_PROPERTIES
        }
    raw = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


MAX_DIFFS = 2000  # modified objects whose changes are listed
MAX_DIFF_KEYS = 25
MAX_DIFF_VALUE = 300


def _short(value: Any) -> Any:
    """A value small enough to show: scalars as they are, the rest as JSON text, cut."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = (
        value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    )
    return text if len(text) <= MAX_DIFF_VALUE else text[: MAX_DIFF_VALUE - 1] + "…"


def property_diff(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    """What changed between two versions of an object, key by key (properties one level
    down), leaving out run-to-run measurements and bookkeeping."""
    skip = {*_VERSION_FIELDS, "updatedAt", "properties"}

    def flat(e: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in e.items() if k not in skip}
        for k, v in (e.get("properties") or {}).items():
            if k not in _DERIVED_PROPERTIES:
                out[f"properties.{k}"] = v
        return out

    a, b = flat(old), flat(new)
    rows = []
    for key in sorted(set(a) | set(b)):
        if a.get(key) != b.get(key):
            row: dict[str, Any] = {
                "key": key,
                "before": _short(a.get(key)),
                "after": _short(b.get(key)),
            }
            # A list of names (a role's capabilities, imported roles, indexes): which were
            # added and removed, since the whole list cut short may not show them.
            items = _list_change(a.get(key), b.get(key))
            if items:
                row.update(items)
            rows.append(row)
    return rows[:MAX_DIFF_KEYS]


MAX_LIST_ITEMS = 100  # items added or removed listed for a changed list


def _list_change(before: Any, after: Any) -> dict[str, list[Any]] | None:
    """Items added to and removed from a list of scalars, or None when either side is not one."""

    def scalars(v: Any) -> list[Any] | None:
        if v is None:
            return []
        if isinstance(v, list) and all(isinstance(x, (str, int, float, bool)) for x in v):
            return v
        return None

    old, new = scalars(before), scalars(after)
    if old is None or new is None or (before is None and after is None):
        return None
    was, now = set(old), set(new)
    added = sorted((x for x in now - was), key=str)[:MAX_LIST_ITEMS]
    removed = sorted((x for x in was - now), key=str)[:MAX_LIST_ITEMS]
    return {"added": added, "removed": removed} if added or removed else None


HISTORY_BUILDS = 9  # earlier builds whose changes are kept besides the latest
HISTORY_DIFFS = 300  # modified objects whose details are kept for each earlier build


def change_history(previous: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The changes of earlier builds, newest first: the previous catalog's own changes
    (marked with when it was built) followed by its history, trimmed."""
    if not previous or not previous.get("changes"):
        return []
    last = dict(previous["changes"])
    last["generatedAt"] = previous.get("generatedAt")
    details = last.get("details") or {}
    if len(details) > HISTORY_DIFFS:
        last["details"] = {k: details[k] for k in sorted(details)[:HISTORY_DIFFS]}
    return [last, *(previous.get("changeHistory") or [])][:HISTORY_BUILDS]


def removed_record(old: dict[str, Any]) -> dict[str, Any]:
    """A removed object as Changes lists it: its id, type and name, and what the Platform
    and Schemas views of Changes group it by, which the object no longer holds: a
    server's roles, a deployment client's server classes and host name, whether a field
    came from a sample of events (``sampled``) rather than from configuration and whether
    it was classified as sensitive, and an index's or sourcetype's domain and data
    products."""
    rec: dict[str, Any] = {"id": old["id"], "type": old["type"], "name": old["name"]}
    p = old.get("properties") or {}
    if old["type"] == "splunkServer" and isinstance(p.get("roles"), list):
        rec["roles"] = sorted(str(r) for r in p["roles"])
    elif old["type"] == "deploymentClient":
        if isinstance(p.get("serverClasses"), list):
            rec["serverClasses"] = sorted(str(c) for c in p["serverClasses"])
        # Its host name, as the client is shown (its name is its GUID); a public catalog
        # drops it, as it drops a live client's (redaction).
        if isinstance(old.get("displayName"), str) and old["displayName"]:
            rec["displayName"] = old["displayName"]
    elif old["type"] == "field":
        rec["sampled"] = p.get("definedIn") != "configuration"
        classes = (old.get("governance") or {}).get("classifications") or []
        if any(isinstance(c, dict) and c.get("sensitive") for c in classes):
            rec["sensitive"] = True  # Schemas: a renamed sensitive field is no spread
    elif old["type"] in ("index", "sourcetype"):
        # What a followed domain or data product (Home, Followed) knew it by.
        ann = old.get("annotations") or {}
        if isinstance(ann.get("domain"), str) and ann["domain"]:
            rec["domain"] = ann["domain"]
        if isinstance(ann.get("dataProducts"), list) and ann["dataProducts"]:
            rec["dataProducts"] = sorted(str(x) for x in ann["dataProducts"])
    return rec


def apply_versions(
    entities: list[dict[str, Any]], generated_at: str, previous: dict[str, Any] | None
) -> dict[str, Any] | None:
    prev = {e["id"]: e for e in (previous or {}).get("entities", [])}
    added, modified = [], []
    for e in entities:
        h = content_hash(e)
        old = prev.get(e["id"])
        if old is None:
            e["version"], e["firstSeenAt"] = 1, generated_at
            added.append(e["id"])
        else:
            e["firstSeenAt"] = old.get("firstSeenAt", generated_at)
            e["version"] = old.get("version", 1)
            # The stored hash, else (a catalog from an earlier release, which hashed more)
            # the previous object hashed as it is hashed now.
            if old.get("contentHash") != h and content_hash(old) != h:
                e["version"] += 1
                modified.append(e["id"])
        e["contentHash"] = h
    if previous is None:
        return None
    ids = {e["id"] for e in entities}
    removed = [removed_record(o) for i, o in prev.items() if i not in ids]
    # Ad-hoc searches come and go with what people type: not changes to the deployment.
    churn = {e["id"] for e in entities if e["type"] in CHURN_TYPES}
    # Types the previous catalog had none of were not collected then (an upgrade added
    # them): their objects are new to the catalog, not changes to the deployment.
    known_types = {o["type"] for o in prev.values()}
    churn |= {e["id"] for e in entities if e["type"] not in known_types}
    added = [i for i in added if i not in churn]
    modified = [i for i in modified if i not in churn]
    removed = [r for r in removed if r["type"] not in CHURN_TYPES]
    by_id = {e["id"]: e for e in entities}
    details = {
        i: d for i in sorted(modified)[:MAX_DIFFS] if (d := property_diff(prev[i], by_id[i]))
    }
    return {
        "previousGeneratedAt": previous["generatedAt"],
        **({"details": details} if details else {}),
        "added": sorted(added),
        "removed": sorted(removed, key=lambda r: r["id"]),
        "modified": sorted(modified),
    }


# Field-level links change with every field seen; they would drown the rest.
_QUIET_EDGES = frozenset({"readsField", "definesField"})
MAX_EDGE_CHANGES = 500


def relationship_changes(
    changes: dict[str, Any] | None,
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    previous: dict[str, Any] | None,
) -> None:
    """Add to a build's changes the relationships it gained and lost since ``previous``
    (counted by type; up to MAX_EDGE_CHANGES of each listed), e.g. a role that can now
    search an index. Not ad-hoc searches' (they come and go with what people type), nor
    field-level links, nor those of a type the previous catalog did not collect."""
    if changes is None or previous is None:
        return
    types = {e["id"]: e["type"] for e in entities}
    for e in previous.get("entities", []):
        types.setdefault(e["id"], e["type"])
    known = {e["type"] for e in previous.get("entities", [])}

    # Each relationship as one number (its ends' and type's numbers): two sets of millions
    # of (from, type, to) tuples took over half a GB.
    num: dict[str, int] = {}
    names: list[str] = []
    span = 1 << 32

    def number(s: str) -> int:
        n = num.get(s)
        if n is None:
            n = num[s] = len(names)
            names.append(s)
        return n

    def keys(es: Any) -> set[int]:
        out = set()
        for x in es:
            if x["type"] in _QUIET_EDGES:
                continue
            a, b = types.get(x["from"]), types.get(x["to"])
            if a in CHURN_TYPES or b in CHURN_TYPES or a not in known or b not in known:
                continue
            out.add((number(x["from"]) * span + number(x["type"])) * span + number(x["to"]))
        return out

    def triple(k: int) -> tuple[str, str, str]:
        rest, to = divmod(k, span)
        f, t = divmod(rest, span)
        return names[f], names[t], names[to]

    now, before = keys(edges), keys(previous.get("edges", []))
    added = sorted(triple(k) for k in now - before)
    removed = sorted(triple(k) for k in before - now)
    del now, before
    if not added and not removed:
        return
    counts: dict[str, dict[str, int]] = {}
    for kind, items in (("added", added), ("removed", removed)):
        for _f, t, _to in items:
            counts.setdefault(t, {"added": 0, "removed": 0})[kind] += 1
    changes["relationships"] = {
        "counts": counts,
        "added": [{"from": f, "type": t, "to": to} for f, t, to in added[:MAX_EDGE_CHANGES]],
        "removed": [{"from": f, "type": t, "to": to} for f, t, to in removed[:MAX_EDGE_CHANGES]],
    }


# --- assembly -------------------------------------------------------------------------


def _sort_edges(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Edges in (from, type, to) order, in place: three stable sorts on one string each give
    the same order as one on the tuple, without a key tuple per edge (half a GB at a
    million objects)."""
    for k in ("to", "type", "from"):
        edges.sort(key=itemgetter(k))
    return edges


@bulk
def assemble(
    instances: list[dict[str, Any]],
    result: ExtractResult,
    generated_at: datetime | None = None,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The bundle of one build. ``previous``: the catalog it replaces, which may be a merged
    one: it is compared with what the instances had on their own (indexes a merge folded
    into another instance's count as they were, their versions and first-seen dates go on)."""
    from .merge import unfold  # merging builds on this module

    previous = unfold(previous) if previous else previous
    ts = (generated_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    generated = ts.isoformat().replace("+00:00", "Z")
    entities = merge_entities(result.entities)
    # One SOAR read through Mission Control and over REST counts once; detections' Send to
    # SOAR servers matched to SOAR instances (soar_links).
    from .soar_links import link_soar

    entities, result.edges, soar_ids, soar_scopes = link_soar(entities, result.edges, instances)
    if soar_ids:
        result.refs = [
            replace(r, known=soar_ids[r.known]) if r.known in soar_ids else r for r in result.refs
        ]
    # A stack whose REST exposure sources failed this time keeps its previous snapshot.
    carry_previous(instances, entities, result.edges, previous)
    attribute_products(entities)
    # ES drilldown searches as objects of their own, before lineage links what they read.
    drill_objects, drill_edges = drilldown_objects(entities)
    entities.extend(drill_objects)
    result.edges.extend(drill_edges)
    spl_refs = derive(entities)
    result.edges.extend(link_hosts(entities, instances))
    result.edges.extend(link_same_machine(entities, instances))
    result.edges.extend(link_federated(entities, instances))
    result.edges.extend(owner_edges(entities))
    fill_lookup_fields(entities)
    result.edges.extend(define_fields(entities))
    all_refs = [*result.refs, *spl_refs]
    resolved, unresolved = Resolver(entities, soar_scopes).resolve(all_refs)
    created, runtime_edges, unresolved = runtime_lookups(entities, unresolved)
    entities.extend(created)
    result.edges.extend(runtime_edges)
    # MLTK models a search trains with no model file yet; references to models are judged
    # only where the MLTK part listed them.
    mltk_listed = any(
        r.get("connector") == "splunk.mltkModels" and r.get("status") in ("ok", "partial")
        for r in result.reports
    )
    created, runtime_edges, unresolved = runtime_models(entities, unresolved, mltk_listed)
    entities.extend(created)
    result.edges.extend(runtime_edges)
    # Input -> sourcetype references a declared stub answers stay open for a merge: another
    # stack (the indexers, the search head) may have the sourcetype itself.
    open_refs = cross_instance_refs(all_refs, unresolved)
    declared, declared_edges, unresolved = declared_sourcetypes(entities, unresolved)
    entities.extend(declared)
    result.edges.extend(declared_edges)
    broken = record_unresolved({e["id"]: e for e in entities}, unresolved)

    # Drop dangling edges (e.g. to an app that was not extracted) and duplicates. Each kept
    # edge's ends become its objects' own id strings: connectors make a new string per edge
    # (a million objects have 7 million edges), and one copy each holds hundreds of MB less.
    canon = {e["id"]: e["id"] for e in entities}
    # Splunk sends nothing to a disabled output group: no input or HEC token feeds it.
    off_outputs = {e["id"] for e in entities if e["type"] == "outputGroup" and e.get("disabled")}
    seen: set[tuple[str, str, str]] = set()
    edges, dangling = [], 0
    for edge in chain(result.edges, resolved):
        start, end = canon.get(edge["from"]), canon.get(edge["to"])
        if start is None or end is None:
            dangling += 1
            continue
        if end in off_outputs and edge["type"] == "feeds":
            continue
        edge["from"], edge["to"] = start, end
        key = (start, end, edge["type"])
        if key not in seen:
            seen.add(key)
            edges.append(edge)
    del canon, resolved
    for edge in tenant_via_account(entities, edges):
        key = (edge["from"], edge["to"], edge["type"])
        if key not in seen:
            seen.add(key)
            edges.append(edge)
    for edge in [*subscription_tenants(entities, edges), *threatlist_sources(entities)]:
        key = (edge["from"], edge["to"], edge["type"])
        if key not in seen:
            seen.add(key)
            edges.append(edge)
    tenant_services(entities, edges)
    fill_algorithms(entities, edges)  # MLTK models: the algorithm their training search fits
    field_edges = 0
    for edge in link_fields(entities, edges):
        key = (edge["from"], edge["to"], edge["type"])
        if key not in seen:
            seen.add(key)
            edges.append(edge)
            field_edges += 1
    del seen  # 7 million keys at a million objects: not kept through the rest of the build

    reports = list(result.reports)
    if spl_refs:
        issue_keys = ("unresolved", "warnings", "implicitIndex", "dynamic")
        with_issues = sum(
            1 for e in entities if any(k in (e.get("lineage") or {}) for k in issue_keys)
        )
        broken = sum(len((e.get("lineage") or {}).get("unresolved", [])) for e in entities)
        reports.append(
            {
                "connector": "lineage",
                "status": "ok",
                "counts": {
                    "splReferences": len(spl_refs),
                    "brokenReferences": broken,
                    "objectsWithIssues": with_issues,
                    "fieldReferences": field_edges,
                },
            }
        )
    if result.refs:
        config_unresolved = [r for r in unresolved if r.origin != "spl"]
        examples = sorted({f"{r.target.type}:{r.target.name}" for r in config_unresolved})[:10]
        reports.append(
            {
                "connector": "resolver",
                "status": "ok",
                "counts": {
                    "references": len(result.refs),
                    "unresolved": len(unresolved),
                    "danglingEdges": dangling,
                },
                **(
                    {"message": "unresolved targets include " + ", ".join(examples)}
                    if examples
                    else {}
                ),
            }
        )

    # Usage, health and cleanup (derived; outside the content hash).
    available = {
        r["connector"].split(".", 1)[1]
        for r in result.reports
        if r["status"] == "ok" and r["connector"].startswith("splunk.")
    }
    apply_usage(entities, result.usage, result.adhoc_searches)
    if "usageAlerts" in available:
        fill_alert_fires(
            entities, (result.instance_facts.get("properties") or {}).get("alertUsageWindow")
        )
    instance_since = [(i.get("properties") or {}).get("schedulerLogSince") for i in instances]
    since = (result.instance_facts.get("properties") or {}).get("schedulerLogSince") or next(
        (x for x in instance_since if x), None
    )
    attach_lookup_errors(entities, instances)
    attach_input_errors(entities, instances)
    attach_event_hub_data(entities, instances)
    link_inputs(entities, edges, instances)
    # The files rsyslog writes, to the inputs that read them (health checks follow).
    edges.extend(link_rsyslog(entities, edges, instances))
    evaluate_health(entities, result.as_of or generated, since, edges, available, instances)
    unused = mark_unused(entities, edges, available)
    if result.usage or result.adhoc_searches or any(k.startswith("health") for k in available):
        statuses = [e["health"]["status"] for e in entities if e.get("health")]
        reports.append(
            {
                "connector": "health",
                "status": "ok",
                "counts": {
                    "critical": statuses.count("critical"),
                    "warning": statuses.count("warning"),
                    "unused": unused,
                },
                "message": f"as of {result.as_of or generated}",
                "thresholds": thresholds(),
                # The Splunk support dates the versionEndOfSupport check used.
                "supportTable": report_table(),
            }
        )

    # A role's grants to indexes it may not search (srchIndexesDisallowed) go.
    edges = drop_disallowed(entities, edges)
    entities.sort(key=lambda e: e["id"])
    changes = apply_versions(entities, generated, previous)
    bundle: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": generated,
        "generator": {"name": "delvecat-ingest", "version": __version__},
        "instances": instances,
        "entities": entities,
        "edges": _sort_edges(edges),
        "ingestionReport": reports,
        **({"references": open_refs} if open_refs else {}),
    }
    if changes is not None:
        relationship_changes(changes, entities, bundle["edges"], previous)
        bundle["changes"] = changes
        if history := change_history(previous):
            bundle["changeHistory"] = history
    if any(r["connector"] == "health" for r in reports):
        apply_health_history(bundle, previous, generated)
    elif previous and previous.get("healthHistory"):
        bundle["healthHistory"] = previous["healthHistory"]  # a partial build keeps the trend
    from .quality import apply_quality  # built-in checks; annotations add more later

    apply_quality(bundle)
    return bundle


# Objects per validation job, and the size from which jobs run in parallel processes.
_CHUNK = 20000
_PARALLEL_FROM = 40000


def _check_edges(edges: list[Any], schema: dict[str, Any]) -> list[str]:
    """Edges have a fixed, flat shape: checked directly (the schema's rules, read from it)
    instead of through the general validator, which takes minutes on millions of them."""
    spec = schema["$defs"]["Edge"]
    required = set(spec["required"])
    allowed = set(spec["properties"])
    types = set(schema["$defs"]["EdgeType"]["enum"])
    origins = set(spec["properties"]["origin"]["enum"])
    problems = []
    for i, e in enumerate(edges):
        if not isinstance(e, dict):
            problems.append(f"edges/{i}: {e!r} is not of type 'object'")
            continue
        for k in sorted(required - e.keys()):
            problems.append(f"edges/{i}: '{k}' is a required property")
        extra = sorted(e.keys() - allowed)
        if extra:
            problems.append(
                f"edges/{i}: Additional properties are not allowed ({', '.join(map(repr, extra))} "
                f"{'was' if len(extra) == 1 else 'were'} unexpected)"
            )
        for k in ("from", "to"):
            if k in e and not isinstance(e[k], str):
                problems.append(f"edges/{i}/{k}: {e[k]!r} is not of type 'string'")
        if "type" in e and e["type"] not in types:
            problems.append(f"edges/{i}/type: {e['type']!r} is not one of {sorted(types)}")
        if "origin" in e and e["origin"] not in origins:
            problems.append(f"edges/{i}/origin: {e['origin']!r} is not one of {sorted(origins)}")
        if len(problems) > 1000:
            break
    return problems


def _schema_errors(bundle: dict[str, Any], schema: dict[str, Any], offset: int = 0) -> list[str]:
    # Imported here: the Splunk app runs without jsonschema (it ships compiled code).
    from jsonschema import Draft202012Validator, FormatChecker

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    out = []
    for err in validator.iter_errors(bundle):
        path = list(err.absolute_path)
        if offset and len(path) > 1 and path[0] == "entities" and isinstance(path[1], int):
            path[1] += offset
        out.append(f"{'/'.join(map(str, path)) or '<root>'}: {err.message}")
    return out


def _entity_job(args: tuple[dict[str, Any], dict[str, Any], int]) -> list[str]:
    shell, schema, offset = args
    return _schema_errors(shell, schema, offset)


@bulk
def validate(bundle: dict[str, Any], schema_path: Path | None = None) -> list[str]:
    """Return a list of human-readable problems (empty when valid).

    The catalog's top level is checked whole; objects in jobs of 20,000 (in parallel
    processes for large catalogs); relationships by a direct check of their flat shape."""
    schema = json.loads((schema_path or find_schema()).read_text(encoding="utf-8"))
    entities = bundle.get("entities", [])
    edges = bundle.get("edges", [])
    top = {**bundle, "entities": [], "edges": []}
    if not isinstance(entities, list) or not isinstance(edges, list):
        return _schema_errors(bundle, schema)  # wrong shape: let the schema say how
    problems = _schema_errors(top, schema)
    # Each job checks objects only: it gets the top level's required fields alone, not the
    # change and health history (megabytes, copied to every job and checked again in each).
    shell = {k: top[k] for k in schema.get("required", ()) if k in top}
    jobs = [
        ({**shell, "entities": entities[i : i + _CHUNK]}, schema, i)
        for i in range(0, len(entities), _CHUNK)
    ]
    results: list[list[str]] = []
    if len(entities) >= _PARALLEL_FROM and (os.cpu_count() or 1) > 1:
        try:
            import multiprocessing as mp
            from concurrent.futures import ProcessPoolExecutor

            # Jobs are sent to the workers, so they need nothing of this process: a forked
            # worker would still hold (and, as Python touches it, copy) the whole catalog,
            # several gigabytes each at a million objects, and the machine runs out of memory.
            methods = mp.get_all_start_methods()
            ctx = mp.get_context("forkserver" if "forkserver" in methods else "spawn")
            workers = min(len(jobs), os.cpu_count() or 1)
            with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
                results = list(pool.map(_entity_job, jobs))
        except (OSError, RuntimeError, ImportError):  # no processes here: one at a time
            results = []
    if not results:
        results = [_entity_job(j) for j in jobs]
    for r in results:
        # The top level was checked already; keep only what is about objects.
        problems.extend(p for p in r if p.startswith("entities/"))
    problems.extend(_check_edges(edges, schema))
    seen: set[str] = set()
    dupes: set[str] = set()
    for e in entities:
        (dupes if e.get("id") in seen else seen).add(e.get("id"))
    problems.extend(f"duplicate entity id: {d}" for d in sorted(dupes))
    return problems


# --- reading / writing ----------------------------------------------------------------

# Owners that are not people: no user owns what they own.
NOT_PEOPLE = frozenset({"nobody", "system", "splunk-system-user"})


def owner_edges(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``owns`` from a Splunk user to each knowledge object it owns (the object's owner, in
    an app), when the catalog has that user on the same stack."""
    users = {(e["instance"], e["name"]): e["id"] for e in entities if e["type"] == "user"}
    out = []
    for e in entities:
        owner = e.get("owner")
        if not owner or owner in NOT_PEOPLE or not e.get("app") or e["type"] == "user":
            continue
        uid = users.get((e["instance"], owner))
        if uid:
            out.append(make_edge(uid, e["id"], "owns"))
    return out


# Catalog files store relationships compactly (``edgeTable``): each object id once, then
# four numbers per relationship (from, to, type, origin) instead of repeating the ids as
# text. A file in this form says schemaVersion 0.2.0, so readers that cannot expand it
# refuse it instead of showing a catalog without relationships. In memory a bundle always
# has the plain ``edges`` list (schema 0.1.x).
COMPACT_VERSION = "0.2.0"


def compact_edges(edges: list[dict[str, Any]]) -> dict[str, Any]:
    ids: dict[str, int] = {}
    types: dict[str, int] = {}
    origins: dict[str, int] = {}
    rows: list[int] = []
    for e in edges:
        o = e.get("origin")
        rows.extend(
            (
                ids.setdefault(e["from"], len(ids)),
                ids.setdefault(e["to"], len(ids)),
                types.setdefault(e["type"], len(types)),
                origins.setdefault(o, len(origins)) if o else -1,
            )
        )
    return {"ids": list(ids), "types": list(types), "origins": list(origins), "rows": rows}


def expand_edges(table: dict[str, Any]) -> list[dict[str, Any]]:
    ids, types, origins, rows = table["ids"], table["types"], table["origins"], table["rows"]
    if len(rows) % 4:
        raise ValueError("edgeTable rows are not groups of four")
    out = []
    for i in range(0, len(rows), 4):
        f, t, ty, o = rows[i : i + 4]
        out.append(make_edge(ids[f], ids[t], types[ty], origins[o] if o >= 0 else None))
    return out


class EdgeView:
    """A stored catalog's relationships kept as their compact tables, each made an edge dict
    only while it is read (a loop over them). For the catalog a build replaces, which is
    only read through: 3.5 million relationships as dicts took about 1 GB more."""

    def __init__(self) -> None:
        self._tables: list[tuple[list[str], list[str], list[str], array]] = []
        self._extra: list[dict[str, Any]] = []
        self._n = 0

    def add_table(self, table: dict[str, Any]) -> None:
        rows = table["rows"]
        if len(rows) % 4:
            raise ValueError("edgeTable rows are not groups of four")
        self._tables.append((table["ids"], table["types"], table["origins"], array("q", rows)))
        self._n += len(rows) // 4

    def extend(self, edges: Any) -> None:
        for e in edges:
            self._extra.append(e)
            self._n += 1

    def __len__(self) -> int:
        return self._n

    def __bool__(self) -> bool:
        return self._n > 0

    def __iter__(self) -> Any:
        yield from self._extra
        for ids, types, origins, rows in self._tables:
            for i in range(0, len(rows), 4):
                o = rows[i + 3]
                yield make_edge(
                    ids[rows[i]],
                    ids[rows[i + 1]],
                    types[rows[i + 2]],
                    origins[o] if o >= 0 else None,
                )


def _stored(bundle: dict[str, Any]) -> dict[str, Any]:
    """What is written of a bundle: a redacted one leaves out what a merge keeps to undo
    folded indexes (objects as they were before redaction; it is never merged again)."""
    if bundle.get("redaction") and "folded" in bundle:
        return {k: v for k, v in bundle.items() if k != "folded"}
    return bundle


def compact_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """The bundle as it is stored: relationships in an ``edgeTable`` (shallow copy)."""
    if bundle.get("edgeTable") is not None:
        return _stored(bundle)
    return {
        **_stored(bundle),
        "schemaVersion": COMPACT_VERSION,
        "modelVersion": bundle.get("schemaVersion", SCHEMA_VERSION),
        "edges": [],
        "edgeTable": compact_edges(bundle.get("edges") or []),
        # Worked out from this very catalog every time it is written, so a merged,
        # redacted or imported catalog never carries another's.
        "riskTable": risk_table(bundle),
    }


def expand_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Turn a stored bundle back into the in-memory form (in place; returns it)."""
    bundle.pop("riskTable", None)  # derived: worked out again whenever the catalog is written
    table = bundle.pop("edgeTable", None)
    if table is not None:
        bundle["edges"] = [*bundle.get("edges", []), *expand_edges(table)]
    # A sharded manifest says 0.2 with its edges in shard files: once read, it is 0.1.
    if "modelVersion" in bundle or str(bundle.get("schemaVersion", "")).startswith("0.2."):
        bundle["schemaVersion"] = bundle.pop("modelVersion", SCHEMA_VERSION)
    return bundle


def supported_version(version: Any) -> bool:
    return str(version or "").startswith(("0.1.", "0.2."))


def write_json(data: Any, out: Any, pretty: bool = False) -> None:
    """Write ``data`` as JSON (plus a newline) to a binary stream a piece at a time.

    Compact output goes through Python's C encoder a thousand list items at a time:
    its streaming encoder (``iterencode``) runs in pure Python, about four times slower
    on large catalogs. The bytes are the same either way."""
    pending: list[str] = []
    size = 0

    def emit(chunk: str) -> None:
        nonlocal pending, size
        pending.append(chunk)
        size += len(chunk)
        if size >= 1 << 20:
            out.write("".join(pending).encode())
            pending, size = [], 0

    if pretty:
        enc = json.JSONEncoder(indent=2, ensure_ascii=False)
        for chunk in enc.iterencode(data):
            emit(chunk)
    else:
        for chunk in _compact_pieces(data, 0):
            emit(chunk)
    pending.append("\n")
    out.write("".join(pending).encode())


_ONE_SHOT = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False)
_ITEMS = 1000


def _compact_pieces(value: Any, depth: int) -> Any:
    """Compact JSON of ``value`` in pieces: the top levels (the bundle, its edge and risk
    tables) member by member, their long lists a thousand items at a time."""
    if depth <= 1 and isinstance(value, dict):
        yield "{"
        for i, (k, v) in enumerate(value.items()):
            yield ("," if i else "") + _ONE_SHOT.encode(str(k)) + ":"
            yield from _compact_pieces(v, depth + 1)
        yield "}"
    elif depth <= 2 and isinstance(value, list) and len(value) > _ITEMS:
        yield "["
        for i in range(0, len(value), _ITEMS):
            yield ("," if i else "") + _ONE_SHOT.encode(value[i : i + _ITEMS])[1:-1]
        yield "]"
    else:
        yield _ONE_SHOT.encode(value)


def _dump(data: Any, pretty: bool) -> bytes:
    if pretty:
        text = json.dumps(data, indent=2, ensure_ascii=False)
    else:
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    return (text + "\n").encode()


class _Hashed:
    """A binary stream that keeps the sha256 of what is written to it."""

    def __init__(self, out: Any) -> None:
        self.out, self.sha = out, hashlib.sha256()

    def write(self, data: bytes) -> None:
        self.sha.update(data)
        self.out.write(data)


@bulk
def write_bundle(
    bundle: dict[str, Any], out: Path, *, shard: bool = False, pretty: bool = False
) -> list[Path]:
    """Write a single-file bundle, or (``shard=True``) a directory with a manifest
    ``catalog.json`` plus one file per entity type and one for edges."""
    if not shard:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("wb") as f:  # streamed: never the whole text in memory
            write_json(compact_bundle(bundle), f, pretty)
        return [out]
    out.mkdir(parents=True, exist_ok=True)
    written, shards = [], []
    by_type: dict[str, list[dict[str, Any]]] = {}
    for e in bundle["entities"]:
        by_type.setdefault(e["type"], []).append(e)
    parts: list[tuple[str, str, str | None, list[dict[str, Any]]]] = [
        (f"entities/{t}.json", "entities", t, items) for t, items in sorted(by_type.items())
    ]
    parts.append(("edges.json", "edges", None, bundle["edges"]))
    for rel, kind, etype, items in parts:
        body = {"edgeTable": compact_edges(items)} if kind == "edges" else {kind: items}
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        # Streamed and hashed as written: the same bytes as one dump, without the whole
        # text (and its encoded copy) in memory: 100 MB less for 2 million edges.
        with path.open("wb") as f:
            hashed = _Hashed(f)
            write_json(body, hashed, pretty)
        del body
        written.append(path)
        shard_info = {
            "path": rel,
            "kind": kind,
            "count": len(items),
            "sha256": hashed.sha.hexdigest(),
        }
        if etype:
            shard_info["entityType"] = etype
        shards.append(shard_info)
    manifest = {
        **_stored(bundle),
        "schemaVersion": COMPACT_VERSION,
        "modelVersion": bundle.get("schemaVersion", SCHEMA_VERSION),
        "entities": [],
        "edges": [],
        "riskTable": risk_table(bundle),
        "shards": shards,
    }
    (out / "catalog.json").write_bytes(_dump(manifest, pretty))
    return [out / "catalog.json", *written]


@bulk
def load_bundle(path: Path, edge_view: bool = False) -> dict[str, Any]:
    """Read a bundle file, a manifest file, or a directory containing ``catalog.json``.
    Shards are inlined so callers always see the full bundle. ``edge_view``: its
    relationships as an EdgeView (read through only, as the catalog a build replaces)."""
    if path.is_dir():
        path = path / "catalog.json"
    bundle = json.loads(path.read_text(encoding="utf-8"))
    view = EdgeView() if edge_view else None
    if view is not None:
        view.extend(bundle.get("edges") or [])
        bundle["edges"] = view
        if (table := bundle.pop("edgeTable", None)) is not None:
            view.add_table(table)
    shards = bundle.pop("shards", None)
    if shards:
        for s in shards:
            data = (path.parent / s["path"]).read_bytes()
            if hashlib.sha256(data).hexdigest() != s["sha256"]:
                raise ValueError(f"shard {s['path']} does not match its sha256")
            body = json.loads(data)
            del data
            if "edgeTable" in body:
                if view is not None and s["kind"] == "edges":
                    view.add_table(body["edgeTable"])
                else:
                    bundle[s["kind"]].extend(expand_edges(body["edgeTable"]))
            else:
                bundle[s["kind"]].extend(body[s["kind"]])
    return expand_bundle(bundle)
