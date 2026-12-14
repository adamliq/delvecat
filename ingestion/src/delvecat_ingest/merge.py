"""Combine bundles built from different Splunk instances into one catalog.

A real deployment spreads metadata across instances: search heads (knowledge
objects, ES), indexers (indexes, data), a Deployment Server, DB Connect heavy
forwarders, SOAR, UBA. Each is built on its own (``build --instance <id>``); this
module joins them and recomputes what crosses instances:

- **References** a bundle could not resolve on its own, and every wildcard
  pattern, are re-resolved against all instances (``bundle["references"]``).
  Only global object types (indexes, sourcetypes, hosts, SOAR labels, ...) match
  across instances, by name; ``web`` on two indexer clusters is linked to both.
- **Hosts**: deployment clients, forwarders and Stream forwarders are linked again
  to the ``host`` values seen on any instance, by the same-machine rules.
- **Same machine**: the roles of one machine (host, forwarder, deployment client,
  Stream forwarder) are linked to each other by name
  (``machines.link_same_machine``).
- **Deployment tiers**: a deployment server that takes apps from another is joined to
  it, app by app (``tiers.link_deployment_tiers``).
- **rsyslog**: the files a syslog server's rsyslog writes are linked again to the inputs
  that read them, on any instance, and their link checks worked out again
  (``rsyslog_links``).
- Broken-reference diagnostics fixed by another instance are cleared, objects
  that gained consumers lose their "unused" flag, and governance is recomputed.
- **Indexes a search head only sees in data** are folded into the configured index of
  the same name on another instance. What that changes is kept (``folded``), so that
  merging again, or taking an instance out (``transfer.without_instances``), starts
  from what each instance had on its own instead of folding again over a fold.

Inputs must come from distinct instance ids and must not be redacted (redact the
merged result instead).
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import PurePath
from typing import Any

from . import SCHEMA_VERSION, __version__
from .bulk import bulk
from .bundle import (
    apply_versions,
    change_history,
    expand_bundle,
    ref_from_json,
    ref_to_json,
    relationship_changes,
    supported_version,
)
from .compat import UTC
from .connectors.splunk.access import drop_disallowed
from .federated import is_federated_link, link_federated
from .fields import link_fields
from .governance import apply_governance
from .health import CONSUMER_EDGES, SEVERITY, apply_health_history
from .health import _counts as health_counts
from .health import _merge_usage as merge_usage
from .link import MACHINE_TYPES, link_hosts
from .machines import link_same_machine
from .quality import apply_quality
from .resolve import Resolver
from .rsyslog_links import link_rsyslog, refresh_rsyslog_health
from .soar_health import refresh_soar_health
from .soar_links import link_soar
from .tiers import link_deployment_tiers

# What folding a stub changes on the index it is folded into (and its observations).
FOLDED_FIELDS = ("usage", "health", "annotations")


class MergeError(ValueError):
    pass


def _short(label: str) -> str:
    """File or folder name only: full local paths do not belong in a published bundle."""
    p = PurePath(label)
    return p.parent.name if p.name == "catalog.json" and p.parent.name else p.name


def _is_stub_index(e: dict[str, Any]) -> bool:
    """An index known only from observations (tstats, license) on this instance, as a search
    head sees the indexers' indexes; the configured index lives on another instance."""
    return e["type"] == "index" and set(e.get("properties") or {}) <= {"observed"}


def _fold_stub(stub: dict[str, Any], target: dict[str, Any]) -> None:
    obs = (stub.get("properties") or {}).get("observed") or {}
    t_obs = target.setdefault("properties", {}).setdefault("observed", {})
    for k, v in obs.items():
        t_obs.setdefault(k, v)
    if stub.get("usage"):
        merge_usage(target.setdefault("usage", {}), stub["usage"])
        if not stub["usage"].get("unused"):
            target["usage"].pop("unused", None)
            target["usage"].pop("reason", None)
    if stub.get("health"):
        h = target.setdefault("health", {"status": "ok", "checks": []})
        known = {c["check"] for c in h["checks"]}
        h["checks"].extend(c for c in stub["health"]["checks"] if c["check"] not in known)
        h["status"] = max(
            (c["status"] for c in h["checks"]), key=lambda s: SEVERITY[s], default="ok"
        )
    if stub.get("annotations") and not target.get("annotations"):
        target["annotations"] = stub["annotations"]


def _before_fold(target: dict[str, Any]) -> dict[str, Any]:
    """What folding changes on an index, as it is before (put back when the fold is undone)."""
    saved = {k: copy.deepcopy(target[k]) for k in FOLDED_FIELDS if k in target}
    observed = (target.get("properties") or {}).get("observed")
    if observed is not None:
        saved["observed"] = copy.deepcopy(observed)
    return saved


def _own(e: dict[str, Any]) -> dict[str, Any]:
    """A copy of an object for the merge to change (versions, governance, tiers, broken
    references cleared, unused flags): the bundles merged are often the very catalog the
    result is compared with (``previous``), whose objects must stay as they were."""
    out = dict(e)
    for k in ("properties", "usage"):
        if isinstance(out.get(k), dict):
            out[k] = dict(out[k])
    if isinstance(out.get("lineage"), dict):
        out["lineage"] = {
            k: list(v) if isinstance(v, list) else v for k, v in out["lineage"].items()
        }
    return out


def _key(edge: dict[str, Any]) -> tuple[str, str, str]:
    return edge["from"], edge["to"], edge["type"]


def _fold(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str], list[dict[str, Any]]]:
    """Fold observation-only index stubs into the configured index of the same name on
    another instance, where there is exactly one. Returns the objects and relationships
    after it, which stub went into which index, and how to undo it (``folded``): each
    index as it was before and the stubs folded into it. The indexes changed are copies:
    the objects passed in are left as they are."""
    configured: dict[str, list[dict[str, Any]]] = {}
    for e in entities:
        if e["type"] == "index" and not _is_stub_index(e):
            configured.setdefault(e["name"], []).append(e)
    id_map: dict[str, str] = {}
    folded: dict[str, dict[str, Any]] = {}
    changed: dict[str, dict[str, Any]] = {}
    for e in entities:
        if not _is_stub_index(e):
            continue
        targets = [t for t in configured.get(e["name"], []) if t["instance"] != e["instance"]]
        if len(targets) != 1:  # several indexer clusters with this name: leave it alone
            continue
        target = targets[0]
        if target["id"] not in folded:
            folded[target["id"]] = {
                "into": target["id"],
                "target": _before_fold(target),
                "stubs": [],
            }
            changed[target["id"]] = copy.deepcopy(target)
        folded[target["id"]]["stubs"].append(copy.deepcopy(e))
        _fold_stub(e, changed[target["id"]])
        id_map[e["id"]] = target["id"]
    if not id_map:
        return entities, edges, id_map, []
    entities = [changed.get(e["id"], e) for e in entities if e["id"] not in id_map]
    remapped, keys = [], set()
    for edge in edges:
        if edge["from"] in id_map or edge["to"] in id_map:
            edge = {
                **edge,
                "from": id_map.get(edge["from"], edge["from"]),
                "to": id_map.get(edge["to"], edge["to"]),
            }
        if _key(edge) not in keys and edge["from"] != edge["to"]:
            keys.add(_key(edge))
            remapped.append(edge)
    return entities, remapped, id_map, list(folded.values())


def fold(bundle: dict[str, Any]) -> dict[str, Any]:
    """``bundle`` with each instance's index stubs folded into the configured index on
    another instance, as a merge does (a shallow copy, when anything is folded)."""
    entities, edges, _, folded = _fold(bundle["entities"], bundle["edges"])
    if not folded:
        return bundle
    return {**bundle, "entities": entities, "edges": edges, "folded": folded}


def _restored(entity: dict[str, Any], saved: dict[str, Any]) -> dict[str, Any]:
    """An index as it was before stubs were folded into it."""
    out = {k: v for k, v in entity.items() if k not in FOLDED_FIELDS}
    out.update(copy.deepcopy({k: saved[k] for k in FOLDED_FIELDS if k in saved}))
    props = {k: v for k, v in (entity.get("properties") or {}).items() if k != "observed"}
    if "observed" in saved:
        props["observed"] = copy.deepcopy(saved["observed"])
    if props or "properties" in entity:
        out["properties"] = props
    return out


def unfold(bundle: dict[str, Any]) -> dict[str, Any]:
    """``bundle`` with its folds undone: each stub back as it was, with the relationships
    its instance had with it, and each index it went into as it was before. That is, what
    the instances had on their own. A shallow copy; ``bundle`` itself is left as it is."""
    records = bundle.get("folded") or []
    if not records:
        return bundle
    out = {k: v for k, v in bundle.items() if k != "folded"}
    instance_of = {e["id"]: e.get("instance") for e in bundle["entities"]}
    saved: dict[str, dict[str, Any]] = {}
    stubs: list[dict[str, Any]] = []
    stub_for: dict[tuple[str, Any], str] = {}  # (index, instance) -> that instance's stub
    for r in records:
        if r["into"] in instance_of:
            saved[r["into"]] = r.get("target") or {}
        for s in r["stubs"]:
            if s["id"] not in instance_of:  # never two objects with one id
                instance_of[s["id"]] = s.get("instance")
                stubs.append(copy.deepcopy(s))
                stub_for[(r["into"], s.get("instance"))] = s["id"]
    out["entities"] = [
        _restored(e, saved[e["id"]]) if e["id"] in saved else e for e in bundle["entities"]
    ] + stubs
    # A stub's instance reached the index through its stub (the fold moved its
    # relationships onto the index): back to the stub.
    edges, keys = [], set()
    for edge in bundle["edges"]:
        f, t = edge["from"], edge["to"]
        if t in saved and (stub := stub_for.get((t, instance_of.get(f)))):
            edge = {**edge, "to": stub}
        elif f in saved and (stub := stub_for.get((f, instance_of.get(t)))):
            edge = {**edge, "from": stub}
        if _key(edge) not in keys:
            keys.add(_key(edge))
            edges.append(edge)
    out["edges"] = edges
    return out


def _recount_unresolved(
    reports: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    open_by_inst: dict[str, list[Any]],
    found_elsewhere: dict[str, int],
) -> None:
    """Each instance's resolver and lineage counts as they are in the merged catalog
    (R-32): a reference another stack resolves is no longer counted missing."""
    broken: dict[str, int] = {}
    with_issues: dict[str, int] = {}
    issue_keys = ("unresolved", "warnings", "implicitIndex", "dynamic")
    for e in entities:
        lin = e.get("lineage") or {}
        if lin.get("unresolved"):
            broken[e["instance"]] = broken.get(e["instance"], 0) + len(lin["unresolved"])
        if any(k in lin for k in issue_keys):
            with_issues[e["instance"]] = with_issues.get(e["instance"], 0) + 1
    for r in reports:
        inst = r.get("instance")
        counts = r.get("counts")
        if not inst or not isinstance(counts, dict):
            continue
        counts = r["counts"] = dict(counts)  # not the input bundle's own
        if r["connector"] == "resolver" and "unresolved" in counts:
            still = open_by_inst.get(inst, [])
            counts["unresolved"] = len(still)
            if found_elsewhere.get(inst):
                counts["resolvedOnOtherStacks"] = found_elsewhere[inst]
            examples = sorted(
                {f"{x.target.type}:{x.target.name}" for x in still if x.origin != "spl"}
            )[:10]
            r.pop("message", None)
            if examples:
                r["message"] = "unresolved targets include " + ", ".join(examples)
        elif r["connector"] == "lineage" and "brokenReferences" in counts:
            counts["brokenReferences"] = broken.get(inst, 0)
            counts["objectsWithIssues"] = with_issues.get(inst, 0)


@bulk
def merge_bundles(
    bundles: list[tuple[str, dict[str, Any]]],
    generated_at: datetime | None = None,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """``bundles`` is a list of (source label, bundle). Returns the merged bundle.
    ``previous``: the catalog this one replaces (versions, changes and their history,
    findings' first-seen dates)."""
    if len(bundles) < 2:
        raise MergeError("merge needs at least two bundles")
    instances: list[dict[str, Any]] = []
    owner: dict[str, str] = {}
    for label, b in bundles:
        if b.get("redaction"):
            raise MergeError(
                f"{label} is redacted; merge unredacted bundles, then redact the result"
            )
        expand_bundle(b)
        if not supported_version(b.get("schemaVersion")):
            raise MergeError(f"{label}: unsupported schema version {b.get('schemaVersion')}")
        for inst in b["instances"]:
            if inst["id"] in owner:
                raise MergeError(
                    f"instance id {inst['id']!r} appears in both {owner[inst['id']]} "
                    f"and {label}; build each instance with its own --instance"
                )
            owner[inst["id"]] = label
            instances.append(inst)
    # Merged catalogs among them (an earlier combine) take part as their instances had
    # them: stubs folded there are folded again below, not a fold over a fold.
    bundles = [(label, unfold(b)) for label, b in bundles]

    entities: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()
    reports: list[dict[str, Any]] = []
    open_refs: list[dict[str, Any]] = []
    glossary: dict[str, dict[str, Any]] = {}
    taxonomy: dict[str, dict[str, Any]] = {}
    domains: dict[str, dict[str, Any]] = {}
    structured: dict[str, dict[str, Any]] = {}
    products: dict[str, dict[str, Any]] = {}
    source = None
    for label, b in bundles:
        main = b["instances"][0]["id"] if b["instances"] else label
        for e in b["entities"]:
            if e["id"] in seen_ids:
                raise MergeError(f"entity {e['id']} appears in more than one bundle")
            seen_ids.add(e["id"])
            entities.append(_own(e))
        for edge in b["edges"]:
            if edge["type"] == "sameMachine":
                continue  # matched again below
            if _key(edge) not in edge_keys:
                edge_keys.add(_key(edge))
                edges.append(edge)
        for r in b.get("ingestionReport", []):
            if r["connector"] in ("governance", "merge"):
                continue  # recomputed below
            reports.append({**r, "instance": r.get("instance", main)})
        open_refs.extend(b.get("references", []))
        for t in b.get("glossary", []):
            glossary.setdefault(t["term"].lower(), t)
        for c in b.get("classifications", []):
            taxonomy.setdefault(c["name"], c)
        for sp in b.get("structuredProperties", []):
            structured.setdefault(sp["id"], sp)
        for dom in b.get("domains", []):
            domains.setdefault(dom["name"], dom)
        for prod in b.get("dataProducts", []):
            if prod["name"] in products:  # the same product annotated in several bundles
                merged_assets = set(products[prod["name"]]["assets"]) | set(prod["assets"])
                products[prod["name"]]["assets"] = sorted(merged_assets)
            else:
                products[prod["name"]] = {**prod, "assets": list(prod["assets"])}
        source = source or b.get("annotationSource")

    # Machine-to-host links are matched again below, by today's rules: those a part brought
    # (perhaps by an older, looser rule) go.
    machine_type = {e["id"]: e["type"] for e in entities}
    stale = [
        edge
        for edge in edges
        if (
            edge["type"] == "feeds"
            and machine_type.get(edge["from"]) in MACHINE_TYPES
            and machine_type.get(edge["to"]) == "host"
        )
        # federated indexes to what they read on another stack: matched again below
        or is_federated_link(edge, machine_type)
    ]
    if stale:
        gone = {id(edge) for edge in stale}
        edges = [edge for edge in edges if id(edge) not in gone]
        edge_keys = {_key(edge) for edge in edges}

    # Relationships to an object no bundle has (a hand-edited or damaged part) go.
    dangling = sum(
        1 for edge in edges if edge["from"] not in seen_ids or edge["to"] not in seen_ids
    )
    if dangling:
        edges = [edge for edge in edges if edge["from"] in seen_ids and edge["to"] in seen_ids]
        edge_keys = {_key(edge) for edge in edges}

    # 0. fold observation-only index stubs into the configured index on another instance
    entities, edges, id_map, folded = _fold(entities, edges)
    if id_map:  # relationships moved onto the indexes
        edge_keys = {_key(edge) for edge in edges}

    # A sourcetype an input only declared (a stub of its build) gives way to the sourcetype
    # itself on another stack: the input's open reference links it there below.
    real = {
        e["name"]
        for e in entities
        if e["type"] == "sourcetype" and (e.get("properties") or {}).get("kind") != "declared"
    }
    stubs = {
        e["id"]
        for e in entities
        if e["type"] == "sourcetype"
        and (e.get("properties") or {}).get("kind") == "declared"
        and e["name"] in real
    }
    if stubs:
        entities = [e for e in entities if e["id"] not in stubs]
        edges = [x for x in edges if x["from"] not in stubs and x["to"] not in stubs]
        edge_keys = {_key(edge) for edge in edges}

    # One SOAR read through a search head's Mission Control and over its own REST API
    # counts once (soar_links); detections' Send to SOAR servers matched to SOAR instances.
    entities, edges, soar_ids, soar_scopes = link_soar(entities, edges, instances)
    if soar_ids:
        edge_keys = {_key(edge) for edge in edges}

    by_id = {e["id"]: e for e in entities}
    new_edges: list[dict[str, Any]] = []

    def add(edge: dict[str, Any]) -> None:
        if edge["from"] in by_id and edge["to"] in by_id and _key(edge) not in edge_keys:
            edge_keys.add(_key(edge))
            new_edges.append(edge)

    # 1. re-resolve references across instances. All are kept, resolved ones too, as their
    # instance made them (their object folded or not): the next merge resolves them again
    # (an instance built again comes back linked as before), and they go with their
    # instance when it is taken out.
    resolver = Resolver(entities, soar_scopes)
    kept_refs: list[dict[str, Any]] = []
    still_open = 0
    # Per instance: references still without a target, and those another stack resolved.
    open_by_inst: dict[str, list[Any]] = {}
    found_elsewhere: dict[str, int] = {}
    seen_refs: set[str] = set()
    for j in open_refs:
        ref = ref_from_json(j)
        as_json = ref_to_json(ref)
        text = json.dumps(as_json, sort_keys=True)
        if text in seen_refs:
            continue  # the same reference twice resolves the same way
        seen_refs.add(text)
        kept_refs.append(as_json)
        known_id = id_map.get(ref.known, ref.known)
        known_id = soar_ids.get(known_id, known_id)
        matches = resolver.candidates(ref.target, known_id)
        for m in matches:
            a, b = (known_id, m["id"]) if ref.known_is_from else (m["id"], known_id)
            if a != b:
                add({"from": a, "to": b, "type": ref.edge_type, "origin": ref.origin})
        if matches:
            known = by_id.get(known_id)
            lin = (known or {}).get("lineage") or {}
            label = f"{ref.target.type}:{ref.target.name}"
            if label in lin.get("unresolved", []):
                lin["unresolved"].remove(label)
                if not lin["unresolved"]:
                    lin.pop("unresolved")
                if not lin:
                    known.pop("lineage", None)
            if ref.target.type == "index" and ref.target.name in lin.get("maybeFederated", []):
                lin["maybeFederated"].remove(ref.target.name)
                if not lin["maybeFederated"]:
                    lin.pop("maybeFederated")
                if not lin:
                    known.pop("lineage", None)
        if not matches or ref.target.pattern:
            still_open += 1  # patterns stay open for further merges
        inst = (by_id.get(known_id) or {}).get("instance")
        if inst:
            if not matches:
                open_by_inst.setdefault(inst, []).append(ref)
            elif any(m.get("instance") != inst for m in matches):
                found_elsewhere[inst] = found_elsewhere.get(inst, 0) + 1
    _recount_unresolved(reports, entities, open_by_inst, found_elsewhere)

    # 2. machines to hosts, and to each other; deployment
    # servers in tiers
    for edge in link_hosts(entities, instances):
        add(edge)
    # the roles of one machine, matched by name
    for edge in link_same_machine(entities, instances):
        add(edge)
    # federated indexes to what they read on another stack of the catalog
    for edge in link_federated(entities, instances):
        add(edge)
    tier_edges = link_deployment_tiers(entities, instances)
    for edge in tier_edges:
        add(edge)

    # 3. searches to fields of sourcetypes they now reach on another instance
    for edge in link_fields(entities, [*edges, *new_edges]):
        add(edge)

    # 4. files rsyslog writes to the inputs that read them, worked out again with every
    # instance's inputs (a deployment server's apps for the syslog server, say)
    destinations = {e["id"] for e in entities if e["type"] == "rsyslogDestination"}
    if destinations:
        stale = [x for x in edges if x["from"] in destinations and x["type"] == "feeds"]
        if stale:
            edges = [x for x in edges if not (x["from"] in destinations and x["type"] == "feeds")]
            edge_keys.difference_update(_key(x) for x in stale)
        for edge in link_rsyslog(entities, [*edges, *new_edges], instances):
            add(edge)

    edges.extend(new_edges)
    # Grants re-resolved across instances: still not to indexes a role may not search.
    edges = drop_disallowed(entities, edges)
    # SOAR findings that cross instances (a detection's label on another stack's SOAR).
    if any(r["connector"] == "health" for r in reports):
        refresh_soar_health(entities, edges)
    if destinations:
        refresh_rsyslog_health(entities, edges)

    # 5. objects that gained consumers or producers elsewhere are no longer unused
    gained = {e["to"] for e in new_edges if e["type"] in (*CONSUMER_EDGES, "writes", "feeds")}
    revived = 0
    for eid in gained:
        u = by_id[eid].get("usage") or {}
        if u.pop("unused", None):
            u.pop("reason", None)
            u.pop("builtin", None)
            revived += 1

    ts = (generated_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    generated = ts.isoformat().replace("+00:00", "Z")
    entities.sort(key=lambda e: e["id"])
    merged: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": generated,
        "generator": {"name": "delvecat-ingest", "version": __version__},
        "instances": instances,
        "entities": entities,
        "edges": sorted(edges, key=lambda e: (e["from"], e["type"], e["to"])),
        "ingestionReport": reports,
        "mergedFrom": [
            {
                "instances": [i["id"] for i in b["instances"]],
                "generatedAt": b["generatedAt"],
                "source": _short(label),
            }
            for label, b in bundles
        ],
    }
    if glossary:
        merged["glossary"] = sorted(glossary.values(), key=lambda t: t["term"].lower())
    if taxonomy:
        merged["classifications"] = sorted(taxonomy.values(), key=lambda c: c["name"])
    if structured:
        merged["structuredProperties"] = sorted(structured.values(), key=lambda d: d["id"])
    if domains:
        merged["domains"] = sorted(domains.values(), key=lambda d: d["name"].lower())
    if products:
        for prod in products.values():  # assets may have been folded into other ids
            prod["assets"] = sorted({id_map.get(a, a) for a in prod["assets"]})
        merged["dataProducts"] = sorted(products.values(), key=lambda p: p["name"].lower())
    if source:
        merged["annotationSource"] = source
    if kept_refs:
        merged["references"] = kept_refs
    if folded:
        merged["folded"] = folded
    if previous is not None:
        merged["changes"] = apply_versions(entities, generated, previous)
        relationship_changes(merged["changes"], entities, merged["edges"], previous)
        if history := change_history(previous):
            merged["changeHistory"] = history
    if any(r["connector"] == "health" for r in merged["ingestionReport"]):
        if previous is not None:
            apply_health_history(merged, previous, generated)
        else:
            # No earlier merged catalog: the trend starts here. A part's own trend counts one
            # stack (and its last point is that part, built moments ago), so it is not this
            # catalog's: comparing with it would show every other stack's findings as new.
            # Findings keep the first-seen times their parts gave them.
            merged["healthHistory"] = [health_counts(merged["entities"], generated)]
    elif previous and previous.get("healthHistory"):
        merged["healthHistory"] = previous["healthHistory"]  # a partial build keeps the trend

    apply_governance(merged)
    apply_quality(merged)
    merged["ingestionReport"].append(
        {
            "connector": "merge",
            "status": "ok",
            "counts": {
                "bundles": len(bundles),
                "instances": len(instances),
                "crossInstanceEdges": len(new_edges),
                "foldedIndexes": len(id_map),
                "deploymentTierLinks": len(tier_edges),
                "openReferences": still_open,
                "noLongerUnused": revived,
                "danglingDropped": dangling,
            },
        }
    )
    return merged
