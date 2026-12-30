"""Derive lineage from SPL wherever it appears in the catalog.

Runs after extraction on the merged entities. For each object holding SPL it
expands macros (using the catalogued macro definitions, with Splunk's
visibility rules), analyzes the search, and emits references that the resolver
turns into ``reads`` / ``writes`` / ``uses`` edges with origin ``spl``.

Diagnostics go to ``entity["lineage"]`` (not part of the content hash):
``implicitIndex``, ``dynamic``, ``unresolved`` (filled in after resolution)
and ``warnings``, plus field-level lineage in ``fields`` (see
:mod:`spl_fields`), which :mod:`fields` turns into ``readsField`` edges.
"""

from __future__ import annotations

import os
from collections import defaultdict
from typing import Any

from .mltk import run_owner
from .model import Ref, Target, fqn
from .model import edge as make_edge
from .resolve import sharing_rank
from .spl import SplAnalysis, analyze, eval_macro_spl

# Object types an SPL reference may point at; the resolver only matches visible ones.
KNOWLEDGE_TYPES = frozenset(
    {"macro", "lookup", "eventtype", "savedSearch", "dataModel", "searchCommand", "federatedIndex"}
)


def command_names(entities: list[dict[str, Any]]) -> frozenset[str]:
    """Names of the catalogued custom search commands. Only these become references:
    Splunk's own compiled commands (stats, eval...) are not catalogued."""
    return frozenset(e["name"] for e in entities if e["type"] == "searchCommand")


def add_command_refs(a: SplAnalysis, known: frozenset[str]) -> None:
    """Turn the commands a search runs into ``uses`` references to custom commands."""
    for name in a.commands & known:
        a.refs.add(("uses", "searchCommand", name, False))


def federated_refs(refs):
    """index=federated:<name> names a federated index (federated search), not an index."""
    out = set()
    for edge, target, name, pattern in refs:
        if target == "index" and name.lower().startswith("federated:"):
            out.add((edge, "federatedIndex", name, pattern))
        else:
            out.add((edge, target, name, pattern))
    return out


class MacroLibrary:
    """Macro lookup with Splunk visibility: same app first, then globally shared."""

    def __init__(self, entities: list[dict[str, Any]]):
        self._by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for e in entities:
            if e["type"] == "macro" and not e.get("disabled"):
                self._by_name[e["name"]].append(e)

    def visible(self, name: str, app: str | None, owner: str | None = None):
        candidates = self._by_name.get(name, [])
        # The owner's private macro first, then the app's, as Splunk picks them.
        for e in sorted(candidates, key=sharing_rank):
            if e.get("app") == app and (e.get("sharing") != "user" or e.get("owner") == owner):
                return e
        for e in candidates:
            if e.get("sharing") in ("global", "system"):
                return e
        return None

    def hidden_elsewhere(self, name: str) -> list[str]:
        return sorted({e.get("app") or "?" for e in self._by_name.get(name, [])})

    def resolver(self, app: str | None, owner: str | None):
        def resolve(name: str):
            e = self.visible(name, app, owner)
            if e is None:
                return None
            p = e.get("properties") or {}
            # isEval: Splunk evaluates the definition (expand_macros reads its result).
            return (
                str(p.get("definition") or ""),
                list(p.get("args") or []),
                bool(p.get("isEval")),
            )

        return resolve


SEARCH_TYPES = (
    "savedSearch",
    "correlationSearch",
    "adhocSearch",
    "dashboard",
    "panel",
    "workflowAction",
)


def _spl_sources(e: dict[str, Any]) -> list[tuple[str, bool, str]]:
    """(spl, is_fragment, label) for every search held by an entity."""
    p = e.get("properties") or {}
    t = e["type"]
    if t in ("savedSearch", "correlationSearch", "adhocSearch"):
        return [(p.get("search") or "", False, "search")]
    if t == "workflowAction" and p.get("search"):
        return [(p["search"], False, "search")]
    if t in ("eventtype",):
        return [(p.get("search") or "", True, "search")]
    if t == "dbOutput" and p.get("search"):
        return [(p["search"], False, "search")]
    if t == "macro":
        if p.get("isEval"):  # what it reads is in the result of its expression
            return [(eval_macro_spl(p.get("definition") or ""), True, "definition")]
        return [(p.get("definition") or "", True, "definition")]
    if t == "dataModel":
        return [
            (d.get("constraint") or "", True, f"dataset {d.get('name')}")
            for d in p.get("datasets") or []
            if d.get("constraint")
        ]
    if t in ("dashboard", "panel"):
        out = []
        for s in p.get("searches") or []:
            label = f"panel {s.get('title') or s.get('id') or '?'}"
            if s.get("kind") == "inline":
                out.append((s.get("query") or "", False, label))
            elif s.get("kind") == "postProcess" and s.get("query"):
                out.append((s["query"], True, label))
        return out
    return []


# What a drilldown's SPL refers to that matters for it: not what it would write, nor the
# commands and REST endpoints it runs (the detection's own lineage covers those).
_DRILLDOWN_TARGETS = ("index", "sourcetype", "dataModel", "lookup", "macro", "savedSearch")


def _drilldown_refs(
    e: dict[str, Any], macros: MacroLibrary, app: str | None, owner: str | None
) -> tuple[list[Ref], list[str]]:
    """``drillsInto`` references from the ES drilldown searches of a detection: kept apart
    from what the detection itself reads, so a drilldown never makes it look like the
    detection depends on that data. Also returns the macros the drilldowns name that cannot
    be found (``lineage.drilldownUnresolved``)."""
    from .drilldown import drilldown_id

    drilldowns = (e.get("properties") or {}).get("drilldowns") or []
    if e["type"] not in ("savedSearch", "correlationSearch") or not drilldowns:
        return [], []
    out: set[tuple[str, str, bool]] = set()
    each: list[Ref] = []
    missing: list[str] = []
    for i, d in enumerate(drilldowns):
        if d.get("disabled"):  # not offered to the analyst
            continue
        a = analyze(str(d.get("search") or ""), macros.resolver(app, owner))
        own: set[tuple[str, str, bool]] = set()
        for edge_type, target, name, pattern in federated_refs(a.refs):
            if edge_type != "writes" and target in _DRILLDOWN_TARGETS and "$" not in name:
                own.add((target, name, pattern))
        out |= own
        # The drilldown's own object (drilldown_objects) drills into what it reads too.
        each.extend(
            Ref(
                drilldown_id(e, i),
                Target(t, n, app, pattern, visible_only=t in KNOWLEDGE_TYPES, owner=owner),
                "drillsInto",
                origin="spl",
            )
            for t, n, pattern in sorted(own)
        )
        for m in a.unresolved_macros:
            if not m.startswith("(") and f"macro:{m}" not in missing:
                missing.append(f"macro:{m}")
    return [
        *(
            Ref(
                e["id"],
                Target(t, n, app, pattern, visible_only=t in KNOWLEDGE_TYPES, owner=owner),
                "drillsInto",
                origin="spl",
            )
            for t, n, pattern in sorted(out)
        ),
        *each,
    ], missing


def _derive_one(
    e: dict[str, Any], macros: MacroLibrary, commands: frozenset[str]
) -> tuple[dict[str, Any], list[Ref]] | None:
    """Lineage of one object and the references its SPL makes (None: it has no SPL)."""
    refs: list[Ref] = []
    sources = _spl_sources(e)
    saved_refs = [  # <search ref="...">, in a dashboard or a prebuilt panel
        s["ref"]
        for s in (e.get("properties") or {}).get("searches") or []
        if e["type"] in ("dashboard", "panel") and s.get("kind") == "savedSearch" and s.get("ref")
    ]
    if not sources and not saved_refs:
        return None
    app, owner = e.get("app"), e.get("owner") if e.get("sharing") == "user" else None
    combined = SplAnalysis()
    # Keep warnings recorded during extraction (e.g. unparseable dashboard XML).
    combined.warnings.extend((e.get("lineage") or {}).get("warnings", []))
    # Splunk's own parse of searches the analyser could not follow (parser_assist).
    parsed = e.get("_parsedSpl") or {}
    for spl, fragment, label in sources:
        spl = parsed.get(spl, spl)
        a = analyze(spl, macros.resolver(app, owner), fragment=fragment)
        add_command_refs(a, commands)
        combined.merge(a)
        if a.implicit_index:
            combined.warnings.append(
                f"{label}: no index specified, so Splunk searches the user's default indexes"
            )
    for name in saved_refs:
        combined.refs.add(("reads", "savedSearch", name, False))

    for edge_type, target_type, name, pattern in sorted(federated_refs(combined.refs)):
        if e["type"] == "macro" and target_type == "macro" and name == e["name"]:
            continue
        if e["type"] == "adhocSearch" and pattern and name.strip("_") in ("*", ""):
            continue  # "index=*" typed at the search bar says nothing about which index
        refs.append(
            Ref(
                e["id"],
                Target(
                    target_type,
                    name,
                    app,
                    pattern,
                    visible_only=target_type in KNOWLEDGE_TYPES,
                    # An MLTK model: the private one of the user the search runs as.
                    owner=run_owner(e) if target_type == "mltkModel" else owner,
                ),
                edge_type,
                origin="spl",
            )
        )
    drill_refs, drill_missing = _drilldown_refs(e, macros, app, owner)
    refs.extend(drill_refs)
    unresolved = [f"macro:{m}" for m in combined.unresolved_macros if not m.startswith("(")]
    for m in combined.unresolved_macros:
        if m.startswith("("):
            combined.warnings.append(m.strip("()"))
        elif apps := macros.hidden_elsewhere(m):
            combined.warnings.append(
                f"macro {m} exists in {', '.join(apps)} but is not shared with {app}"
            )
    lineage: dict[str, Any] = {}
    if combined.implicit_index and e["type"] in (
        "savedSearch",
        "adhocSearch",
        "correlationSearch",
        "dashboard",
        "workflowAction",
    ):
        lineage["implicitIndex"] = True
    if combined.dynamic and e["type"] in ("dashboard", "panel", "workflowAction"):
        lineage["dynamic"] = True
    if unresolved:
        lineage["unresolved"] = unresolved
    if drill_missing:
        lineage["drilldownUnresolved"] = drill_missing
    warnings = [
        w
        for w in combined.warnings
        if e["type"] in SEARCH_TYPES
        or "not shared" in w
        or "too deep" in w
        or "could not parse" in w
    ]
    if warnings:
        lineage["warnings"] = warnings
    if parsed:
        lineage["parsedBySplunk"] = True
    if combined.datasets:
        lineage["dataModelDatasets"] = sorted(combined.datasets)
        for name in lineage["dataModelDatasets"]:
            refs.append(
                Ref(
                    e["id"],
                    Target("dataModelDataset", name, app, visible_only=True, owner=owner),
                    "reads",
                    origin="spl",
                )
            )
    if combined.summaries_only and e["type"] in SEARCH_TYPES:
        lineage["summariesOnly"] = sorted(combined.summaries_only)
    if combined.commands and not all(fragment for _, fragment, _ in sources):
        lineage["commands"] = sorted(combined.commands)
    if combined.rest_endpoints:
        lineage["restEndpoints"] = sorted(combined.rest_endpoints)
    if combined.fields is not None and (combined.fields.used or combined.fields.outputs):
        lineage["fields"] = combined.fields.to_json()
    return lineage, refs


# Objects per job, and the number of objects with SPL from which jobs run in parallel
# processes (forked, so they share the catalog without copying it).
_JOB = 2000
_PARALLEL_FROM = 20000
_WORK: tuple[list[dict[str, Any]], MacroLibrary, frozenset[str]] | None = None


def _derive_range(span: tuple[int, int]) -> list[tuple[dict[str, Any], list[Ref]] | None]:
    assert _WORK is not None
    entities, macros, commands = _WORK
    return [_derive_one(e, macros, commands) for e in entities[span[0] : span[1]]]


def _workers() -> int:
    env = os.environ.get("DELVECAT_PROCESSES")
    if env:
        try:
            return max(1, int(env))
        except ValueError:
            return 1
    return os.cpu_count() or 1


def _derive_all(
    entities: list[dict[str, Any]], macros: MacroLibrary, commands: frozenset[str]
) -> list[tuple[dict[str, Any], list[Ref]] | None]:
    """Analyse every object's SPL; in parallel processes on large catalogs where the
    platform can fork (Linux, macOS), otherwise one after the other. Same results either
    way, in the same order. DELVECAT_PROCESSES=1 turns it off."""
    global _WORK
    workers = _workers()
    with_spl = sum(1 for e in entities if e.get("type") in SEARCH_TYPES)
    if workers > 1 and with_spl >= _PARALLEL_FROM:
        try:
            import multiprocessing as mp
            from concurrent.futures import ProcessPoolExecutor

            ctx = mp.get_context("fork")
            spans = [(i, min(len(entities), i + _JOB)) for i in range(0, len(entities), _JOB)]
            _WORK = (entities, macros, commands)
            try:
                with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
                    return [r for part in pool.map(_derive_range, spans) for r in part]
            finally:
                _WORK = None
        except (ValueError, OSError, RuntimeError, ImportError):
            pass  # no fork here, or no processes allowed: one after the other
    return [_derive_one(e, macros, commands) for e in entities]


def derive(entities: list[dict[str, Any]]) -> list[Ref]:
    """Analyze SPL on every entity; return references and set ``entity["lineage"]``."""
    macros = MacroLibrary(entities)
    commands = command_names(entities)
    refs: list[Ref] = []
    for e, result in zip(entities, _derive_all(entities, macros, commands)):
        if result is None:
            continue
        lineage, own = result
        e.pop("_parsedSpl", None)
        refs.extend(own)
        if lineage:
            e["lineage"] = lineage
        else:
            e.pop("lineage", None)
    _tables_for_dbxquery(entities, refs)
    rest_endpoints_called(entities, refs)
    return refs


def rest_endpoints_called(entities: list[dict[str, Any]], refs: list[Ref]) -> None:
    """Catalogue each REST endpoint a search calls with ``| rest`` on its stack (one object
    per endpoint), unless the build already has it (from the API calls part)."""
    from .rest_endpoints import sensitivity

    ids = {e["id"] for e in entities}
    for r in refs:
        if r.target.type != "restEndpoint":
            continue
        instance = r.known.split(":", 1)[0]
        eid = f"{instance}:restEndpoint:{r.target.name}"
        if eid not in ids:
            entities.append(rest_endpoint_entity(instance, r.target.name, sensitivity))
            ids.add(eid)


def rest_endpoint_entity(instance: str, key: str, sensitivity: Any) -> dict[str, Any]:
    sens = sensitivity(key)
    props: dict[str, Any] = {"path": key}
    if sens:
        props["exposes"], props["sensitivity"] = sens
    return {
        "id": f"{instance}:restEndpoint:{key}",
        "type": "restEndpoint",
        "name": key,
        "product": "splunk",
        "instance": instance,
        "properties": props,
    }


def _tables_for_dbxquery(entities: list[dict[str, Any]], refs: list[Ref]) -> None:
    """``dbxquery`` names tables that DB Connect's own configuration may not mention.
    Catalogue them under their connection so lineage can reach the database."""
    ids = {e["id"] for e in entities}
    for r in refs:
        if r.target.type != "externalTable":
            continue
        instance = r.known.split(":", 1)[0]
        connection, _, table = r.target.name.partition("/")
        conn_id = f"{instance}:dbConnection:{connection}"
        table_id = f"{instance}:externalTable:{r.target.name}"
        if conn_id in ids and table_id not in ids:
            entities.append(
                {
                    "id": table_id,
                    "type": "externalTable",
                    "name": r.target.name,
                    "displayName": table,
                    "product": "dbConnect",
                    "instance": instance,
                    "properties": {
                        "connection": connection,
                        "table": table,
                        "discoveredFrom": "dbxquery",
                    },
                }
            )
            ids.add(table_id)
            refs.append(
                Ref(conn_id, Target("externalTable", r.target.name), "contains", origin="spl")
            )


def _creates_lookup(r: Ref, by_id: dict[str, dict[str, Any]]) -> bool:
    # From SPL (outputlookup) or a search's settings (the lookup alert action).
    return (
        r.origin in ("spl", "config")
        and r.edge_type == "writes"
        and r.target.type == "lookup"
        and not r.target.pattern
        and r.known in by_id
        and "$" not in r.target.name
    )


def runtime_lookups(
    entities: list[dict[str, Any]], unresolved: list[Ref]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[Ref]]:
    """Lookups a search creates when it runs (``outputlookup`` to a file that does not
    exist yet): they become lookup objects of kind ``runtime``, created by those searches,
    and the searches that read them are linked to them instead of reporting a broken
    reference. Returns (new lookups, edges, the references still unresolved)."""
    by_id = {e["id"]: e for e in entities}
    writers: dict[tuple[str, str], list[str]] = {}
    for r in unresolved:
        if _creates_lookup(r, by_id):
            key = (by_id[r.known]["instance"], r.target.name)
            writers.setdefault(key, []).append(r.known)
    if not writers:
        return [], [], unresolved
    lookups: dict[tuple[str, str], dict[str, Any]] = {}
    for (instance, name), ids in writers.items():
        first = by_id[sorted(ids)[0]]
        lookups[(instance, name)] = {
            "id": fqn(instance, "lookup", name, app=first.get("app") or "search"),
            "type": "lookup",
            "name": name,
            "product": "splunk",
            "instance": instance,
            "app": first.get("app"),
            "description": "Created when a search runs (outputlookup or the lookup alert action);"
            " not a lookup file yet.",
            "properties": {"kind": "runtime", "createdBy": sorted(set(ids))},
        }
    edges: list[dict[str, Any]] = []
    remaining: list[Ref] = []
    for r in unresolved:
        e = by_id.get(r.known)
        lk = (
            lookups.get((e["instance"], r.target.name)) if e and r.target.type == "lookup" else None
        )
        if lk is None:
            remaining.append(r)
            continue
        edge_type = r.edge_type
        edges.append(make_edge(r.known, lk["id"], edge_type, r.origin or "spl"))
    return list(lookups.values()), edges, remaining


def transparent_providers(entities: Any) -> dict[str, list[str]]:
    """Federated providers in transparent mode, by instance: searches there name remote
    indexes without the federated: prefix, so an index not found here may be remote."""
    out: dict[str, list[str]] = {}
    for e in entities:
        p = e.get("properties") or {}
        if (
            e["type"] == "federatedProvider"
            and p.get("mode") == "transparent"
            and not e.get("disabled")
        ):
            out.setdefault(e["instance"], []).append(e["name"])
    return out


# Configuration that names a lookup part: (its type, the type it names).
CONFIG_LOOKUP_REFS = {
    ("lookup", "lookup"),
    ("lookup", "kvCollection"),
    ("automaticLookup", "lookup"),
}


def _config_unresolved(e: dict[str, Any] | None, ref: Ref, listed: dict[str, set[str]]) -> int:
    """A lookup definition whose file or collection, or an automatic lookup whose
    definition, is not there: noted like a search's missing object (``unresolved``)."""
    if e is None or e.get("disabled") or ref.target.pattern:
        return 0
    if (e["type"], ref.target.type) not in CONFIG_LOOKUP_REFS:
        return 0
    # Read where? The definition's file or collection; the automatic lookup's definition.
    seen = listed[ref.target.type if e["type"] == "lookup" else "definition"]
    if (e.get("instance") or "") not in seen:
        return 0
    lin = e.setdefault("lineage", {})
    label = f"{ref.target.type}:{ref.target.name}"
    lin.setdefault("unresolved", [])
    if label in lin["unresolved"]:
        return 0
    lin["unresolved"].append(label)
    return 1


def record_unresolved(entities_by_id: dict[str, dict[str, Any]], unresolved: list[Ref]) -> int:
    """Attach SPL references the resolver could not match to their entity. An index not
    found on an instance with a transparent federated provider is noted as possibly
    federated (``maybeFederated``), not as broken."""
    n = 0
    transparent = transparent_providers(entities_by_id.values())
    # What a lookup's configuration names (a definition's file or collection, an automatic
    # lookup's definition) is broken only where the build could list those: on an instance
    # whose lookup files (or collections) it read, Splunk always having some.
    listed: dict[str, set[str]] = {"lookup": set(), "kvCollection": set(), "definition": set()}
    for x in entities_by_id.values():
        if x["type"] == "kvCollection":
            listed["kvCollection"].add(x.get("instance") or "")
        elif x["type"] == "lookup":
            file = (x.get("properties") or {}).get("kind") == "file"
            listed["lookup" if file else "definition"].add(x.get("instance") or "")
    for ref in unresolved:
        if ref.origin != "spl":
            n += _config_unresolved(entities_by_id.get(ref.known), ref, listed)
            continue
        # Patterns may legitimately match nothing; written lookups appear on first run.
        if ref.target.pattern or ref.edge_type == "writes":
            continue
        if ref.target.type == "externalTable":  # tables are created on demand, see derive()
            continue
        if ref.target.type == "dataModelDataset":  # the data model's own reference says it
            continue
        e = entities_by_id.get(ref.known)
        if e is None:
            continue
        label = f"{ref.target.type}:{ref.target.name}"
        lin = e.setdefault("lineage", {})
        if ref.edge_type == "drillsInto":
            # A drilldown's missing target: the drilldown breaks, not the detection.
            if ref.target.type != "sourcetype" and not (
                ref.target.type == "index" and transparent.get(e.get("instance") or "")
            ):
                lin.setdefault("drilldownUnresolved", [])
                if label not in lin["drilldownUnresolved"]:
                    lin["drilldownUnresolved"].append(label)
            continue
        if ref.target.type == "sourcetype":
            # A sourcetype with no data seen (and no definition): worth knowing, not broken.
            lin.setdefault("noData", [])
            if ref.target.name not in lin["noData"]:
                lin["noData"].append(ref.target.name)
            continue
        if ref.target.type == "index" and transparent.get(e.get("instance") or ""):
            # Transparent federated search: the index may be on the remote deployment.
            lin.setdefault("maybeFederated", [])
            if ref.target.name not in lin["maybeFederated"]:
                lin["maybeFederated"].append(ref.target.name)
            continue
        lin.setdefault("unresolved", [])
        if label not in lin["unresolved"]:
            lin["unresolved"].append(label)
            n += 1
    return n


def declared_sourcetypes(
    entities: list[dict[str, Any]], unresolved: list[Ref]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[Ref]]:
    """Sourcetypes inputs declare (``sourcetype =`` on a HEC token, an add-on's input) that
    have no props.conf stanza and no events counted: objects of their own, kind
    ``declared``, so a cloud source can be followed past its input. Returns (new
    sourcetypes, input -> sourcetype edges, the references still unresolved)."""
    by_id = {e["id"]: e for e in entities}
    made: dict[tuple[str, str], dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    remaining: list[Ref] = []
    for r in unresolved:
        e = by_id.get(r.known)
        name = r.target.name
        if (
            e is None
            or e["type"] != "input"
            or r.target.type != "sourcetype"
            or not r.known_is_from
            or not name
            or "$" in name
            or r.target.pattern
        ):
            remaining.append(r)
            continue
        key = (e["instance"], name)
        st = made.get(key)
        if st is None:
            st = made[key] = {
                "id": fqn(e["instance"], "sourcetype", name),
                "type": "sourcetype",
                "name": name,
                "product": "splunk",
                "instance": e["instance"],
                "description": "Declared by an input; no props.conf settings and no events "
                "counted for it.",
                "properties": {"kind": "declared", "declaredBy": []},
            }
        st["properties"]["declaredBy"].append(e["name"])
        edges.append(make_edge(e["id"], st["id"], r.edge_type, "config"))
    for st in made.values():
        st["properties"]["declaredBy"] = sorted(set(st["properties"]["declaredBy"]))
    return list(made.values()), edges, remaining
