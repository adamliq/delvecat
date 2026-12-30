"""Turn name-based references into edges once every entity is known."""

from __future__ import annotations

import fnmatch
from collections import defaultdict
from typing import Any

from .model import GLOBAL_TYPES, Ref, Target, edge

# SOAR objects: matched within one SOAR (the one a detection sends to, or its own) when
# the catalog knows which; playbooks and custom functions also by ``repo/name``.
SOAR_TYPES = frozenset({"soarLabel", "soarPlaybook", "soarCustomFunction", "soarAsset", "soarApp"})
REPO_TYPES = frozenset({"soarPlaybook", "soarCustomFunction"})
# Splunk matches index=, sourcetype=, source= and host= values whatever their case, so a
# search's index=Web reads the index "web".
CASELESS_TYPES = frozenset({"index", "sourcetype", "source", "host"})


def _soar_best(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Of objects of one name on one SOAR: an active one first, then the local repository's."""
    return sorted(
        candidates,
        key=lambda e: (
            bool(e.get("disabled")) or (e.get("properties") or {}).get("active") is False,
            (e.get("properties") or {}).get("repository") != "local",
            e["id"],
        ),
    )[0]


def splunk_wildcard_match(pattern: str, name: str, *, ignore_case: bool = False) -> bool:
    """Splunk index wildcards: ``*`` does not match internal (``_``-prefixed) indexes.
    ``ignore_case``: as Splunk compares search-term values (index=Web*)."""
    if name.startswith("_") and not pattern.startswith("_"):
        return False
    if ignore_case:
        return fnmatch.fnmatchcase(name.lower(), pattern.lower())
    return fnmatch.fnmatchcase(name, pattern)


def sharing_rank(e: dict[str, Any]) -> int:
    """Of visible objects of one name in one app, the one Splunk uses comes first: the
    owner's private one, then the app's, then a globally shared one."""
    return {"user": 0, "app": 1}.get(e.get("sharing") or "", 2)


class Resolver:
    """``scopes``: the SOAR instance references from an object (by its id) or from an
    instance (by instance id) prefer (soar_links.soar_scopes)."""

    def __init__(self, entities: list[dict[str, Any]], scopes: dict[str, str] | None = None):
        self._by_name: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self._by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        # Lower-cased names of CASELESS_TYPES, tried when the exact name is not found.
        self._by_lower: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self._scopes = scopes or {}
        for e in entities:
            self._by_name[(e["type"], e["name"])].append(e)
            self._by_type[e["type"]].append(e)
            if e["type"] in CASELESS_TYPES:
                self._by_lower[(e["type"], e["name"].lower())].append(e)
            if e["type"] in REPO_TYPES and (repo := (e.get("properties") or {}).get("repository")):
                self._by_key[(e["type"], f"{repo}/{e['name']}")].append(e)
            elif e["type"] == "dataModelDataset":
                # Searches name a dataset Model.Root.Child, or Model.Child alone, in any case.
                p = e.get("properties") or {}
                keys = {e["name"].lower(), f"{p.get('dataModel')}.{p.get('datasetName')}".lower()}
                for k in keys:
                    self._by_key[(e["type"], k)].append(e)

    def _soar(self, target: Target, known: str | None) -> list[dict[str, Any]]:
        """A SOAR object by name: ``repo/name`` first, else the bare name; on the SOAR the
        referring object sends to, else its own instance's, else every SOAR's; one
        playbook or custom function per SOAR (an active one first)."""
        found = self._by_key.get((target.type, target.name), [])
        if not found:
            name = target.name
            if target.type in REPO_TYPES and "/" in name:
                name = name.rpartition("/")[2]
            found = self._by_name.get((target.type, name), [])
        if not found:
            return []
        if known:
            inst = known.split(":", 1)[0]
            for want in (self._scopes.get(known), self._scopes.get(inst), inst):
                if want:
                    here = [e for e in found if e.get("instance") == want]
                    if here:
                        found = here
                        break
        if target.type not in REPO_TYPES or len(found) <= 1:
            return found
        by_inst: dict[Any, list[dict[str, Any]]] = defaultdict(list)
        for e in found:
            by_inst[e.get("instance")].append(e)
        return [_soar_best(group) for group in by_inst.values()]

    def candidates(self, target: Target, known: str | None = None) -> list[dict[str, Any]]:
        if target.type in SOAR_TYPES and not target.pattern:
            return self._soar(target, known)
        if target.type == "mltkModel":  # MLTK's own lookup of [app:]<model> (mltk.py)
            from .mltk import visible_models

            return visible_models(self._by_name, target)
        if target.pattern and any(c in target.name for c in "*?"):
            return [
                e
                for e in self._by_type.get(target.type, [])
                if splunk_wildcard_match(
                    target.name, e["name"], ignore_case=target.type in CASELESS_TYPES
                )
            ]
        found = (
            self._by_key.get((target.type, target.name.lower()), [])
            if target.type == "dataModelDataset"
            else self._by_name.get((target.type, target.name), [])
        )
        if not found and target.type in CASELESS_TYPES:
            found = self._by_lower.get((target.type, target.name.lower()), [])
        if target.visible_only and target.type not in GLOBAL_TYPES:

            def visible(e: dict[str, Any]) -> bool:
                if e.get("sharing") == "user":
                    return e.get("app") == target.app and e.get("owner") == target.owner
                return e.get("app") == target.app or e.get("sharing") in ("global", "system")

            seen = [e for e in found if visible(e)]
            same_app = sorted((e for e in seen if e.get("app") == target.app), key=sharing_rank)
            return (same_app or seen)[:1]
        if target.type in GLOBAL_TYPES or len(found) <= 1:
            return found
        # Knowledge objects: Splunk prefers the current app, then globally shared objects.
        same_app = [e for e in found if e.get("app") == target.app]
        if same_app:
            return same_app[:1]
        shared = [e for e in found if e.get("sharing") in ("global", "system")]
        return (shared or found)[:1]

    def resolve(self, refs: list[Ref]) -> tuple[list[dict[str, Any]], list[Ref]]:
        edges: list[dict[str, Any]] = []
        unresolved: list[Ref] = []
        for ref in refs:
            matches = self.candidates(ref.target, ref.known)
            if not matches:
                unresolved.append(ref)
            for m in matches:
                a, b = (ref.known, m["id"]) if ref.known_is_from else (m["id"], ref.known)
                if a != b:
                    edges.append(edge(a, b, ref.edge_type, ref.origin))
        return edges, unresolved
