"""Checks that a catalog holds together before it is imported or published: every object
has an id of its own, a known type, a name and a listed instance; every relationship joins
two objects of the catalog with a known type. A catalog from a file or another stack is
not trusted to be well formed; the schema itself is not shipped with the app."""

from __future__ import annotations

from typing import Any

from .schema_types import EDGE_TYPES, ENTITY_TYPES


def integrity_problems(bundle: dict[str, Any], limit: int = 8) -> list[str]:
    """What is wrong, worst first and counted by kind (empty when it holds together)."""
    counts: dict[str, int] = {}
    examples: dict[str, str] = {}

    def problem(kind: str, example: str) -> None:
        counts[kind] = counts.get(kind, 0) + 1
        examples.setdefault(kind, example)

    instances: set[str] = set()
    for inst in bundle.get("instances") or []:
        iid = inst.get("id") if isinstance(inst, dict) else None
        if not isinstance(iid, str) or not iid:
            problem("instance without an id", repr(inst)[:80])
        elif iid in instances:
            problem("instance listed twice", iid)
        else:
            instances.add(iid)
    ids: set[str] = set()
    for e in bundle.get("entities") or []:
        if not isinstance(e, dict):
            problem("object that is not an object", repr(e)[:80])
            continue
        eid = e.get("id")
        if not isinstance(eid, str) or not eid:
            problem("object without an id", repr(e.get("name"))[:80])
            continue
        if eid in ids:
            problem("object id used twice", eid)
        ids.add(eid)
        if e.get("type") not in ENTITY_TYPES:
            problem("object of an unknown type", f"{eid} ({e.get('type')!r})")
        if not isinstance(e.get("name"), str) or not e["name"]:
            problem("object without a name", eid)
        if e.get("instance") not in instances:
            problem(
                "object of an instance the catalog does not list", f"{eid} ({e.get('instance')!r})"
            )
        if "properties" in e and not isinstance(e["properties"], dict):
            problem("object whose properties are not a set of fields", eid)
    for x in bundle.get("edges") or []:
        if not isinstance(x, dict):
            problem("relationship that is not an object", repr(x)[:80])
            continue
        if x.get("type") not in EDGE_TYPES:
            problem(
                "relationship of an unknown type",
                f"{x.get('from')} → {x.get('to')} ({x.get('type')!r})",
            )
        if x.get("from") not in ids or x.get("to") not in ids:
            problem(
                "relationship to an object the catalog does not have",
                f"{x.get('from')} → {x.get('to')}",
            )
    return [
        f"{n:,} {kind}{'' if n == 1 else ' (or more)'}, e.g. {examples[kind]}"
        for kind, n in sorted(counts.items(), key=lambda kv: -kv[1])
    ][:limit]
