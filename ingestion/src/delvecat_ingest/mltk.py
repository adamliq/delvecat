"""Splunk Machine Learning Toolkit (MLTK) models: what the SPL of searches does with them,
the models trained by a search that have no file yet, and the checks on both.

MLTK keeps each model as a lookup file named ``__mlspl_<model>.mlmodel`` in the app (or
the user's folder) it was saved to; only the file's name and metadata are read, never
its contents. In SPL:

- ``| fit <Algorithm> ... into [app:]<model>`` trains (writes) the model,
- ``| apply [app:]<model>`` applies (reads) it,
- ``| summary [app:]<model>`` shows what it learned (uses it).

``app:`` saves or finds the model shared in the search's app instead of the user's own
folder: it is not part of the model's name. Without it, ``fit`` saves the user's private
model (in the search's app) and ``apply`` finds that one first, then one the app shares,
then a globally shared one; with it, only the shared ones. SPL references keep the prefix
(``app:<model>``) so the resolver can tell them apart (``pick_visible``).

Checks (``model_checks``): a search that applies a model no search trains and no file is
there for (``mltkModelMissing``), and a model whose training searches are all disabled
while an enabled search applies it (``mltkModelStale``). A model no search applies is
flagged unused (``unused_reason``), as other objects nothing uses.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .model import Ref, fqn
from .model import edge as make_edge

TYPE = "mltkModel"
PART = "mltkModels"
# How MLTK names a model's lookup file.
# MLTK saves a model as __mlspl_<model>.mlmodel (an ONNX model as <model>.onnx.mlmodel;
# older versions as <model>.csv).
_FILE = re.compile(r"^__mlspl_(?P<name>[^/\\]+?)(?:\.onnx)?\.(?:mlmodel|csv)$", re.IGNORECASE)
# A model name: what MLTK accepts (letters, digits, _ . -), not a $token$.
_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")
ALGORITHM = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,99}$")
# The searches whose checks look at the models they apply.
SEARCH_TYPES = ("savedSearch", "correlationSearch", "dashboard", "panel")
# The searches that run as their owner: their owner's private models are theirs to use.
OWNER_RUN_TYPES = ("savedSearch", "correlationSearch", "adhocSearch")
SHARED = "app:"


def model_of_file(file_name: Any) -> str | None:
    """The model a lookup file holds (``__mlspl_churn.mlmodel``, ``__mlspl_churn.onnx.mlmodel``
    and ``__mlspl_churn.csv`` hold ``churn``); None for any other file."""
    if not isinstance(file_name, str):
        return None
    m = _FILE.match(file_name)
    return m.group("name") if m and _NAME.match(m.group("name")) else None


def model_name(value: str | None) -> str | None:
    """A model as SPL names it, without the ``app:`` prefix; None when it is not a name
    (empty, a token, odd characters)."""
    if not value:
        return None
    v = value.strip().strip("\"'")
    if v.lower().startswith("app:"):
        v = v[4:]
    return v if _NAME.match(v) else None


def spl_ref(value: str | None) -> str | None:
    """A model as an SPL reference keeps it: ``app:<model>`` for the app-shared one,
    ``<model>`` for the user's own; None when it is not a name."""
    name = model_name(value)
    if name is None:
        return None
    shared = str(value).strip().strip("\"'").lower().startswith(SHARED)
    return f"{SHARED}{name}" if shared else name


def split_ref(value: str) -> tuple[bool, str]:
    """(whether it names the app-shared model, the model's name) of an SPL reference."""
    if value.lower().startswith(SHARED):
        return True, value[len(SHARED) :]
    return False, value


def fit_target(args: str) -> tuple[str | None, str | None]:
    """The (algorithm, model reference) of a ``fit`` command's arguments; the model is
    None when it is not saved (no ``into``). The word after the last ``into``."""
    words = [w.strip("[]") for w in args.split()]
    algo = words[0] if words and ALGORITHM.match(words[0]) else None
    into = None
    for i, w in enumerate(words[:-1]):
        if w.lower() == "into" and words[i + 1].lower() != "into":
            into = words[i + 1]
    return algo, spl_ref(into)


def first_arg(args: str) -> str | None:
    """The model ``apply`` and ``summary`` name: their first argument."""
    words = args.split()
    return spl_ref(words[0]) if words else None


def algorithms_trained(spl: Any, resolve: Any = None) -> dict[str, str]:
    """{model: algorithm} for every ``| fit ... into`` of a search's SPL, its macros
    expanded with ``resolve`` (a MacroLibrary resolver) when given."""
    out: dict[str, str] = {}
    if not isinstance(spl, str):
        return out
    if resolve is not None and "`" in spl:
        from .spl import expand_macros

        spl = expand_macros(spl, resolve)[0]
    if "fit" not in spl.lower():
        return out
    for m in re.finditer(r"(?i)(?:^|\|)\s*fit\s+([^|\]]*)", spl):
        algo, model = fit_target(m.group(1))
        if algo and model:
            out.setdefault(split_ref(model)[1], algo)
    return out


def trainer_algorithms(e: dict[str, Any], macros: Any) -> dict[str, str]:
    """{model: algorithm} every search an object holds trains (macros expanded)."""
    from .lineage import _spl_sources

    app = e.get("app")
    owner = e.get("owner") if e.get("sharing") == "user" else None
    resolve = macros.resolver(app, owner) if macros is not None else None
    out: dict[str, str] = {}
    for spl, _, _ in _spl_sources(e):
        for k, v in algorithms_trained(spl, resolve).items():
            out.setdefault(k, v)
    return out


def run_owner(e: dict[str, Any]) -> str | None:
    """Whose private models a search's ``apply <model>`` finds: the owner a saved search
    or detection runs as, a private dashboard's owner; None when not known (a shared
    dashboard runs as whoever views it)."""
    if e["type"] in OWNER_RUN_TYPES or e.get("sharing") == "user":
        return e.get("owner") or None
    return None


def pick_visible(
    found: list[dict[str, Any]], app: str | None, owner: str | None, shared: bool
) -> list[dict[str, Any]]:
    """Of models of one name, the one a search in ``app`` run by ``owner`` gets, as MLTK
    looks it up: without ``app:`` the owner's private model in the app first, then the
    app's shared one, then a globally shared one; with ``app:`` only the shared ones.
    Another user's private model, or a model only shared in another app, is not seen."""
    tiers = []
    if not shared and owner:
        tiers.append(
            [
                e
                for e in found
                if e.get("sharing") == "user" and e.get("app") == app and e.get("owner") == owner
            ]
        )
    tiers.append([e for e in found if e.get("sharing") != "user" and e.get("app") == app])
    tiers.append([e for e in found if e.get("sharing") in ("global", "system")])
    for tier in tiers:
        if tier:
            return sorted(tier, key=lambda e: e["id"])[:1]
    return []


def visible_models(by_name: Any, target: Any) -> list[dict[str, Any]]:
    """The Resolver's candidates for an SPL reference to a model (``pick_visible``)."""
    shared, name = split_ref(target.name)
    return pick_visible(by_name.get((TYPE, name), []), target.app, target.owner, shared)


def _is_model_ref(r: Ref) -> bool:
    return r.target.type == TYPE and not r.target.pattern and "$" not in r.target.name


def runtime_models(
    entities: list[dict[str, Any]], unresolved: list[Ref], listed: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[Ref]]:
    """Models an enabled search trains that have no file yet: objects of their own (source
    ``trainingSearch``), so the searches that apply them link to them instead of reporting
    a broken reference. Each is saved where ``fit`` saves it: shared in the search's app
    with ``into app:<model>``, else private to the user the search runs as. A disabled
    search trains nothing: a model only it would train is missing for its appliers.
    ``listed``: whether the build read the models (the MLTK part ran); without that, a
    reference to a model not found is not judged and is dropped.
    Returns (new models, edges, the references still unresolved)."""
    by_id = {e["id"]: e for e in entities}
    writers: dict[tuple[str, str, str | None, str], list[str]] = defaultdict(list)
    for r in unresolved:
        e = by_id.get(r.known)
        if not _is_model_ref(r) or r.edge_type != "writes" or e is None or e.get("disabled"):
            continue
        shared, name = split_ref(r.target.name)
        owner = None if shared else r.target.owner
        writers[(e["instance"], r.target.app or "search", owner, name)].append(r.known)
    macros = None
    if writers:
        from .lineage import MacroLibrary

        macros = MacroLibrary(entities)
    made: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for (instance, app, owner, name), ids in sorted(writers.items(), key=lambda kv: str(kv[0])):
        first = by_id[sorted(ids)[0]]
        algo = trainer_algorithms(first, macros).get(name)
        props: dict[str, Any] = {"source": "trainingSearch"}
        if algo:
            props["algorithm"] = algo
        sharing = "user" if owner else "app"
        m: dict[str, Any] = {
            "id": fqn(instance, TYPE, name, app=app, owner=owner, sharing=sharing),
            "type": TYPE,
            "name": name,
            "product": "splunk",
            "instance": instance,
            "app": app,
            "sharing": sharing,
            "description": "Trained by a search (fit ... into); no model file yet.",
            "properties": props,
        }
        if owner:
            m["owner"] = owner
        made[(instance, name)].append(m)
    edges: list[dict[str, Any]] = []
    remaining: list[Ref] = []
    for r in unresolved:
        if not _is_model_ref(r):
            remaining.append(r)
            continue
        e = by_id.get(r.known)
        shared, name = split_ref(r.target.name)
        hit = (
            pick_visible(made.get((e["instance"], name), []), r.target.app, r.target.owner, shared)
            if e
            else []
        )
        if hit:
            a, b = (r.known, hit[0]["id"]) if r.known_is_from else (hit[0]["id"], r.known)
            edges.append(make_edge(a, b, r.edge_type, r.origin or "spl"))
        elif listed:
            remaining.append(r)
    return [m for ms in made.values() for m in ms], edges, remaining


def fill_algorithms(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    """A model with no algorithm (its file says nothing): the one its training search's
    ``fit`` names."""
    models = {
        e["id"]: e
        for e in entities
        if e["type"] == TYPE and not (e.get("properties") or {}).get("algorithm")
    }
    if not models:
        return
    from .lineage import MacroLibrary

    by_id = {e["id"]: e for e in entities}
    macros = MacroLibrary(entities)
    for x in edges:
        m = models.get(x["to"])
        if m is None or x["type"] != "writes" or x["from"] not in by_id:
            continue
        algo = trainer_algorithms(by_id[x["from"]], macros).get(m["name"])
        if algo:
            m.setdefault("properties", {})["algorithm"] = algo
            models.pop(x["to"], None)


def _names(es: list[dict[str, Any]], limit: int = 3) -> str:
    names = sorted({e.get("displayName") or e["name"] for e in es})
    more = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {more} more" if more > 0 else "")


def model_checks(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    """Health findings on MLTK models and the searches that apply them, by object id."""
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    for e in entities:
        if e["type"] not in SEARCH_TYPES or e.get("disabled"):
            continue
        gone = [
            r.partition(":")[2]
            for r in (e.get("lineage") or {}).get("unresolved") or []
            if r.startswith(f"{TYPE}:")
        ]
        if gone:
            one = len(gone) == 1
            found[e["id"]].append(
                {
                    "check": "mltkModelMissing",
                    "status": "critical" if e["type"] == "correlationSearch" else "warning",
                    "message": f"Applies (apply or summary) the MLTK model{'' if one else 's'} "
                    f"{', '.join(gone)}, which no enabled search it can see trains and no "
                    f"model file it can see is there for: the search fails with an error",
                }
            )
    models = {e["id"]: e for e in entities if e["type"] == TYPE}
    if not models:
        return found
    by_id = {e["id"]: e for e in entities}
    trainers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    appliers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in edges:
        if x["to"] not in models or x["from"] not in by_id:
            continue
        if x["type"] == "writes":
            trainers[x["to"]].append(by_id[x["from"]])
        elif x["type"] == "reads":
            appliers[x["to"]].append(by_id[x["from"]])
    for mid, m in models.items():
        train, use = (
            trainers.get(mid, []),
            [a for a in appliers.get(mid, []) if not a.get("disabled")],
        )
        if m.get("disabled") or not train or not use or any(not t.get("disabled") for t in train):
            continue
        found[mid].append(
            {
                "check": "mltkModelStale",
                "status": "warning",
                "message": f"Its training search{'' if len(train) == 1 else 'es'} "
                f"{_names(train)} {'is' if len(train) == 1 else 'are'} disabled while "
                f"{_names(use)} still appl{'ies' if len(use) == 1 else 'y'} it: the model is "
                "no longer retrained and its results get out of date",
            }
        )
    return found


def applied_models(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> set[str]:
    """Models some search applies (``apply``): the others are unused."""
    models = {e["id"] for e in entities if e["type"] == TYPE}
    if not models:
        return set()
    return {x["to"] for x in edges if x["type"] == "reads" and x["to"] in models}


UNUSED_REASON = "MLTK model no saved search, dashboard or ad-hoc search applies"
