"""Splunk Machine Learning Toolkit models (GET only): one ``mltkModel`` per model.

MLTK saves each model as a lookup file, ``__mlspl_<model>.mlmodel``, so the lookup
table files the lookup part lists (or this part, when that one did not run) name them,
with their app, owner and sharing; the files are never read. Where MLTK's own REST
endpoint for models answers (``/servicesNS/<user>/Splunk_ML_Toolkit/mltk/list_models``,
asked as the account running the build, so it lists the models that account can see),
the algorithm comes from it too (its ``algorithm``, ``algo`` or ``type``) and the kind of
model (``model_type``: mlspl, onnx), added to the
file's model of that name: only the name, app, owner, sharing, algorithm and kind
are kept (never its features or target, nor the file's contents).
Neither there (MLTK not installed, or Splunk Cloud refusing it): the part is skipped."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ...hidden_text import has_hidden_chars
from ...mltk import ALGORITHM, PART, TYPE, model_name, model_of_file
from ...model import ExtractResult
from ...splunk_rest import iter_entries
from ...transport import EndpointForbidden, EndpointNotFound
from .common import NS, Ctx, acl, add_ko, content

MLTK_APP = "Splunk_ML_Toolkit"
# The account the build runs as fills <user>; "nobody" when Splunk does not say.
MODELS_TEMPLATE = "/servicesNS/{user}/" + MLTK_APP + "/mltk/list_models"
MODELS = MODELS_TEMPLATE.format(user="nobody")
LOOKUP_FILES = f"{NS}/data/lookup-table-files"
# The lookup part's response to /data/lookup-table-files, shared through ctx.cache.
FILES_CACHE = "lookup-table-files"
_ALGO_KEYS = ("algorithm", "algo", "algo_name", "type")


def _algorithm(c: dict[str, Any]) -> str | None:
    for k in _ALGO_KEYS:
        v = c.get(k)
        if isinstance(v, str) and ALGORITHM.match(v.strip()) and not has_hidden_chars(v):
            return v.strip()
    return None


def _builder(ctx: Ctx) -> str:
    """The account this build runs as, for MLTK's per-user endpoint ("nobody" if unknown)."""
    try:
        entry = ctx.transport.get("/services/authentication/current-context")["entry"][0]
    except (EndpointNotFound, EndpointForbidden, KeyError, IndexError, TypeError):
        return "nobody"
    c = content(entry)
    name = c.get("username") or entry.get("name")
    if not isinstance(name, str) or not name.strip() or has_hidden_chars(name):
        return "nobody"
    return name.strip()


def models_path(ctx: Ctx) -> str:
    return MODELS_TEMPLATE.format(user=quote(_builder(ctx), safe=""))


def _models(ctx: Ctx) -> list[dict[str, Any]]:
    """MLTK's model list. A splunkd-style feed (``entry``) is read page by page; a plain
    list of models, or ``{"models": [...]}``, is taken as it is, each turned into an entry
    (name, acl from its app/owner/sharing, content with its algorithm)."""
    path = models_path(ctx)
    body = ctx.transport.get(path, {"output_mode": "json", "count": 0})
    if isinstance(body, dict) and "entry" in body:
        return list(iter_entries(ctx.transport, path, {"output_mode": "json"}))
    items = body.get("models") if isinstance(body, dict) else body
    out: list[dict[str, Any]] = []
    for m in items if isinstance(items, list) else []:
        if not isinstance(m, dict) or not isinstance(m.get("name"), str):
            continue
        a = m.get("acl")
        meta: dict[str, Any] = a if isinstance(a, dict) else m
        out.append(
            {
                "name": m["name"],
                "acl": {
                    k: meta.get(k) for k in ("app", "owner", "sharing") if meta.get(k) is not None
                },
                "content": {k: m[k] for k in _ALGO_KEYS if k in m},
                "updated": m.get("updated"),
            }
        )
    return out


# MLTK's kind of model (mlspl: trained with fit; onnx: uploaded, never trained by a search).
_MODEL_TYPE = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


def _model_type(c: dict[str, Any]) -> str | None:
    v = c.get("model_type")
    return (
        v.strip().lower() if isinstance(v, str) and _MODEL_TYPE.match(v.strip().lower()) else None
    )


def _lookup_files(ctx: Ctx) -> list[dict[str, Any]]:
    files = ctx.cache.get(FILES_CACHE)
    if files is None:
        files = list(iter_entries(ctx.transport, LOOKUP_FILES))
        ctx.cache[FILES_CACHE] = files
    return files


def extract_mltk_models(ctx: Ctx, out: ExtractResult) -> int:
    """Models from their files, with the algorithm MLTK's REST endpoint names where it
    answers, and the models only that endpoint lists. Skipped (EndpointNotFound /
    EndpointForbidden) when neither has any."""
    refused: Exception | None = None
    rest: list[dict[str, Any]] | None
    files: list[dict[str, Any]] | None
    try:
        rest = _models(ctx)
    except (EndpointNotFound, EndpointForbidden) as exc:
        rest, refused = None, exc
    try:
        files = _lookup_files(ctx)
    except (EndpointNotFound, EndpointForbidden) as exc:
        files, refused = None, refused or exc
    if rest is None and files is None and refused is not None:
        raise refused  # MLTK is not here, or its models may not be listed: skipped
    # The model files first: their app, owner and sharing are where MLTK saved the model.
    # MLTK's REST only adds the algorithm to the file of that name (in its app, else the
    # only one), so a REST entry whose app or ACL differs from the file's (MLTK's own app,
    # say) is never a second object; a REST model with no file is one of its own.
    found: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
    by_name: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[Any, Any, str]] = set()
    for e in files or []:
        name = model_of_file(e.get("name"))
        if not name or has_hidden_chars(name):
            continue
        app, owner, sharing = acl(e)
        key = (app, owner if sharing == "user" else None, name)
        if key in seen:
            continue
        seen.add(key)
        props: dict[str, Any] = {"source": "lookupFile", "file": e["name"]}
        found.append((e, name, props))
        by_name.setdefault(name, []).append({"app": app, "props": props})
    for e in rest or []:
        name = model_name(str(e.get("name") or ""))
        if not name or has_hidden_chars(name):
            continue
        algo = _algorithm(content(e))
        kind = _model_type(content(e))
        same = by_name.get(name, [])
        here = [f for f in same if f["app"] == acl(e)[0]] or (same if len(same) == 1 else [])
        if same:
            for f in here:
                if algo:
                    f["props"].setdefault("algorithm", algo)
                if kind:
                    f["props"].setdefault("modelType", kind)
            continue
        app, owner, sharing = acl(e)
        key = (app, owner if sharing == "user" else None, name)
        if key in seen:
            continue
        seen.add(key)
        found.append(
            (
                e,
                name,
                {
                    "source": "mltkRest",
                    **({"algorithm": algo} if algo else {}),
                    **({"modelType": kind} if kind else {}),
                },
            )
        )
    for entry, name, props in found:
        # Only these: never the file's path (a user's folder names them), nor its contents.
        add_ko(
            ctx,
            out,
            TYPE,
            {
                "name": name,
                "acl": entry.get("acl") or {},
                "updated": entry.get("updated"),
                "content": {"disabled": content(entry).get("disabled", False)},
            },
            name=name,
            properties=props,
            fingerprinted=False,
        )
    n = len(found)
    return n


__all__ = ["MODELS", "MODELS_TEMPLATE", "PART", "extract_mltk_models", "models_path"]
