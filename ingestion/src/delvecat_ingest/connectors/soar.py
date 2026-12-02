"""Splunk SOAR connector (SOAR REST API, ``ph-auth-token`` header).

Endpoints: ``/rest/version``, ``/rest/playbook``, ``/rest/asset``, ``/rest/app``,
``/rest/custom_function`` (paged with ``page`` / ``page_size``; responses are
``{"count", "num_pages", "data": [...]}``). An asset's configuration is kept as its
``settings`` (:func:`asset_settings`) without its secrets: no setting the app marks as a
password, none named like a secret, key, token or credential, no masked value, no email
address; URLs without credentials or query. Where it connects and as whom are also read
on their own (:func:`asset_endpoint`).

Lineage: ES detection --triggers--> SOAR label --triggers--> playbook; asset uses app;
playbook uses the assets (and so apps) its action blocks run on. Those come from the
playbook's export (``/rest/playbook/<id>/export``, a gzipped tar of its editor JSON and
Python), of which only action, app and asset names are read: never the code, block
parameters or anything else in it.
Response shapes follow the SOAR REST API documentation and have not been checked
against a live SOAR server by this project yet.
"""

from __future__ import annotations

import ast
import io
import json
import re
import tarfile
from typing import Any
from urllib.parse import urlsplit

from ..model import ExtractResult, edge, fqn
from ..splunk_rest import as_bool
from ..transport import EndpointForbidden, EndpointNotFound
from .splunk import run_extractors
from .splunk.common import Ctx, add_global

PRODUCT = "soar"
PAGE_SIZE = 200


# Where an asset connects and as whom: the first of these configuration keys that is set.
_HOST_KEYS = ("server", "host", "hostname", "device", "address", "ip_address", "ip")
_URL_KEYS = ("base_url", "url", "endpoint", "server_url", "api_url", "instance_url", "uri")
_ACCOUNT_KEYS = ("username", "user", "user_name", "login", "account", "account_name")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Setting names that hold a secret: never kept, whatever their value.
_SECRET_SETTING = re.compile(
    r"(secret|passw|passwd|pwd|token|api_?key|apikey|credential|auth|private|passphrase|"
    r"cert|signature|cookie|session|(^|_)key$|_key_|^key)",
    re.I,
)
# A value that is a key or token whatever its setting is called: 32 or more key characters
# with letters and digits (a GUID, such as a client or tenant id, is kept).
_TOKEN_LIKE = re.compile(r"[A-Za-z0-9+/=_.\-]{32,}")
_GUID = re.compile(
    r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?"
)
# Setting names an app's configuration schema marks as passwords, per app id.
SECRET_CACHE = "soar-secret-settings"


def app_secret_settings(app: dict[str, Any]) -> set[str]:
    """The settings an app's configuration schema marks as passwords (data_type password)."""
    schema = app.get("configuration")
    if not isinstance(schema, dict):
        return set()
    return {
        str(k).lower()
        for k, v in schema.items()
        if isinstance(v, dict) and str(v.get("data_type") or "").lower() in ("password", "secret")
    }


def asset_settings(config: Any, secret: set[str] = frozenset(), depth: int = 0) -> Any:
    """An asset's configuration without its secrets: settings the app marks as passwords
    or named like a secret are left out, as are masked values (****), email addresses and
    the credentials and query of URLs. Other settings (tenant and client ids, timeouts,
    labels, polling limits) are kept as they are."""
    from .enterprise_security import source_url

    if depth > 4:
        return None
    if isinstance(config, dict):
        out = {}
        for k, v in config.items():
            name = str(k)
            if name.lower() in secret:
                continue
            # Named like a secret: left out, unless it is a switch (verify_cert: true).
            if _SECRET_SETTING.search(name) and not isinstance(v, bool):
                continue
            kept = asset_settings(v, secret, depth + 1)
            if kept is not None and kept != {} and kept != []:
                out[name] = kept
        return out
    if isinstance(config, list):
        return [x for x in (asset_settings(v, secret, depth + 1) for v in config) if x is not None]
    if isinstance(config, str):
        v = config.strip()
        if not v or "***" in v or "-----BEGIN" in v:  # masked, or a key or certificate
            return None
        if (
            _TOKEN_LIKE.fullmatch(v)
            and not _GUID.fullmatch(v)
            and re.search(r"\d", v)
            and re.search(r"[A-Za-z]", v)
        ):
            return None  # a long run of key characters: a key or token, whatever it is called
        if "://" in v:  # before the email test: user:password@host looks like an address
            return source_url(v)
        return None if _EMAIL.match(v) else v
    if isinstance(config, (bool, int, float)):
        return config
    return None


def playbook_details(p: dict[str, Any]) -> dict[str, Any]:
    """A playbook's type, trigger, repository (by name), docstring, and who committed and
    last edited it (user names; email addresses are not kept)."""

    def person(v: Any) -> str | None:
        # A git author ("Name <name@example.com>") keeps its name; an address alone, nothing.
        if not isinstance(v, str):
            return None
        name = " ".join(w for w in re.sub(r"<[^>]*>", " ", v).split() if "@" not in w)
        return name or None

    repo = p.get("_pretty_scm") or p.get("scm_name")
    if not repo and isinstance(p.get("scm"), str):
        repo = p["scm"]
    doc = p.get("_pretty_docstring")
    return {
        "playbookType": p.get("playbook_type") or None,
        "trigger": p.get("playbook_trigger") or None,
        "repository": str(repo) if repo else None,
        "docstring": str(doc).strip() if isinstance(doc, str) and doc.strip() else None,
        "committedBy": person(p.get("scm_user_name")),
        "lastEditedBy": person(p.get("_pretty_latest_editor")),
    }


def asset_endpoint(config: Any) -> dict[str, str]:
    """An asset's host, URL and account, from its configuration. The URL keeps its scheme,
    host, port and path, without credentials, query or fragment, and with key-like path
    segments masked. An account that is an email address is left out (people's addresses
    are not collected). Nothing else of the configuration is read."""
    from .enterprise_security import source_url

    if not isinstance(config, dict):
        return {}
    by_key = {str(k).lower(): v for k, v in config.items()}

    def first(keys: tuple[str, ...]) -> str | None:
        for k in keys:
            v = by_key.get(k)
            if isinstance(v, (str, int)) and str(v).strip() and "*" * 3 not in str(v):
                return str(v).strip()
        return None

    out: dict[str, str] = {}
    raw_url = first(_URL_KEYS)
    host = first(_HOST_KEYS)
    if host and "://" in host:  # a "server" given as a URL
        raw_url = raw_url or host
        host = None
    url = source_url(raw_url) if raw_url and "://" in raw_url else None
    if url:
        out["url"] = url
    if host:
        host = host.rpartition("@")[2]  # never a user:password@ before it
        out["host"] = host
    elif url:
        out["host"] = urlsplit(url).hostname or ""
    account = first(_ACCOUNT_KEYS)
    if account and not _EMAIL.match(account):
        out["account"] = account
    return {k: v for k, v in out.items() if v}


def _paged(ctx: Ctx, path: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    page = 0
    while True:
        body = ctx.transport.get(path, {"page": page, "page_size": PAGE_SIZE})
        data = body.get("data", []) if isinstance(body, dict) else []
        items.extend(data)
        pages = int(body.get("num_pages") or 1) if isinstance(body, dict) else 1
        page += 1
        if page >= pages or not data:
            return items


def _labels(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def extract_version(ctx: Ctx, out: ExtractResult) -> int:
    body = ctx.transport.get("/rest/version")
    out.instance_facts.update({"kind": "soar", "version": body.get("version")})
    return 1


def extract_apps(ctx: Ctx, out: ExtractResult) -> int:
    apps = _paged(ctx, "/rest/app")
    secrets = ctx.cache.setdefault(SECRET_CACHE, {})
    for a in apps:
        secrets[str(a.get("id"))] = app_secret_settings(a)
        add_global(
            ctx,
            out,
            "soarApp",
            a.get("name") or str(a.get("id")),
            product=PRODUCT,
            description=a.get("description") or None,
            disabled=not as_bool(a.get("enabled", True)),
            properties={
                "appId": a.get("appid"),
                "id": a.get("id"),
                "vendor": a.get("product_vendor"),
                "productName": a.get("product_name"),
                "version": a.get("app_version"),
                "publisher": a.get("publisher"),
                "type": a.get("type"),
            },
        )
    return len(apps)


def extract_assets(ctx: Ctx, out: ExtractResult) -> int:
    apps_by_id = {
        (e.get("properties") or {}).get("id"): e["name"]
        for e in out.entities
        if e["type"] == "soarApp"
    }
    assets = _paged(ctx, "/rest/asset")
    for a in assets:
        app_name = apps_by_id.get(a.get("app"))
        ent = add_global(
            ctx,
            out,
            "soarAsset",
            a.get("name") or str(a.get("id")),
            product=PRODUCT,
            description=a.get("description") or None,
            disabled=as_bool(a.get("disabled", False)),
            properties={
                "vendor": a.get("product_vendor"),
                "productName": a.get("product_name"),
                "app": app_name,
                "type": a.get("type"),
                "tags": a.get("tags") or [],
                "configured": bool(a.get("configuration")),
                **asset_endpoint(a.get("configuration")),
                "settings": asset_settings(
                    a.get("configuration"),
                    ctx.cache.get(SECRET_CACHE, {}).get(str(a.get("app")), set()),
                )
                or None,
            },
        )
        if app_name:
            out.edges.append(edge(ent["id"], fqn(ctx.instance, "soarApp", app_name), "uses"))
    return len(assets)


# A playbook export member larger than this is not read.
_MEMBER_MAX = 5 * 1024 * 1024
# Playbooks whose export is read in one build.
_EXPORTS_MAX = 2000


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str) and x]
    return []


def _from_editor_json(doc: Any, found: dict[str, set[str]]) -> None:
    """Action blocks of the playbook editor's JSON: {"action", "connector", "connectorConfigs"}."""
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if isinstance(node.get("action"), str) and (
                "connector" in node or "connectorConfigs" in node or "assets" in node
            ):
                found["actions"].add(node["action"])
                found["apps"].update(_strings(node.get("connector")))
                found["assets"].update(_strings(node.get("connectorConfigs")))
                found["assets"].update(_strings(node.get("assets")))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _from_python(source: str, found: dict[str, set[str]]) -> None:
    """phantom.act("action", ..., assets=["name"]) calls, read from the parsed code (never
    run): the action and asset names only."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
            continue
        if call.func.attr != "act":
            continue
        args = {k.arg: k.value for k in call.keywords if k.arg}
        action = args.get("action") or (call.args[0] if call.args else None)
        if isinstance(action, ast.Constant) and isinstance(action.value, str):
            found["actions"].add(action.value)
        assets = args.get("assets")
        if isinstance(assets, (ast.List, ast.Tuple)):
            found["assets"].update(
                x.value
                for x in assets.elts
                if isinstance(x, ast.Constant) and isinstance(x.value, str)
            )


def playbook_uses(export: bytes) -> dict[str, list[str]]:
    """The actions, apps and assets a playbook export's action blocks name."""
    found: dict[str, set[str]] = {"actions": set(), "apps": set(), "assets": set()}
    try:
        with tarfile.open(fileobj=io.BytesIO(export), mode="r:*") as tar:
            for member in tar.getmembers():
                if not member.isfile() or member.size > _MEMBER_MAX:
                    continue
                if not member.name.endswith((".json", ".py")):
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                text = handle.read().decode("utf-8", errors="replace")
                if member.name.endswith(".json"):
                    try:
                        _from_editor_json(json.loads(text), found)
                    except ValueError:
                        continue
                else:
                    _from_python(text, found)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ValueError(f"not a playbook export: {exc}") from None
    return {k: sorted(v) for k, v in found.items()}


def extract_playbooks(ctx: Ctx, out: ExtractResult) -> int:
    playbooks = _paged(ctx, "/rest/playbook")
    labels_seen: set[str] = set()
    budget = {"left": _EXPORTS_MAX, "unread": 0}
    for p in playbooks:
        labels = _labels(p.get("labels") or p.get("label"))
        ent = add_global(
            ctx,
            out,
            "soarPlaybook",
            p.get("name") or str(p.get("id")),
            product=PRODUCT,
            description=p.get("description") or None,
            disabled=not as_bool(p.get("active", False)),
            updatedAt=p.get("update_time") or None,
            properties={
                "id": p.get("id"),
                "category": p.get("category") or None,
                "labels": labels,
                "tags": p.get("tags") or [],
                "pythonVersion": p.get("python_version") or None,
                "version": p.get("version"),
                "modern": as_bool(p["is_modern"]) if "is_modern" in p else None,
                **playbook_details(p),
            },
        )
        _link_uses(ctx, out, ent, p, budget)
        for label in labels:
            if label == "*":
                continue  # runs on every label
            if label not in labels_seen:
                add_global(ctx, out, "soarLabel", label, product=PRODUCT)
                labels_seen.add(label)
            out.edges.append(edge(fqn(ctx.instance, "soarLabel", label), ent["id"], "triggers"))
    for ent, uses in budget.get("links", []):
        link_playbook(out, ent, uses)
    if budget["unread"]:
        return len(playbooks), (
            f"{budget['unread']} playbook export(s) could not be read: "
            "their assets and apps are not linked"
        )
    return len(playbooks)


def playbook_metadata(p: dict[str, Any]) -> dict[str, list[str]] | None:
    """What a playbook says it uses (SOAR's ``metadata``: actions, apps, assets and the
    playbooks it calls), or None when the playbook does not carry it."""
    meta = p.get("metadata")
    if not isinstance(meta, dict) or not any(k in meta for k in ("actions", "apps", "assets")):
        return None
    return {
        k: sorted(set(_strings(meta.get(k)))) for k in ("actions", "apps", "assets", "playbooks")
    }


def link_playbook(out: ExtractResult, ent: dict[str, Any], uses: dict[str, list[str]]) -> None:
    """Link a playbook to the assets, apps and playbooks it uses (those of its own stack)."""
    props = ent.setdefault("properties", {})
    for key in ("actions", "assets", "apps", "playbooks"):
        if uses.get(key):
            props["calls" if key == "playbooks" else key] = uses[key]
    here = [e for e in out.entities if e["instance"] == ent["instance"]]
    assets = {e["name"]: e for e in here if e["type"] == "soarAsset"}
    apps = {e["name"]: e for e in here if e["type"] == "soarApp"}
    playbooks = {e["name"]: e for e in here if e["type"] == "soarPlaybook"}
    app_names = set(uses.get("apps") or [])
    for name in uses.get("assets") or []:
        asset = assets.get(name)
        if asset is None:
            continue
        out.edges.append(edge(ent["id"], asset["id"], "uses"))
        if (asset.get("properties") or {}).get("app"):
            app_names.add(asset["properties"]["app"])
    for name in sorted(app_names):
        if name in apps:
            out.edges.append(edge(ent["id"], apps[name]["id"], "uses"))
    for name in uses.get("playbooks") or []:
        called = playbooks.get(name) or playbooks.get(name.rpartition("/")[2])
        if called is not None and called["id"] != ent["id"]:
            out.edges.append(edge(ent["id"], called["id"], "uses"))


def _link_uses(
    ctx: Ctx, out: ExtractResult, ent: dict[str, Any], p: dict[str, Any], budget
) -> None:
    """Link a playbook to what it uses: from its metadata, else from its export."""
    uses = playbook_metadata(p)
    if uses is None:
        get_bytes = getattr(ctx.transport, "get_bytes", None)
        if get_bytes is None or p.get("id") is None or budget["left"] <= 0:
            return
        budget["left"] -= 1
        try:
            uses = playbook_uses(get_bytes(f"/rest/playbook/{p['id']}/export"))
        except (EndpointNotFound, EndpointForbidden, ValueError):
            budget["unread"] += 1
            return
    budget.setdefault("links", []).append((ent, uses))


def extract_custom_functions(ctx: Ctx, out: ExtractResult) -> int:
    functions = _paged(ctx, "/rest/custom_function")
    for f in functions:
        add_global(
            ctx,
            out,
            "soarCustomFunction",
            f.get("name") or str(f.get("id")),
            product=PRODUCT,
            description=f.get("description") or None,
            properties={
                "repository": f.get("scm_name") or f.get("scm"),
                "draft": as_bool(f.get("draft_mode", False)),
                "pythonVersion": f.get("python_version") or None,
            },
        )
    return len(functions)


EXTRACTORS = {
    "version": extract_version,
    "apps": extract_apps,
    "assets": extract_assets,
    "playbooks": extract_playbooks,
    "customFunctions": extract_custom_functions,
}


def extract(transport, instance: str) -> ExtractResult:
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), EXTRACTORS, "soar", out)
    return out
