"""Splunk SOAR connector (SOAR REST API, ``ph-auth-token`` header). Read only: GET requests.

Endpoints: ``/rest/version``, ``/rest/app``, ``/rest/ph_user`` (automation users, names
only), ``/rest/asset``, ``/rest/app_run`` (the latest "test connectivity" run of each
asset), ``/rest/system_settings`` or ``/rest/container_options/label`` (the labels SOAR
knows), ``/rest/custom_function``, ``/rest/playbook``, ``/rest/playbook_run`` (runs of the
last 30 days, counted per playbook) and ``/rest/container`` (containers of the last 30 days,
counted per label; nothing else of a container is kept). All are paged with ``page`` /
``page_size`` (responses are ``{"count", "num_pages", "data": [...]}``) and bounded; one
that answers 404 or 403 is reported as skipped and the rest goes on.

An asset's configuration is kept as its ``settings`` (:func:`asset_settings`) without its
secrets: only settings the app's configuration schema lists with a plain data type (string,
numeric, boolean), none named like a secret, no masked value, no credential text, no
webhook URL; email addresses become ``<user>``; URLs without credentials or query. Where it
connects and as whom are also read on their own (:func:`asset_endpoint`).

Lineage: ES detection --triggers--> SOAR label --triggers--> playbook; polling asset
--feeds--> label; asset uses app; playbook uses the assets (and so apps), sub-playbooks and
custom functions it calls. Those come from the playbook's metadata or its export
(``/rest/playbook/<id>/export``, a gzipped tar of its editor JSON and Python), of which only
action, app, asset, playbook and custom function names are read, the Python with ``ast``
(never run): never the code, block parameters or anything else in it.

Playbooks and custom functions are identified by repository and name
(``<instance>:soarPlaybook:<repo>/<name>``): two repositories may hold a playbook of the
same name (``community/triage`` and ``local/triage``).

Response shapes follow the SOAR REST API documentation and have not been checked
against a live SOAR server by this project yet.
"""

from __future__ import annotations

import ast
import io
import json
import re
import tarfile
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from ..compat import UTC, parse_iso
from ..model import ExtractResult, edge, entity, fqn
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
_ADDRESS = re.compile(r"<?[\w.+-]+@[\w-]+(?:\.[\w-]+)+>?")
# Setting names that hold a secret: never kept, whatever their value.
_SECRET_SETTING = re.compile(
    r"(secret|passw|passwd|pwd|token|api[_-]?key|apikey|credential|auth|private|passphrase|"
    r"cert|signature|cookie|session|community|webhook|connection[_-]?string|connstr|header|"
    r"(^|[_-])key$|[_-]key[_-]|^key)",
    re.I,
)
# Words of a setting name (snake, kebab or camel case) that make it a secret on their own.
_SECRET_WORDS = frozenset(
    {"pass", "pw", "pwd", "pin", "dsn", "key", "passcode", "otp", "totp", "sas", "bearer"}
)
# Text that carries a credential, whatever the setting is called.
_CREDENTIAL_TEXT = re.compile(
    r"(?i)(bearer\s|basic\s+[A-Za-z0-9+/=]{8,}|password\s*=|pwd\s*=|authorization|"
    r"api[_-]?key\s*=|token\s*=|secret\s*=|sharedaccesskey)"
)
# Services whose URL is itself the credential (anyone with it can post).
_WEBHOOK_HOSTS = ("hooks.slack.com", "webhook.office.com", "discord.com", "discordapp.com")
# Asset settings SOAR itself adds (polling), outside any app's schema: judged by name.
_SOAR_SETTINGS = frozenset({"ingest"})
# Data types of an app's configuration schema whose values are kept (ph: a separator).
SAFE_DATA_TYPES = frozenset({"string", "numeric", "boolean", "ph"})
# A value that is a key or token whatever its setting is called: 32 or more key characters
# with letters and digits (a GUID, such as a client or tenant id, is kept).
_TOKEN_LIKE = re.compile(r"[A-Za-z0-9+/=_.\-]{32,}")
_GUID = re.compile(
    r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?"
)
_URL_IN_TEXT = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>\"'\])]+", re.I)
# Setting names an app's configuration schema marks as passwords, per app id.
SECRET_CACHE = "soar-secret-settings"
# Each app's configuration schema (setting name -> data type), per app id.
SCHEMA_CACHE = "soar-settings-schema"
# How far back runs and containers are counted.
WINDOW_DAYS = 30
RUN_WINDOW = f"-{WINDOW_DAYS}d"
RUNS_MAX = 20000
CONTAINERS_MAX = 50000
CONNECTIVITY_PAGES = 5
LABELS_MAX = 5000
AUTOMATION_USERS_MAX = 200
DOC_MAX = 4000


def secret_setting(name: str) -> bool:
    """Whether a setting's name says it holds a secret (password, key, token, PIN, ...)."""
    if _SECRET_SETTING.search(name):
        return True
    words = re.split(r"[^a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())
    return any(w in _SECRET_WORDS for w in words)


def app_secret_settings(app: dict[str, Any]) -> set[str]:
    """The settings an app's configuration schema marks as passwords (data_type password)."""
    return {k for k, t in app_settings_schema(app).items() if t in ("password", "secret")}


def app_settings_schema(app: dict[str, Any]) -> dict[str, str]:
    """An app's configuration schema: each setting (lower case) and its data type."""
    schema = app.get("configuration")
    if not isinstance(schema, dict):
        return {}
    return {
        str(k).lower(): str(v.get("data_type") or "").lower()
        for k, v in schema.items()
        if isinstance(v, dict)
    }


def webhook_url(url: str) -> bool:
    """A chat or webhook service URL (Slack, Teams, Discord): the URL is the credential."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return True
    host = (parts.hostname or "").lower()
    path = parts.path.lower()
    if host == "hooks.slack.com" or host.endswith(".webhook.office.com"):
        return True
    if host == "outlook.office.com" and path.startswith("/webhook"):
        return True
    if host in ("discord.com", "discordapp.com") and path.startswith("/api/webhooks"):
        return True
    return any(host == h or host.endswith("." + h) for h in _WEBHOOK_HOSTS[:2])


def _setting_text(value: str) -> str | None:
    """A setting's text without credentials: None when it carries one."""
    from .enterprise_security import source_url

    v = value.strip()
    if not v or "***" in v or "-----BEGIN" in v:  # masked, or a key or certificate
        return None
    # One URL: scheme, host and path only (its credentials and query go), before the
    # credential test (?token=... is dropped with the query) and the address test
    # (user:password@host looks like an address).
    if "://" in v and not re.search(r"\s", v):
        return None if webhook_url(v) else source_url(v)
    if _CREDENTIAL_TEXT.search(v):
        return None
    if (
        _TOKEN_LIKE.fullmatch(v)
        and not _GUID.fullmatch(v)
        and re.search(r"\d", v)
        and re.search(r"[A-Za-z]", v)
    ):
        return None  # a long run of key characters: a key or token, whatever it is called
    if "://" in v:
        if any(webhook_url(m.group(0)) for m in _URL_IN_TEXT.finditer(v)):
            return None
        v = _URL_IN_TEXT.sub(lambda m: source_url(m.group(0)) or "<url>", v)
    if _ADDRESS.search(v):
        if not re.sub(r"[\s,;]+", "", _ADDRESS.sub("", v)):
            return None  # an address, or a list of them: nothing but who
        v = _ADDRESS.sub("<user>", v)
    return v


def asset_settings(
    config: Any,
    secret: set[str] = frozenset(),
    depth: int = 0,
    schema: dict[str, str] | None = None,
) -> Any:
    """An asset's configuration without its secrets. With the app's configuration schema,
    a setting is kept only when the schema lists it with a plain data type (string,
    numeric, boolean); without one, every setting is judged by its name. Either way,
    settings the app marks as passwords or named like a secret (password, pass, pw, PIN,
    key, token, community string, header, authorization, DSN, connection string, webhook)
    are left out, as are masked values (****), keys and certificates, text carrying a
    credential (Bearer, Password=, apikey=, token=, Authorization), webhook URLs (Slack,
    Teams, Discord) and lists of email addresses; other addresses become ``<user>``; URLs
    lose their credentials and query. Other settings (tenant and client ids, timeouts,
    labels, polling limits) are kept as they are."""
    if depth > 4:
        return None
    if isinstance(config, dict):
        out = {}
        for k, v in config.items():
            name = str(k)
            if name.lower() in secret:
                continue
            if (
                depth == 0
                and schema
                and name.lower() not in _SOAR_SETTINGS
                and schema.get(name.lower()) not in SAFE_DATA_TYPES
            ):
                continue
            # Named like a secret: left out, unless it is a switch (verify_cert: true).
            if secret_setting(name) and not isinstance(v, bool):
                continue
            kept = asset_settings(v, secret, depth + 1)
            if kept is not None and kept != {} and kept != []:
                out[name] = kept
        return out
    if isinstance(config, list):
        return [x for x in (asset_settings(v, secret, depth + 1) for v in config) if x is not None]
    if isinstance(config, str):
        return _setting_text(config)
    if isinstance(config, (bool, int, float)):
        return config
    return None


# key=value pairs whose value is a key, token or signature (in a URL or prose).
_KEY_VALUE = re.compile(
    r"(?i)\b([\w-]*(?:key|token|secret|passw\w*|pwd|sig|signature|code))(\s*=\s*)"
    r"([^\s&,;\"'<>()\[\]]+)"
)


def scrub_doc(text: Any) -> str | None:
    """A playbook's or custom function's docstring or description as SOAR shows it, with
    URLs reduced to scheme, host and path, key=/token= values and other credentials
    replaced, and email addresses as ``<user>``; cut to 4,000 characters."""
    from .enterprise_security import source_url
    from .splunk.security import scrub_text

    if not isinstance(text, str) or not text.strip():
        return None
    out = _URL_IN_TEXT.sub(
        lambda m: "<url>" if webhook_url(m.group(0)) else (source_url(m.group(0)) or "<url>"),
        text.strip(),
    )
    out = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", out)
    out = scrub_text(out).replace("<email>", "<user>")
    out = _ADDRESS.sub("<user>", out)
    if len(out) > DOC_MAX:
        out = out[:DOC_MAX].rstrip() + " …"
    return out


def _person(v: Any) -> str | None:
    # A git author ("Name <name@example.com>") keeps its name; an address alone, nothing.
    if not isinstance(v, str):
        return None
    name = " ".join(w for w in re.sub(r"<[^>]*>", " ", v).split() if "@" not in w)
    return name or None


def repository_of(p: dict[str, Any]) -> str | None:
    """The repository (source control) a playbook or custom function is in, by name."""
    repo = p.get("_pretty_scm") or p.get("scm_name") or p.get("repo_name")
    if not repo and isinstance(p.get("scm"), str):
        repo = p["scm"]
    return str(repo) if repo else None


def _io_spec(value: Any) -> list[dict[str, Any]] | None:
    """An input playbook's inputs or outputs: names and data types (contains) only."""
    out = []
    for x in value if isinstance(value, list) else []:
        if isinstance(x, dict) and isinstance(x.get("name"), str) and x["name"]:
            types = [str(t) for t in x.get("contains") or [] if isinstance(t, str)]
            out.append({"name": x["name"], **({"dataTypes": types} if types else {})})
    return out[:100] or None


def playbook_details(p: dict[str, Any]) -> dict[str, Any]:
    """A playbook's type, trigger, repository (by name), docstring (scrubbed), inputs and
    outputs (input playbooks), and who committed and last edited it (user names; email
    addresses are not kept)."""
    return {
        "playbookType": p.get("playbook_type") or None,
        "trigger": p.get("playbook_trigger") or None,
        "repository": repository_of(p),
        "docstring": scrub_doc(p.get("_pretty_docstring")),
        "committedBy": _person(p.get("scm_user_name")),
        "lastEditedBy": _person(p.get("_pretty_latest_editor")),
        "inputs": _io_spec(p.get("input_spec")),
        "outputs": _io_spec(p.get("output_spec")),
    }


def playbook_state(p: dict[str, Any]) -> tuple[bool | None, bool | None]:
    """(active, disabled): a playbook without ``active`` is neither (not known); an input
    playbook is never disabled for being inactive (other playbooks call it)."""
    if p.get("active") is None:
        return None, None
    active = as_bool(p["active"])
    if str(p.get("playbook_type") or "").lower() == "input":
        return active, False
    return active, not active


def soar_key(name: str, repo: str | None) -> str:
    """How a playbook or custom function is named across SOAR: ``repo/name``."""
    return f"{repo}/{name}" if repo else name


def add_repo_object(
    ctx: Ctx, out: ExtractResult, type_: str, name: str, repo: str | None, **kwargs: Any
) -> dict[str, Any]:
    """A playbook or custom function, identified by repository and name."""
    key = soar_key(name, repo)
    ent = entity(
        id=fqn(ctx.instance, type_, key),
        type=type_,
        name=name,
        instance=ctx.instance,
        displayName=key if repo else None,
        **kwargs,
    )
    out.entities.append(ent)
    return ent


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
    url = source_url(raw_url) if raw_url and "://" in raw_url and not webhook_url(raw_url) else None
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


def asset_polling(config: Any) -> dict[str, Any]:
    """Whether an asset polls (ingests on a schedule), into which label and how often:
    from its ``ingest`` settings (container_label, poll / interval_mins / poll_every)."""
    ingest = config.get("ingest") if isinstance(config, dict) else None
    if not isinstance(ingest, dict):
        return {}
    label = ingest.get("container_label")
    label = str(label).strip() if isinstance(label, str) and label.strip() else None
    interval = next(
        (
            ingest[k]
            for k in ("interval_mins", "poll_every", "poll_interval")
            if isinstance(ingest.get(k), (int, float)) and not isinstance(ingest.get(k), bool)
        ),
        None,
    )
    polls = as_bool(ingest["poll"]) if "poll" in ingest else bool(label and interval)
    if not polls:
        return {"polls": False} if "poll" in ingest else {}
    return {"polls": True, "pollLabel": label, "pollIntervalMinutes": interval}


def asset_webhook(hook: Any) -> dict[str, Any] | None:
    """An asset's webhook: whether it is on, asks for authentication, and who may call it.
    An allow list of every address (0.0.0.0/0, ::/0) is open to all; an empty one is
    recorded as such (``allowlistEmpty``): SOAR's documentation does not say whether that
    admits every address or none, so it is not taken for either. Never its URL."""
    if not isinstance(hook, dict):
        return None
    raw = hook.get("ip_allowlist")
    allow = [str(x) for x in raw or []] if isinstance(raw, list) else []
    port = hook.get("webhook_port")
    out = {
        "enabled": as_bool(hook.get("enabled", False)),
        "requiresAuth": as_bool(hook.get("requires_auth", False)),
        "openToAll": any(x in ("0.0.0.0/0", "::/0") for x in allow),
        "allowlistEmpty": not allow or None,
        "port": int(port) if isinstance(port, int) or str(port or "").isdigit() else None,
    }
    return {k: v for k, v in out.items() if v is not None}


def _paged(
    ctx: Ctx, path: str, params: dict[str, Any] | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    """Every item of a paged list (at most ``limit`` when given)."""
    items: list[dict[str, Any]] = []
    page = 0
    while True:
        body = ctx.transport.get(path, {"page": page, "page_size": PAGE_SIZE, **(params or {})})
        data = body.get("data", []) if isinstance(body, dict) else []
        items.extend(x for x in data if isinstance(x, dict))
        pages = int(body.get("num_pages") or 1) if isinstance(body, dict) else 1
        page += 1
        if limit is not None and len(items) >= limit:
            return items[:limit]
        if page >= pages or not data or page >= 10000:
            return items


def _labels(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def _now(ctx: Ctx) -> datetime:
    """When the data was read: a replayed recording's time, else now."""
    recorded = getattr(ctx.transport, "as_of", None)
    when = None
    if recorded:
        try:
            when = parse_iso(str(recorded))
        except ValueError:
            when = None
    return (when or datetime.now(UTC)).astimezone(UTC)


def _time(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, UTC)
        except (OverflowError, ValueError, OSError):
            return None
    try:
        t = parse_iso(str(value))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _iso(t: datetime | None) -> str | None:
    return (
        t.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z") if t else None
    )


def ensure_label(
    ctx: Ctx, out: ExtractResult, name: str, product: str = PRODUCT, **props: Any
) -> dict[str, Any]:
    """The SOAR label of this name on this instance, made once."""
    labels = ctx.cache.setdefault(f"soar-labels:{ctx.instance}", {})
    if name not in labels:
        labels[name] = add_global(ctx, out, "soarLabel", name, product=product, properties=props)
    elif props:
        labels[name].setdefault("properties", {}).update(props)
    return labels[name]


def extract_version(ctx: Ctx, out: ExtractResult) -> int:
    body = ctx.transport.get("/rest/version")
    out.instance_facts.update({"kind": "soar", "version": body.get("version")})
    return 1


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def app_versions(item: dict[str, Any]) -> dict[str, Any]:
    """The newest version SOAR knows of an app (``known_versions``, where the server lists
    them) and whether it is newer than the installed one."""
    version = item.get("app_version")
    known = [str(v) for v in item.get("known_versions") or [] if v]
    newest = max(known, key=_version_key) if known else None
    if not newest or not version:
        return {}
    newer = _version_key(newest) > _version_key(str(version))
    return {"latestVersion": newest if newer else None, "updateAvailable": newer}


def extract_apps(ctx: Ctx, out: ExtractResult) -> int:
    apps = _paged(ctx, "/rest/app")
    secrets = ctx.cache.setdefault(SECRET_CACHE, {})
    schemas = ctx.cache.setdefault(SCHEMA_CACHE, {})
    for a in apps:
        secrets[str(a.get("id"))] = app_secret_settings(a)
        schemas[str(a.get("id"))] = app_settings_schema(a)
        add_global(
            ctx,
            out,
            "soarApp",
            a.get("name") or str(a.get("id")),
            product=PRODUCT,
            description=a.get("description") or None,
            disabled=not as_bool(a.get("enabled", not as_bool(a.get("disabled", False)))),
            properties={
                "appId": a.get("appid"),
                "id": a.get("id"),
                "vendor": a.get("product_vendor"),
                "productName": a.get("product_name"),
                "version": a.get("app_version"),
                **app_versions(a),
                "publisher": a.get("publisher"),
                "type": a.get("type"),
                "pythonVersion": a.get("python_version") or None,
            },
        )
    return len(apps)


def extract_automation_users(ctx: Ctx, out: ExtractResult) -> int:
    """SOAR's automation users (the accounts assets and automation run as): user names only,
    never their tokens, keys or email addresses; on the instance (``soarAutomationUsers``)."""
    users = _paged(
        ctx, "/rest/ph_user", {"_filter_type": '"automation"'}, limit=AUTOMATION_USERS_MAX * 5
    )
    by_id: dict[str, str] = {}
    for u in users:
        if str(u.get("type") or "automation").lower() != "automation":
            continue
        name = u.get("username") or u.get("name")
        if not isinstance(name, str) or not name.strip() or "@" in name:
            continue
        by_id[str(u.get("id"))] = name.strip()
    ctx.cache["soar-automation-users"] = by_id
    names = sorted(set(by_id.values()))[:AUTOMATION_USERS_MAX]
    if names:
        out.instance_facts.setdefault("properties", {})["soarAutomationUsers"] = names
    return len(names)


def extract_assets(ctx: Ctx, out: ExtractResult) -> int:
    apps_by_id = {
        (e.get("properties") or {}).get("id"): e["name"]
        for e in out.entities
        if e["type"] == "soarApp"
    }
    users = ctx.cache.get("soar-automation-users", {})
    assets = _paged(ctx, "/rest/asset")
    for a in assets:
        app_name = apps_by_id.get(a.get("app"))
        config = a.get("configuration")
        app_key = str(a.get("app"))
        polling = asset_polling(config)
        runs_as = a.get("_pretty_effective_user") or users.get(str(a.get("effective_user")))
        ent = add_global(
            ctx,
            out,
            "soarAsset",
            a.get("name") or str(a.get("id")),
            product=PRODUCT,
            description=a.get("description") or None,
            disabled=as_bool(a.get("disabled", False)),
            properties={
                "id": a.get("id"),
                "vendor": a.get("product_vendor"),
                "productName": a.get("product_name"),
                "app": app_name,
                "type": a.get("type"),
                "tags": a.get("tags") or [],
                "configured": bool(config),
                "runsAs": runs_as if isinstance(runs_as, str) and "@" not in runs_as else None,
                "webhook": asset_webhook(a.get("webhook")),
                **polling,
                **asset_endpoint(config),
                "settings": asset_settings(
                    config,
                    ctx.cache.get(SECRET_CACHE, {}).get(app_key, set()),
                    schema=ctx.cache.get(SCHEMA_CACHE, {}).get(app_key),
                )
                or None,
            },
        )
        if app_name:
            out.edges.append(edge(ent["id"], fqn(ctx.instance, "soarApp", app_name), "uses"))
        if polling.get("pollLabel"):
            label = ensure_label(ctx, out, polling["pollLabel"])
            out.edges.append(edge(ent["id"], label["id"], "feeds"))
    return len(assets)


def extract_asset_connectivity(ctx: Ctx, out: ExtractResult) -> int:
    """Each asset's latest "test connectivity" run (``/rest/app_run``): whether it passed
    (``observed.connectivity``: ok or failed) and when (``connectivityCheckedAt``)."""
    assets = {
        str((e.get("properties") or {}).get("id")): e
        for e in out.entities
        if e["type"] == "soarAsset" and e["instance"] == ctx.instance
    }
    if not assets:
        return 0
    latest: dict[str, tuple[datetime | None, str]] = {}
    page = 0
    while page < CONNECTIVITY_PAGES:
        params = {
            "page": page,
            "page_size": PAGE_SIZE,
            "_filter_action": '"test connectivity"',
            "sort": "id",
            "order": "desc",
        }
        body = ctx.transport.get("/rest/app_run", params)
        data = body.get("data", []) if isinstance(body, dict) else []
        for r in data:
            if not isinstance(r, dict) or str(r.get("action") or "") != "test connectivity":
                continue
            asset = r.get("asset")
            if isinstance(asset, list):
                asset = asset[0] if asset else None
            status = str(r.get("status") or "").lower()
            if asset is None or status not in ("success", "failed"):
                continue
            when = _time(r.get("end_time") or r.get("update_time") or r.get("create_time"))
            seen = latest.get(str(asset))
            if seen is None or (when and (seen[0] is None or when > seen[0])):
                latest[str(asset)] = (when, status)
        page += 1
        if not data or page >= int((body or {}).get("num_pages") or 1):
            break
    n = 0
    for asset_id, (when, status) in latest.items():
        e = assets.get(asset_id)
        if e is None:
            continue
        obs = e.setdefault("properties", {}).setdefault("observed", {})
        obs["connectivity"] = "ok" if status == "success" else "failed"
        if when:
            obs["connectivityCheckedAt"] = _iso(when)
        n += 1
    return n


def _label_names(body: Any) -> list[str] | None:
    """Label names in a system settings or container options answer, if it has them."""
    if isinstance(body, dict):
        for k in ("container_labels", "labels", "label", "data"):
            if k in body:
                names = _label_names(body[k])
                if names is not None:
                    return names
        return None
    if isinstance(body, list):
        out = []
        for x in body:
            name = x.get("name") or x.get("label") if isinstance(x, dict) else x
            if isinstance(name, str) and name.strip():
                out.append(name.strip())
        return out
    return None


def extract_labels(ctx: Ctx, out: ExtractResult) -> int:
    """Every label SOAR knows (``/rest/system_settings`` container_labels, else
    ``/rest/container_options/label``), not only those playbooks run on; ``listed``."""
    names = None
    missing: Exception | None = None
    for path in ("/rest/system_settings", "/rest/container_options/label"):
        try:
            names = _label_names(ctx.transport.get(path))
        except (EndpointNotFound, EndpointForbidden) as exc:
            missing = exc
            continue
        if names is not None:
            break
    if names is None:
        if missing is not None:
            raise missing
        return 0
    for name in names[:LABELS_MAX]:
        ensure_label(ctx, out, name, listed=True)
    return min(len(names), LABELS_MAX)


# A playbook export member larger than this is not read.
_MEMBER_MAX = 5 * 1024 * 1024
# Playbooks whose export is read in one build, and the bytes all of them may take.
_EXPORTS_MAX = 2000
_EXPORT_BYTES_MAX = 256 * 1024 * 1024


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str) and x]
    return []


def _qualified(name: Any, repo: Any) -> str | None:
    if not isinstance(name, str) or not name.strip():
        return None
    name = name.strip()
    if "/" in name or not isinstance(repo, str) or not repo.strip():
        return name
    return f"{repo.strip()}/{name}"


def _from_editor_json(doc: Any, found: dict[str, set[str]]) -> None:
    """Blocks of the playbook editor's JSON: action blocks ({"action", "connector",
    "connectorConfigs"}), playbook blocks ({"playbookName", "playbookRepoName"}) and
    custom function blocks ({"customFunction": {"name", "repoName"}})."""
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
            if (pb := _qualified(node.get("playbookName"), node.get("playbookRepoName"))) and (
                node.get("type") in (None, "playbook")
            ):
                found["playbooks"].add(pb)
            cf = node.get("customFunction")
            if isinstance(cf, dict) and (
                q := _qualified(cf.get("name"), cf.get("repoName") or cf.get("repo"))
            ):
                found["customFunctions"].add(q)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _const(node: Any) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _from_python(source: str, found: dict[str, set[str]]) -> None:
    """Calls read from the parsed code (never run): phantom.act("action", ...,
    assets=["name"]) (action and asset names), phantom.playbook(playbook="repo/name") and
    phantom.custom_function(custom_function="repo/name") (what they call)."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
            continue
        attr = call.func.attr
        if attr not in ("act", "playbook", "custom_function"):
            continue
        args = {k.arg: k.value for k in call.keywords if k.arg}
        first = call.args[0] if call.args else None
        if attr == "playbook":
            if name := _const(args.get("playbook") or first):
                found["playbooks"].add(name)
            continue
        if attr == "custom_function":
            if name := _const(args.get("custom_function") or first):
                found["customFunctions"].add(name)
            continue
        if action := _const(args.get("action") or first):
            found["actions"].add(action)
        assets = args.get("assets")
        if isinstance(assets, (ast.List, ast.Tuple)):
            found["assets"].update(x for x in (_const(e) for e in assets.elts) if x)


_USE_KEYS = ("actions", "apps", "assets", "playbooks", "customFunctions")


def playbook_uses(export: bytes) -> dict[str, list[str]]:
    """The actions, apps, assets, playbooks and custom functions a playbook export names."""
    found: dict[str, set[str]] = {k: set() for k in _USE_KEYS}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(export), mode="r:*") as tar:
            for member in tar.getmembers():
                if not member.isfile() or member.size > _MEMBER_MAX:
                    continue
                if not member.name.endswith((".json", ".py")):
                    continue
                total += member.size
                if total > 4 * _MEMBER_MAX:
                    break  # an export far larger than a playbook: the rest is not read
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                text = handle.read(_MEMBER_MAX + 1).decode("utf-8", errors="replace")
                if member.name.endswith(".json"):
                    try:
                        _from_editor_json(json.loads(text), found)
                    except (ValueError, RecursionError):
                        continue
                else:
                    _from_python(text, found)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ValueError(f"not a playbook export: {exc}") from None
    return {k: sorted(v) for k, v in found.items()}


def extract_playbooks(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    playbooks = _paged(ctx, "/rest/playbook")
    budget = {"left": _EXPORTS_MAX, "bytes": _EXPORT_BYTES_MAX, "unread": 0, "capped": 0}
    links = []
    for p in playbooks:
        labels = _labels(p.get("labels") or p.get("label"))
        active, disabled = playbook_state(p)
        repo = repository_of(p)
        ent = add_repo_object(
            ctx,
            out,
            "soarPlaybook",
            p.get("name") or str(p.get("id")),
            repo,
            product=PRODUCT,
            description=scrub_doc(p.get("description")),
            disabled=disabled,
            updatedAt=p.get("update_time") or None,
            properties={
                "id": p.get("id"),
                "active": active,
                "category": p.get("category") or None,
                "labels": [x for x in labels if x != "*"],
                "runsOnAllLabels": True if "*" in labels else None,
                "tags": p.get("tags") or [],
                "pythonVersion": p.get("python_version") or None,
                "version": p.get("version"),
                "modern": as_bool(p["is_modern"]) if "is_modern" in p else None,
                **playbook_details(p),
            },
        )
        if (uses := _uses(ctx, p, budget)) is not None:
            links.append((ent, uses))
        link_labels(ctx, out, ent, labels)
    link_playbooks(out, links)
    problems = []
    if budget["unread"]:
        problems.append(
            f"{budget['unread']} playbook export(s) could not be read: "
            "their assets and apps are not linked"
        )
    if budget["capped"]:
        problems.append(
            f"{budget['capped']} playbook export(s) not read: the size or count limit "
            "for exports was reached"
        )
    return (len(playbooks), "; ".join(problems)) if problems else len(playbooks)


def link_labels(
    ctx: Ctx, out: ExtractResult, ent: dict[str, Any], labels: list[str], product: str = PRODUCT
) -> None:
    """Label --triggers--> playbook for each label it runs on (inactive ones too: the
    playbook's own state says whether it runs); none for ``*`` (every label)."""
    for label in labels:
        if label == "*":
            continue
        lab = ensure_label(ctx, out, label, product=product)
        out.edges.append(edge(lab["id"], ent["id"], "triggers"))


def playbook_metadata(p: dict[str, Any]) -> dict[str, list[str]] | None:
    """What a playbook says it uses (SOAR's ``metadata``: actions, apps, assets, the
    playbooks and custom functions it calls), or None when the playbook does not carry it."""
    meta = p.get("metadata")
    if not isinstance(meta, dict) or not any(k in meta for k in ("actions", "apps", "assets")):
        return None
    out = {
        k: sorted(set(_strings(meta.get(k)))) for k in ("actions", "apps", "assets", "playbooks")
    }
    out["customFunctions"] = sorted(
        set(_strings(meta.get("custom_functions") or meta.get("customFunctions")))
    )
    return out


def _best(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Of objects of one name: an active one first, then the local repository's."""
    if not candidates:
        return None
    return sorted(
        candidates,
        key=lambda e: (
            bool(e.get("disabled")) or (e.get("properties") or {}).get("active") is False,
            (e.get("properties") or {}).get("repository") != "local",
            e["id"],
        ),
    )[0]


class SoarIndex:
    """One instance's SOAR objects by name (and playbooks and custom functions by
    ``repo/name``), for linking what a playbook names."""

    def __init__(self, entities: list[dict[str, Any]]):
        self.by_name: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for e in entities:
            self.by_name[(e["type"], e["name"])].append(e)
            repo = (e.get("properties") or {}).get("repository")
            if repo:
                self.by_key[(e["type"], f"{repo}/{e['name']}")] = e

    def find(self, type_: str, name: str) -> dict[str, Any] | None:
        """``repo/name`` first, else the bare name (an active one, then local's)."""
        if (type_, name) in self.by_key:
            return self.by_key[(type_, name)]
        return _best(self.by_name.get((type_, name.rpartition("/")[2]), []))


def link_playbooks(
    out: ExtractResult, links: list[tuple[dict[str, Any], dict[str, list[str]]]]
) -> None:
    """Link playbooks to what they use, once every playbook is known (they call each other)."""
    indexes: dict[str, SoarIndex] = {}
    for ent, uses in links:
        inst = ent["instance"]
        if inst not in indexes:
            indexes[inst] = SoarIndex([e for e in out.entities if e["instance"] == inst])
        link_playbook(out, ent, uses, indexes[inst])


def link_playbook(
    out: ExtractResult,
    ent: dict[str, Any],
    uses: dict[str, list[str]],
    index: SoarIndex | None = None,
) -> None:
    """Link a playbook to the assets, apps, playbooks and custom functions it uses (those of
    its own SOAR)."""
    props = ent.setdefault("properties", {})
    for key in _USE_KEYS:
        if uses.get(key):
            props["calls" if key == "playbooks" else key] = uses[key]
    if index is None:
        index = SoarIndex([e for e in out.entities if e["instance"] == ent["instance"]])
    app_names = set(uses.get("apps") or [])
    for name in uses.get("assets") or []:
        asset = index.find("soarAsset", name)
        if asset is None:
            continue
        out.edges.append(edge(ent["id"], asset["id"], "uses"))
        if (asset.get("properties") or {}).get("app"):
            app_names.add(asset["properties"]["app"])
    for name in sorted(app_names):
        if app := index.find("soarApp", name):
            out.edges.append(edge(ent["id"], app["id"], "uses"))
    for type_, key in (("soarPlaybook", "playbooks"), ("soarCustomFunction", "customFunctions")):
        for name in uses.get(key) or []:
            called = index.find(type_, name)
            if called is not None and called["id"] != ent["id"]:
                out.edges.append(edge(ent["id"], called["id"], "uses"))


def _uses(ctx: Ctx, p: dict[str, Any], budget: dict[str, int]) -> dict[str, list[str]] | None:
    """What a playbook uses: from its metadata, else from its export (bounded)."""
    uses = playbook_metadata(p)
    if uses is not None:
        return uses
    get_bytes = getattr(ctx.transport, "get_bytes", None)
    if get_bytes is None or p.get("id") is None:
        return None
    if budget["left"] <= 0 or budget["bytes"] <= 0:
        budget["capped"] += 1
        return None
    budget["left"] -= 1
    try:
        raw = get_bytes(f"/rest/playbook/{p['id']}/export")
        budget["bytes"] -= len(raw)
        return playbook_uses(raw)
    except (EndpointNotFound, EndpointForbidden, ValueError):
        budget["unread"] += 1
        return None


def extract_custom_functions(ctx: Ctx, out: ExtractResult) -> int:
    functions = _paged(ctx, "/rest/custom_function")
    for f in functions:
        repo = repository_of(f)
        add_repo_object(
            ctx,
            out,
            "soarCustomFunction",
            f.get("name") or str(f.get("id")),
            repo,
            product=PRODUCT,
            description=scrub_doc(f.get("description")),
            properties={
                "id": f.get("id"),
                "repository": repo,
                "draft": as_bool(f.get("draft_mode", False)),
                "pythonVersion": f.get("python_version") or None,
            },
        )
    return len(functions)


def extract_playbook_runs(ctx: Ctx, out: ExtractResult):
    """Runs of each playbook in the last 30 days (``/rest/playbook_run``): ``usage``
    playbookRuns, playbookRunsFailed, lastRun and runWindow. At most 20,000 runs are read."""
    playbooks = {
        str((e.get("properties") or {}).get("id")): e
        for e in out.entities
        if e["type"] == "soarPlaybook" and e["instance"] == ctx.instance
    }
    if not playbooks:
        return 0
    since = _now(ctx) - timedelta(days=WINDOW_DAYS)
    params = {"_filter_start_time__gt": f'"{_iso(since)}"', "sort": "id", "order": "desc"}
    runs = _paged(ctx, "/rest/playbook_run", params, limit=RUNS_MAX + 1)
    truncated = len(runs) > RUNS_MAX
    stats: dict[str, dict[str, Any]] = {}
    for r in runs[:RUNS_MAX]:
        when = _time(r.get("start_time") or r.get("create_time"))
        if when is not None and when < since:
            continue
        s = stats.setdefault(str(r.get("playbook")), {"runs": 0, "failed": 0, "last": None})
        s["runs"] += 1
        if str(r.get("status") or "").lower() in ("failed", "error"):
            s["failed"] += 1
        if when and (s["last"] is None or when > s["last"]):
            s["last"] = when
    for pid, e in playbooks.items():
        s = stats.get(pid, {"runs": 0, "failed": 0, "last": None})
        usage = e.setdefault("usage", {})
        usage.update(playbookRuns=s["runs"], playbookRunsFailed=s["failed"], runWindow=RUN_WINDOW)
        if s["last"]:
            usage["lastRun"] = _iso(s["last"])
        if truncated:
            usage["runsTruncated"] = True
    if truncated:
        return len(
            playbooks
        ), f"more than {RUNS_MAX:,} runs in {WINDOW_DAYS} days: counted the newest"
    return len(playbooks)


def extract_label_volume(ctx: Ctx, out: ExtractResult):
    """Containers created on each label in the last 30 days (``/rest/container``; only
    each container's label and time are read): ``usage.containers30d``. At most 50,000."""
    since = _now(ctx) - timedelta(days=WINDOW_DAYS)
    params = {"_filter_create_time__gt": f'"{_iso(since)}"', "sort": "id", "order": "desc"}
    containers = _paged(ctx, "/rest/container", params, limit=CONTAINERS_MAX + 1)
    truncated = len(containers) > CONTAINERS_MAX
    counts: dict[str, int] = defaultdict(int)
    for c in containers[:CONTAINERS_MAX]:
        when = _time(c.get("create_time"))
        if when is not None and when < since:
            continue
        if isinstance(c.get("label"), str) and c["label"]:
            counts[c["label"]] += 1
    for name in counts:
        ensure_label(ctx, out, name)
    labels = ctx.cache.get(f"soar-labels:{ctx.instance}", {})
    for name, e in labels.items():
        usage = e.setdefault("usage", {})
        usage.update(containers30d=counts.get(name, 0), containerWindow=RUN_WINDOW)
        if truncated:
            usage["containersTruncated"] = True
    if truncated:
        return len(labels), (
            f"more than {CONTAINERS_MAX:,} containers in {WINDOW_DAYS} days: counted the newest"
        )
    return len(labels)


EXTRACTORS = {
    "version": extract_version,
    "apps": extract_apps,
    "automationUsers": extract_automation_users,  # before the assets: who they run as
    "assets": extract_assets,
    "assetConnectivity": extract_asset_connectivity,
    "labels": extract_labels,
    "customFunctions": extract_custom_functions,  # before the playbooks: they call them
    "playbooks": extract_playbooks,
    "playbookRuns": extract_playbook_runs,
    "labelVolume": extract_label_volume,
}


def extract(transport, instance: str) -> ExtractResult:
    out = ExtractResult()
    run_extractors(Ctx(transport, instance), EXTRACTORS, "soar", out)
    return out
