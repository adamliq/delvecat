"""Shared helpers for Splunk platform extractors."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ...compat import UTC
from ...fingerprint import fingerprint
from ...model import ExtractResult, Ref, Target, edge, entity, fqn
from ...splunk_rest import as_bool
from ...transport import Transport

NS = "/servicesNS/-/-"

# props.conf stanza prefixes that do not name a sourcetype.
_NON_SOURCETYPE_STANZA = ("source::", "host::", "rule::", "delayedrule::")


# The add-on settings kept unless a build says otherwise (see Options.addon_settings).
ADDON_SETTINGS: dict[str, tuple[str, ...]] = {
    "ivanti_neurons_mdm": (
        "admin_url",
        "app_inventory_index",
        "audit_trails_index",
        "devices_index",
        "index_data",
        "username",
    ),
    "Splunk_TA_cisco_meraki": ("organization_name",),
}


def parse_addon_settings(text: str | None) -> dict[str, tuple[str, ...]] | None:
    """``app:setting,setting;app:setting`` as a mapping (None for none given; "" for none)."""
    if text is None:
        return None
    out: dict[str, tuple[str, ...]] = {}
    for part in (p.strip() for p in text.split(";")):
        if not part:
            continue
        app, _, keys = part.partition(":")
        names = tuple(k.strip() for k in keys.split(",") if k.strip())
        if not app.strip() or not names:
            raise ValueError(f"add-on settings: expected app:setting,setting, got {part!r}")
        out[app.strip()] = names
    return out


@dataclass
class Options:
    inventory_window: str = "-24h"  # observed sourcetypes, hosts, sources, streams (daily builds)
    max_hosts: int = 5000
    max_sources: int = 5000
    # Hosts linked to each sourcetype (those that sent it the most events); 0 for none.
    max_hosts_per_sourcetype: int = 500
    max_streams: int = 50000
    max_forwarders: int = 10000
    fields: bool = False
    max_field_sourcetypes: int = 100
    field_sample_events: int = 1000
    # Field discovery only in these indexes (names, * wildcards); None for all of them.
    field_indexes: tuple[str, ...] | None = None
    usage: bool = True
    usage_window: str = "-30d"  # audit, dashboard views, license
    health_window: str = "-24h"  # scheduler, parsing warnings (daily builds)
    volume_days: int = 14
    max_adhoc_searches: int = 5000
    # Lookup table files with no lookup definition listing their fields: read the header
    # of at most this many (field names only; 0 for none).
    lookup_headers: int = 300
    lookup_header_seconds: float = 120  # overall time for reading them
    # Searches the analyser cannot follow sent to Splunk's search/parser (0: none).
    parser_assist: int = 200
    # The most-run ad-hoc searches kept as catalog objects (with their SPL); 0 for none.
    adhoc_objects: int = 1000
    # Ad-hoc searches Splunk's own apps run (Monitoring Console, instrumentation...) are
    # counted for usage but not kept as objects unless this is set.
    adhoc_splunk_apps: bool = False
    # Add-on settings whose values are kept, by app: from the app's modular inputs and its
    # account and settings configuration (<app>_account.conf, <app>_settings.conf). Only
    # these, and never anything named like a secret, an email address or a masked value.
    addon_settings: dict[str, tuple[str, ...]] = field(default_factory=lambda: dict(ADDON_SETTINGS))
    # The rsyslog part (off unless asked for): the configuration files it reads, as they
    # are named on the machine (a "*" in a file name reads every file that matches).
    rsyslog: bool = False
    rsyslog_paths: tuple[str, ...] = ("/etc/rsyslog.d/remote.conf",)
    # The Splunk app's rule: only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf, also
    # once symbolic links are followed; regular files of at most 2 MB, at most 50 of them.
    rsyslog_restricted: bool = False
    # Files named on the command line: the path each is recorded as -> the file on this
    # machine that is read for it (even when the build replays recorded fixtures).
    rsyslog_files: dict[str, str] = field(default_factory=dict)
    # Called with each step's name before it runs (the Splunk app shows build progress).
    progress: Callable[[str], None] | None = None
    # The usage and health searches run this many at a time (1: one after another). Kept
    # small: Splunk limits how many searches a user may run at once, and the rest wait.
    search_concurrency: int = 2
    # Splunk Cloud IP allow lists read from ACS (off unless asked for: it makes a five-minute
    # token for the person building and deletes it). acs_stack: the ACS stack name, when it
    # is not the one found; acs_subnets: where the subnets read are handed over (never put
    # in the catalog); acs_transport: (stack, token) -> the ACS client (tests).
    acs_allowlists: bool = False
    acs_stack: str | None = None
    acs_subnets: list[dict[str, Any]] | None = None
    acs_transport: Callable[[str, str], Any] | None = None


@dataclass
class Ctx:
    transport: Transport
    instance: str
    options: Options = field(default_factory=Options)
    cache: dict[str, Any] = field(default_factory=dict)  # responses shared by extractors


def acl(entry: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    a = entry.get("acl") or {}
    return a.get("app"), a.get("owner"), a.get("sharing")


def permissions(entry: dict[str, Any]) -> dict[str, list[str]] | None:
    """Roles that may read / write the object (``*`` means every role)."""
    perms = (entry.get("acl") or {}).get("perms") or {}
    out = {k: sorted(set(split_list(perms.get(k)))) for k in ("read", "write") if perms.get(k)}
    return out or None


def content(entry: dict[str, Any]) -> dict[str, Any]:
    return entry.get("content") or {}


def split_list(value: Any) -> list[str]:
    """Splunk returns lists either as JSON arrays or comma/semicolon separated strings."""
    if value is None or value == "":
        return []
    items = value if isinstance(value, list) else [value]
    return [p.strip() for v in items for p in str(v).replace(";", ",").split(",") if p.strip()]


def epoch_seconds(value: Any) -> float | None:
    """A Unix time in seconds, or None. Values past 1e11 (year 5138 in seconds) are
    taken as milliseconds, which some products (Stream) store."""
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    if ts != ts or ts <= 0:  # NaN or not set
        return None
    return ts / 1000 if ts > 1e11 else ts


def epoch_to_iso(value: Any) -> str | None:
    ts = epoch_seconds(value)
    if ts is None:
        return None
    try:
        when = datetime.fromtimestamp(ts, UTC)
    except (OverflowError, ValueError, OSError):  # still out of range: not a real time
        return None
    return when.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def to_int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def app_edge(ctx: Ctx, app: str | None, child_id: str) -> dict[str, Any] | None:
    if not app:
        return None
    return edge(fqn(ctx.instance, "app", app), child_id, "contains")


def add_ko(
    ctx: Ctx,
    out: ExtractResult,
    type_: str,
    entry: dict[str, Any],
    *,
    properties: dict[str, Any],
    observed: dict[str, Any] | None = None,
    description: str | None = None,
    display_name: str | None = None,
    name: str | None = None,
    fingerprinted: bool = True,
) -> dict[str, Any]:
    """Add an app-scoped knowledge object plus its app→object edge; return the entity.
    ``fingerprinted``: with the fingerprint of its settings (to tell the same object on
    other stacks); not for what its settings do not describe (a lookup file's rows)."""
    app, owner, sharing = acl(entry)
    c = content(entry)
    name = name or entry["name"]
    eid = fqn(ctx.instance, type_, name, app=app or "unknown", owner=owner, sharing=sharing)
    ent = entity(
        id=eid,
        type=type_,
        name=name,
        displayName=display_name,
        instance=ctx.instance,
        app=app,
        owner=owner,
        sharing=sharing,
        disabled=as_bool(c.get("disabled", False)),
        description=description or c.get("description") or None,
        updatedAt=entry.get("updated"),
        properties=properties,
        observed=observed,
        permissions=permissions(entry),
        fingerprint=fingerprint(type_, c) if fingerprinted else None,
    )
    out.entities.append(ent)
    if e := app_edge(ctx, app, eid):
        out.edges.append(e)
    return ent


def add_global(
    ctx: Ctx,
    out: ExtractResult,
    type_: str,
    name: str,
    *,
    app: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    ent = entity(
        id=fqn(ctx.instance, type_, name),
        type=type_,
        name=name,
        instance=ctx.instance,
        app=app,
        **kwargs,
    )
    out.entities.append(ent)
    if e := app_edge(ctx, app, ent["id"]):
        out.edges.append(e)
    return ent


def stanza_sourcetype(stanza: str | None) -> str | None:
    if not stanza or stanza.startswith(_NON_SOURCETYPE_STANZA):
        return None
    return stanza


def ref(
    known: str,
    type_: str,
    name: str,
    edge_type: str,
    *,
    app: str | None = None,
    pattern: bool = False,
    known_is_from: bool = True,
) -> Ref:
    return Ref(known, Target(type_, name, app, pattern), edge_type, known_is_from)
