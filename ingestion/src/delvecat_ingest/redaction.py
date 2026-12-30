"""Redaction profiles: prepare a bundle for a wider audience (e.g. public GitHub Pages).

Profiles say what to do with each kind of personal or infrastructure detail:

- ``realNames``: user display names (``drop`` / ``keep``)
- ``users``: user names, object owners (``pseudonymize`` / ``keep``)
- ``hosts``: hosts, forwarders, deployment clients, Stream forwarders, server
  names (``pseudonymize`` / ``keep``)
- ``sources``: source paths (``pseudonymize`` / ``keep``)
- ``ips``: IPv4/IPv6 addresses anywhere in the bundle (``mask`` / ``keep``)
- ``urls``: internal URLs such as instance web URLs, threat-intel feeds, DB hosts
  (``drop`` / ``keep``); curated annotation links are kept; ``drop`` also replaces links
  in ES next-step text with ``<url>``
- ``emails``: addresses email alert actions send to and from (``keep`` /
  ``domain``: only the part after ``@`` / ``drop``); ``$tokens$`` are kept
- ``adhocSearches``: the SPL of ad-hoc searches people ran (``keep`` / ``drop``: the
  objects stay, with their counts and the objects they read, but not what was typed)

rsyslog configurations and destinations: with ``ips: mask`` or ``hosts: pseudonymize``,
what their rules compare with (addresses, host name patterns, message text), the examples
their checks give, regexes in templates and listening addresses go; with ``urls: drop``,
forward targets too. Paths, rule order, properties, operators and findings stay.

Streaming metric alerts: with ``hosts`` or ``users: pseudonymize``, the dimension filter
goes (it picks hosts or accounts by name) and the quoted values of the condition become
``"<value>"``; the metric indexes, group-by fields and action names stay.

Pseudonyms are keyed hashes (HMAC-SHA256). With a stable secret salt
(``DELVECAT_REDACT_SALT``) the same user gets the same pseudonym in every build;
without one a random salt is used and pseudonyms change each run. An object's id is
pseudonymized the same way wherever it appears, whether or not the catalog still has
the object: relationships, changes, resolved findings, data products; names in the
ingestion report's messages get their pseudonyms too. A build compared with a previous
catalog redacted the same way is matched with it by pseudonym (:func:`match_previous`).

Known limits: names inside SPL text and free-text descriptions are not rewritten
(IP addresses are, with ``ips: mask``).
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Callable, Collection
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import yaml

from .bulk import bulk

HOST_TYPES = (
    "host",
    "forwarder",
    "deploymentClient",
    "streamForwarder",
    "dbServer",
    "splunkServer",
)
HOST_PROPS = ("hostname", "dns", "host", "serverName")
URL_PROPS = ("url", "webUrl", "linkUri", "streamAppLocation")
USER_PROPS = ("creator", "createdBy", "updatedBy")
DB_HOST_PROPS = ("host", "port")
GUID_TEXT = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
WIN_FILTER_USER = re.compile(
    r"\b(user|user_?name|account_?name|account_?domain|subject|target_?user\w*|sid|security_?id)\s*="
    r"|\baccount\s+name\s*:",
    re.I,
)
# A double-quoted value in an eval expression (a metric alert's condition).
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
URL_TEXT = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\])]+", re.I)
IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_HEX4 = "[0-9a-fA-F]{1,4}"
# IPv6 written with "::" (fd00:1:2:3::5, 2001:db8::10): groups on both sides of it
_IPV6_COMPRESSED = "|".join(rf"(?:{_HEX4}:){{{k}}}(?::{_HEX4}){{1,{7 - k}}}" for k in range(1, 7))
IPV6 = re.compile(
    # whole, with "::" or in full: never the head of a longer run (2001:db8 of 2001:db8::10)
    rf"\b(?:{_IPV6_COMPRESSED}|(?:{_HEX4}:){{2,7}}{_HEX4})\b(?!:[0-9A-Fa-f:])"
    # a network ending in "::" (fd00:1234:5678::/48, fd00:a:b::*)
    rf"|\b(?:{_HEX4}:){{2,7}}:(?![0-9A-Fa-f:])"
    # starting with "::" (::ffff:a:b)
    rf"|(?<![\w:])::(?:{_HEX4}:){{1,6}}{_HEX4}\b(?!:[0-9A-Fa-f:])"
    # in full and then a port (2001:db8:1:2:3:4:5:6:9997): the address, not its last groups
    rf"|\b(?:{_HEX4}:){{7}}{_HEX4}(?=:\d{{1,5}}\b)"
)


@dataclass
class Profile:
    name: str
    realNames: str = "keep"  # noqa: N815 (profile keys mirror the YAML)
    users: str = "keep"
    hosts: str = "keep"
    sources: str = "keep"
    ips: str = "keep"
    urls: str = "keep"
    emails: str = "keep"
    adhocSearches: str = "keep"  # noqa: N815


PROFILES = {
    # The part of an address before "@" is usually a person's name.
    "internal": Profile("internal", realNames="drop", emails="domain"),
    "public": Profile(
        "public",
        realNames="drop",
        users="pseudonymize",
        hosts="pseudonymize",
        sources="pseudonymize",
        ips="mask",
        urls="drop",
        emails="drop",
        adhocSearches="drop",
    ),
}
ALLOWED = {
    "realNames": {"keep", "drop"},
    "users": {"keep", "pseudonymize"},
    "hosts": {"keep", "pseudonymize"},
    "sources": {"keep", "pseudonymize"},
    "ips": {"keep", "mask"},
    "urls": {"keep", "drop"},
    "emails": {"keep", "domain", "drop"},
    "adhocSearches": {"keep", "drop"},
}


def load_profile(name: str | None = None, file: Path | None = None) -> Profile:
    if file:
        data = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
        base = PROFILES.get(data.pop("extends", "") or "", Profile(file.stem))
        values = {f.name: getattr(base, f.name) for f in fields(Profile)}
        values["name"] = data.pop("name", file.stem)
        for key, value in data.items():
            if key not in ALLOWED or value not in ALLOWED[key]:
                raise ValueError(f"{file}: invalid setting {key}: {value!r}")
            values[key] = value
        return Profile(**values)
    if name not in PROFILES:
        raise ValueError(f"unknown redaction profile {name!r} (choose {', '.join(PROFILES)})")
    return PROFILES[name]


class _Pseudonyms:
    """Short stable names: ``<kind>-`` and 8 hex characters of a keyed hash. Values whose
    8 characters would collide (likely from about 50,000 hosts on) get 16 instead, all of
    them, decided from the full list first so the result does not depend on order; any
    other clash is lengthened as it is met. Names never collide."""

    SHORT, LONG = 8, 16

    def __init__(self, salt: bytes):
        self.salt = salt
        self.map: dict[tuple[str, str], str] = {}
        self.taken: dict[str, tuple[str, str]] = {}
        self.long: set[tuple[str, str]] = set()

    def _digest(self, kind: str, value: str) -> str:
        return hmac.new(self.salt, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()

    def prepare(self, kind: str, values: Any) -> None:
        """Note every value of a kind up front, so colliding ones all get long names."""
        seen: dict[str, str] = {}
        for v in sorted(set(values)):
            short = self._digest(kind, v)[: self.SHORT]
            if short in seen:
                self.long.update({(kind, v), (kind, seen[short])})
            else:
                seen[short] = v

    def __call__(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.map:
            digest = self._digest(kind, value)
            size = self.LONG if key in self.long else self.SHORT
            name = f"{kind}-{digest[:size]}"
            while self.taken.get(name, key) != key:  # met late: lengthen until unique
                size += 4
                name = f"{kind}-{digest[:size]}"
            self.taken[name] = key
            self.map[key] = name
        return self.map[key]


_VERSION_KEY = re.compile(r"(^version$|Version$|_version$)")


@functools.lru_cache(maxsize=4096)
def _kept_key(key: Any) -> bool:
    """Ids are rewritten consistently elsewhere, never masked; a version (10.6.2.5) is not
    an address. (Keys repeat: each is looked at once.)"""
    return key == "id" or bool(_VERSION_KEY.search(str(key)))


def _mask_ips(value: Any) -> Any:
    if isinstance(value, str):
        # An IPv4 address has dots and an IPv6 one colons: most strings have neither.
        if "." in value:
            value = IPV4.sub("<ip>", value)
        return IPV6.sub("<ip>", value) if ":" in value else value
    if isinstance(value, list):
        return [_mask_ips(v) for v in value]
    if isinstance(value, dict):
        return {k: (v if _kept_key(k) else _mask_ips(v)) for k, v in value.items()}
    return value


def _redact_emails(props: dict[str, Any], mode: str) -> int:
    """Email alert recipients and senders: keep only the domain, or drop them."""
    n = 0

    def domain(address: str) -> str:
        if address.startswith("$") and address.endswith("$"):
            return address  # filled in when the alert fires: not an address yet
        return "*@" + address.rsplit("@", 1)[1] if "@" in address else address

    for key in ("alertRecipients", "defaultRecipients"):
        if not (rec := props.get(key)):
            continue
        n += sum(len(v) if isinstance(v, list) else 1 for v in rec.values())
        if mode == "drop":
            props.pop(key)
        else:
            props[key] = {
                k: (list(dict.fromkeys(domain(a) for a in v)) if isinstance(v, list) else domain(v))
                for k, v in rec.items()
            }
    if props.get("sender"):
        n += 1
        if mode == "drop":
            props.pop("sender")
        else:
            props["sender"] = domain(props["sender"])
    return n


# How transfer.mark_imported and exchange name where an instance was imported from:
# "stack sh2.corp:8089", "index delvecat_exchange, sent by sh2.corp", "file x.json".
_IMPORTED_STACK = re.compile(r"^stack (\S+)$")
_IMPORTED_SENT_BY = re.compile(r"^(index .*, sent by )(\S+)$")


def _redact_imported(
    note: dict[str, Any], profile: Profile, rename: Callable[[str, str], str]
) -> dict[str, Any]:
    """An imported instance's mark: who imported it, the host that sent it, the relays it
    came through and where it came from name people and servers as the instance's own
    properties do, so they are pseudonymised (or left out) the same way."""
    note = dict(note)
    if profile.users == "pseudonymize" and note.get("by"):
        note["by"] = rename("user", str(note["by"]))
    hosts = profile.hosts == "pseudonymize"
    if hosts and note.get("host"):
        note["host"] = rename("host", str(note["host"]))
    if isinstance(note.get("origin"), dict):
        origin = dict(note["origin"])
        if hosts and origin.get("host"):
            origin["host"] = rename("host", str(origin["host"]))
        if hosts and origin.get("via"):
            # sending.provenance joins the relays with ", " (";" too, for older marks): each
            # one is renamed on its own, so it matches that relay's own pseudonym.
            relays = re.split(r"[,;]", str(origin["via"]))
            origin["via"] = ", ".join(rename("host", v.strip()) for v in relays if v.strip())
        note["origin"] = origin
    source = note.get("from")
    if isinstance(source, str) and source:
        if profile.urls == "drop":
            # Its kind only: a stack's address, a sender or a file's name can each say
            # whose network or desk it came from.
            note["from"] = source.split(" ", 1)[0]
        elif hosts or profile.sources == "pseudonymize":
            if hosts and (m := _IMPORTED_STACK.match(source)):
                note["from"] = "stack " + rename("host", m.group(1))
            elif hosts and (m := _IMPORTED_SENT_BY.match(source)):
                note["from"] = m.group(1) + rename("host", m.group(2))
            elif source.startswith("file ") and profile.sources == "pseudonymize":
                note["from"] = "file " + rename("source", source[5:])
            elif not source.startswith(("file ", "index ")) and hosts:
                note["from"] = source.split(" ", 1)[0]  # a form not known: its kind only
    return note


RSYSLOG_TYPES = ("rsyslogConfig", "rsyslogDestination")
# A template property that extracts with a regex: %msg:R,ERE,1,DFLT:<regex>--end%.
_RSYSLOG_REGEX_PROPERTY = re.compile(r"%([A-Za-z0-9$!._-]+):R.*?--end(?::[^%]*)?%", re.S)


def _rsyslog_text(text: Any, parts: Any) -> Any:
    """A template's text with each regex property as just %property% (the regex can name
    the customer's devices); rebuilt from its parts when that is not enough."""
    broken = any(isinstance(p, dict) and p.get("invalid") for p in parts or [])
    if not isinstance(text, str) or ("--end" not in text and not broken):
        return text
    plain = _RSYSLOG_REGEX_PROPERTY.sub(lambda m: f"%{m.group(1)}%", text)
    if "--end" not in plain and not broken:
        return plain
    return "".join(
        p["text"] if "text" in p else f"%{p.get('property', '')}%"
        for p in parts or []
        if isinstance(p, dict)
    )


# A regex property the pattern above does not close (no "--end"): its regex runs to the end.
_RSYSLOG_REGEX_START = re.compile(r"%([A-Za-z0-9$!._-]+):R")


def _rsyslog_listed_text(text: str) -> str:
    """``_rsyslog_text`` for a destination's name listed without its parts (a removed
    object, a resolved finding): each regex property as %property%, and nothing after
    one that is not closed."""
    plain = _RSYSLOG_REGEX_PROPERTY.sub(lambda m: f"%{m.group(1)}%", text)
    m = _RSYSLOG_REGEX_START.search(plain)
    return plain if m is None else plain[: m.start()] + f"%{m.group(1)}%"


def _rsyslog_filter(f: Any) -> int:
    """Leave out what a rule's filter compares with (addresses, host name patterns,
    message text): only which property, how and whether negated stay. A selector
    (``*.*``, ``mail.err``) names no one and stays."""
    if not isinstance(f, dict) or f.get("kind") == "selector":
        return 0
    n = sum(1 for k in ("value", "pattern", "text") if f.pop(k, None) is not None)
    for c in f.get("conditions") or []:
        if isinstance(c, dict):
            n += sum(1 for k in ("value", "pattern") if c.pop(k, None) is not None)
    return n


# An address anywhere in an rsyslog value, also run into a word (fw_10.1.2.3): a name made
# from one (a file, a template) is a key other values point to.
_RSYSLOG_IPV4 = re.compile(
    r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![0-9]|\.[0-9])"
)
_RSYSLOG_IPV6 = re.compile(
    rf"(?<![0-9A-Fa-f:])(?:{_IPV6_COMPRESSED}|::(?:{_HEX4}:){{1,6}}{_HEX4}"
    rf"|(?:{_HEX4}:){{2,7}}:|(?:{_HEX4}:){{2,7}}{_HEX4})(?![0-9A-Fa-f:])"
)


# When a finding was first seen (2026-12-07T15:16:53Z): a time, which _RSYSLOG_IPV6 would
# read as an address (15:16:53).
_TIME_KEYS = frozenset({"since"})


def _rsyslog_addresses(value: Any, rename: Callable[[str, str], str]) -> Any:
    """``value`` with each address as its pseudonym (``ip-…``): the same in an object's
    id, its key and the values that name it (a rule's destination, a template's name),
    so they still match; two addresses never become one. Times (``_TIME_KEYS``) stay."""
    if isinstance(value, str):
        if "." in value:
            value = _RSYSLOG_IPV4.sub(lambda m: rename("ip", m.group(0)), value)
        if ":" in value:
            value = _RSYSLOG_IPV6.sub(lambda m: rename("ip", m.group(0)), value)
        return value
    if isinstance(value, list):
        return [_rsyslog_addresses(v, rename) for v in value]
    if isinstance(value, dict):
        return {
            k: v if k in _TIME_KEYS else _rsyslog_addresses(v, rename) for k, v in value.items()
        }
    return value


def _rsyslog_targets(props: dict[str, Any], change: Callable[[str], str | None]) -> int:
    """The servers an rsyslog configuration or destination forwards to, each changed by
    ``change`` (None: left out). Returns how many there were."""
    holders = [props]
    for rule in props.get("rules") or []:
        if isinstance(rule, dict):
            holders += [a for a in rule.get("actions") or [] if isinstance(a, dict)]
    n = 0
    for h in holders:
        if (h is props or h.get("type") == "forward") and isinstance(h.get("target"), str):
            n += 1
            new = change(h["target"])
            if new is None:
                h.pop("target")
            else:
                h["target"] = new
    return n


def _rsyslog_public(e: dict[str, Any], props: dict[str, Any], drop_targets: bool) -> int:
    """An rsyslog configuration or destination without the values its rules compare with,
    the example strings its checks found, regexes taken from message text, listening
    addresses and (``drop_targets``) the servers it forwards to. Paths, rule order,
    properties and operators, statuses and findings stay. Returns how many values went."""
    n = 0
    paths: set[str] = set()
    for rule in props.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        n += _rsyslog_filter(rule.get("filter"))
        for a in rule.get("actions") or []:
            if isinstance(a, dict) and a.get("type") == "dynafile":
                paths.add(str(a.get("template")))
    if drop_targets:
        n += _rsyslog_targets(props, lambda _: None)
    for key in ("lint", "notes"):
        for item in props.get(key) or []:
            if isinstance(item, dict):
                n += item.pop("examples", None) is not None
    for listener in props.get("listeners") or []:
        if isinstance(listener, dict):
            n += listener.pop("address", None) is not None
    for t in props.get("templates") or []:
        if not isinstance(t, dict):
            continue
        if e["type"] == "rsyslogConfig" and t.get("name") not in paths:
            # a message format, not a path: what it writes around the message (a vendor's
            # key, an account id) is no one else's business
            n += sum(1 for k in ("text", "parts") if t.pop(k, None) is not None)
            continue
        plain = _rsyslog_text(t.get("text"), t.get("parts"))
        n += plain != t.get("text")
        if plain is not None:
            t["text"] = plain
        for p in t.get("parts") or []:
            rx = p.get("regex") if isinstance(p, dict) else None
            if isinstance(rx, dict):
                n += sum(1 for k in ("expression", "pattern") if rx.pop(k, None) is not None)
    if e["type"] == "rsyslogDestination":
        parts = props.get("pathParts")
        for k in ("name", "pathTemplate"):
            holder = e if k == "name" else props
            if isinstance(holder.get(k), str):
                plain = _rsyslog_text(holder[k], parts)
                n += plain != holder[k]
                holder[k] = plain
    return n


# user=name in a workload rule's predicate (quoted or not, = or !=).
_WORKLOAD_USER = re.compile(r"(?i)(\buser\s*!?=\s*)(\"[^\"]*\"|'[^']*'|[^\s()\"']+)")


def _workload_rule_users(props: dict[str, Any], rename: Callable[[str, str], str]) -> int:
    """A workload rule with each user its predicate names as that user's pseudonym (as
    the user object's own name), in the predicate text, its users and its excluded terms.
    ``<user>`` (an email address, replaced when it was read) stays. Returns how many."""
    n = 0

    def one(name: str) -> str:
        nonlocal n
        plain = name.strip().strip("\"'").strip()
        if not plain or plain == "<user>":
            return plain or name
        n += 1
        return rename("user", plain)

    if isinstance(props.get("predicate"), str):
        props["predicate"] = _WORKLOAD_USER.sub(
            lambda m: m.group(1) + one(m.group(2)), props["predicate"]
        )
    if isinstance(props.get("users"), list):
        props["users"] = [one(str(u)) for u in props["users"]]
    if isinstance(props.get("excludes"), list):
        props["excludes"] = [
            "user=" + one(str(x)[5:]) if str(x).startswith("user=") else x
            for x in props["excludes"]
        ]
    return n


def _renamed(type_: str, name: str, profile: Profile, rename: Any) -> str:
    """The name an object of this type gets under the profile (for lists that name
    objects outside the entities: removed objects, resolved findings)."""
    if type_ in RSYSLOG_TYPES and (profile.ips == "mask" or profile.hosts == "pseudonymize"):
        # as the object's own name: a file's without regexes from message text
        # (_rsyslog_public), then with its addresses as pseudonyms
        if type_ == "rsyslogDestination":
            name = _rsyslog_listed_text(name)
        return str(_rsyslog_addresses(name, rename)) if profile.ips == "mask" else name
    if type_ == "user" and profile.users == "pseudonymize":
        return str(rename("user", name))
    if type_ in HOST_TYPES and profile.hosts == "pseudonymize":
        return str(rename("host", name))
    if type_ == "source" and profile.sources == "pseudonymize":
        return str(rename("source", name))
    return name


def _new_id(id_: str, profile: Profile, rename: Callable[[str, str], str]) -> str:
    """The id an object gets under the profile: the same whether the catalog has the
    object or only names it (a removed object, a finding, a data product asset)."""
    try:
        instance, type_, rest = id_.split(":", 2)
    except ValueError:
        return id_
    if type_ == "user" and profile.users == "pseudonymize":
        rest = rename("user", rest)
    elif type_ in HOST_TYPES and profile.hosts == "pseudonymize":
        rest = rename("host", rest)
    elif type_ == "source" and profile.sources == "pseudonymize":
        rest = rename("source", rest)
    elif type_ == "splunkCloudTenant" and profile.urls == "drop":
        rest = rename("host", rest)
    elif type_ == "azureTenant" and profile.urls == "drop":
        rest = rename("tenant", rest)
    elif type_ == "azureSubscription" and profile.urls == "drop":
        rest = rename("subscription", rest)
    elif (
        type_ in RSYSLOG_TYPES
        and profile.ips == "mask"
        and rest != (new := _rsyslog_addresses(rest, rename))
    ):
        rest = new  # a file named after an address: its key names it
    elif profile.users == "pseudonymize" and "/@" in rest:  # private knowledge object
        app, _, tail = rest.partition("/@")
        owner, _, name = tail.partition("/")
        rest = f"{app}/@{rename('user', owner)}/{name}"
    else:
        return id_
    return f"{instance}:{type_}:{rest}"


def _pseudonymous(id_: str, profile: Profile) -> bool:
    """Whether the parts of ``id_`` the profile pseudonymizes are pseudonyms already."""
    seen: list[bool] = []

    def check(kind: str, value: str) -> str:
        seen.append(re.fullmatch(rf"{kind}-[0-9a-f]{{8,}}", value) is not None)
        return value

    _new_id(id_, profile, check)
    return bool(seen) and all(seen)


def _prepared(
    salt: bytes, entities: list[dict[str, Any]]
) -> tuple[_Pseudonyms, set[str], set[str]]:
    """Pseudonyms for a catalog's objects (every value noted up front), and the user and
    host names the catalog has."""
    pseudo = _Pseudonyms(salt)
    users = {e["name"] for e in entities if e["type"] == "user"} | {
        e["owner"] for e in entities if e.get("owner") and e["owner"] != "nobody"
    }
    hosts = {e["name"] for e in entities if e["type"] in HOST_TYPES}
    for e in entities:
        props = e.get("properties") or {}
        hosts.update(str(props[k]) for k in ("hostname", "dns") if props.get(k))
    pseudo.prepare("user", users)
    pseudo.prepare("host", hosts)
    pseudo.prepare("source", (e["name"] for e in entities if e["type"] == "source"))
    return pseudo, users, hosts


def _renamed_in_text(text: str, names: dict[str, str]) -> str:
    """``text`` with each name in ``names`` (a user, host or source) replaced by its
    pseudonym wherever it stands on its own, not inside a longer name."""
    found = sorted((n for n in names if n and n in text), key=len, reverse=True)
    if not found:
        return text
    alternatives = "|".join(map(re.escape, found))
    pattern = rf"(?<![\w.-])(?:{alternatives})(?![\w-])(?!\.\w)"
    return re.sub(pattern, lambda m: names[m.group(0)], text)


def match_previous(
    previous: dict[str, Any], entities: list[dict[str, Any]], profile: Profile, salt: str
) -> tuple[dict[str, Any], set[str]]:
    """Make a catalog redacted with ``profile`` comparable with a new, unredacted build
    of ``entities`` that will be redacted the same way, with the same ``salt``.

    Pseudonyms come out the same every time, so the previous catalog's objects that the
    build still has are found under the ids the build's objects will get; in the copy
    returned they have their real ids and names again, so versions, first-seen dates and
    findings carry over. Also returned: the ids that stay pseudonyms (objects the build
    no longer has), which :func:`redact_bundle` then leaves as they are."""
    pseudo, _, _ = _prepared(salt.encode(), entities)
    now: dict[str, dict[str, Any]] = {}
    for e in entities:
        if (new := _new_id(e["id"], profile, pseudo)) != e["id"]:
            now[new] = e
    matched: list[dict[str, Any]] = []
    kept: set[str] = set()
    real: dict[str, str] = {}
    for e in previous.get("entities", []):
        if (same := now.get(e["id"])) is not None:
            matched.append({**e, "id": same["id"], "name": same["name"]})
            real[e["id"]] = same["id"]
        else:
            matched.append(e)
            if _pseudonymous(e["id"], profile):
                kept.add(e["id"])
    # Its relationships under the real ids too (the relationships a build gained and lost).
    edges = [
        {**x, "from": real.get(x["from"], x["from"]), "to": real.get(x["to"], x["to"])}
        for x in previous.get("edges", [])
    ]
    return {**previous, "entities": matched, "edges": edges}, kept


@bulk
def redact_bundle(
    bundle: dict[str, Any],
    profile: Profile,
    salt: str | None = None,
    redacted_ids: Collection[str] = (),
) -> dict[str, Any]:
    """Redact ``bundle`` in place according to ``profile``; return counts of what changed.

    ``redacted_ids``: ids of objects the catalog no longer has, named by a previous
    catalog redacted the same way (see :func:`match_previous`): pseudonyms already, so
    the changes and resolved findings that list them keep them as they are."""
    salt = salt if salt is not None else os.environ.get("DELVECAT_REDACT_SALT")
    stable = bool(salt)
    entities = bundle["entities"]
    pseudo, users, hosts = _prepared((salt or secrets.token_hex(16)).encode(), entities)
    counts = {
        "users": 0,
        "hosts": 0,
        "sources": 0,
        "realNames": 0,
        "urls": 0,
        "emails": 0,
        "adhocSearches": 0,
        "rsyslogValues": 0,
    }

    def rename(kind: str, value: str) -> str:
        return pseudo(kind, value)

    id_map: dict[str, str] = {}

    def new_id(id_: str) -> str:
        if id_ not in id_map:
            id_map[id_] = _new_id(id_, profile, rename)
        return id_map[id_]

    for e in entities:
        new_id(e["id"])

    for e in entities:
        props = e.get("properties") or {}
        if e["type"] == "user":
            if profile.realNames == "drop" and e.get("displayName"):
                e.pop("displayName")
                counts["realNames"] += 1
            if profile.users == "pseudonymize":
                e["name"] = rename("user", e["name"])
                counts["users"] += 1
        if e["type"] in HOST_TYPES and profile.hosts == "pseudonymize":
            e["name"] = rename("host", e["name"])
            e.pop("displayName", None)
            counts["hosts"] += 1
        if e["type"] == "source" and profile.sources == "pseudonymize":
            e["name"] = rename("source", e["name"])
            counts["sources"] += 1
        if profile.users == "pseudonymize" and e.get("owner") in users:
            e["owner"] = rename("user", e["owner"])
        if profile.users == "pseudonymize":
            # Who created or changed an object (response plans, catalog objects...).
            for k in USER_PROPS:
                if props.get(k) and props[k] not in ("nobody", "system"):
                    props[k] = rename("user", str(props[k]))
        if profile.users == "pseudonymize" and e["type"] == "app" and props.get("author"):
            props["author"] = rename("user", str(props["author"]))
        if profile.users == "pseudonymize" and e["type"] == "deploymentApp":
            # Who wrote a deployment app (app.conf, app.manifest) can be a person.
            if props.get("author"):
                props["author"] = rename("user", str(props["author"]))
            mf = props.get("manifest") or {}
            if mf.get("authors"):
                mf["authors"] = [rename("user", str(a)) for a in mf["authors"]]
        if profile.urls == "drop" and e["type"] == "deploymentApp":
            props.pop("redirectsClientsTo", None)  # another deployment server's address
            if props.pop("forwardsTo", None):  # the indexers its outputs.conf sends to
                counts["urls"] += 1
        tl = props.get("threatlist")
        if profile.users == "pseudonymize" and isinstance(tl, dict) and tl.get("siteUser"):
            # The account an intelligence download signs in to its feed with.
            tl["siteUser"] = rename("user", str(tl["siteUser"]))
        if profile.urls == "drop" and isinstance(props.get("timSubscriptions"), list):
            # The TIM tenant, its enclaves and subscription ids identify the customer.
            for s in props["timSubscriptions"]:
                for k in ("tenant", "enclaveIds", "id"):
                    if isinstance(s, dict) and s.pop(k, None) is not None:
                        counts["urls"] += 1
        if profile.urls == "drop" and e["type"] in ("timEnclave", "timSubscription"):
            for k in ("tenant", "enclaveId", "enclaveIds", "subscriptionId"):
                if props.pop(k, None) is not None:
                    counts["urls"] += 1
        if profile.urls == "drop" and e["type"] == "timWorkflow":
            if props.pop("workflowId", None) is not None:
                counts["urls"] += 1
            for k in ("sourceEnclaves", "destinations"):
                for x in props.get(k) or []:
                    if isinstance(x, dict) and x.pop("enclaveId", None) is not None:
                        counts["urls"] += 1
        if profile.urls == "drop" and isinstance(props.get("nextSteps"), str):
            # ES next steps often link internal runbooks and wikis.
            props["nextSteps"] = URL_TEXT.sub("<url>", props["nextSteps"])
        for k in ("howToImplement", "knownFalsePositives"):
            # ESCU notes on a detection can link internal wikis too.
            if profile.urls == "drop" and isinstance(props.get(k), str):
                props[k] = URL_TEXT.sub("<url>", props[k])
        if profile.users == "pseudonymize" and e["type"] == "authToken":
            for k in ("user", "issuedBy"):
                if props.get(k):
                    props[k] = rename("user", str(props[k]))
        if profile.users == "pseudonymize" and e["type"] == "workloadRule":
            # The users a workload rule's predicate names (user=...), there and in its list.
            counts["users"] += _workload_rule_users(props, rename)
        if profile.hosts == "pseudonymize":
            for k in HOST_PROPS:
                # A Splunk server's own names (its full name may be no host's name).
                if props.get(k) and (str(props[k]) in hosts or e["type"] == "splunkServer"):
                    props[k] = rename("host", str(props[k]))
        if e["type"] in ("spl2Connection", "spl2Dataset") and profile.urls == "drop":
            # Where external data is, and the tenant it is in, identify the customer.
            for k in (
                "host",
                "azureTenantId",
                "azureClientId",
                "storageAccount",
                "container",
                "directory",
                "prefix",
                "routingPrefix",
                "bucket",
                "database",
                "warehouse",
            ):
                if props.pop(k, None):
                    counts["urls"] += 1
        if (
            e["type"] == "spl2Connection"
            and profile.users == "pseudonymize"
            and props.get("account")
        ):
            props["account"] = rename("user", str(props["account"]))
        if e["type"] == "federatedProvider":
            # Where the remote data is and the account used to read it.
            if profile.urls == "drop":
                for k in (
                    "hostPort",
                    "awsAccountId",
                    "s3PathsAllowed",
                    "glueDatabase",
                    "glueTablesAllowed",
                ):
                    if props.pop(k, None):
                        counts["urls"] += 1
            if profile.users == "pseudonymize" and props.get("serviceAccount"):
                props["serviceAccount"] = rename("user", str(props["serviceAccount"]))
        if e["type"] == "splunkCloudTenant" and profile.urls == "drop":
            # The tenant names the customer: a pseudonym, and neither its host nor stack.
            e["name"] = rename("host", e["name"])
            for k in ("tenant", "tenantHostname", "cloudStack"):
                if props.pop(k, None):
                    counts["urls"] += 1
        if e["type"] == "azureTenant" and profile.urls == "drop":
            # A tenant id identifies the customer: a pseudonym, as its account's is dropped.
            e["name"] = rename("tenant", e["name"])
            e.pop("displayName", None)
            if props.pop("tenantId", None):
                counts["urls"] += 1
        if e["type"] == "azureSubscription" and profile.urls == "drop":
            # A subscription id identifies the customer: a pseudonym, as the inputs' is dropped.
            e["name"] = rename("subscription", e["name"])
            e.pop("displayName", None)
            if props.pop("subscriptionId", None):
                counts["urls"] += 1
        if e["type"] == "dmCatalogObject" and profile.urls == "drop":
            # Where a Data Management dataset's files are: the customer's bucket or
            # container and its folder.
            for k in ("bucket", "prefix", "routingPrefix", "storageAccount"):
                if props.pop(k, None):
                    counts["urls"] += 1
        if e["type"] == "soarAsset" and profile.users == "pseudonymize" and props.get("runsAs"):
            props["runsAs"] = rename("user", str(props["runsAs"]))
        if e["type"] == "soarAsset" and profile.urls == "drop" and props.pop("settings", None):
            # Tenant, client and account ids, servers and the rest of its configuration.
            counts["urls"] += 1
        if e["type"] == "soarPlaybook" and profile.users == "pseudonymize":
            for k in ("committedBy", "lastEditedBy"):
                if props.get(k):
                    props[k] = rename("user", str(props[k]))
        if (
            e["type"] in ("soarPlaybook", "soarCustomFunction")
            and profile.urls == "drop"
            and isinstance(props.get("docstring"), str)
            and URL_TEXT.search(props["docstring"])
        ):
            # A docstring's links (runbooks, wikis) name internal hosts.
            props["docstring"] = URL_TEXT.sub("<url>", props["docstring"])
            counts["urls"] += 1
        if profile.hosts == "pseudonymize" and props.get("soarServer"):
            # The SOAR server a detection sends to (the Splunk App for SOAR's server name).
            props["soarServer"] = rename("host", str(props["soarServer"]))
            if isinstance(props.get("soarServers"), list):
                props["soarServers"] = [rename("host", str(x)) for x in props["soarServers"]]
        if profile.urls == "drop" and e["type"] == "input" and (ms := props.get("microsoft")):
            # Tenant, subscription and workspace ids identify the customer, and so do the
            # Event Hub namespace (<name>.servicebus.windows.net), storage account and
            # custom endpoints of their Azure resources.
            for k in (
                "subscription_id",
                "tenant_id",
                "workspace_id",
                "event_hub_namespace",
                "storage_account",
                "endpoint",
            ):
                if (ms.get("settings") or {}).pop(k, None):
                    counts["urls"] += 1
            for k, v in list((ms.get("settings") or {}).items()):
                if isinstance(v, str) and GUID_TEXT.search(v):
                    ms["settings"][k] = GUID_TEXT.sub("<id>", v)
                    counts["urls"] += 1
            if ms.pop("subscriptionIds", None):
                counts["urls"] += 1
            if isinstance(ms.get("resourceGraphQuery"), str):
                # A Resource Graph query can filter on subscription or tenant ids.
                q = URL_TEXT.sub("<url>", ms["resourceGraphQuery"])
                ms["resourceGraphQuery"] = GUID_TEXT.sub("<id>", q)
        if profile.urls == "drop" and e["type"] == "input" and props.pop("calculated_source", None):
            # eventhub://<namespace>/<hub>; names the Event Hub namespace.
            counts["urls"] += 1
        if profile.urls == "drop" and e["type"] == "outputGroup":
            # Where data is sent: receiving hosts, HEC URI, cluster manager, S3 paths.
            for k in ("servers", "uri", "clusterManager", "path", "bucket", "storageAccount"):
                if props.pop(k, None):
                    counts["urls"] += 1
        if profile.users == "pseudonymize" and isinstance(props.get("eventFilters"), dict):
            # A Windows event filter can name an account (User="ACME\\svc_backup"): in the
            # public profile, filters naming a user or account are dropped.
            for k, rules in list(props["eventFilters"].items()):
                kept = [r for r in rules if not WIN_FILTER_USER.search(r)]
                counts["users"] += len(rules) - len(kept)
                if kept:
                    props["eventFilters"][k] = kept
                else:
                    props["eventFilters"].pop(k)
            if not props["eventFilters"]:
                props.pop("eventFilters")
        if props.get("streamServer"):
            # The search head a Stream forwarder takes its configuration from.
            if profile.ips == "mask" and (
                IPV4.fullmatch(str(props["streamServer"])) or ":" in str(props["streamServer"])
            ):
                props.pop("streamServer")
            elif profile.hosts == "pseudonymize":
                props["streamServer"] = rename("host", str(props["streamServer"]))
                props.pop("streamAppLocation", None)  # it names the host too
        if e["type"] == "forwarder" and profile.hosts == "pseudonymize":
            # The machines a forwarder sent to are hosts too.
            for hop in props.get("receivers") or []:
                if hop.get("host"):
                    hop["host"] = rename("host", str(hop["host"]))
        if e["type"] == "soarAsset":
            # Where a SOAR asset connects (host, URL) and the account it connects as.
            if profile.urls == "drop":
                for k in ("host", "url"):
                    if props.pop(k, None):
                        counts["urls"] += 1
            elif profile.hosts == "pseudonymize" and props.get("host"):
                props["host"] = rename("host", str(props["host"]))
                props.pop("url", None)  # it names the host too
            if profile.users == "pseudonymize" and props.get("account"):
                props["account"] = rename("user", str(props["account"]))
            if profile.ips == "mask" and IPV4.fullmatch(str(props.get("host") or "")):
                props.pop("host", None)
        if e["type"] in ("input", "addOnAccount") and isinstance(props.get("addOnSettings"), dict):
            # Add-on settings a build keeps (Options.addon_settings): where an add-on
            # connects and the organisation it reads name the customer; a user name names a
            # person.
            st = props["addOnSettings"]
            for k, v in list(st.items()):
                user = re.search(r"(^|_)(user|username|user_name|login)($|_)", k, re.I)
                org = re.search(r"(^|_)(org|organization|organisation|tenant|company)", k, re.I)
                if profile.urls == "drop" and ("://" in str(v) or k.lower().endswith("url") or org):
                    st.pop(k)
                    counts["urls"] += 1
                elif user and profile.users == "pseudonymize":
                    st[k] = rename("user", str(v))
            if not st:
                props.pop("addOnSettings")
        if profile.urls == "drop" and e["type"] == "addOnAccount":
            for k in ("tenantId", "clientId", "tenantSubdomain"):
                if props.pop(k, None):
                    counts["urls"] += 1
        if profile.urls == "drop" and e["type"] == "index":
            # Object-store locations (SmartStore remote path, Splunk Cloud Self Storage
            # bucket) name the customer's cloud account.
            for k in ("remotePath", "selfStorageBucketPath"):
                if props.pop(k, None):
                    counts["urls"] += 1
            for tier in (props.get("storage") or {}).get("tiers") or []:
                if "://" in str(tier.get("path") or "") or tier.get("remote") or tier.get("bucket"):
                    for k in ("path", "bucket", "storageAccount"):
                        if tier.pop(k, None):
                            counts["urls"] += 1
        if profile.urls == "drop":
            for k in URL_PROPS:
                if props.pop(k, None) is not None:
                    counts["urls"] += 1
            if e["type"] == "dbServer":
                props.pop("host", None)
                props.pop("ports", None)
            if e["type"] == "dbConnection":
                for k in DB_HOST_PROPS:
                    props.pop(k, None)
            if e["type"] == "deploymentClient":
                props.pop("dns", None)
        if e["type"] == "adhocSearch" and profile.adhocSearches == "drop":
            # What people typed can hold names, addresses and values from their data.
            props.pop("search", None)
            props.pop("truncated", None)
            e["displayName"] = f"Ad-hoc search in {e.get('app') or 'search'}"
            (e.get("lineage") or {}).pop("fields", None)
            counts["adhocSearches"] += 1
        if e["type"] in RSYSLOG_TYPES:
            if profile.ips == "mask" or profile.hosts == "pseudonymize":
                counts["rsyslogValues"] += _rsyslog_public(e, props, profile.urls == "drop")
            elif profile.urls == "drop":
                counts["rsyslogValues"] += _rsyslog_targets(props, lambda _: None)
            if profile.hosts == "pseudonymize":
                _rsyslog_targets(props, lambda t: rename("host", t))
            if profile.ips == "mask":
                for k in ("name", "displayName"):
                    if isinstance(e.get(k), str):
                        e[k] = _rsyslog_addresses(e[k], rename)
                e["properties"] = props = _rsyslog_addresses(props, rename)
                # the checks name the files (fw_10.1.2.3.log) as the object does
                if "health" in e:
                    e["health"] = _rsyslog_addresses(e["health"], rename)
        if e["type"] == "metricAlert" and (
            profile.hosts == "pseudonymize" or profile.users == "pseudonymize"
        ):
            # A metric alert's dimension filter picks hosts, users or other values by name
            # (host=web-01): dropped. Its condition's quoted values go the same way.
            if props.pop("filter", None) is not None:
                counts["hosts"] += 1
            if isinstance(props.get("condition"), str):
                props["condition"] = _QUOTED.sub('"<value>"', props["condition"])
        if profile.ips == "mask":
            props.pop("ip", None)
            # Who sent HEC requests it rejected: addresses only, nothing left to show.
            (e.get("usage") or {}).pop("hecRejectedSenders", None)
        if profile.emails != "keep":
            counts["emails"] += _redact_emails(props, profile.emails)
        if e["id"] in id_map:
            e["id"] = id_map[e["id"]]

    for inst in bundle.get("instances", []):
        if profile.urls == "drop":
            inst.pop("webUrl", None)
        props = inst.get("properties") or {}
        if profile.ips == "mask":
            (props.get("httpEventCollector") or {}).pop("invalidTokenSenders", None)
        if profile.users == "pseudonymize" and isinstance(props.get("soarAutomationUsers"), list):
            props["soarAutomationUsers"] = [
                rename("user", str(u)) for u in props["soarAutomationUsers"]
            ]
        if profile.hosts == "pseudonymize":
            # The server's names, and the host name entered for the top bar.
            for k in ("serverName", "host", "delvecatHostName"):
                if props.get(k):
                    props[k] = rename("host", str(props[k]))
        if isinstance(inst.get("imported"), dict):
            inst["imported"] = _redact_imported(inst["imported"], profile, rename)

    for edge in bundle["edges"]:
        edge["from"] = id_map.get(edge["from"], edge["from"])
        edge["to"] = id_map.get(edge["to"], edge["to"])

    # Objects named outside the entities, whether the catalog has them or not (removed
    # ones): the same ids and names as the objects themselves.
    def rename_listed(items: list[dict[str, Any]]) -> None:
        for r in items:
            if r["id"] not in redacted_ids:
                r["id"] = new_id(r["id"])
                r["name"] = _renamed(r["type"], r["name"], profile, rename)
                if r.get("type") in HOST_TYPES and profile.hosts == "pseudonymize":
                    r.pop("displayName", None)  # a host name, as the objects drop theirs
                if r.get("type") in RSYSLOG_TYPES and profile.ips == "mask":
                    for k, v in r.items():
                        if k not in ("id", "name", "type", *_TIME_KEYS):
                            r[k] = _rsyslog_addresses(v, rename)

    if ch := bundle.get("changes"):
        # Before/after values can hold anything redaction rewrites elsewhere (names,
        # hosts, URLs, addresses): a redacted catalog lists what changed, not how.
        ch.pop("details", None)
        for k in ("added", "modified"):
            ch[k] = [new_id(i) for i in ch[k]]
        rename_listed(ch["removed"])
        # Relationships gained and lost name objects by id, as the relationships do.
        if rel := ch.get("relationships"):
            for k in ("added", "removed"):
                for x in rel.get(k, []):
                    for end in ("from", "to"):
                        if x[end] not in redacted_ids:
                            x[end] = new_id(x[end])
    # Earlier builds' changes hold ids and values from before redaction: left out.
    bundle.pop("changeHistory", None)
    rename_listed(bundle.get("resolvedFindings", []))
    for product in bundle.get("dataProducts", []):
        product["assets"] = [new_id(a) for a in product.get("assets", [])]

    def remap_ids(value: Any) -> Any:
        """Ids embedded in derived data (governance, annotations sources stay as-is)."""
        if isinstance(value, str):
            return id_map.get(value, value)
        if isinstance(value, list):
            return [remap_ids(v) for v in value]
        if isinstance(value, dict):
            return {k: remap_ids(v) for k, v in value.items()}
        return value

    for e in entities:
        if "governance" in e:
            e["governance"] = remap_ids(e["governance"])

    # What the build reported (errors, unresolved names) can name users, hosts and
    # sources: each gets its pseudonym there too.
    renamed = {value: name for (_, value), name in sorted(pseudo.map.items())}
    for r in bundle.get("ingestionReport", []):
        if r.get("message"):
            r["message"] = _renamed_in_text(r["message"], renamed)
            if profile.ips == "mask" and str(r.get("connector") or "").endswith("rsyslog"):
                r["message"] = _rsyslog_addresses(r["message"], rename)  # file names

    if profile.ips == "mask":
        bundle["entities"] = _mask_ips(bundle["entities"])
        if "resolvedFindings" in bundle:
            bundle["resolvedFindings"] = _mask_ips(bundle["resolvedFindings"])
        if ch:
            ch["removed"] = _mask_ips(ch["removed"])
        bundle["instances"] = _mask_ips(bundle["instances"])
        for r in bundle.get("ingestionReport", []):
            if r.get("message"):
                r["message"] = _mask_ips(r["message"])

    # Kept only so `merge` can link instances (references) and undo folded indexes (folded);
    # they hold raw names, and a redacted bundle cannot be merged anyway.
    bundle.pop("references", None)
    bundle.pop("folded", None)
    # A fingerprint hashes the real settings, names and all: with names made up, it could
    # tie an object back to them (and a catalog shared outside has nothing to compare).
    if "pseudonymize" in (profile.users, profile.hosts, profile.sources):
        for e in bundle.get("entities", []):
            e.pop("fingerprint", None)
    bundle["redaction"] = {"profile": profile.name, "stablePseudonyms": stable, "counts": counts}
    return counts
