"""Fingerprints of knowledge objects: a short hash of an object's full settings as Splunk
reports them over REST, the same on two stacks when their settings are the same.

Only the hash is kept, not the settings, so it also covers settings the catalog does not
store (a saved search's alert threshold, its display settings). Left out of it:

- Splunk's own bookkeeping (``eai:*``, except a view's or menu's XML in ``eai:data``);
- values that change by themselves, or differ on every install (the next scheduled run,
  the IDs Splunk generates for a data model's calculations);
- the host name an input labels its events with: inputs take it from the server's own
  ``[default] host`` unless they set one, so it differs on every machine;
- whether the object is enabled: the catalog has that, and shows it apart;
- whatever redaction never stores (passwords, tokens, keys): nothing kept out of the
  catalog is hashed either. An alert's or scheduled view's email settings are kept (whom
  it mails, the subject, the format: the catalog stores the recipients too), but not the
  mail server's account;
- the values of settings the catalog lists by name only (a modular input's own
  settings, which may be accounts, URLs or keys): only their names are hashed.

Saved searches also get a hash per group of settings (the search and its schedule,
alert, actions, dispatch, summaries, display), to say which part differs.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Collection
from typing import Any

from .redact import SENSITIVE_KEY, redact

# The rules below. Fingerprints are compared only when made by the same rules.
# 2: an input's host left out; email settings in; secrets under more names left out;
#    a modular input's own settings by name only.
VERSION = 2

# Values that change by themselves, or are worked out from others: per type of object.
_SEARCHES = ("next_scheduled_time", "qualifiedSearch", "triggered_alert_count")
_VOLATILE: dict[str, tuple[str, ...]] = {
    "savedSearch": _SEARCHES,
    "correlationSearch": _SEARCHES,
    "scheduledView": ("next_scheduled_time",),
    # The machine's own name, also as the host name events are labelled with (inputs
    # inherit it from the server's own [default] host: machine-specific), when a script
    # last ran, what a monitor has read so far.
    "input": ("host", "host_resolved", "starttime", "endtime", "filecount", "filestatecount"),
}
# An alert's or scheduled view's email action: kept (redaction drops every key naming
# email), but not the mail server's account.
_EMAIL_ACTION = re.compile(r"^action\.email(\.|$)")
_EMAIL_ACCOUNT = re.compile(r"(auth|user|login)", re.IGNORECASE)
# Data models: the pivot editor's state, and the summary's own progress.
_DATA_MODEL_SKIP = re.compile(r"^dataset\.")
# In a data model's definition: IDs Splunk makes up on each install.
_DATA_MODEL_IDS = {"calculationID", "tsidxNamespace"}

# Saved searches: which part of their settings a key belongs to.
_GROUPS = (
    ("display", re.compile(r"^(display\.|displayview$|vsid$|is_visible$)")),
    ("actions", re.compile(r"^(action\.|actions$)")),
    ("alert", re.compile(r"^(alert[._]|alert$|counttype$|relation$|quantity$)")),
    ("dispatch", re.compile(r"^dispatch")),
    ("summary", re.compile(r"^(auto_summarize|durable\.)")),
)
GROUPED = {"savedSearch", "correlationSearch"}
GROUP_NAMES = ("search", *(name for name, _ in _GROUPS))


def _group(key: str) -> str:
    """The part of a saved search's settings ``key`` belongs to ("search": the search
    itself, its schedule, description and the rest)."""
    return next((name for name, pattern in _GROUPS if pattern.match(key)), "search")


def _normal(value: Any) -> Any:
    """The same value however it was written: line ends made alike."""
    if isinstance(value, str):
        return value.replace("\r\n", "\n")
    if isinstance(value, list):
        return [_normal(v) for v in value]
    if isinstance(value, dict):
        return {k: _normal(v) for k, v in value.items()}
    return value


def _without_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_ids(v) for k, v in value.items() if k not in _DATA_MODEL_IDS}
    if isinstance(value, list):
        return [_without_ids(v) for v in value]
    return value


def _secret(key: str) -> bool:
    """Whether redaction keeps ``key``'s value out of the catalog (an email action's
    settings apart: their keys name email, but only the account is a secret)."""
    if _EMAIL_ACTION.match(key):
        rest = key[len("action.email") :]
        return bool(_EMAIL_ACCOUNT.search(rest) or SENSITIVE_KEY.search(rest))
    return bool(SENSITIVE_KEY.search(key))


def settings(
    type_: str, content: dict[str, Any], *, values: Collection[str] | None = None
) -> dict[str, Any]:
    """What is hashed: ``content`` (a REST entry's) without what is left out.
    ``values``: when given, only these keys' values are hashed, the other keys by name
    only (for settings the catalog lists by name)."""
    skip = set(_VOLATILE.get(type_, ())) | {"disabled"}
    out = {
        k: (v if values is None or k in values else None)
        for k, v in content.items()
        if k not in skip and (not k.startswith("eai:") or k == "eai:data") and not _secret(k)
    }
    if type_ == "dataModel":
        out = {k: v for k, v in out.items() if not _DATA_MODEL_SKIP.match(k)}
        if isinstance(out.get("description"), str):
            with contextlib.suppress(ValueError):  # not JSON: hashed as it is
                out["description"] = _without_ids(json.loads(out["description"]))
    # Keys are checked above; values still lose what redaction drops (inside a data
    # model's definition, credentials in URLs).
    return _normal({k: redact(v) for k, v in out.items()})


def digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def fingerprint(
    type_: str, content: dict[str, Any], *, values: Collection[str] | None = None
) -> dict[str, Any] | None:
    """The fingerprint of an object of ``type_`` with these REST settings (``content``):
    ``{"v": rules, "all": hash}``, and ``groups`` (a hash per part) for saved searches.
    ``values``: as for :func:`settings`."""
    kept = settings(type_, content, values=values)
    if not kept:
        return None
    out: dict[str, Any] = {"v": VERSION, "all": digest(kept)}
    if type_ in GROUPED:
        parts: dict[str, dict[str, Any]] = {}
        for k, v in kept.items():
            parts.setdefault(_group(k), {})[k] = v
        out["groups"] = {name: digest(part) for name, part in sorted(parts.items())}
    return out
