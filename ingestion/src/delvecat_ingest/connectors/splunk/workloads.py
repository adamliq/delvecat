"""Workload management (Splunk Enterprise): the workload pools searches and ingestion run
in, and the rules that place, move, abort or alert on searches. All GET reads of
``/services/workloads/*``; on Splunk Cloud, or where the feature is not there, the
endpoints answer 404 or 403 and the part is skipped.

Kept: each pool's category (search, ingest, misc), CPU and memory weights and whether it
is a default pool; the categories' weights; whether workload management is on; numbers
from the status endpoint (nothing else it says). Each rule's predicate (email addresses
in it become ``<user>``), pool, action (move, abort, alert), schedule and order, and the
roles, users, apps, indexes and search types the predicate names. Rules link to the
roles, apps, indexes and pool they name; saved searches and roles whose workload_pool
setting names a pool link to it. The rule's message to users (free text) is not kept.
"""

from __future__ import annotations

import re
from typing import Any

from ...hidden_text import has_hidden_chars
from ...model import ExtractResult
from ...splunk_rest import as_bool, iter_entries
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, add_global, content, ref, to_int
from .security import sub_addresses

BASE = "/services/workloads"
CATEGORIES = ("search", "ingest", "misc")
ACTIONS = ("move", "abort", "alert")
# Object names kept for pools and rules (letters, digits, _ - . and the : of a stanza
# name such as workload_pool:foo, which _pool_name takes off).
_NAME = re.compile(r"^[A-Za-z0-9_.\-:]{1,128}$")
_SCHEDULE = re.compile(r"^[a-z_]{1,32}$")
_TIME = re.compile(r"^\d{1,2}(?::\d{2}){0,2}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DAYS = re.compile(r"^[0-9, ]{1,100}$")
_MAX_PREDICATE = 2000
_MAX_STATUS = 50
# key=value terms of a predicate: app=search, role="power", index!=_internal, runtime>10m.
_TERM = re.compile(
    r"(?i)\b(app|role|user|index|search_type|search_mode|search_time_range|runtime)\s*"
    r"(!=|>=|<=|=|>|<)\s*(\"[^\"]*\"|'[^']*'|[^\s()\"']+)"
)
# NOT just before a term, and NOT opening a bracket: NOT (role=a OR role=b), NOT(user=b).
_NOT = re.compile(r"(?i)\bNOT\s*$")
_NOT_BRACKET = re.compile(r"(?i)\bNOT\s*\(")
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
# Which list of a rule a predicate key fills.
_LISTS = {
    "role": "roles",
    "user": "users",
    "app": "apps",
    "index": "indexes",
    "search_type": "searchTypes",
    "search_mode": "searchModes",
}


def _name(v: Any) -> str | None:
    s = str(v or "").strip()
    return s if _NAME.match(s) else None


def _number(v: Any) -> float | int | None:
    if isinstance(v, bool) or v in (None, ""):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return int(f) if f.is_integer() else round(f, 4)


def _flag(v: Any) -> bool | None:
    return None if v in (None, "") else as_bool(v)


def _matched(pattern: re.Pattern[str], v: Any) -> str | None:
    s = str(v or "").strip()
    return s if s and pattern.match(s) else None


def _text(v: Any) -> str | None:
    """A predicate as one line, email addresses as <user>; None for one with characters a
    reader cannot see."""
    s = " ".join(str(v or "").split())
    if not s or has_hidden_chars(s):
        return None
    return sub_addresses(s, "<user>")[:_MAX_PREDICATE]


def _value(raw: str) -> str:
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1].strip()
    return v


def _negated_spans(text: str) -> list[tuple[int, int]]:
    """Where each NOT ( ... ) bracket of a predicate runs (brackets in quotes not counted;
    an unclosed bracket runs to the end)."""
    plain = _QUOTED.sub(lambda m: " " * len(m.group(0)), text)
    spans = []
    for m in _NOT_BRACKET.finditer(plain):
        depth, end = 0, len(plain)
        for i in range(m.end() - 1, len(plain)):
            if plain[i] == "(":
                depth += 1
            elif plain[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        spans.append((m.end(), end))
    return spans


def parse_predicate(text: str | None) -> dict[str, Any]:
    """The roles, users, apps, indexes, search types and modes a rule's predicate names
    (users that are email addresses as ``<user>``), its time range and runtime terms. A
    term after NOT, inside NOT ( ... ) or with != is an exclusion (two of them cancel)."""
    out: dict[str, Any] = {}
    text = text or ""
    spans = _negated_spans(text)
    for m in _TERM.finditer(text):
        key, op, value = m.group(1).lower(), m.group(2), _value(m.group(3))
        if not value or has_hidden_chars(value):
            continue
        if key == "user" and "@" in value:
            value = "<user>"
        negations = (op == "!=") + bool(_NOT.search(text, 0, m.start()))
        negations += sum(1 for a, b in spans if a <= m.start() < b)
        if key in _LISTS and negations % 2:
            # A term the rule excludes (NOT role=x, index!=y): listed, never linked.
            items = out.setdefault("excludes", [])
            if (term := f"{key}={value}") not in items:
                items.append(term)
        elif key in _LISTS:
            items = out.setdefault(_LISTS[key], [])
            if value not in items:
                items.append(value)
        elif key == "runtime":
            out["runtime"] = f"{op}{value}"
        elif key == "search_time_range":
            out["searchTimeRange"] = value
    return out


def _entries(ctx: Ctx, path: str) -> list[dict[str, Any]]:
    return list(iter_entries(ctx.transport, f"{BASE}/{path}"))


def _optional(ctx: Ctx, path: str) -> list[dict[str, Any]] | None:
    """An endpoint some versions do not have: None when it answers 404 or 403."""
    try:
        return _entries(ctx, path)
    except (EndpointNotFound, EndpointForbidden):
        return None


def _config(entries: list[dict[str, Any]] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for e in entries or []:
        c = content(e)
        if "enabled" in c and "enabled" not in out:
            out["enabled"] = _flag(c.get("enabled"))
        for key, name in (("default_pool", "defaultPool"), ("ingest_pool", "ingestPool")):
            if (v := _name(c.get(key))) and name not in out:
                out[name] = v
    return out


def _status(entries: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    """Numbers from the status endpoint, by entry: nothing else it says (messages, paths)."""
    out: dict[str, dict[str, Any]] = {}
    for e in entries or []:
        if len(out) >= _MAX_STATUS or not (n := _name(e.get("name"))):
            continue
        nums = {
            k: v
            for k, raw in content(e).items()
            if _NAME.match(str(k))
            and not str(k).startswith("eai:")
            and (v := _number(raw)) is not None
        }
        if nums:
            out[n] = dict(list(nums.items())[:_MAX_STATUS])
    return out


def _pool_name(raw: Any) -> str | None:
    s = str(raw or "")
    if s == "general" or s.startswith("workload_category:"):
        return None  # workload_pools.conf's other stanzas
    return _name(s.removeprefix("workload_pool:"))


def extract_workloads(ctx: Ctx, out: ExtractResult) -> int:
    """Workload pools and rules; skipped (404 or 403) where workload management is not
    available, as on Splunk Cloud."""
    pools = _entries(ctx, "pools")
    rules = _optional(ctx, "rules") or []
    cats = _optional(ctx, "categories")
    config = _config(_optional(ctx, "config"))
    status = _status(_optional(ctx, "status"))
    categories = {
        cat: {
            "cpuWeight": _number(content(e).get("cpu_weight")),
            "memWeight": _number(content(e).get("mem_weight")),
        }
        for e in cats or []
        if (cat := str(e.get("name") or "").removeprefix("workload_category:")) in CATEGORIES
    }
    facts: dict[str, Any] = {
        "enabled": config.get("enabled"),
        "defaultPool": config.get("defaultPool"),
        "ingestPool": config.get("ingestPool"),
        "categories": categories or None,
        "status": status.get("general") or None,
    }
    n = 0
    names: set[str] = set()
    for e in pools:
        name = _pool_name(e.get("name"))
        if not name or name in names:
            continue
        c = content(e)
        raw_category = str(c.get("category") or "").strip().lower()
        category = raw_category if raw_category in CATEGORIES else None
        add_global(
            ctx,
            out,
            "workloadPool",
            name,
            properties={
                k: v
                for k, v in {
                    "category": category,
                    "cpuWeight": _number(c.get("cpu_weight")),
                    "memWeight": _number(c.get("mem_weight")),
                    "defaultCategoryPool": _flag(c.get("default_category_pool")),
                    "defaultPool": True if name == config.get("defaultPool") else None,
                    "ingestPool": True if name == config.get("ingestPool") else None,
                    "managementEnabled": config.get("enabled"),
                    "categoryCpuWeight": (categories.get(category or "") or {}).get("cpuWeight"),
                    "categoryMemWeight": (categories.get(category or "") or {}).get("memWeight"),
                    "status": status.get(name) or None,
                }.items()
                if v is not None
            },
        )
        names.add(name)
        n += 1
    order = _rule_order(rules)
    for e in rules:
        name = _name(e.get("name"))
        c = content(e)
        if not name or "predicate" not in c:
            continue  # the rules' order entry, or a name not kept
        predicate = _text(c.get("predicate"))
        terms = parse_predicate(predicate)
        action = str(c.get("action") or "").strip().lower()
        pool = _pool_name(c.get("workload_pool"))
        props = {
            "predicate": predicate,
            "pool": pool,
            "action": action if action in ACTIONS else None,
            # An action this build does not know: neither a placement nor move, abort or alert.
            "unknownAction": True if action and action not in ACTIONS else None,
            "order": order.get(name) if to_int(c.get("order")) is None else to_int(c.get("order")),
            "schedule": _matched(_SCHEDULE, c.get("schedule")),
            "startTime": _matched(_TIME, c.get("start_time")),
            "endTime": _matched(_TIME, c.get("end_time")),
            "startDate": _matched(_DATE, c.get("start_date")),
            "endDate": _matched(_DATE, c.get("end_date")),
            "everyWeekDays": _matched(_DAYS, c.get("every_week_days")),
            "everyMonthDays": _matched(_DAYS, c.get("every_month_days")),
            **terms,
        }
        ent = add_global(
            ctx,
            out,
            "workloadRule",
            name,
            disabled=as_bool(c.get("disabled", False)),
            properties={k: v for k, v in props.items() if v not in (None, [], "")},
        )
        for role in terms.get("roles") or []:
            out.refs.append(ref(ent["id"], "role", role, "uses", pattern="*" in role))
        for app in terms.get("apps") or []:
            if "*" not in app:
                out.refs.append(ref(ent["id"], "app", app, "uses"))
        for index in terms.get("indexes") or []:
            out.refs.append(ref(ent["id"], "index", index, "uses", pattern="*" in index))
        if pool:
            out.refs.append(ref(ent["id"], "workloadPool", pool, "uses"))
        n += 1
    # Saved searches, roles and data model accelerations (collected earlier in the build)
    # whose workload_pool names a pool.
    for e in out.entities:
        if e.get("instance") == ctx.instance and (pool := named_pool(e)):
            out.refs.append(ref(e["id"], "workloadPool", pool, "uses"))
    if any(v is not None for v in facts.values()) or n:
        out.instance_facts.setdefault("properties", {})["workloadManagement"] = {
            k: v
            for k, v in {**facts, "pools": len(names), "rules": n - len(names)}.items()
            if v is not None
        }
    return n


def named_pool(e: dict[str, Any]) -> str | None:
    """The pool a saved search, role or data model's acceleration names (workload_pool)."""
    p = e.get("properties") or {}
    if e.get("type") in ("savedSearch", "correlationSearch", "role"):
        return _pool_name(p.get("workloadPool"))
    if e.get("type") == "dataModel" and isinstance(p.get("acceleration"), dict):
        return _pool_name(p["acceleration"].get("workloadPool"))
    return None


def _rule_order(rules: list[dict[str, Any]]) -> dict[str, int]:
    """Where the rules' order entry (workload_rules_order) places each rule, from 1."""
    for e in rules:
        listed = content(e).get("rules")
        if "predicate" in content(e) or listed in (None, ""):
            continue
        items = listed if isinstance(listed, list) else str(listed).split(",")
        return {str(r).strip(): i for i, r in enumerate(items, 1) if str(r).strip()}
    return {}
