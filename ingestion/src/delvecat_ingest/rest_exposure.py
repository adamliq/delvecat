"""REST definitions (restmap.conf) and the Splunk Web rules that expose them (web.conf
``[expose:*]``): which routes a search-head stack defines, which Web rules match them, and
which HTTP methods each matching rule allows.

Read-only and evidence-only: a match documents configured proxy access through Splunk Web.
Actual access also depends on the running handler, authentication and authorisation, so
nothing here calls a discovered route, and no route is called inaccessible because no rule
was observed for it.

Paths are compared relative to ``/services``: an actual ``/services/`` or
``/servicesNS/<owner>/<app>/`` prefix is removed (its namespace kept as evidence), and so is
the leading slash of a restmap ``match``. Case is kept. Web patterns are evaluated segment
by segment: ``*`` is one segment, ``**`` zero or more, and a trailing ``*`` in a segment a
prefix of it; anything else is literal and the whole path must match.

Records are plain dicts:

- REST: ``{"app", "owner", "stanza", "settings": {...}}`` (restmap.conf keys as read)
- Web: ``{"app", "owner", "stanza", "pattern", "methods", "disabled"}``
"""

from __future__ import annotations

import re
from typing import Any

# Settings of a restmap.conf stanza that are kept (capability.<method> too).
REST_KEYS = (
    "match",
    "members",
    "handler",
    "handlerfile",
    "handlertype",
    "handleractions",
    "capability",
    "requireAuthentication",
    "passSystemAuth",
    "passPayload",
    "passHttpHeaders",
    "passHttpCookies",
    "scripttype",
    "script",
    "output_modes",
    "disabled",
)
WEB_KEYS = ("pattern", "methods", "disabled")

# Coverage of one source on one stack.
COVERAGE = ("complete", "empty", "partial", "denied", "unavailable", "failed")
# Sources whose coverage lets an absence be reported (anything else: indeterminate).
_RELIABLE = frozenset({"complete", "empty"})

# Match statuses of a relationship row.
STATUSES = ("exact", "wildcard", "noWebMatch", "noRestDefinition", "indeterminate")

_STATIC = re.compile(r"^[A-Za-z0-9_.:@%~\-/]+$")
_METHOD = re.compile(r"^[A-Z]+$")


def rest_settings(content: dict[str, Any]) -> dict[str, Any]:
    """The restmap.conf settings kept from a stanza's content (others are not read)."""
    out = {k: content[k] for k in REST_KEYS if content.get(k) not in (None, "")}
    for k, v in content.items():
        if k.startswith("capability.") and v not in (None, ""):
            out[k] = v
    return out


def stanza_type(stanza: str) -> str:
    """``script``, ``admin``, ``admin_external``, another prefix (``eai``, ``input``...)
    or ``unknown`` for a stanza with no ``type:`` prefix."""
    kind, sep, _ = stanza.partition(":")
    return kind if sep else "unknown"


def relative_path(expr: str) -> tuple[str, dict[str, str] | None]:
    """A path as compared: relative to /services, without the leading slash; with the
    namespace (owner, app) of a /servicesNS/ prefix as evidence."""
    p = expr.strip()
    while p.startswith("/"):
        p = p[1:]
    namespace = None
    parts = p.split("/")
    if parts and parts[0] == "services":
        p = "/".join(parts[1:])
    elif parts and parts[0] == "servicesNS" and len(parts) >= 3:
        namespace = {"owner": parts[1], "app": parts[2]}
        p = "/".join(parts[3:])
    return p.rstrip("/"), namespace


def is_dynamic(path: str) -> bool:
    """True for a route expression that is not a plain path (a pattern, placeholder or
    regular expression): it cannot be compared and is left for review."""
    return not path or not _STATIC.match(path)


def resolve_routes(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each REST record with its kind and routes. ``[script:]``: its ``match``.
    ``[admin:]``: each comma-separated member beneath the group's ``match``, linked to the
    ``[admin_external:<member>]`` handler when one was observed (the same app first). A
    handler stanza alone has no URL of its own; other stanza types are unclassified."""
    handlers: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        if stanza_type(r["stanza"]) == "admin_external":
            handlers.setdefault(r["stanza"].split(":", 1)[1], []).append(r)
    out = []
    for r in records:
        s = r.get("settings") or {}
        kind = stanza_type(r["stanza"])
        routes: list[dict[str, Any]] = []
        warnings: list[str] = []
        unresolved: list[str] = []
        if kind == "script":
            if s.get("match"):
                path, ns = relative_path(str(s["match"]))
                routes.append(_route(path, ns, s["match"]))
            else:
                warnings.append("no match: the route is unknown")
        elif kind == "admin":
            members = [m.strip() for m in str(s.get("members") or "").split(",") if m.strip()]
            if not s.get("match"):
                warnings.append("no match: the group's routes are unknown")
                unresolved = members
            elif not members:
                warnings.append("no members: the group defines no routes")
            else:
                group, ns = relative_path(str(s["match"]))
                for m in members:
                    route = _route(f"{group}/{m}" if group else m, ns, f"{s['match']} + {m}")
                    route["member"] = m
                    found = handlers.get(m) or []
                    found = sorted(found, key=lambda h: (h["app"] != r["app"], h["app"]))
                    if found:
                        route["handler"] = {"app": found[0]["app"], "stanza": found[0]["stanza"]}
                        if len(found) > 1:
                            route["warnings"].append(
                                f"{len(found)} [admin_external:{m}] handlers observed"
                            )
                    else:
                        unresolved.append(m)
                        route["warnings"].append(f"no [admin_external:{m}] handler observed")
                    routes.append(route)
        out.append(
            {
                **r,
                "kind": kind if kind in ("script", "admin", "admin_external") else "unclassified",
                "routes": routes,
                "unresolvedMembers": unresolved,
                "warnings": warnings,
            }
        )
    return out


def _route(path: str, ns: dict[str, str] | None, expression: str) -> dict[str, Any]:
    route: dict[str, Any] = {
        "path": path,
        "expression": str(expression),
        "status": "dynamic" if is_dynamic(path) else "resolved",
        "warnings": [],
    }
    if ns:
        route["namespace"] = ns
    return route


def check_pattern(pattern: Any) -> list[str]:
    """What is wrong with a Web pattern (empty for a valid one)."""
    if pattern is None or str(pattern).strip() == "":
        return ["no pattern"]
    p = str(pattern).strip()
    out = []
    if p.startswith("/"):
        out.append("leading slash: patterns are relative to /services")
    if p.endswith("/"):
        out.append("trailing slash")
    for seg in p.strip("/").split("/"):
        if seg in ("*", "**") or "*" not in seg:
            continue
        if not seg.endswith("*") or "*" in seg[:-1]:
            out.append(f"unsupported wildcard in segment {seg!r}")
    return out


def pattern_matches(pattern: str, path: str) -> bool:
    """Does a (valid) Web pattern match the whole path, segment by segment?"""
    pat = pattern.strip().split("/")
    segs = path.split("/") if path else []
    return _match(pat, 0, segs, 0, {})


def _match(
    pat: list[str], i: int, segs: list[str], j: int, memo: dict[tuple[int, int], bool]
) -> bool:
    key = (i, j)
    if key in memo:
        return memo[key]
    if i == len(pat):
        result = j == len(segs)
    elif pat[i] == "**":
        result = any(_match(pat, i + 1, segs, k, memo) for k in range(j, len(segs) + 1))
    elif j == len(segs):
        result = False
    else:
        p, s = pat[i], segs[j]
        if p == "*":
            ok = s != ""
        elif p.endswith("*") and "*" not in p[:-1]:
            ok = s.startswith(p[:-1])
        else:
            ok = p == s
        result = ok and _match(pat, i + 1, segs, j + 1, memo)
    memo[key] = result
    return result


def normalise_methods(raw: Any) -> tuple[list[str], str, list[str]]:
    """(methods, source, warnings): split on commas, trimmed, upper case, without
    repeats; GET (source ``default``) when none is configured."""
    if raw is None or str(raw).strip() == "":
        return ["GET"], "default", []
    methods: list[str] = []
    warnings: list[str] = []
    for item in str(raw).split(","):
        m = item.strip().upper()
        if not m:
            warnings.append("empty method in the list")
        elif not _METHOD.match(m):
            warnings.append(f"malformed method {item.strip()!r}")
        elif m not in methods:
            methods.append(m)
    if not methods:
        warnings.append("no valid method")
    return methods, "configured", warnings


def web_rule(r: dict[str, Any]) -> dict[str, Any]:
    """A Web record with its methods normalised and its pattern checked."""
    methods, source, warnings = normalise_methods(r.get("methods"))
    problems = check_pattern(r.get("pattern"))
    return {
        **r,
        "methodsNormalised": methods,
        "methodSource": source,
        "warnings": [*problems, *warnings],
        "valid": not problems,
        "wildcard": "*" in str(r.get("pattern") or ""),
    }


def evaluate(
    rest: list[dict[str, Any]],
    web: list[dict[str, Any]],
    rest_coverage: str = "complete",
    web_coverage: str = "complete",
) -> dict[str, Any]:
    """Relationships of one stack's snapshot: a row per (route, matching rule), and rows
    for routes no rule matches and rules matching no observed route. Records of different
    stacks or of package and live sources must never be passed together."""
    defs = resolve_routes(rest)
    rules = [web_rule(w) for w in web]
    rows: list[dict[str, Any]] = []
    matched_rules: set[int] = set()
    web_ok = web_coverage in _RELIABLE
    rest_ok = rest_coverage in _RELIABLE
    for d in defs:
        base = {"restApp": d["app"], "restStanza": d["stanza"], "restOwner": d.get("owner")}
        if d["kind"] == "admin_external":
            continue  # a handler: its routes are those of the admin groups naming it
        if d["kind"] == "unclassified":
            rows.append(
                {
                    **base,
                    "status": "indeterminate",
                    "reason": f"stanza type {stanza_type(d['stanza'])!r} is not resolved to routes",
                }
            )
            continue
        if not d["routes"]:
            rows.append(
                {
                    **base,
                    "status": "indeterminate",
                    "reason": "; ".join(d["warnings"]) or "no route resolved",
                }
            )
            continue
        for route in d["routes"]:
            here = {**base, "path": route["path"], "expression": route["expression"]}
            if route.get("handler"):
                here["handler"] = route["handler"]
            if route.get("member"):
                here["member"] = route["member"]
            if route["status"] == "dynamic":
                rows.append(
                    {
                        **here,
                        "status": "indeterminate",
                        "reason": f"route expression {route['expression']!r} "
                        "is not a plain path: review",
                    }
                )
                continue
            hits = [
                (n, w)
                for n, w in enumerate(rules)
                if w["valid"] and pattern_matches(str(w["pattern"]).strip(), route["path"])
            ]
            for n, w in hits:
                matched_rules.add(n)
                cross = w["app"] != d["app"]
                rows.append(
                    {
                        **here,
                        "webApp": w["app"],
                        "webStanza": w["stanza"],
                        "pattern": w["pattern"],
                        "methods": w["methodsNormalised"],
                        "methodSource": w["methodSource"],
                        "status": "wildcard" if w["wildcard"] else "exact",
                        "reason": (
                            f"pattern {w['pattern']} matches {route['path']}"
                            if w["wildcard"]
                            else f"pattern equals {route['path']}"
                        )
                        + (" (rule in another app: review)" if cross else ""),
                        "crossApp": cross,
                    }
                )
            if not hits:
                rows.append(
                    {
                        **here,
                        "status": "noWebMatch" if web_ok else "indeterminate",
                        "reason": "no observed Web rule matches the route"
                        if web_ok
                        else f"Web rules not fully observed ({web_coverage})",
                    }
                )
    for n, w in enumerate(rules):
        if n in matched_rules:
            continue
        base = {
            "webApp": w["app"],
            "webStanza": w["stanza"],
            "pattern": w["pattern"],
            "methods": w["methodsNormalised"],
            "methodSource": w["methodSource"],
        }
        if not w["valid"]:
            rows.append(
                {
                    **base,
                    "status": "indeterminate",
                    "reason": "invalid pattern: " + "; ".join(w["warnings"]),
                }
            )
        elif rest_ok:
            rows.append(
                {
                    **base,
                    "status": "noRestDefinition",
                    "reason": "no observed REST route matches the rule "
                    "(it may target a built-in endpoint)",
                }
            )
        else:
            rows.append(
                {
                    **base,
                    "status": "indeterminate",
                    "reason": f"REST definitions not fully observed ({rest_coverage})",
                }
            )
    return {"definitions": defs, "rules": rules, "rows": rows}
