"""Which Splunk inputs read the files rsyslog writes, and whether they give the events the
right host.

For each file a rule of an rsyslog configuration writes (an ``rsyslogDestination``), a
path it could write (``rsyslog.sample_path``: each property replaced by a token without
"/") is matched against the monitor and batch inputs of the catalog as Splunk matches
files under them: ``*`` within one folder, ``...`` across folders, a folder read with
everything below it, the whitelist and blacklist. Only inputs that can run on that machine count:
those of the stack the configuration was read on or of a stack with the same server name,
and deployment-app inputs whose app reaches a deployment client of that name; when there
are none, deployment-app inputs whose clients the catalog does not know. Another stack's
own inputs, or an app for other machines, never read the files. The most
specific wins (the longest literal path), up to ``MAX_LINKS`` of them, each linked
``rsyslogDestination feeds input`` (inferred).

Health checks on the destination, worked out from those links (``rsyslog_link_checks``,
again by a merge: ``refresh_rsyslog_health``):

- ``rsyslogNotRead``: no input reads its files, so they are not indexed. Only for files
  that get messages from other machines (``remote``: the server's own logs, such as
  /var/log/messages with no listener feeding it, are not this check's concern), not for
  the catch-all (normally kept on the syslog server only), nor when the catalog has no
  file inputs at all (nothing to tell from).

A dynamic file whose template no rule finds (``templateMissing``: rsyslog turns those
actions off, which the configuration's rsyslogTemplateMissing reports) writes nothing:
it is never linked or checked.
- ``rsyslogHostSegment``: an input that reads them gives the events the wrong host:
  host_segment names another folder, neither host_segment nor host_regex is set (every
  device gets the syslog server's name), or host_regex does not capture the folder named
  after the sender. Inputs whose sourcetype takes the host from the event (``syslog``, or
  an index-time rule that sets the host) are fine either way.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from . import rsyslog
from .machines import machine_name
from .model import edge as make_edge
from .model import fqn

LINK_CHECKS = frozenset({"rsyslogNotRead", "rsyslogHostSegment"})
# Inputs linked to one destination at most (those with the most literal path).
MAX_LINKS = 5
_SEVERITY = {"warning": 1, "critical": 2}


def _file_rule(e: dict[str, Any]) -> tuple[list[re.Pattern[str]], Any, Any, int] | None:
    """A monitor or batch input's paths as patterns, its whitelist and blacklist and how
    specific it is; None for any other input."""
    from .health import (
        FILE_INPUTS,
        _expand_home,
        _file_key,
        _monitor_pattern,
        _regex,
        _scheme_and_path,
        _specificity,
    )

    p = e.get("properties") or {}
    scheme, path = _scheme_and_path(e)
    if str(p.get("kind") or scheme) not in FILE_INPUTS or not path:
        return None
    keys = [_file_key(x) for x in _expand_home(path, None)]
    patterns = [_monitor_pattern(k) for k in keys]
    if p.get("recursive") is False:
        # recursive = false: the files in a monitored folder, not those below it
        below = "(?:/.*)?"
        patterns = [
            re.compile(x.pattern[: -len(below)] + "(?:/[^/]*)?", re.S)
            if x.pattern.endswith(below)
            else x
            for x in patterns
        ]
    return (
        patterns,
        _regex(p.get("whitelist")),
        _regex(p.get("blacklist")),
        max(_specificity(k) for k in keys),
    )


def _reads(rule: tuple[list[re.Pattern[str]], Any, Any, int], path: str) -> bool:
    patterns, white, black, _ = rule
    if not any(p.fullmatch(path) for p in patterns):
        return False
    return not ((white and not white.search(path)) or (black and black.search(path)))


def _same_machine(a: str, b: str) -> bool:
    """Two machine names (lower case) for one machine: equal, or a short name and a full
    name that starts with it."""
    if a == b:
        return True
    return ("." not in a or "." not in b) and a.split(".", 1)[0] == b.split(".", 1)[0]


def _app_reach(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, set[str]]:
    """The names of the clients each deployment app reaches, by the app's id."""
    by_id = {e["id"]: e for e in entities if e["type"] in ("deploymentApp", "deploymentClient")}
    reach: dict[str, set[str]] = defaultdict(set)
    for x in edges:
        if x["type"] != "deploys":
            continue
        a, b = by_id.get(x["from"]), by_id.get(x["to"])
        if a and b and a["type"] == "deploymentApp" and b["type"] == "deploymentClient":
            p = b.get("properties") or {}
            for n in (p.get("hostname"), b.get("displayName")):
                if m := machine_name(n):
                    reach[a["id"]].add(m)
    return reach


def link_rsyslog(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]], instances: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The ``rsyslogDestination feeds input`` links ``edges`` does not have yet (see the
    module notes); the caller adds them."""
    from .health import _file_key

    dests = [e for e in entities if e["type"] == "rsyslogDestination" and not e.get("disabled")]
    if not dests:
        return []
    inputs = []
    for e in entities:
        if e["type"] == "input" and not e.get("disabled"):
            rule = _file_rule(e)
            if rule is not None:
                inputs.append((e, rule))
    if not inputs:
        return []
    servers: dict[str, set[str]] = defaultdict(set)
    for inst in instances:
        p = inst.get("properties") or {}
        for n in (p.get("serverName"), p.get("host")):
            if m := machine_name(n):
                servers[inst["id"]].add(m)
    reach = _app_reach(entities, edges)

    def where(e: dict[str, Any], inst: Any) -> str:
        """ "here": the input runs on the machine the configuration was read on;
        "unknown": a deployment app whose clients the catalog does not know; else
        "elsewhere" (another stack's own input, an app for other machines)."""
        names = servers.get(inst) or set()
        app = (e.get("properties") or {}).get("deploymentApp")
        if not app:
            if e.get("instance") == inst:
                return "here"
            theirs = servers.get(str(e.get("instance"))) or set()
            return (
                "here" if any(_same_machine(a, b) for a in names for b in theirs) else "elsewhere"
            )
        clients = reach.get(fqn(str(e.get("instance")), "deploymentApp", str(app))) or set()
        if any(_same_machine(a, b) for a in names for b in clients):
            return "here"
        return "elsewhere" if clients else "unknown"

    have = {(x["from"], x["to"]) for x in edges if x["type"] == "feeds"}
    out: list[dict[str, Any]] = []
    for d in dests:
        props = d.get("properties") or {}
        sample = None if props.get("templateMissing") else rsyslog.sample_path(props)
        if not sample:
            continue
        path = _file_key(sample)
        matched = [(e, rule[3]) for e, rule in inputs if _reads(rule, path)]
        if not matched:
            continue
        place = [where(e, d.get("instance")) for e, _ in matched]
        pool = [m for m, w in zip(matched, place) if w == "here"]
        pool = pool or [m for m, w in zip(matched, place) if w == "unknown"]
        if not pool:
            continue
        best = max(spec for _, spec in pool)
        chosen = sorted((e["id"] for e, spec in pool if spec == best))[:MAX_LINKS]
        for input_id in chosen:
            if (d["id"], input_id) not in have:
                have.add((d["id"], input_id))
                out.append(make_edge(d["id"], input_id, "feeds", "inferred"))
    return out


def _shown(parts: list[dict[str, Any]]) -> list[str]:
    """The path's segments as written, each property as %NAME%."""
    text = "".join(
        p["text"] if "text" in p else f"%{str(p.get('property', '')).upper()}%"
        for p in parts
        if isinstance(p, dict)
    )
    return text.split("/")[1:] if text.startswith("/") else []


def _input_label(e: dict[str, Any]) -> str:
    p = e.get("properties") or {}
    stanza = str(p.get("stanza") or e["name"])
    return f"{stanza} (deployment app {p['deploymentApp']})" if p.get("deploymentApp") else stanza


_PCRE_NAMED_GROUP = re.compile(r"\(\?<(?=[A-Za-z_])")
_ADDRESS = re.compile(r"[0-9.]+$|[0-9A-Fa-f:]+$")
_GROUP_KINDS = re.compile(r"[:=!]|<[=!]|P?<[A-Za-z_]|'[A-Za-z_]")
_COUNT = re.compile(r"\{(\d*)(,(\d*))?\}")


def _shared_pcre(pattern: str) -> bool:
    """Whether a host_regex keeps to what PCRE (Splunk), Python's re and the destination
    page's matcher (web/src/lib/linearRegex.ts) all read the same way: no back reference,
    inline flag other than a leading (?i), POSIX class in brackets, {,n} and the like."""
    i, n = 0, len(pattern)
    while pattern.startswith("(?i)", i):
        i += 4
    in_class, class_start = False, 0
    while i < n:
        c = pattern[i]
        if c == "\\":
            nxt = pattern[i + 1 : i + 2]
            if nxt.isalnum() or nxt == "_":
                if nxt not in "dDwWsSbntrfvxu0" and (in_class or nxt not in "BAZz"):
                    return False
                if nxt == "0" and pattern[i + 2 : i + 3].isdigit():
                    return False
            i += 2
            continue
        if in_class:
            if c == "]" and i > class_start:
                in_class = False
            elif c == "[" and pattern[i + 1 : i + 2] in (":", "=", "."):
                return False
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 2 if pattern[i + 1 : i + 2] == "^" else 1
            class_start = i  # a "]" here is one of the characters
            continue
        if c == "(" and pattern[i + 1 : i + 2] == "?" and not _GROUP_KINDS.match(pattern, i + 2):
            return False
        if c in "*+?}" and pattern[i + 1 : i + 2] == "+":
            return False  # possessive
        if c == "{" and (m := _COUNT.match(pattern, i)):
            low, comma, high = m.group(1), m.group(2), m.group(3)
            if (not low and comma and high) or any(x and int(x) > 1000 for x in (low, high)):
                return False
        i += 1
    return True


def _regex_takes_host(pattern: str, dest: dict[str, Any]) -> bool | None:
    """Whether a host_regex's first group is the sender's name in a path the destination
    writes, for one of a few real-looking names (an address, a short or a full name): all
    of it, or a full name up to a dot (its short name). None when it cannot tell: Python
    cannot run it, or it uses what PCRE and Python read differently (``_shared_pcre``)."""
    if not _shared_pcre(pattern):
        return None
    try:
        rx = re.compile(_PCRE_NAMED_GROUP.sub("(?P<", pattern))
    except re.error:
        return None  # PCRE that Python lacks: not something to warn about
    if rx.groups < 1:
        return False
    for path, start, end in rsyslog.host_samples(dest):
        m = rx.search(path)
        if not m or m.start(1) != start or not start < m.end(1) <= end:
            continue
        if m.end(1) == end or (path[m.end(1)] == "." and not _ADDRESS.match(path[start:end])):
            return True
    return False


def _host_problem(e: dict[str, Any], dest: dict[str, Any], rewrites: set[str]) -> str | None:
    """Why an input that reads the destination's files gives its events the wrong host;
    None when it gives the right one (or the event decides it)."""
    p = e.get("properties") or {}
    if p.get("sourcetype") in rewrites:
        return None
    want = dest.get("hostSegment")
    shown = _shown(dest.get("pathParts") or [])
    label = _input_label(e)
    if not isinstance(want, int):
        # the sender's name is in part of a folder or file name: only host_regex takes it
        token = "%" + str(dest.get("hostProperty") or "").upper() + "%"
        named = next((s for s in shown if token in s), None)
        where = f" in {named}" if named else ""
        fix = f"Set a host_regex whose first group is the sender's name{where}."
        if p.get("hostSegment") not in (None, ""):
            return (
                f"{label} sets host_segment = {p['hostSegment']}, but the sender's name is "
                f"only part of a name{where}, not a folder of its own. {fix}"
            )
        if p.get("hostRegex"):
            if _regex_takes_host(str(p["hostRegex"]), dest) is not False:
                return None
            return f"{label}: its host_regex does not capture the sender's name{where}. {fix}"
        return (
            f"{label} sets neither host_segment nor host_regex: every device's events get the "
            f"syslog server's name as host. {fix}"
        )
    sender = shown[want - 1] if 0 < want <= len(shown) else "the sender's name"
    if p.get("hostSegment") not in (None, ""):
        try:
            got = int(str(p["hostSegment"]).strip())
        except ValueError:
            got = 0
        if got == want:
            return None
        if 0 < got <= len(shown):
            what = f"segment {got} of the path ({shown[got - 1]})"
        else:
            what = "no folder of the path, so it falls back to the syslog server's name"
        return (
            f"{label} sets host_segment = {p['hostSegment']}: Splunk's host is {what}, "
            f"but the sender's name is segment {want} ({sender}). Set host_segment = {want}."
        )
    if p.get("hostRegex"):
        if _regex_takes_host(str(p["hostRegex"]), dest) is not False:
            return None
        return (
            f"{label}: its host_regex does not capture segment {want} of the path "
            f"({sender}), the sender's name. Set host_segment = {want}, or a host_regex whose "
            "first group is that folder."
        )
    return (
        f"{label} sets neither host_segment nor host_regex: every device's events get the "
        f"syslog server's name as host. Set host_segment = {want} ({sender})."
    )


def rsyslog_link_checks(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    """The link checks of each destination, by its id (see the module notes)."""
    from .health import HOST_FROM_EVENT

    dests = [e for e in entities if e["type"] == "rsyslogDestination" and not e.get("disabled")]
    if not dests:
        return {}
    by_id = {e["id"]: e for e in entities}
    ids = {d["id"] for d in dests}
    readers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in edges:
        if x["type"] == "feeds" and x["from"] in ids:
            to = by_id.get(x["to"])
            if to is not None and to["type"] == "input" and not to.get("disabled"):
                readers[x["from"]].append(to)
    file_inputs = any(
        e["type"] == "input" and not e.get("disabled") and _file_rule(e) is not None
        for e in entities
    )
    rewrites = set(HOST_FROM_EVENT)
    for e in entities:
        if e["type"] == "sourcetype":
            for rule in (e.get("properties") or {}).get("indexTime") or []:
                if isinstance(rule, dict) and "setHost" in (rule.get("actions") or []):
                    rewrites.add(e["name"])
    found: dict[str, list[dict[str, str]]] = {}
    for d in dests:
        props = d.get("properties") or {}
        if props.get("kind") not in ("file", "dynafile") or props.get("templateMissing"):
            continue
        got = sorted(readers.get(d["id"], []), key=lambda e: e["id"])
        if not got:
            if file_inputs and props.get("remote") is not False and not props.get("catchAll"):
                where = props.get("globPath") or props.get("pathTemplate") or d["name"]
                msg = f"No monitor input in the catalog reads the files this writes ({where}): "
                msg += "they are not indexed."
                seg, folder = props.get("hostSegment"), props.get("directory")
                if seg and folder:
                    msg += (
                        f" A monitor input on {folder} with host_segment = {seg} would read "
                        "them with each sender's name as host."
                    )
                found[d["id"]] = [{"check": "rsyslogNotRead", "status": "warning", "message": msg}]
            continue
        host_part = any(isinstance(x, dict) and x.get("host") for x in props.get("pathParts") or [])
        if not isinstance(props.get("hostSegment"), int) and not host_part:
            continue
        problems = [m for m in (_host_problem(e, props, rewrites) for e in got) if m]
        if problems:
            found[d["id"]] = [
                {"check": "rsyslogHostSegment", "status": "warning", "message": " ".join(problems)}
            ]
    return found


def refresh_rsyslog_health(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    """Work the link checks out again on a merged catalog (inputs of other stacks now
    known): those from before give way to these, keeping when each was first seen; other
    checks stay as they were."""
    found = rsyslog_link_checks(entities, edges)
    for e in entities:
        if e["type"] != "rsyslogDestination":
            continue
        health = e.get("health")
        old = [c for c in (health or {}).get("checks", []) if c["check"] in LINK_CHECKS]
        new = [] if e.get("disabled") else found.get(e["id"], [])
        if not old and not new:
            continue
        since = {c["check"]: c.get("since") for c in old if c.get("since")}
        for c in new:
            if since.get(c["check"]):
                c["since"] = since[c["check"]]
        checks = [c for c in (health or {}).get("checks", []) if c["check"] not in LINK_CHECKS]
        checks.extend(new)
        if checks:
            worst = max(checks, key=lambda c: _SEVERITY.get(c["status"], 0))["status"]
            e["health"] = {**(health or {}), "status": worst, "checks": checks}
        else:
            e.pop("health", None)
