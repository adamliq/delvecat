"""The values a transforms.conf FORMAT can give when it takes groups of its REGEX.

``REGEX = \\btype="?(traffic|utm|event|anomaly)\\b`` with ``FORMAT = sourcetype::fortigate_$1``
gives ``fortigate_traffic``, ``fortigate_utm``, ``fortigate_event`` and ``fortigate_anomaly``:
the group is a plain list of choices, so every value is known before data arrives. A group
that can match other text (``(\\w+)``, ``(a|b)?``, ``(a.c)``) gives values only the event
knows: none are listed, and the caller is told so.

The REGEX is read, never run: one pass over at most ``MAX_REGEX`` characters.
"""

from __future__ import annotations

import re

MAX_REGEX = 4096
# The most values one FORMAT is expanded to (choices of several groups multiply).
MAX_VALUES = 50
_GROUP_REF = re.compile(r"\$(\d+)")
# Escaped characters that stand for themselves (\. \- \: ...), not a class like \d or \w.
_LITERAL_ESCAPE = frozenset(".-:/_=@#%&!,;'\"<>~`+*?()[]{}|^$ \\")
_META = frozenset(".*+?[]{}^$()|")


def _groups(regex: str) -> list[tuple[int, int, str]] | None:
    """Each capturing group as (start of its body, end of its body, what follows it), in order
    of their opening brackets; None when the REGEX is too long or its brackets do not close."""
    if len(regex) > MAX_REGEX:
        return None
    opened: list[tuple[int, bool]] = []  # (body start, capturing)
    spans: dict[int, tuple[int, int, str]] = {}
    order: list[int] = []
    i, in_class = 0, False
    while i < len(regex):
        ch = regex[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
            i += 1
            continue
        if ch == "[":
            in_class = True
            # A "]" straight after "[" or "[^" is a member, not the end.
            if regex[i + 1 : i + 2] == "^":
                i += 1
            if regex[i + 1 : i + 2] == "]":
                i += 1
        elif ch == "(":
            capturing, body = True, i + 1
            if regex[i + 1 : i + 2] == "?":
                m = re.match(
                    r"\?(?:P?<(?![=!])[A-Za-z_]\w*>|'[A-Za-z_]\w*')", regex[i + 1 : i + 40]
                )
                if m:
                    body = i + 1 + m.end()
                else:
                    capturing = False
            opened.append((body, capturing))
            if capturing:
                order.append(body)
        elif ch == ")":
            if not opened:
                return None
            body, capturing = opened.pop()
            if capturing:
                spans[body] = (body, i, regex[i + 1 : i + 2])
        i += 1
    if opened:
        return None
    return [spans[b] for b in order if b in spans]


def _literal(alt: str) -> str | None:
    """The text a regex alternative matches when it is plain text, else None."""
    out: list[str] = []
    i = 0
    while i < len(alt):
        ch = alt[i]
        if ch == "\\":
            nxt = alt[i + 1 : i + 2]
            if not nxt or nxt not in _LITERAL_ESCAPE:
                return None
            out.append(nxt)
            i += 2
            continue
        if ch in _META:
            return None
        out.append(ch)
        i += 1
    return "".join(out)


def group_choices(regex: str, n: int) -> list[str] | None:
    """The values group ``n`` (from 1) can match when it is a plain list of choices, else None."""
    groups = _groups(regex)
    if not groups or n < 1 or n > len(groups):
        return None
    start, end, after = groups[n - 1]
    if after in ("?", "*", "+", "{"):
        return None
    body = regex[start:end]
    alts: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(body):
        if body[i] == "\\":
            cur.append(body[i : i + 2])
            i += 2
            continue
        if body[i] == "|":
            alts.append("".join(cur))
            cur = []
        else:
            cur.append(body[i])
        i += 1
    alts.append("".join(cur))
    values: list[str] = []
    for a in alts:
        lit = _literal(a)
        if lit is None:
            return None
        if lit not in values:
            values.append(lit)
    return values


def format_values(regex: str | None, value: str) -> tuple[list[str], bool]:
    """The values ``value`` (a FORMAT, or what follows its ``key::``) can take, and whether some
    come from the event instead (a group that is not a plain list of choices, or too many)."""
    refs = [int(m) for m in _GROUP_REF.findall(value)]
    if not refs:
        return [value], False
    picks: list[dict[int, str]] = [{}]
    for n in dict.fromkeys(refs):
        choices = group_choices(regex or "", n)
        if choices is None:
            return [], True
        picks = [{**p, n: c} for p in picks for c in choices]
        if len(picks) > MAX_VALUES:
            return [], True
    values = [_GROUP_REF.sub(lambda m, p=p: p[int(m.group(1))], value).strip() for p in picks]
    return list(dict.fromkeys(v for v in values if v)), False
