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


class _Group:
    """One bracketed group: where it opens and closes, whether it captures, what follows it,
    and the "|" placed directly in it (not in a group inside it)."""

    __slots__ = ("open", "body", "close", "capturing", "after", "kind", "bars")

    def __init__(self, open_: int, body: int, capturing: bool, kind: str) -> None:
        self.open, self.body, self.capturing, self.kind = open_, body, capturing, kind
        self.close, self.after, self.bars = -1, "", 0


def _scan(regex: str) -> tuple[list[_Group], int] | None:
    """Every group in order of its opening bracket, and how many "|" are outside all groups;
    None when the REGEX is too long or its brackets do not close."""
    if len(regex) > MAX_REGEX:
        return None
    groups: list[_Group] = []
    opened: list[_Group] = []
    top_bars = 0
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
            capturing, body, kind = True, i + 1, ""
            if regex[i + 1 : i + 2] == "?":
                m = re.match(
                    r"\?(?:P?<(?![=!])[A-Za-z_]\w*>|'[A-Za-z_]\w*')", regex[i + 1 : i + 40]
                )
                if m:
                    body = i + 1 + m.end()
                else:
                    capturing = False
                    kind = regex[i + 1 : i + 4]
            g = _Group(i, body, capturing, kind)
            groups.append(g)
            opened.append(g)
        elif ch == ")":
            if not opened:
                return None
            g = opened.pop()
            g.close, g.after = i, regex[i + 1 : i + 2]
        elif ch == "|":
            if opened:
                opened[-1].bars += 1
            else:
                top_bars += 1
        i += 1
    if opened:
        return None
    return groups, top_bars


def _always_set(groups: list[_Group], top_bars: int, g: _Group) -> bool:
    """Whether a match always sets group ``g``: no "|" beside it in an enclosing group or at the
    top, and no enclosing group that may be skipped (?, *, {0,...}) or is a negative lookaround."""
    if top_bars:
        return False
    for o in groups:
        if o is g or not (o.open < g.open and o.close > g.close):
            continue
        if o.bars or o.after in ("?", "*", "{") or o.kind.startswith(("?!", "?<!")):
            return False
    return True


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
    """The values group ``n`` (from 1) can match when it is a plain list of choices, else None.
    When a match can leave the group unset, "" (what $n then gives) is one of them."""
    scanned = _scan(regex)
    if not scanned:
        return None
    groups, top_bars = scanned
    capturing = [g for g in groups if g.capturing]
    if n < 1 or n > len(capturing):
        return None
    g = capturing[n - 1]
    if g.after in ("?", "*", "+", "{"):
        return None
    body = regex[g.body : g.close]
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
    if not _always_set(groups, top_bars, g) and "" not in values:
        values.append("")
    return values


# Matching that ignores case: (?i), (?i:...), (?si) ... let other spellings of the choices through.
_IGNORE_CASE = re.compile(r"\(\?[a-zA-Z]*i[a-zA-Z]*[:)]")
# A value with a control, zero-width or direction-changing character is not listed.
_UNSAFE = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
MAX_VALUE = 200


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
    kept = [v for v in values if v and len(v) <= MAX_VALUE and not _UNSAFE.search(v)]
    # Some values left out, or other spellings possible: say that others come from the event.
    from_event = len(kept) < len([v for v in values if v]) or bool(_IGNORE_CASE.search(regex or ""))
    return list(dict.fromkeys(kept)), from_event
