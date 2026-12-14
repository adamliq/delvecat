"""rsyslog configuration files (``/etc/rsyslog.conf``, ``/etc/rsyslog.d/*.conf``): what a
syslog server listens on, which rules it applies in which order, and which files it writes
for a forwarder to read.

Pure: nothing here reads a file or the network. ``parse`` turns the text of one file into
plain, JSON-serialisable dicts; ``lint`` finds rules that never match what they were written
for, regexes that do not mean what they seem to, paths taken from message content and
over-open file modes; ``destinations`` lists the files (and forward targets) the rules write
to, with the glob path and host segment a Splunk monitor input needs.

What is kept is limited on purpose:

- Comments are never kept (they hold author names). A comment line that is itself a complete
  rule (``#:hostname, regex, "x" ?Tpl``) or template is kept as a ``disabled`` rule or
  template: its filter and action only. Disabled rules never take part in evaluation.
- Action, input and global parameters are kept from an allow-list. Anything that can carry a
  credential (passwords, tokens, headers, key files, Kafka ``confParam``, positional
  ``:ommysql:`` fields) is dropped by name, and the module name alone is kept.
- Email addresses in any kept value become ``<user>``; kept free text goes through
  ``security.scrub_text``.
- Lint messages name rules by line number and property, never by filter value, address or
  host name; concrete strings go in ``examples`` (the public profile drops them).

Regexes are POSIX (BRE for ``regex``, ERE for ``ereregex``, ``re_match`` and ``R,ERE``).
``regex_to_python`` converts one to a pattern that means the same in both Python ``re`` and
JavaScript ``RegExp`` (no flags needed; ``.`` only differs on a newline, which rsyslog
escapes on receive by default).

Lint items are ``{"check", "line"?, "message", "examples"?, "destination"?}``: an item with a
``destination`` key belongs on that destination, the rest on the configuration. Findings
(``lint``) use the health check ids below; notes use their own short ids.

Filters are ``{"kind": "property" | "selector" | "expression", ...}``. An expression's
``conditions`` all hold (``"match": "all"``) or one does (``"any"``); ``None`` when the
expression is not a plain and/or of comparisons (``evaluable`` is false then).
"""

from __future__ import annotations

import bisect
import functools
import json
import re
from typing import Any, Callable

DEFAULT_RSYSLOG_PATH = "/etc/rsyslog.d/remote.conf"
_ONE_PATH = r"/etc/rsyslog(?:\.conf|\.d/[A-Za-z0-9_.*-]+\.conf)"
# The files the Splunk app may read (the CLI reads any file the operator names).
RSYSLOG_PATH = re.compile(rf"^{_ONE_PATH}$")
RSYSLOG_PATHS = re.compile(rf"^\s*{_ONE_PATH}(?:\s*,\s*{_ONE_PATH})*\s*$")
MAX_FILES = 50
MAX_FILE_BYTES = 2 * 1024 * 1024

DEFAULT_RULESET = "RSYSLOG_DefaultRuleset"

# Health check ids (findings).
CHECKS = (
    "rsyslogRuleShadowed",
    "rsyslogRegex",
    "rsyslogPathFromMessage",
    "rsyslogFileMode",
    "rsyslogTemplateMissing",
    "rsyslogNoStop",
)

# What a sample path puts in place of each property: no "/" in any of them.
HOST_TOKEN = "h0st"
SAMPLE_TOKENS = {
    "hostname": HOST_TOKEN,
    "source": HOST_TOKEN,
    "fromhost": HOST_TOKEN,
    "fromhost-ip": HOST_TOKEN,
    "$year": "2026",
    "$month": "01",
    "$day": "02",
    "$hour": "03",
    "$hhour": "00",
    "$qhour": "00",
    "$minute": "04",
    "$wday": "5",
    "$now": "2026-01-02",
    "programname": "app",
    "syslogtag": "app",
    "app-name": "app",
}


# --------------------------------------------------------------------------------------
# Which files


def parse_path_list(text: str | None, restricted: bool) -> tuple[str, ...]:
    """The files named in a comma-separated list, in order and without repeats; the
    default file when the list is empty. ``restricted`` (the Splunk app) allows only
    ``/etc/rsyslog.conf`` and ``/etc/rsyslog.d/<name>.conf`` (``*`` allowed in the name)
    and at most ``MAX_FILES`` entries. Raises ValueError naming the entries refused."""
    seen: list[str] = []
    for part in (text or "").split(","):
        p = part.strip()
        if p and p not in seen:
            seen.append(p)
    if not seen:
        return (DEFAULT_RSYSLOG_PATH,)
    if restricted:
        bad = [p for p in seen if not RSYSLOG_PATH.match(p)]
        if bad:
            raise ValueError(
                "Only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf can be read here, "
                f"not {', '.join(bad)}."
            )
        if len(seen) > MAX_FILES:
            raise ValueError(f"At most {MAX_FILES} rsyslog files can be read, not {len(seen)}.")
    else:
        bad = [p for p in seen if "\x00" in p]
        if bad:
            raise ValueError("A file name cannot contain a NUL character.")
    return tuple(seen)


# --------------------------------------------------------------------------------------
# Keeping secrets and addresses out

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@")
# Parameter names never kept, whatever the allow-list says (belt and braces).
_SECRET_NAME = re.compile(
    r"(?i)(community|priv|cert|key|confparam|header|uid|user|pass|pwd|token|secret|"
    r"credential|auth)"
)
_SCRUB: list[Callable[[str], str]] = []


def _scrub_text(text: str) -> str:
    # Imported on first use: the connectors package imports the build parts, one of which
    # imports this module.
    if not _SCRUB:
        from .connectors.splunk.security import scrub_text

        _SCRUB.append(scrub_text)
    return _SCRUB[0](text)


def _clean(text: str | None) -> str | None:
    """``text`` with email addresses as ``<user>``, credential-like values replaced and
    ``user:password@`` taken out of URLs."""
    if not text:
        return text
    out = _EMAIL.sub("<user>", text)
    out = _scrub_text(out)
    return _URL_CREDENTIALS.sub(r"\1", out)


# --------------------------------------------------------------------------------------
# POSIX regular expressions (glibc BRE and ERE, GNU operators included)


class _RegexError(ValueError):
    """A pattern glibc's regcomp refuses."""


class _NoSamples(Exception):
    """A pattern too complex to give example strings for."""


_DUP_MAX = 0x7FFF
_CLASSES = {
    "alpha": ((0x41, 0x5A), (0x61, 0x7A)),
    "digit": ((0x30, 0x39),),
    "alnum": ((0x30, 0x39), (0x41, 0x5A), (0x61, 0x7A)),
    "upper": ((0x41, 0x5A),),
    "lower": ((0x61, 0x7A),),
    "space": ((0x09, 0x0D), (0x20, 0x20)),
    "blank": ((0x09, 0x09), (0x20, 0x20)),
    "punct": ((0x21, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)),
    "xdigit": ((0x30, 0x39), (0x41, 0x46), (0x61, 0x66)),
    "cntrl": ((0x00, 0x1F), (0x7F, 0x7F)),
    "print": ((0x20, 0x7E),),
    "graph": ((0x21, 0x7E),),
}
_WORD_RANGES = ((0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A))
_SPACE_RANGES = ((0x09, 0x0D), (0x20, 0x20))
_ANCHORS = ("bol", "eol", "wordb", "nwordb", "wstart", "wend")


class _ReParser:
    """Recursive descent over a POSIX pattern. Nodes are tuples:
    ("lit", c), ("any",), ("set", negated, ranges), ("seq", items), ("alt", branches),
    ("group", node, n), ("rep", node, min, max|None), ("backref", n) and the anchors."""

    def __init__(self, text: str, ere: bool) -> None:
        self.s = text
        self.n = len(text)
        self.i = 0
        self.ere = ere
        self.groups = 0
        self.closed: set[int] = set()
        self.ere_chars = False  # BRE: + ? | ( ) { written, which are plain characters there
        self.perl_escapes = False  # \d \n \t ...: plain letters in POSIX

    def parse(self) -> tuple:
        node = self._alt(0)
        if self.i < self.n:
            raise _RegexError("unmatched )")
        return node

    def _at_alt(self) -> bool:
        if self.ere:
            return self.i < self.n and self.s[self.i] == "|"
        return self.s.startswith("\\|", self.i)

    def _at_close(self, depth: int) -> bool:
        if self.ere:
            return depth > 0 and self.i < self.n and self.s[self.i] == ")"
        return self.s.startswith("\\)", self.i)

    def _alt(self, depth: int) -> tuple:
        branches = [self._seq(depth)]
        while self._at_alt():
            self.i += 1 if self.ere else 2
            branches.append(self._seq(depth))
        return branches[0] if len(branches) == 1 else ("alt", branches)

    def _seq(self, depth: int) -> tuple:
        items: list[tuple] = []
        while self.i < self.n and not self._at_alt() and not self._at_close(depth):
            atom = self._atom(depth, items)
            if atom is None:
                continue
            while True:
                q = self._quantifier()
                if q is None:
                    break
                atom = ("rep", atom, q[0], q[1])
            items.append(atom)
        return ("seq", items)

    def _quantifiable(self, items: list[tuple]) -> bool:
        return bool(items) and items[-1][0] not in _ANCHORS

    def _atom(self, depth: int, items: list[tuple]) -> tuple | None:
        s, c = self.s, self.s[self.i]
        if c == "^" and (self.ere or not items or items == [("bol",)]):
            self.i += 1
            items.append(("bol",))
            return None
        if c == "$" and (self.ere or self._bre_dollar_anchor()):
            self.i += 1
            items.append(("eol",))
            return None
        if self.ere and c in "*+?{":
            raise _RegexError("invalid preceding regular expression")
        if not self.ere and c == "*" and not self._quantifiable(items):
            self.i += 1
            return ("lit", "*")
        if c == ".":
            self.i += 1
            return ("any",)
        if c == "[":
            return self._bracket()
        if self.ere and c == "(":
            self.i += 1
            return self._group(depth)
        if c == "\\":
            return self._escape(depth, items)
        if not self.ere and c in "+?|(){":
            self.ere_chars = True
        self.i += 1
        return ("lit", s[self.i - 1])

    def _bre_dollar_anchor(self) -> bool:
        j = self.i + 1
        return j == self.n or self.s.startswith("\\)", j) or self.s.startswith("\\|", j)

    def _group(self, depth: int) -> tuple:
        self.groups += 1
        num = self.groups
        inner = self._alt(depth + 1)
        if not self._at_close(depth + 1):
            raise _RegexError("unmatched (")
        self.i += 1 if self.ere else 2
        self.closed.add(num)
        return ("group", inner, num)

    def _escape(self, depth: int, items: list[tuple]) -> tuple | None:
        if self.i + 1 >= self.n:
            raise _RegexError("trailing backslash")
        c = self.s[self.i + 1]
        self.i += 2
        if not self.ere:
            if c == "(":
                return self._group(depth)
            if c == "{":
                raise _RegexError("invalid preceding regular expression")
        if c in "123456789":
            if int(c) not in self.closed:
                raise _RegexError("invalid back reference")
            return ("backref", int(c))
        if c in "wW":
            return ("set", c == "W", _WORD_RANGES)
        if c in "sS":
            return ("set", c == "S", _SPACE_RANGES)
        anchor = {"b": "wordb", "B": "nwordb", "<": "wstart", ">": "wend", "`": "bol", "'": "eol"}
        if c in anchor:
            items.append((anchor[c],))
            return None
        if c in "dDnrtfv":
            self.perl_escapes = True
        return ("lit", c)

    def _quantifier(self) -> tuple[int, int | None] | None:
        if self.i >= self.n:
            return None
        s, c = self.s, self.s[self.i]
        if c == "*":
            self.i += 1
            return (0, None)
        if self.ere:
            if c == "+":
                self.i += 1
                return (1, None)
            if c == "?":
                self.i += 1
                return (0, 1)
            if c == "{":
                self.i += 1
                return self._interval("}")
            return None
        if s.startswith("\\+", self.i):
            self.i += 2
            return (1, None)
        if s.startswith("\\?", self.i):
            self.i += 2
            return (0, 1)
        if s.startswith("\\{", self.i):
            self.i += 2
            return self._interval("\\}")
        return None

    def _interval(self, close: str) -> tuple[int, int | None]:
        m = re.compile(r"(\d*)(,?)(\d*)").match(self.s, self.i)
        lo_s, comma, hi_s = m.group(1), m.group(2), m.group(3)
        self.i = m.end()
        if not self.s.startswith(close, self.i) or (not lo_s and not comma):
            raise _RegexError("invalid content of {}")
        self.i += len(close)
        lo = int(lo_s) if lo_s else 0
        hi: int | None = lo if not comma else (int(hi_s) if hi_s else None)
        if lo > _DUP_MAX or (hi is not None and (hi > _DUP_MAX or hi < lo)):
            raise _RegexError("invalid content of {}")
        return (lo, hi)

    def _bracket(self) -> tuple:
        s, n = self.s, self.n
        i = self.i + 1
        neg = False
        if i < n and s[i] == "^":
            neg = True
            i += 1
        ranges: list[tuple[int, int]] = []
        first = True
        while True:
            if i >= n:
                raise _RegexError("unmatched [")
            c = s[i]
            if c == "]" and not first:
                i += 1
                break
            first = False
            if c == "[" and i + 1 < n and s[i + 1] in ":=.":
                kind = s[i + 1]
                end = s.find(kind + "]", i + 2)
                if end < 0:
                    raise _RegexError("unmatched [")
                name = s[i + 2 : end]
                i = end + 2
                if kind == ":":
                    if name not in _CLASSES:
                        raise _RegexError("invalid character class name")
                    ranges.extend(_CLASSES[name])
                    continue
                if len(name) != 1:
                    raise _RegexError("invalid collation character")
                lo = ord(name)
            else:
                lo = ord(c)
                i += 1
            if i + 1 < n and s[i] == "-" and s[i + 1] != "]":
                i += 1
                if s[i] == "[" and i + 1 < n and s[i + 1] in ".=":
                    kind = s[i + 1]
                    end = s.find(kind + "]", i + 2)
                    if end < 0 or end != i + 3:
                        raise _RegexError("invalid range end")
                    hi = ord(s[i + 2])
                    i = end + 2
                else:
                    hi = ord(s[i])
                    i += 1
                if hi < lo:
                    raise _RegexError("invalid range end")
                ranges.append((lo, hi))
            else:
                ranges.append((lo, lo))
        self.i = i
        return ("set", neg, tuple(ranges))


@functools.lru_cache(maxsize=1024)
def _regex(pattern: str, ere: bool) -> tuple[tuple, bool, bool] | None:
    """(tree, ERE-only characters in a BRE, Perl-style escapes), or None when glibc would
    refuse the pattern."""
    p = _ReParser(pattern, ere)
    try:
        tree = p.parse()
    except _RegexError:
        return None
    return tree, p.ere_chars, p.perl_escapes


_META = set("\\.^$*+?()[]{}|")


def _lit(c: str) -> str:
    if c in _META:
        return "\\" + c
    o = ord(c)
    if o < 0x20 or o == 0x7F:
        return f"\\x{o:02x}"
    return c


def _class_char(cp: int) -> str:
    if cp < 0x80 and chr(cp).isalnum():
        return chr(cp)
    if cp < 0x100:
        return f"\\x{cp:02x}"
    if cp < 0x10000:
        return f"\\u{cp:04x}"
    return chr(cp)


def _merged(ranges: tuple[tuple[int, int], ...]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return [(a, b) for a, b in out]


def _emit_set(neg: bool, ranges: tuple[tuple[int, int], ...]) -> str:
    parts = []
    for lo, hi in _merged(ranges):
        if lo == hi:
            parts.append(_class_char(lo))
        elif hi == lo + 1:
            parts.append(_class_char(lo) + _class_char(hi))
        else:
            parts.append(_class_char(lo) + "-" + _class_char(hi))
    return "[" + ("^" if neg else "") + "".join(parts) + "]"


def _quant(lo: int, hi: int | None) -> str:
    if hi is None:
        return {0: "*", 1: "+"}.get(lo, f"{{{lo},}}")
    if (lo, hi) == (0, 1):
        return "?"
    return f"{{{lo}}}" if lo == hi else f"{{{lo},{hi}}}"


_WORD_CLASS = "[A-Za-z0-9_]"


def _emit(node: tuple) -> str:
    k = node[0]
    if k == "lit":
        return _lit(node[1])
    if k in ("any", "anyloose"):
        return "."
    if k == "set":
        return _emit_set(node[1], node[2])
    if k == "seq":
        return "".join(_emit(x) for x in node[1])
    if k == "alt":
        return "|".join(_emit(b) for b in node[1])
    if k == "group":
        return "(" + _emit(node[1]) + ")"
    if k == "rep":
        child = node[1]
        inner = _emit(child)
        if child[0] not in ("lit", "any", "anyloose", "set", "group"):
            inner = f"(?:{inner})"
        return inner + _quant(node[2], node[3])
    if k == "backref":
        return f"(?:\\{node[1]})"
    if k == "bol":
        return "^"
    if k == "eol":
        return "$"
    if k == "wordb":
        return "\\b"
    if k == "nwordb":
        return "\\B"
    if k == "wstart":
        return f"(?<!{_WORD_CLASS})(?={_WORD_CLASS})"
    if k == "wend":
        return f"(?<={_WORD_CLASS})(?!{_WORD_CLASS})"
    raise ValueError(k)


@functools.lru_cache(maxsize=1024)
def regex_to_python(pattern: str, ere: bool) -> str | None:
    """A POSIX BRE (``ere`` false) or ERE as a pattern that means the same in Python ``re``
    and JavaScript ``RegExp``, or None when it is not a valid POSIX pattern."""
    parsed = _regex(pattern, ere)
    if parsed is None:
        return None
    out = _emit(parsed[0])
    try:
        re.compile(out)
    except re.error:
        return None
    return out


@functools.lru_cache(maxsize=1024)
def _compiled(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    return re.compile(pattern, re.DOTALL | (re.IGNORECASE if ignore_case else 0))


# Example strings a pattern is written to match: "." taken as a literal dot, a bracket as a
# spread of its members, each quantifier at its minimum and once more.
_SAMPLE_CAP = 24
_SET_CAP = 10
_STAND_INS = "ax05.-_ Z"


def _unique(items: list[str], cap: int = _SAMPLE_CAP) -> list[str]:
    out: list[str] = []
    for x in items:
        if x not in out:
            out.append(x)
            if len(out) >= cap:
                break
    return out


def _set_members(neg: bool, ranges: tuple[tuple[int, int], ...]) -> list[str]:
    if neg:
        for c in _STAND_INS:
            if not any(lo <= ord(c) <= hi for lo, hi in ranges):
                return [c]
        raise _NoSamples
    cps: list[int] = []
    for lo, hi in _merged(ranges):
        cps.extend(range(lo, min(hi, lo + 255) + 1))
    if len(cps) <= _SET_CAP:
        return [chr(c) for c in cps]
    step = (len(cps) - 1) / (_SET_CAP - 1)
    return _unique([chr(cps[round(i * step)]) for i in range(_SET_CAP)])


def _choices(node: tuple) -> list[str]:
    k = node[0]
    if k == "lit":
        return [node[1]]
    if k == "any":
        return ["."]
    if k == "anyloose":
        return ["\x00"]
    if k == "set":
        return _set_members(node[1], node[2])
    if k in _ANCHORS:
        return [""]
    if k == "group":
        return _choices(node[1])
    if k == "alt":
        out: list[str] = []
        for b in node[1]:
            out.extend(_choices(b))
        return _unique(out)
    if k == "seq":
        parts = [_choices(x) for x in node[1]]
        base = "".join(p[0] for p in parts)
        out = [base]
        for idx, p in enumerate(parts):
            for alt in p[1:]:
                out.append("".join(alt if j == idx else q[0] for j, q in enumerate(parts)))
        out.append("".join(p[-1] for p in parts))
        return _unique(out)
    if k == "rep":
        lo, hi = node[2], node[3]
        if lo > 64:
            raise _NoSamples
        child = _choices(node[1])
        out = [child[0] * lo]
        if hi is None or hi > lo:
            out.append(child[0] * (lo + 1))
        reps = max(lo, 1)
        if hi is None or hi >= reps:
            out.extend(c + child[0] * (reps - 1) for c in child[1:])
        return _unique(out)
    raise _NoSamples


def _alnumish(node: tuple) -> bool:
    if node[0] == "lit":
        return node[1].isascii() and node[1].isalnum()
    if node[0] == "set":
        return not node[1] and all(
            all(chr(c).isascii() and chr(c).isalnum() for c in (lo, hi)) for lo, hi in node[2]
        )
    if node[0] == "rep":
        return _alnumish(node[1])
    return False


def _mark_loose(node: tuple) -> tuple[tuple, bool]:
    """The tree with each unquantified "." between letters or digits marked (it matches any
    character where a dot was surely meant), and whether there was one."""
    k = node[0]
    if k == "seq":
        items = list(node[1])
        found = False
        for i, x in enumerate(items):
            if (
                x[0] == "any"
                and 0 < i < len(items) - 1
                and _alnumish(items[i - 1])
                and _alnumish(items[i + 1])
            ):
                items[i] = ("anyloose",)
                found = True
            else:
                sub, f = _mark_loose(x)
                items[i] = sub
                found = found or f
        return ("seq", items), found
    if k == "alt":
        out = [_mark_loose(b) for b in node[1]]
        return ("alt", [b for b, _ in out]), any(f for _, f in out)
    if k == "group":
        sub, f = _mark_loose(node[1])
        return ("group", sub, node[2]), f
    if k == "rep":
        sub, f = _mark_loose(node[1])
        return ("rep", sub, node[2], node[3]), f
    return node, False


def _glob_star(node: tuple) -> bool:
    """A letter or digit followed by ``*``, as written in a file name pattern."""
    k = node[0]
    if k == "rep":
        child = node[1]
        if node[2] == 0 and node[3] is None and child[0] == "lit" and child[1].isalnum():
            return True
        return _glob_star(child)
    if k in ("seq", "alt"):
        return any(_glob_star(x) for x in node[1])
    if k == "group":
        return _glob_star(node[1])
    return False


def _branches(node: tuple) -> list[list[tuple]]:
    if node[0] == "alt":
        return [b[1] if b[0] == "seq" else [b] for b in node[1]]
    return [node[1] if node[0] == "seq" else [node]]


def _anchored(node: tuple) -> tuple[bool, bool]:
    """Whether every branch starts with ^ and whether every branch ends with $."""
    branches = _branches(node)
    start = all(b and b[0][0] == "bol" for b in branches)
    end = all(b and b[-1][0] == "eol" for b in branches)
    return start, end


def _leading_dot_star(node: tuple) -> bool:
    return any(
        b and b[0][0] == "rep" and b[0][1] == ("any",) and b[0][2] == 0 and b[0][3] is None
        for b in _branches(node)
    )


# --------------------------------------------------------------------------------------
# Reading the file: lines, continuation, strings

_TRAILING_SPACE = " \t\r\n\v\f"


def _physical_lines(text: str) -> list[str]:
    if text.startswith("﻿"):
        text = text[1:]
    lines = re.split(r"\r\n|\r|\n", text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _logical_lines(physical: list[str]) -> list[tuple[int, str]]:
    """(first physical line number, text): trailing white space removed and lines ending in
    a backslash joined to the next one, as rsyslog reads them."""
    out = []
    i = 0
    while i < len(physical):
        first = i + 1
        text = physical[i].rstrip(_TRAILING_SPACE)
        while text.endswith("\\"):
            text = text[:-1]
            if i + 1 >= len(physical):
                break
            i += 1
            text += physical[i].rstrip(_TRAILING_SPACE).lstrip(_TRAILING_SPACE)
        out.append((first, text))
        i += 1
    return out


_OBJ_ESCAPES = {
    "'": "'",
    '"': '"',
    "?": "?",
    "\\": "\\",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}
_EXPR_ESCAPES = {
    "'": "'",
    '"': '"',
    "\\": "\\",
    "$": "$",
    "b": "\b",
    "n": "\n",
    "t": "\t",
    "r": "\r",
}


def _unescape(body: str, table: dict[str, str]) -> str:
    out = []
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        d = body[i + 1]
        if d in table:
            out.append(table[d])
            i += 2
        elif d == "x" and re.match(r"[0-9A-Fa-f]{2}", body[i + 2 : i + 4]):
            out.append(chr(int(body[i + 2 : i + 4], 16)))
            i += 4
        elif re.match(r"[0-7]{3}", body[i + 1 : i + 4]):
            out.append(chr(int(body[i + 1 : i + 4], 8) & 0xFF))
            i += 4
        else:  # rsyslog refuses these; keep them as written
            out.append(c + d)
            i += 2
    return "".join(out)


def _unescape_all(body: str) -> str:
    """Legacy property filter values: ``\\X`` is ``X`` for every X."""
    return re.sub(r"\\(.)", r"\1", body, flags=re.S)


# --------------------------------------------------------------------------------------
# Expressions (RainerScript)

_EXPR_TOKEN = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<comment>/\*.*?\*/)
    | (?P<str>'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`[^`]*`)
    | (?P<num>0x[0-9A-Fa-f]+|\d+)
    | (?P<var>\$[$!./]?[@A-Za-z_]*[!@A-Za-z0-9\-_.\[\]]*)
    | (?P<op>==|!=|<>|<=|>=|[<>+\-&*/%()\[\],;])
    | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
    """,
    re.X | re.S,
)
_CMP_OPS = {
    "==",
    "!=",
    "<>",
    "<",
    ">",
    "<=",
    ">=",
    "contains",
    "contains_i",
    "startswith",
    "startswith_i",
    "endswith",
    "fnmatch",
}
_BACKTICK = object()


class _ExprError(ValueError):
    pass


class _Expr:
    """Precedence climbing with rsyslog's levels: and/or (one level), comparisons,
    + - &, * / %, unary not and -."""

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.t = tokens
        self.i = 0

    def parse(self) -> tuple:
        node = self._bool()
        if self.i != len(self.t):
            raise _ExprError("unexpected token")
        return node

    def _peek(self) -> tuple[str, str] | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def _word(self) -> str | None:
        tok = self._peek()
        return tok[1].lower() if tok and tok[0] == "word" else None

    def _op(self) -> str | None:
        tok = self._peek()
        return tok[1] if tok and tok[0] == "op" else None

    def _bool(self) -> tuple:
        left = self._cmp()
        while self._word() in ("and", "or"):
            op = self._word()
            self.i += 1
            left = (op, [left, self._cmp()])
        return left

    def _cmp(self) -> tuple:
        left = self._add()
        while True:
            op = self._op() if self._op() in _CMP_OPS else self._word()
            if op not in _CMP_OPS:
                return left
            self.i += 1
            left = ("cmp", op, left, self._add())

    def _add(self) -> tuple:
        left = self._mul()
        while self._op() in ("+", "-", "&"):
            op = self._op()
            self.i += 1
            left = ("bin", op, left, self._mul())
        return left

    def _mul(self) -> tuple:
        left = self._unary()
        while self._op() in ("*", "/", "%"):
            op = self._op()
            self.i += 1
            left = ("bin", op, left, self._unary())
        return left

    def _unary(self) -> tuple:
        if self._word() == "not":
            self.i += 1
            return ("not", self._unary())
        if self._op() == "-":
            self.i += 1
            return ("neg", self._unary())
        return self._primary()

    def _primary(self) -> tuple:
        tok = self._peek()
        if tok is None:
            raise _ExprError("expression ends early")
        kind, text = tok
        self.i += 1
        if kind == "op" and text == "(":
            node = self._bool()
            if self._op() != ")":
                raise _ExprError("missing )")
            self.i += 1
            return ("paren", node)
        if kind == "op" and text == "[":
            items = []
            while self._op() != "]":
                items.append(self._primary())
                if self._op() == ",":
                    self.i += 1
                elif self._op() != "]":
                    raise _ExprError("missing ]")
            self.i += 1
            return ("array", items)
        if kind == "str":
            if text.startswith("`"):
                return ("opaque",)
            return ("str", _unescape(text[1:-1], _EXPR_ESCAPES))
        if kind == "num":
            return ("num", text)
        if kind == "var":
            return ("var", text)
        if kind == "word" and self._op() == "(":
            self.i += 1
            args = []
            while self._op() != ")":
                args.append(self._bool())
                if self._op() == ",":
                    self.i += 1
                elif self._op() != ")":
                    raise _ExprError("missing )")
            self.i += 1
            return ("call", text.lower(), args)
        raise _ExprError("unexpected token")


def _expr_text(tokens: list[tuple[str, str]]) -> str:
    out = ""
    prev: tuple[str, str] | None = None
    for kind, text in tokens:
        tight = prev is not None and (
            prev[1] in ("(", "[")
            or text in (")", "]", ",")
            or (text == "(" and prev[0] == "word" and prev[1].lower() not in ("and", "or", "not"))
        )
        if out and not tight:
            out += " "
        out += text
        prev = (kind, text)
    return out


def _var_property(text: str) -> str:
    name = text[1:]
    return name.lower() if name[:1].isalpha() else "$" + name.lower()


_CMP_OPERATOR = {
    "==": ("isequal", False, False),
    "!=": ("isequal", True, False),
    "<>": ("isequal", True, False),
    "contains": ("contains", False, False),
    "contains_i": ("contains", False, True),
    "startswith": ("startswith", False, False),
    "startswith_i": ("startswith", False, True),
    "endswith": ("endswith", False, False),
}


def _strip_paren(node: tuple) -> tuple:
    while node[0] == "paren":
        node = node[1]
    return node


def _logic(node: tuple) -> tuple:
    """A filter tree: ("cond", dict), ("and"|"or", [...]), ("not", x), ("true",) or
    ("opaque",)."""
    node = _strip_paren(node)
    k = node[0]
    if k in ("and", "or"):
        return (k, [_logic(x) for x in node[1]])
    if k == "not":
        return ("not", _logic(node[1]))
    if k == "cmp":
        return _cmp_logic(node[1], _strip_paren(node[2]), _strip_paren(node[3]))
    if k == "call" and node[1] in ("re_match", "re_match_i") and len(node[2]) == 2:
        var, pat = _strip_paren(node[2][0]), _strip_paren(node[2][1])
        if var[0] == "var" and pat[0] == "str":
            return (
                "cond",
                _condition(
                    _var_property(var[1]), "ereregex", False, pat[1], node[1] == "re_match_i"
                ),
            )
    return ("opaque",)


def _cmp_logic(op: str, left: tuple, right: tuple) -> tuple:
    if op not in _CMP_OPERATOR:
        return ("opaque",)
    operator, negate, icase = _CMP_OPERATOR[op]
    if left[0] == "str" and right[0] == "var" and operator == "isequal":
        left, right = right, left
    if left[0] != "var":
        return ("opaque",)
    prop = _var_property(left[1])
    if right[0] == "str":
        return ("cond", _condition(prop, operator, negate, right[1], icase))
    if right[0] == "array" and not negate and all(_strip_paren(x)[0] == "str" for x in right[1]):
        values = [_strip_paren(x)[1] for x in right[1]]
        return ("or", [("cond", _condition(prop, operator, False, v, icase)) for v in values])
    return ("opaque",)


def _nnf(t: tuple, neg: bool = False) -> tuple:
    k = t[0]
    if k == "not":
        return _nnf(t[1], not neg)
    if k in ("and", "or"):
        kk = k if not neg else ("or" if k == "and" else "and")
        return (kk, [_nnf(x, neg) for x in t[1]])
    if k == "cond":
        return ("cond", dict(t[1], negate=not t[1]["negate"])) if neg else t
    if k == "true":
        return ("opaque",) if neg else t
    return ("opaque",)


def _flatten(t: tuple) -> tuple:
    if t[0] not in ("and", "or"):
        return t
    items: list[tuple] = []
    for x in t[1]:
        x = _flatten(x)
        if x[0] == t[0]:
            items.extend(x[1])
        elif not (t[0] == "and" and x[0] == "true"):
            items.append(x)
    if t[0] == "or" and any(x[0] == "true" for x in items):
        return ("true",)
    return (t[0], items)


def _conditions(t: tuple) -> tuple[list[dict] | None, str]:
    t = _flatten(_nnf(t))
    if t[0] == "cond":
        return [t[1]], "all"
    if t[0] == "true":
        return [], "all"
    if t[0] in ("and", "or") and all(x[0] == "cond" for x in t[1]):
        return [x[1] for x in t[1]], ("all" if t[0] == "and" else "any")
    return None, "all"


def _condition(prop: str, op: str, negate: bool, value: str, icase: bool = False) -> dict:
    clean = _clean(value) or ""
    c: dict[str, Any] = {"property": prop, "operator": op, "negate": negate, "value": clean}
    if icase:
        c["ignoreCase"] = True
    if op in ("regex", "ereregex"):
        c["pattern"] = regex_to_python(value, op == "ereregex") if clean == value else None
    if clean != value:
        c["evaluable"] = False
    return c


def _expression_filter(logic: tuple, text: str) -> dict:
    conds, match = _conditions(logic)
    evaluable = conds is not None and all(
        c.get("evaluable", True)
        and not c["property"].startswith("$")
        and (c["operator"] not in ("regex", "ereregex") or c.get("pattern"))
        for c in conds
    )
    f: dict[str, Any] = {"kind": "expression", "text": _clean(text), "conditions": conds}
    if conds is not None:
        f["match"] = match
    f["evaluable"] = evaluable
    return f


# --------------------------------------------------------------------------------------
# Legacy selectors, property filters and actions

_FACILITIES = {
    "kern": 0,
    "user": 1,
    "mail": 2,
    "daemon": 3,
    "auth": 4,
    "security": 4,
    "syslog": 5,
    "lpr": 6,
    "news": 7,
    "uucp": 8,
    "cron": 9,
    "authpriv": 10,
    "ftp": 11,
    "ntp": 12,
    "audit": 13,
    "console": 14,
    "clock": 15,
    **{f"local{i}": 16 + i for i in range(8)},
    "mark": 24,
}
_SEVERITIES = {
    "emerg": 0,
    "panic": 0,
    "alert": 1,
    "crit": 2,
    "err": 3,
    "error": 3,
    "warning": 4,
    "warn": 4,
    "notice": 5,
    "info": 6,
    "debug": 7,
    **{str(i): i for i in range(8)},
}
_PRIFILT = re.compile(r"[*a-z][*a-z]*[0-7]*[.,][,!=;.*a-z0-7]+", re.I)
_PROPFILT = re.compile(
    r':(?P<prop>\$?[A-Za-z\-]+) *, *(?P<neg>!?)(?P<op>[A-Za-z_]+) *, *"(?P<val>(?:\\.|[^"\\])*)"'
)
_PROPERTIES = {
    "msg",
    "rawmsg",
    "rawmsg-after-pri",
    "hostname",
    "source",
    "fromhost",
    "fromhost-ip",
    "fromhost-port",
    "syslogtag",
    "programname",
    "pri",
    "pri-text",
    "iut",
    "syslogfacility",
    "syslogfacility-text",
    "syslogseverity",
    "syslogseverity-text",
    "syslogpriority",
    "syslogpriority-text",
    "timegenerated",
    "timereported",
    "timestamp",
    "protocol-version",
    "structured-data",
    "app-name",
    "procid",
    "msgid",
    "inputname",
    "uuid",
    "jsonmesg",
}
_FILTER_OPERATORS = {
    "contains",
    "isequal",
    "startswith",
    "endswith",
    "regex",
    "ereregex",
    "isempty",
}


def _selector(text: str) -> dict | None:
    """A PRI selector (``*.*``, ``*.info;mail.none``): ``all`` when it matches every
    message. None when a facility or severity name is unknown."""
    masks = {f: 0 for f in range(24)}
    for sel in text.split(";"):
        if "." not in sel:
            return None
        facs, pri = sel.split(".", 1)
        names = [f.lower() for f in facs.split(",")]
        if not names or any(f != "*" and f not in _FACILITIES for f in names):
            return None
        neg = pri.startswith("!")
        pri = pri[1:] if neg else pri
        eq = pri.startswith("=")
        pri = pri[1:] if eq else pri
        p = pri.lower()
        if p == "*":
            bits = 0xFF
        elif p == "none":
            bits = 0
        elif p in _SEVERITIES:
            sev = _SEVERITIES[p]
            bits = (1 << sev) if eq else (1 << (sev + 1)) - 1
        else:
            return None
        targets = list(range(24)) if "*" in names else [_FACILITIES[f] for f in names]
        for f in targets:
            if f not in masks:
                continue
            if p == "none":
                masks[f] = 0
            elif neg:
                masks[f] = (masks[f] or 0xFF) & ~bits & 0xFF
            else:
                masks[f] |= bits
    return {"kind": "selector", "text": text, "all": all(m == 0xFF for m in masks.values())}


_FILE_PARAMS = {
    "dircreatemode": "dirCreateMode",
    "filecreatemode": "fileCreateMode",
    "dirowner": "dirOwner",
    "dirownernum": "dirOwnerNum",
    "dirgroup": "dirGroup",
    "dirgroupnum": "dirGroupNum",
    "fileowner": "fileOwner",
    "fileownernum": "fileOwnerNum",
    "filegroup": "fileGroup",
    "filegroupnum": "fileGroupNum",
    "createdirs": "createDirs",
    "sync": "sync",
    "flushontxend": "flushOnTXEnd",
    "flushinterval": "flushInterval",
    "asyncwriting": "asyncWriting",
    "dynafilecachesize": "dynaFileCacheSize",
}
_MODULE_NAME = re.compile(r"^[A-Za-z0-9_:.-]{1,64}$")


def _target_and_format(t: str, strict: bool) -> tuple[str, dict] | None:
    m = re.match(r"[^ \t;]*", t)
    target = m.group(0)
    rest = t[m.end() :].lstrip(" \t")
    if rest.startswith(";"):
        fm = re.match(r"[^ \t#]*", rest[1:].lstrip(" \t"))
        return target, ({"format": fm.group(0)} if fm.group(0) else {})
    if rest and not rest.startswith("#") and strict:
        return None
    return target, {}


def _forward(t: str, strict: bool) -> dict | None:
    proto, i = ("tcp", 2) if t.startswith("@@") else ("udp", 1)
    if t[i : i + 1] == "(":
        j = t.find(")", i)
        if j < 0:
            return None
        i = j + 1
    if t[i : i + 1] == "[":
        j = t.find("]", i)
        if j < 0:
            return None
        host, i = t[i + 1 : j], j + 1
    else:
        m = re.match(r"[^:;#\s]*", t[i:])
        host, i = m.group(0), i + m.end()
    if not host:
        return None
    port = "514"
    if t[i : i + 1] == ":":
        m = re.match(r"[^;#\s]*", t[i + 1 :])
        port, i = m.group(0) or "514", i + 1 + m.end()
    tf = _target_and_format(t[i:], strict)
    if tf is None:
        return None
    return {"type": "forward", "protocol": proto, "target": _clean(host), "port": port, **tf[1]}


def _legacy_action(text: str, strict: bool, bare_words: bool) -> dict | None:
    """One legacy action (the rest of the line). Only the module name is kept for outputs
    whose text can hold a credential (databases, programs) or user names."""
    t = text.strip()
    if not t:
        return None
    if t[0] == "~" and (len(t) == 1 or t[1] in " \t#"):
        return {"type": "discard"}
    if t.lower().startswith(":omfile:"):
        t = t[8:]
        if t.startswith("$"):
            return {"type": "other", "module": "omfile"}
    if t[:1] == "-" and t[1:2] in ("/", "?"):
        t = t[1:]
    if t.startswith("/") or t.startswith("./"):
        tf = _target_and_format(t, strict)
        return None if tf is None else {"type": "file", "path": _clean(tf[0]), **tf[1]}
    if t.startswith("?"):
        tf = _target_and_format(t[1:], strict)
        if tf is None or not tf[0]:
            return None
        return {"type": "dynafile", "template": tf[0], **tf[1]}
    if t.startswith("@"):
        return _forward(t, strict)
    m = re.match(r":([A-Za-z0-9_]+):(.*)", t, re.S)
    if m:
        module = m.group(1).lower()
        if module == "omfwd":
            return None
        if module == "omrelp":
            rm = re.match(r"([^:;#\s]+)(?::([^;#\s]*))?", m.group(2))
            if not rm:
                return None
            tf = _target_and_format(m.group(2)[rm.end() :], strict) or ("", {})
            return {
                "type": "forward",
                "protocol": "relp",
                "target": _clean(rm.group(1)),
                "port": rm.group(2) or "514",
                **tf[1],
            }
        return {"type": "other", "module": module}
    if t.startswith(">"):
        return {"type": "other", "module": "ommysql"}
    if t.startswith("|"):
        tf = _target_and_format(t[1:], strict)
        return None if tf is None else {"type": "other", "module": "ompipe", "path": _clean(tf[0])}
    if t.startswith("^"):
        return {"type": "other", "module": "omprog"}
    if t[0] == "*" and (len(t) == 1 or t[1] in " \t;#"):
        return {"type": "other", "module": "omusrmsg"}
    if bare_words and not strict and re.match(r"[A-Za-z0-9_][A-Za-z0-9_\-+,;]*(?:[ \t#]|$)", t):
        return {"type": "other", "module": "omusrmsg"}
    return None


# a backslash before anything but " or \ in a quoted filter value is dropped, not kept
_LOST_BACKSLASH = re.compile(r'(?<!\\)(?:\\\\)*\\[^"\\]')


def _value(v: Any) -> str:
    """A parameter value as text: the first of an array; nothing for a backtick value
    (it runs a command or reads a file when rsyslog starts)."""
    if isinstance(v, list):
        v = v[0] if v else ""
    return v if isinstance(v, str) else ""


def _rs_action(params: dict[str, Any]) -> dict:
    t = _value(params.get("type")).lower()
    act: dict[str, Any]
    if t == "omfile":
        dyna, file = _value(params.get("dynafile")), _value(params.get("file"))
        if dyna:
            act = {"type": "dynafile", "template": dyna}
        elif file:
            act = {"type": "file", "path": _clean(file)}
        else:
            act = {"type": "other", "module": "omfile"}
        for key, out in _FILE_PARAMS.items():
            v = _value(params.get(key))
            if v and not _SECRET_NAME.search(out):
                act[out] = _clean(v)
    elif t in ("omfwd", "omrelp"):
        act = {
            "type": "forward",
            "protocol": "relp"
            if t == "omrelp"
            else (_value(params.get("protocol")) or "udp").lower(),
            "target": _clean(_value(params.get("target"))),
            "port": _value(params.get("port")) or "514",
        }
    else:
        act = {"type": "other", "module": t if _MODULE_NAME.match(t) else "unknown"}
    fmt = _value(params.get("template"))
    if fmt:
        act["format"] = fmt
    return act


# --------------------------------------------------------------------------------------
# Templates

_NOMATCH = ("DFLT", "BLANK", "ZERO", "FIELD")


def _template_property(s: str, i: int) -> tuple[int, dict, str]:
    """The property part starting after ``%`` at ``i``: (end index, part, text as written)."""
    n = len(s)
    start = i - 1
    j = i
    while j < n and s[j] not in ":%":
        j += 1
    part: dict[str, Any] = {"property": s[i:j].strip().lower()}
    if j >= n or s[j] == "%":
        end = min(j + 1, n)
        return end, part, s[start:end]
    k = j + 1
    while k < n and s[k] not in ":%":
        k += 1
    frm = s[j + 1 : k]
    if k >= n or s[k] == "%":
        end = min(k + 1, n)
        return end, part, s[start:end]
    if frm.startswith("R"):
        stop = s.find("--end", k + 1)
        if stop < 0:
            return n, dict(part, invalid=True), s[start:]
        part["regex"] = _template_regex(frm, s[k + 1 : stop])
        k = stop + 5
    else:
        k2 = k + 1
        while k2 < n and s[k2] not in ":%":
            k2 += 1
        part["from"], part["to"] = frm, s[k + 1 : k2]
        k = k2
    if k < n and s[k] == ":":
        k2 = k + 1
        while k2 < n and s[k2] not in ":%":
            k2 += 1
        options = s[k + 1 : k2].strip().lower()
        if options:
            part["options"] = options
            opts = {o.strip() for o in options.split(",")}
            if "secpath-drop" in opts:
                part["secpath"] = "drop"
            elif "secpath-replace" in opts:
                part["secpath"] = "replace"
        k = k2
        if k < n and s[k] == ":":
            while k < n and s[k] != "%":
                k += 1
    end = min(k + 1, n)
    return end, part, s[start:end]


def _template_regex(frm: str, expression: str) -> dict:
    ere, sub, nomatch, match = False, 0, "DFLT", 0
    seen_sub = seen_nomatch = False
    for tok in (t.strip() for t in frm.split(",")[1:]):
        up = tok.upper()
        if up in ("BRE", "ERE"):
            ere = up == "ERE"
        elif up in _NOMATCH:
            nomatch, seen_nomatch = up, True
        elif tok.isdigit():
            if not seen_sub and not seen_nomatch:
                sub, seen_sub = int(tok), True
            else:
                match = int(tok)
    return _regex_part(expression, ere, sub, nomatch, match)


def _regex_part(expression: str, ere: bool, sub: int, nomatch: str, match: int) -> dict:
    clean = _clean(expression) or ""
    out: dict[str, Any] = {
        "expression": clean,
        "pattern": regex_to_python(expression, ere) if clean == expression else None,
        "ere": ere,
        "submatch": sub,
        "nomatch": nomatch,
    }
    if match:
        out["match"] = match
    return out


_LEGACY_CONST = {"n": "\n", "r": "\r", "\\": "\\", "%": "%", '"': '"'}


def _template_string(s: str, i: int, legacy: bool) -> tuple[list[dict], str, int, bool]:
    """Parts and text of a template string from ``i``: (parts, text, end, closed). A legacy
    string ends at an unescaped quote and unescapes its constant parts; property parts are
    taken as written."""
    parts: list[dict] = []
    text: list[str] = []
    const: list[str] = []

    def flush() -> None:
        if const:
            parts.append({"text": _clean("".join(const))})
            const.clear()

    n = len(s)
    closed = False
    while i < n:
        c = s[i]
        if legacy and c == '"':
            i += 1
            closed = True
            break
        if c == "%":
            flush()
            i, part, raw = _template_property(s, i + 1)
            parts.append(part)
            text.append(raw)
            continue
        if legacy and c == "\\" and i + 1 < n:
            m = re.match(r"\d{1,3}", s[i + 1 :])
            if m:
                ch = chr(min(int(m.group(0)), 255))
                i += 1 + m.end()
            else:
                ch = _LEGACY_CONST.get(s[i + 1], s[i + 1])
                i += 2
            const.append(ch)
            text.append(ch)
            continue
        const.append(c)
        text.append(c)
        i += 1
    flush()
    return parts, _clean("".join(text)) or "", i, closed


_LIST_PROPERTY_OPTIONS = {
    "dateformat": lambda v: "date-" + v.lower(),
    "caseconversion": lambda v: {"lower": "lowercase", "upper": "uppercase"}.get(v.lower(), ""),
}


def _list_property(params: dict[str, Any]) -> tuple[dict, str]:
    name = _value(params.get("name"))
    part: dict[str, Any] = {"property": name.lower()}
    options = [f(_value(params[k])) for k, f in _LIST_PROPERTY_OPTIONS.items() if params.get(k)]
    secure = _value(params.get("securepath")).lower()
    if secure in ("drop", "replace"):
        part["secpath"] = secure
        options.append("secpath-" + secure)
    options = [o for o in options if o]
    if options:
        part["options"] = ",".join(options)
    expr = _value(params.get("regex.expression"))
    if expr:
        ere = _value(params.get("regex.type")).upper() == "ERE"
        sub = _value(params.get("regex.submatch"))
        nomatch = _value(params.get("regex.nomatchmode")).upper()
        match = _value(params.get("regex.match"))
        part["regex"] = _regex_part(
            expr,
            ere,
            int(sub) if sub.isdigit() else 0,
            nomatch if nomatch in _NOMATCH else "DFLT",
            int(match) if match.isdigit() else 0,
        )
        r = part["regex"]
        text = f"%{name}:R,{'ERE' if ere else 'BRE'},{r['submatch']},{r['nomatch']}:"
        text += f"{r['expression']}--end%"
    elif options:
        text = f"%{name}:::{part['options']}%"
    else:
        text = f"%{name}%"
    return part, text


# --------------------------------------------------------------------------------------
# The parser

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PARAM_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.]*")
_OBJECTS = {
    "global",
    "module",
    "input",
    "main_queue",
    "timezone",
    "parser",
    "template",
    "ruleset",
    "property",
    "constant",
    "lookup_table",
    "dyn_stats",
    "percentile_stats",
    "ratelimit",
    "include",
    "action",
    "reload_lookup_table",
}
_LISTENER_TYPES = {
    "imtcp": "tcp",
    "imudp": "udp",
    "imptcp": "ptcp",
    "imrelp": "relp",
    "imdtls": "tls",
    "imgssapi": "tcp",
}
_LEGACY_GLOBALS = {
    "maxmessagesize": "maxMessageSize",
    "mainmsgqueuesize": "mainQueueSize",
    "mainmsgqueuetype": "mainQueueType",
    "umask": "umask",
    "dirowner": "dirOwner",
    "dirownernum": "dirOwnerNum",
    "dirgroup": "dirGroup",
    "dirgroupnum": "dirGroupNum",
    "fileowner": "fileOwner",
    "fileownernum": "fileOwnerNum",
    "filegroup": "fileGroup",
    "filegroupnum": "fileGroupNum",
    "dircreatemode": "dirCreateMode",
    "filecreatemode": "fileCreateMode",
    "createdirs": "createDirs",
    "failonchownfailure": "failOnChownFailure",
    "dynafilecachesize": "dynaFileCacheSize",
    "preservefqdn": "preserveFqdn",
    "repeatedmsgreduction": "repeatedMsgReduction",
    "actionfiledefaulttemplate": "defaultFileTemplate",
    "actionforwarddefaulttemplate": "defaultForwardTemplate",
    "workdirectory": "workDirectory",
    "escapecontrolcharactersonreceive": "escapeControlCharactersOnReceive",
    "defaultnetstreamdriver": "defaultNetstreamDriver",
}
_RS_GLOBALS = {
    "maxmessagesize": "maxMessageSize",
    "umask": "umask",
    "workdirectory": "workDirectory",
    "preservefqdn": "preserveFqdn",
    "net.enabledns": "enableDns",
    "reverselookup.cache.ttl.enable": "reverseLookupCacheTtlEnable",
    "reverselookup.cache.ttl.default": "reverseLookupCacheTtl",
    "defaultnetstreamdriver": "defaultNetstreamDriver",
    "security.abortonidresolutionfail": "abortOnIdResolutionFail",
    "compatibility.defaults.secure": "compatibilityDefaultsSecure",
    "parser.escapecontrolcharactersonreceive": "escapeControlCharactersOnReceive",
    "abortonuncleanconfig": "abortOnUncleanConfig",
    "dynafile.dangerouspermitpathescape": "dangerousPermitPathEscape",
}
_OMFILE_MODULE = {
    **{k: v for k, v in _FILE_PARAMS.items()},
    "template": "defaultFileTemplate",
    "dynafile.dangerouspermitpathescape": "dangerousPermitPathEscape",
}
_LEGACY_BIND = {
    "inputtcpserverbindruleset": "tcp",
    "inputudpserverbindruleset": "udp",
    "inputptcpserverbindruleset": "ptcp",
    "inputrelpserverbindruleset": "relp",
}
_LEGACY_RUN = {
    "inputtcpserverrun": "tcp",
    "udpserverrun": "udp",
    "inputptcpserverrun": "ptcp",
    "inputrelpserverrun": "relp",
}


class _Parser:
    def __init__(self, text: str, strict: bool = False) -> None:
        self.strict = strict
        physical = _physical_lines(text)
        self.physical = len(physical)
        logical = _logical_lines(physical)
        self.s = "\n".join(t for _, t in logical)
        self.n = len(self.s)
        self.starts: list[int] = []
        off = 0
        for _, t in logical:
            self.starts.append(off)
            off += len(t) + 1
        self.linenos = [no for no, _ in logical] or [1]
        self.i = 0
        self.listeners: list[dict] = []
        self.globals: dict[str, str] = {}
        self.global_lines: dict[str, int] = {}
        self.modules: list[str] = []
        self.rulesets: dict[str, dict] = {}
        self.templates: list[dict] = []
        self.rules: list[dict] = []
        self.includes: list[str] = []
        self.unparsed_lines: list[int] = []
        self.ruleset = DEFAULT_RULESET
        self.last_rule: dict | None = None
        self.last_disabled: tuple[dict, int] | None = None
        self.bind: dict[str, str] = {}
        self.udp_address: str | None = None
        self.tcp_tls = False

    # -- positions

    def line_of(self, pos: int) -> int:
        idx = max(bisect.bisect_right(self.starts, pos) - 1, 0)
        return self.linenos[idx] if idx < len(self.linenos) else self.linenos[-1]

    def _eol(self, pos: int) -> int:
        j = self.s.find("\n", pos)
        return self.n if j < 0 else j

    def _at_line_start(self, pos: int) -> bool:
        j = self.s.rfind("\n", 0, pos) + 1
        return not self.s[j:pos].strip()

    def _unparsed(self, start: int) -> None:
        self.unparsed_lines.append(self.line_of(start))
        self.i = max(self._eol(start), start + 1)

    def _skip(self, statement: bool = False) -> None:
        s, n = self.s, self.n
        while self.i < n:
            c = s[self.i]
            if c in " \t\n\v\f\r":
                self.i += 1
            elif c == "#":
                start = self.i
                self.i = self._eol(start)
                if statement and not self.strict and self._at_line_start(start):
                    self._commented(s[start + 1 : self.i], self.line_of(start))
            elif s.startswith("/*", self.i):
                j = s.find("*/", self.i + 2)
                self.i = n if j < 0 else j + 2
            else:
                return

    # -- statements

    def run(self) -> None:
        self._statements((), None, None, top=True)

    def _statements(
        self, ctx: tuple, ruleset: str | None, line: int | None, top: bool = False
    ) -> bool:
        """Statements until a closing brace (True) or the end of the text (False)."""
        group: dict | None = None
        first = True
        while True:
            self._skip(statement=True)
            if self.i >= self.n:
                return False
            if self.s[self.i] == "}":
                self.i += 1
                if top:
                    self.unparsed_lines.append(self.line_of(self.i - 1))
                    continue
                return True
            _, group = self._statement(ctx, ruleset, group, line if first else None)
            first = False

    def _statement(
        self, ctx: tuple, ruleset: str | None, group: dict | None, block_line: int | None
    ) -> tuple[str, dict | None]:
        s = self.s
        start = self.i
        line = self.line_of(start)
        c = s[start]
        if c == "$" and start + 1 < self.n and s[start + 1].isalpha():
            self._directive(ruleset)
            return "other", group
        if c == "&":
            self.i += 1
            if self.last_rule is None or not self._chain(self.last_rule, line):
                self._unparsed(start)
                return "unparsed", group
            # the chain continues the rule before it; this block's own actions stay apart
            return "chain", group
        if self._at_line_start(start):
            m = _PROPFILT.match(s, start)
            if m:
                self._property_filter(m, ctx, ruleset, line)
                return "filter", None
            m = _PRIFILT.match(s, start)
            sel = _selector(m.group(0)) if m else None
            if sel is not None:
                self.i = m.end()
                piece = {
                    "logic": ("true",) if sel["all"] else ("opaque",),
                    "text": sel["text"],
                    "filter": sel,
                }
                self.last_rule = None
                self._block(ctx + (piece,), ruleset, line)
                return "filter", None
        w = _WORD.match(s, start)
        if w:
            word = w.group(0).lower()
            j = w.end()
            while j < self.n and s[j] in " \t\n":
                j += 1
            if word in _OBJECTS and j < self.n and s[j] == "(":
                self.i = j + 1
                return self._object(word, ctx, ruleset, group, block_line or line, line)
            if word == "if":
                self.i = w.end()
                self.last_rule = None
                if not self._if(ctx, ruleset, line):
                    self._unparsed(start)
                    return "unparsed", None
                return "filter", None
            if word == "stop":
                self.i = w.end()
                return "action", self._add(
                    group, ctx, ruleset, {"type": "stop"}, block_line or line, line
                )
            if word == "continue":
                self.i = w.end()
                return "other", group
            if word == "call":
                cm = re.compile(r"\s*([A-Za-z][A-Za-z0-9\-_.]*)").match(s, w.end())
                if cm:
                    self.i = cm.end()
                    act = {"type": "call", "ruleset": cm.group(1)}
                    return "action", self._add(group, ctx, ruleset, act, block_line or line, line)
            if word in ("set", "reset", "unset") and self._skip_expression(w.end(), ";"):
                return "other", group
            if word == "call_indirect" and self._skip_expression(w.end(), ";"):
                act = {"type": "call"}
                return "action", self._add(group, ctx, ruleset, act, block_line or line, line)
            if word == "foreach" and self._skip_expression(w.end(), "do"):
                piece = {
                    "logic": ("opaque",),
                    "text": "foreach",
                    "filter": _expression_filter(("opaque",), "foreach"),
                }
                self.last_rule = None
                self._block(ctx + (piece,), ruleset, line)
                return "filter", None
        if not self.strict and c in "/-.~@|^?:>*":
            act = _legacy_action(s[start : self._eol(start)], self.strict, bare_words=False)
            if act is not None:
                self.i = self._eol(start)
                return "action", self._add(group, ctx, ruleset, act, block_line or line, line)
        self._unparsed(start)
        return "unparsed", group

    def _block(self, ctx: tuple, ruleset: str | None, line: int) -> None:
        """What a filter applies to: braces, or one statement (a legacy action runs to the
        end of the line)."""
        self._skip()
        if self.i >= self.n:
            return
        if self.s[self.i] == "{":
            self.i += 1
            if not self._statements(ctx, ruleset, line):
                self.unparsed_lines.append(self.line_of(self.n - 1))
            return
        start = self.i
        w = _WORD.match(self.s, start)
        if (
            (w and w.group(0).lower() in _OBJECTS | {"if", "stop", "call", "continue", "foreach"})
            or (
                self._at_line_start(start)
                and (_PROPFILT.match(self.s, start) or _PRIFILT.match(self.s, start))
            )
            or self.s[start] in "$&"
        ):
            self._statement(ctx, ruleset, None, line)
            return
        act = _legacy_action(self.s[start : self._eol(start)], self.strict, bare_words=True)
        if act is None:
            self._unparsed(start)
            return
        self.i = self._eol(start)
        self._add(None, ctx, ruleset, act, line, line)

    def _add(
        self,
        group: dict | None,
        ctx: tuple,
        ruleset: str | None,
        action: dict,
        line: int,
        action_line: int,
    ) -> dict:
        rule = group
        if rule is None:
            rs = ruleset or self.ruleset
            rule = {
                "order": len(self.rules) + 1,
                "ruleset": rs,
                "line": line,
                "filter": _filter_from_ctx(ctx),
                "actions": [],
                "stop": False,
                "disabled": False,
            }
            self.rules.append(rule)
            self._ruleset(rs, line)
        _append(rule, action, action_line)
        self.last_rule = rule
        return rule

    def _chain(self, rule: dict, line: int) -> bool:
        """``& action``: one more action for the rule before it."""
        self._skip()
        if self.i >= self.n:
            return False
        start = self.i
        w = _WORD.match(self.s, start)
        if w and w.group(0).lower() == "stop":
            self.i = w.end()
            _append(rule, {"type": "stop"}, line)
            return True
        if w and w.group(0).lower() == "call":
            cm = re.compile(r"\s*([A-Za-z][A-Za-z0-9\-_.]*)").match(self.s, w.end())
            if cm:
                self.i = cm.end()
                _append(rule, {"type": "call", "ruleset": cm.group(1)}, line)
                return True
        if w and w.group(0).lower() == "action":
            j = w.end()
            while j < self.n and self.s[j] in " \t\n":
                j += 1
            if j < self.n and self.s[j] == "(":
                self.i = j + 1
                params, _ = self._params()
                _append(rule, _rs_action(params), line)
                return True
        act = _legacy_action(self.s[start : self._eol(start)], self.strict, bare_words=True)
        if act is None:
            return False
        self.i = self._eol(start)
        _append(rule, act, line)
        return True

    def _property_filter(
        self, m: re.Match[str], ctx: tuple, ruleset: str | None, line: int
    ) -> None:
        prop, op = m.group("prop").lower(), m.group("op").lower()
        if self.strict and (prop not in _PROPERTIES or op not in _FILTER_OPERATORS):
            self._unparsed(m.start())
            return
        raw = m.group("val")
        cond = _condition(prop, op, bool(m.group("neg")), _unescape_all(raw))
        text = _clean(m.group(0).strip()) or ""
        f = {"kind": "property", **cond, "text": text}
        if op in ("regex", "ereregex") and _LOST_BACKSLASH.search(raw):
            f["backslashLost"] = True
        piece = {"logic": ("cond", cond), "text": text, "filter": f}
        self.i = m.end()
        self.last_rule = None
        self._block(ctx + (piece,), ruleset, line)

    def _skip_expression(self, pos: int, until: str) -> int | None:
        """Tokens from ``pos`` up to the word or character ``until``; returns the position
        after it (or None)."""
        tokens = self._expr_tokens(pos, until)
        if tokens is None:
            return None
        self.i = tokens[1]
        return tokens[1]

    def _expr_tokens(self, pos: int, until: str) -> tuple[list[tuple[str, str]], int] | None:
        tokens: list[tuple[str, str]] = []
        i = pos
        while i < self.n:
            m = _EXPR_TOKEN.match(self.s, i)
            if not m:
                return None
            i = m.end()
            kind = m.lastgroup or ""
            if kind in ("ws", "comment"):
                continue
            text = m.group(0)
            if (kind == "word" and text.lower() == until) or (kind == "op" and text == until):
                return tokens, i
            tokens.append((kind, text))
        return None

    def _if(self, ctx: tuple, ruleset: str | None, line: int) -> bool:
        found = self._expr_tokens(self.i, "then")
        if found is None:
            return False
        tokens, end = found
        text = _expr_text(tokens)
        try:
            logic = _logic(_Expr(tokens).parse())
        except _ExprError:
            if self.strict:
                return False
            logic = ("opaque",)
        self.i = end
        piece = {"logic": logic, "text": text, "filter": _expression_filter(logic, text)}
        self._block(ctx + (piece,), ruleset, line)
        save = self.i
        self._skip()
        w = _WORD.match(self.s, self.i)
        if not (w and w.group(0).lower() == "else"):
            self.i = save
            return True
        self.i = w.end()
        neg_text = f"not ({text})"
        neg = {
            "logic": ("not", logic),
            "text": neg_text,
            "filter": _expression_filter(("not", logic), neg_text),
        }
        self._skip()
        w2 = _WORD.match(self.s, self.i)
        else_line = self.line_of(w.start())
        if w2 and w2.group(0).lower() == "if":
            self.i = w2.end()
            return self._if(ctx + (neg,), ruleset, self.line_of(w2.start()))
        self._block(ctx + (neg,), ruleset, else_line)
        return True

    # -- objects

    def _params(self) -> tuple[dict[str, Any], bool]:
        params: dict[str, Any] = {}
        while True:
            self._skip()
            if self.i >= self.n:
                return params, False
            if self.s[self.i] == ")":
                self.i += 1
                return params, True
            m = _PARAM_NAME.match(self.s, self.i)
            if not m:
                self.i += 1
                continue
            name = m.group(0).lower()
            self.i = m.end()
            self._skip()
            value: Any = None
            if self.i < self.n and self.s[self.i] == "=":
                self.i += 1
                self._skip()
                value = self._param_value()
            params.setdefault(name, value)

    def _param_value(self) -> Any:
        s = self.s
        if self.i >= self.n:
            return None
        c = s[self.i]
        if c == '"':
            return self._quoted()
        if c == "`":
            j = s.find("`", self.i + 1)
            self.i = self.n if j < 0 else j + 1
            return _BACKTICK
        if c == "[":
            self.i += 1
            items: list[Any] = []
            while True:
                self._skip()
                if self.i >= self.n:
                    return items
                if s[self.i] == "]":
                    self.i += 1
                    return items
                if s[self.i] == ",":
                    self.i += 1
                    continue
                if s[self.i] in '"`':
                    items.append(self._param_value())
                else:
                    m = re.compile(r"[^\s,\]]+").match(s, self.i)
                    items.append(m.group(0))
                    self.i = m.end()
        m = re.compile(r"[^\s)]+").match(s, self.i)
        self.i = m.end()
        return m.group(0)

    def _quoted(self) -> str:
        s = self.s
        j = self.i + 1
        while j < self.n and s[j] != '"':
            j += 2 if s[j] == "\\" else 1
        body = s[self.i + 1 : min(j, self.n)]
        self.i = min(j + 1, self.n)
        return _unescape(body, _OBJ_ESCAPES)

    def _object(
        self,
        name: str,
        ctx: tuple,
        ruleset: str | None,
        group: dict | None,
        rule_line: int,
        line: int,
    ) -> tuple[str, dict | None]:
        if self.strict and name not in ("action",):
            self._unparsed(self.i)
            return "unparsed", group
        params, _ = self._params()
        if name == "action":
            return "action", self._add(group, ctx, ruleset, _rs_action(params), rule_line, line)
        self.last_rule = None
        if name == "global":
            for key, out in _RS_GLOBALS.items():
                self._global(out, params.get(key), line)
        elif name == "module":
            self._module(params, line)
        elif name == "input":
            self._input(params, line)
        elif name == "main_queue":
            self._global("mainQueueSize", params.get("queue.size"), line)
            self._global("mainQueueType", params.get("queue.type"), line)
        elif name == "template":
            self._rs_template(params, line)
        elif name == "ruleset":
            rs_name = _value(params.get("name"))
            entry = self._ruleset(rs_name or "unnamed", line)
            qtype = _value(params.get("queue.type")).lower()
            if any(k.startswith("queue.") for k in params) and qtype != "direct":
                entry["queue"] = True
            self._skip()
            if self.i < self.n and self.s[self.i] == "{":
                self.i += 1
                if not self._statements((), rs_name or "unnamed", None):
                    self.unparsed_lines.append(self.line_of(self.n - 1))
        elif name == "include":
            file = _value(params.get("file"))
            if file:
                self.includes.append(_clean(file) or "")
        elif name in ("property", "constant"):
            self.unparsed_lines.append(line)
        return "other", group

    def _global(self, key: str, value: Any, line: int) -> None:
        v = _value(value)
        if v and not _SECRET_NAME.search(key):
            self.globals[key] = _clean(v) or ""
            self.global_lines[key] = line

    def _module(self, params: dict[str, Any], line: int) -> None:
        load = _value(params.get("load"))
        if not load:
            return
        if load not in self.modules:
            self.modules.append(load)
        base = load.lower().replace("builtin:", "")
        if base == "imtcp":
            self._global("preserveCase", params.get("preservecase"), line)
            if _value(params.get("streamdriver.mode")) == "1":
                self.tcp_tls = True
        elif base == "imudp":
            self._global("udpPreserveCase", params.get("preservecase"), line)
        elif base == "omfile":
            for key, out in _OMFILE_MODULE.items():
                self._global(out, params.get(key), line)
        elif base == "omfwd":
            self._global("defaultForwardTemplate", params.get("template"), line)

    def _input(self, params: dict[str, Any], line: int) -> None:
        kind = _value(params.get("type")).lower()
        proto = _LISTENER_TYPES.get(kind)
        if proto is None:
            return
        if kind == "imtcp" and (self.tcp_tls or _value(params.get("streamdriver.mode")) == "1"):
            proto = "tls"
        ports = params.get("port")
        port_list = ports if isinstance(ports, list) else [ports]
        for port in port_list or [None]:
            listener: dict[str, Any] = {"protocol": proto}
            if isinstance(port, str) and port:
                listener["port"] = port
            for key, out in (
                ("address", "address"),
                ("ruleset", "ruleset"),
                ("ratelimit.interval", "rateLimitInterval"),
                ("ratelimit.burst", "rateLimitBurst"),
            ):
                v = _value(params.get(key))
                if v:
                    listener[out] = _clean(v)
            listener["line"] = line
            listener["syntax"] = "rainerscript"
            self.listeners.append(listener)

    def _rs_template(self, params: dict[str, Any], line: int) -> None:
        name = _value(params.get("name"))
        kind = _value(params.get("type")).lower() or "string"
        parts: list[dict] = []
        text = ""
        if kind == "string":
            parts, text, _, _ = _template_string(_value(params.get("string")), 0, legacy=False)
        self._skip()
        if self.i < self.n and self.s[self.i] == "{":
            self.i += 1
            pieces: list[str] = []
            while True:
                self._skip()
                if self.i >= self.n:
                    break
                if self.s[self.i] == "}":
                    self.i += 1
                    break
                w = _WORD.match(self.s, self.i)
                word = w.group(0).lower() if w else ""
                j = w.end() if w else self.i
                while j < self.n and self.s[j] in " \t\n":
                    j += 1
                if word not in ("property", "constant") or j >= self.n or self.s[j] != "(":
                    self.unparsed_lines.append(self.line_of(self.i))
                    junk = re.compile(r"[^\s}]+").match(self.s, self.i)
                    self.i = junk.end() if junk else self.i + 1
                    continue
                self.i = j + 1
                p, _ = self._params()
                if word == "constant":
                    value = _clean(_unescape(_value(p.get("value")), _LEGACY_CONST)) or ""
                    parts.append({"text": value})
                    pieces.append(value)
                else:
                    part, raw = _list_property(p)
                    parts.append(part)
                    pieces.append(raw)
            if kind == "list":
                text = "".join(pieces)
        tpl: dict[str, Any] = {
            "name": name,
            "line": line,
            "kind": kind,
            "text": text,
            "parts": parts,
        }
        options = [k[7:] for k in params if k.startswith("option.") and _value(params[k]) == "on"]
        if options:
            tpl["options"] = options
        self.templates.append(tpl)

    # -- legacy directives

    def _directive(self, ruleset: str | None) -> None:
        start = self.i
        end = self._eol(start)
        m = re.compile(r"\$([A-Za-z]+)").match(self.s, start)
        name = m.group(1).lower()
        rest = self.s[m.end() : end]
        self.i = end
        line = self.line_of(start)
        if self.strict and name != "template":
            self.unparsed_lines.append(line)
            return
        words = rest.split()
        value = words[0] if words and not words[0].startswith("#") else ""
        if name == "template":
            self._legacy_template(rest, line)
        elif name == "ruleset":
            self.ruleset = value or DEFAULT_RULESET
            self._ruleset(self.ruleset, line)
            self.last_rule = None
        elif name == "rulesetcreatemainqueue":
            if value.lower() == "on":
                self._ruleset(self.ruleset, line)["queue"] = True
        elif name == "modload":
            mod = re.sub(r"\.so$", "", value)
            if mod and mod not in self.modules:
                self.modules.append(mod)
        elif name == "includeconfig":
            if value:
                self.includes.append(_clean(value) or "")
        elif name in _LEGACY_BIND:
            if value:
                self.bind[_LEGACY_BIND[name]] = value
        elif name == "udpserveraddress":
            self.udp_address = None if value in ("", "*") else value
        elif name == "inputtcpserverstreamdrivermode":
            self.tcp_tls = value == "1"
        elif name in _LEGACY_RUN:
            proto = _LEGACY_RUN[name]
            listener: dict[str, Any] = {
                "protocol": "tls" if proto == "tcp" and self.tcp_tls else proto
            }
            if value:
                listener["port"] = value
            if proto == "udp" and self.udp_address:
                listener["address"] = _clean(self.udp_address)
            if self.bind.get(proto):
                listener["ruleset"] = self.bind[proto]
            listener["line"] = line
            listener["syntax"] = "legacy"
            self.listeners.append(listener)
        elif name in _LEGACY_GLOBALS:
            self._global(_LEGACY_GLOBALS[name], value, line)

    def _legacy_template(self, rest: str, line: int) -> None:
        comma = rest.find(",")
        name = rest[:comma].strip() if comma >= 0 else ""
        if not name:
            self.unparsed_lines.append(line)
            return
        body = rest[comma + 1 :].lstrip()
        tpl: dict[str, Any] = {"name": name, "line": line}
        if body.startswith("="):
            tpl.update(kind="plugin", text="", parts=[])
        elif body.startswith('"'):
            parts, text, end, closed = _template_string(body, 1, legacy=True)
            if self.strict and not closed:
                self.unparsed_lines.append(line)
                return
            tpl.update(kind="string", text=text, parts=parts)
            options = [
                o.strip().lower()
                for o in body[end:].split(",")
                if o.strip().lower()
                in ("stdsql", "sql", "json", "jsonf", "jsonftree", "nosql", "casesensitive")
            ]
            if options:
                tpl["options"] = options
        else:
            # rsyslog silently leaves out a template whose text is not quoted
            self.unparsed_lines.append(line)
            return
        self.templates.append(tpl)

    def _ruleset(self, name: str, line: int) -> dict:
        entry = self.rulesets.get(name)
        if entry is None:
            entry = self.rulesets[name] = {"name": name, "queue": False, "line": line}
        return entry

    # -- commented-out rules

    def _commented(self, body: str, line: int) -> None:
        text = body.strip()
        if not text:
            return
        if text.startswith("&"):
            prev = self.last_disabled
            if prev is None or prev[1] != line - 1:
                return
            sub = _Parser(text[1:], strict=True)
            chained: dict[str, Any] = {"actions": [], "stop": False}
            if not sub._chain(chained, line):
                return
            sub._skip()
            if sub.i < sub.n:
                return
            for act in chained["actions"]:
                _append(prev[0], act, line)
            self.last_disabled = (prev[0], line)
            return
        if not (text[0] in ":$*" or text[0].isalpha()):
            return
        sub = _Parser(text, strict=True)
        sub.ruleset = self.ruleset
        sub.run()
        if sub.unparsed_lines or sub.listeners or sub.globals or sub.includes:
            return
        if len(sub.rules) == 1 and not sub.templates:
            rule = sub.rules[0]
            if rule["filter"] is None or not rule["actions"]:
                return
            rule.update(order=len(self.rules) + 1, ruleset=self.ruleset, line=line, disabled=True)
            self.rules.append(rule)
            self.last_disabled = (rule, line)
        elif len(sub.templates) == 1 and not sub.rules:
            tpl = sub.templates[0]
            tpl.update(line=line, disabled=True)
            self.templates.append(tpl)

    # -- the result

    def result(self, path: str) -> dict:
        defined: dict[str, dict] = {}
        for t in self.templates:
            if not t.get("disabled"):
                defined.setdefault(t["name"], t)
        used = {self.globals.get("defaultFileTemplate"), self.globals.get("defaultForwardTemplate")}
        for r in self.rules:
            if r["disabled"]:
                continue
            for a in r["actions"]:
                if a["type"] == "dynafile":
                    used.add(a["template"])
                if a.get("format"):
                    used.add(a["format"])
        for t in self.templates:
            t["used"] = not t.get("disabled") and t["name"] in used
        _assign_destinations(path, self.rules)
        out: dict[str, Any] = {
            "path": path,
            "lines": self.physical,
            "listeners": self.listeners,
            "globals": self.globals,
            "globalLines": self.global_lines,
            "modules": self.modules,
            "rulesets": sorted(self.rulesets.values(), key=lambda r: r["line"]),
            "templates": self.templates,
            "rules": self.rules,
            "includes": self.includes,
            "unparsed": len(self.unparsed_lines),
        }
        if self.unparsed_lines:
            out["unparsedLines"] = sorted(set(self.unparsed_lines))[:50]
        if self.ruleset != DEFAULT_RULESET:
            out["rulesetAtEnd"] = self.ruleset
        return out


def _append(rule: dict, action: dict, line: int) -> None:
    if action["type"] in ("stop", "discard"):
        if rule["stop"]:
            rule["extraStops"] = rule.get("extraStops", 0) + 1
            rule.setdefault("extraStopLines", []).append(line)
            return
        rule["stop"] = True
        rule["actions"].append(action)
        return
    if rule["stop"]:
        action = dict(action, dead=True, line=line)
    rule["actions"].append(action)


def _filter_from_ctx(ctx: tuple) -> dict | None:
    if not ctx:
        return None
    if len(ctx) == 1:
        return ctx[0]["filter"]
    logic = ("and", [p["logic"] for p in ctx])
    text = " and ".join(f"({p['text']})" if " or " in p["text"] else p["text"] for p in ctx)
    return _expression_filter(logic, text)


def _assign_destinations(path: str, rules: list[dict]) -> None:
    """Give each action that writes (a file, a dynafile, a forward target) the key of its
    destination: the config path and the template name or file path. A forward target is
    numbered, never named, so no server name ends up in a key."""
    forwards: dict[tuple, str] = {}
    keys: set[str] = set()
    for r in rules:
        for a in r["actions"]:
            if not r["disabled"] and not a.get("dead"):
                key = _destination_key(path, a, forwards)
                if key:
                    keys.add(key)
    for r in rules:
        for a in r["actions"]:
            if a.get("dead"):
                continue
            key = _destination_key(path, a, forwards)
            if key and key in keys:
                a["destination"] = key
                r.setdefault("destination", key)


def _destination_key(path: str, action: dict, forwards: dict[tuple, str]) -> str | None:
    t = action["type"]
    if t == "dynafile":
        return f"{path}#{action['template']}"
    if t == "file":
        return f"{path}#{action['path']}"
    if t == "forward":
        ident = (action.get("protocol"), action.get("target"), action.get("port"))
        if ident not in forwards:
            forwards[ident] = f"{path}#forward-{len(forwards) + 1}"
        return forwards[ident]
    return None


def parse(text: str, path: str) -> dict:
    """The configuration in ``text`` (one file, read from ``path``) as plain dicts: listeners,
    globals (allow-listed), modules, rulesets, templates with their parts, rules in
    evaluation order, includes (not followed) and how many statements were not recognised."""
    p = _Parser(text)
    p.run()
    return json.loads(json.dumps(p.result(path)))


# --------------------------------------------------------------------------------------
# Evaluating filters on sample messages

_ALIASES = {
    "source": "hostname",
    "timestamp": "timereported",
    "syslogpriority": "syslogseverity",
    "syslogpriority-text": "syslogseverity-text",
}


def _prop(name: str) -> str:
    n = name.lower()
    return _ALIASES.get(n, n)


def _filter_logic(f: dict | None) -> tuple:
    if f is None:
        return ("true",)
    kind = f.get("kind")
    if kind == "selector":
        return ("true",) if f.get("all") else ("opaque",)
    if kind == "property":
        return ("cond", f)
    if kind == "expression":
        conds = f.get("conditions")
        if conds is None:
            return ("opaque",)
        if not conds:
            return ("true",)
        return ("and" if f.get("match", "all") == "all" else "or", [("cond", c) for c in conds])
    return ("opaque",)


def _cond_match(c: dict, msg: dict[str, str]) -> bool | None:
    prop = _prop(c["property"])
    if prop not in msg or c.get("evaluable") is False:
        return None
    value, want = msg[prop], c.get("value") or ""
    icase = bool(c.get("ignoreCase"))
    if icase:
        value, want = value.lower(), want.lower()
    op = c["operator"]
    if op == "isequal":
        r = value == want
    elif op == "contains":
        r = want in value
    elif op == "startswith":
        r = value.startswith(want)
    elif op == "endswith":
        r = value.endswith(want)
    elif op == "isempty":
        r = value == ""
    elif op in ("regex", "ereregex"):
        pattern = c.get("pattern")
        r = pattern is not None and _compiled(pattern, icase).search(msg[prop]) is not None
    else:
        return None
    return r != bool(c.get("negate"))


def _match(t: tuple, msg: dict[str, str]) -> bool | None:
    k = t[0]
    if k == "true":
        return True
    if k == "cond":
        return _cond_match(t[1], msg)
    if k in ("and", "or"):
        results = [_match(x, msg) for x in t[1]]
        if k == "and":
            if False in results:
                return False
            return None if None in results else True
        if True in results:
            return True
        return None if None in results else False
    return None


def _cond_samples(c: dict) -> list[str] | None:
    op, value = c["operator"], c.get("value") or ""
    if c.get("evaluable") is False:
        return None
    if op in ("isequal", "contains", "startswith", "endswith"):
        return [value] if value or op == "isequal" else None
    if op == "isempty":
        return [""]
    if op in ("regex", "ereregex"):
        parsed = _regex(value, op == "ereregex")
        if parsed is None:
            return None
        try:
            return _choices(parsed[0])
        except _NoSamples:
            return None
    return None


def _rule_samples(f: dict | None) -> list[tuple[dict[str, str], dict[str, str]]] | None:
    """Messages a rule is written to match: (the properties its own filter sets, those plus
    the ones it only requires not to match). None for a catch-all or a filter that cannot be
    evaluated."""
    t = _filter_logic(f)
    if t[0] not in ("cond", "and", "or"):
        return None
    conds = [t[1]] if t[0] == "cond" else [x[1] for x in t[1]]
    mode = "any" if t[0] == "or" else "all"
    props = [_prop(c["property"]) for c in conds]
    gens = [None if c.get("negate") else _cond_samples(c) for c in conds]
    msgs: list[dict[str, str]] = []
    if mode == "all":
        positive = [(c, g) for c, g in zip(conds, gens) if not c.get("negate")]
        if not positive or any(not g for _, g in positive):
            return None
        base = {p: "" for p in props}
        for c, g in positive:
            base[_prop(c["property"])] = g[0]
        msgs.append(base)
        for c, g in positive:
            for x in g[1:]:
                msgs.append(dict(base, **{_prop(c["property"]): x}))
    else:
        for c, g in zip(conds, gens):
            if not g:
                return None
            for x in g:
                msgs.append(dict({p: "" for p in props}, **{_prop(c["property"]): x}))
    known = {_prop(c["property"]) for c in conds if not c.get("negate")}
    out = []
    for m in msgs:
        if _match(t, m) is True:
            pair = ({k: v for k, v in m.items() if k in known and (mode == "all" or v)}, m)
            if pair not in out:
                out.append(pair)
    return out[:_SAMPLE_CAP] or None


def _example(sample: dict[str, str]) -> str:
    if len(sample) == 1:
        return next(iter(sample.values()))
    return " ".join(f"{k}={v}" for k, v in sorted(sample.items()))


def _rule_props(f: dict | None) -> str:
    if f is None:
        return "no filter"
    if f.get("kind") == "selector":
        return "every message" if f.get("all") else "selector"
    if f.get("kind") == "property":
        return f["property"]
    conds = f.get("conditions")
    if conds:
        return ", ".join(dict.fromkeys(c["property"] for c in conds))
    return "expression"


def _lines(lines: list[int]) -> str:
    ls = [str(x) for x in sorted(set(lines))]
    if len(ls) == 1:
        return f"line {ls[0]}"
    return "lines " + ", ".join(ls[:-1]) + " and " + ls[-1]


def _writes_file(rule: dict) -> bool:
    return any(a["type"] in ("file", "dynafile") and not a.get("dead") for a in rule["actions"])


def _by_ruleset(rules: list[dict]) -> list[list[dict]]:
    groups: dict[str, list[dict]] = {}
    for r in rules:
        if not r.get("disabled"):
            groups.setdefault(r["ruleset"], []).append(r)
    return list(groups.values())


def _shadowing(parsed: dict) -> tuple[dict[int, str], list[dict]]:
    """Rule status by order ("shadowed", "partlyShadowed") and the findings."""
    status: dict[int, str] = {}
    items: list[dict] = []
    for rules in _by_ruleset(parsed["rules"]):
        for idx, later in enumerate(rules):
            earlier = [e for e in rules[:idx] if e["stop"]]
            if not earlier:
                continue
            item: dict[str, Any] = {"check": "rsyslogRuleShadowed", "line": later["line"]}
            catch = next((e for e in earlier if _filter_logic(e["filter"])[0] == "true"), None)
            if catch is not None:
                status[later["order"]] = "shadowed"
                item["message"] = (
                    f"The rule on line {later['line']} never runs: the rule on line "
                    f"{catch['line']} matches every message and stops."
                )
                _attach(item, later)
                items.append(item)
                continue
            samples = _rule_samples(later["filter"])
            if not samples:
                continue
            by: list[dict] = []
            caught: list[str] = []
            for known, _ in samples:
                for e in earlier:
                    if _match(_filter_logic(e["filter"]), known) is True:
                        if e not in by:
                            by.append(e)
                        caught.append(_example(known))
                        break
            if not caught:
                continue
            props = _rule_props(later["filter"])
            their = ", ".join(dict.fromkeys(_rule_props(e["filter"]) for e in by))
            which = "the rule on " if len(by) == 1 else "the rules on "
            which += _lines([e["line"] for e in by])
            if len(caught) == len(samples):
                status[later["order"]] = "shadowed"
                item["message"] = (
                    f"The rule on line {later['line']} ({props}) never matches what it was "
                    f"written for: {which} ({their}) catch{'es' if len(by) == 1 else ''} the "
                    "same messages first and stop" + ("s." if len(by) == 1 else ".")
                )
            else:
                status[later["order"]] = "partlyShadowed"
                item["message"] = (
                    f"The rule on line {later['line']} ({props}) is partly shadowed: {which} "
                    f"({their}) catch{'es' if len(by) == 1 else ''} some of the messages it was "
                    "written for first and stop" + ("s." if len(by) == 1 else ".")
                )
            item["examples"] = _unique(caught, 5)
            _attach(item, later)
            items.append(item)
    return status, items


def _attach(item: dict, rule: dict) -> None:
    if rule.get("destination"):
        item["destination"] = rule["destination"]


def _no_stop(parsed: dict, status: dict[int, str]) -> list[dict]:
    items = []
    for rules in _by_ruleset(parsed["rules"]):
        for idx, rule in enumerate(rules):
            if rule["stop"] or not _writes_file(rule) or status.get(rule["order"]) == "shadowed":
                continue
            later = rules[idx + 1 :]
            logic = _filter_logic(rule["filter"])
            dup: list[dict] = []
            examples: list[str] = []
            if logic[0] == "true":
                for other in later:
                    if _writes_file(other) and status.get(other["order"]) != "shadowed":
                        dup.append(other)
                    if other["stop"] and _filter_logic(other["filter"])[0] == "true":
                        break
            else:
                samples = _rule_samples(rule["filter"])
                runs = [known for known, _ in samples] if samples else [None]
                for known in runs:
                    for other in later:
                        ol = _filter_logic(other["filter"])
                        if known is None:
                            hit = True if ol[0] == "true" else None
                        else:
                            hit = _match(ol, known)
                        if hit is True:
                            if _writes_file(other) and other not in dup:
                                dup.append(other)
                                if known is not None:
                                    examples.append(_example(known))
                            if other["stop"]:
                                break
                        elif hit is None and other["stop"]:
                            break
            if not dup:
                continue
            props = _rule_props(rule["filter"])
            lines = _lines([d["line"] for d in dup])
            if logic[0] == "true":
                message = (
                    f"The rule on line {rule['line']} matches every message and has no stop, so "
                    f"what the rules on {lines} store is kept twice (and indexed twice if both "
                    "folders are monitored)."
                    if len(dup) > 1
                    else f"The rule on line {rule['line']} matches every message and has no stop, "
                    f"so what the rule on {lines} stores is kept twice (and indexed twice if both "
                    "folders are monitored)."
                )
            else:
                message = (
                    f"The rule on line {rule['line']} ({props}) writes its messages to a file and "
                    f"has no stop, so the rule{'s' if len(dup) > 1 else ''} on {lines} store"
                    f"{'' if len(dup) > 1 else 's'} them too: they are kept twice, and indexed "
                    "twice if both folders are monitored."
                )
            item: dict[str, Any] = {
                "check": "rsyslogNoStop",
                "line": rule["line"],
                "message": message,
            }
            if examples:
                item["examples"] = _unique(examples, 5)
            _attach(item, rule)
            items.append(item)
    return items


def _regex_conditions(f: dict | None) -> list[dict]:
    if not f:
        return []
    if f.get("kind") == "property":
        return [f] if f["operator"] in ("regex", "ereregex") else []
    return [c for c in f.get("conditions") or [] if c["operator"] in ("regex", "ereregex")]


_REGEX_REASONS = {
    "glob": "a letter or digit followed by * means zero or more of that character, not "
    "'anything' as in a file name pattern",
    "dots": "an unescaped . matches any character, so it matches more addresses or names "
    "than written (use [.] for a dot{anchor})",
    "ere": "+ ? | ( ) and { are plain characters in a regex filter, which uses POSIX basic "
    "syntax (use ereregex to have them work as operators)",
    "backslash": "a single backslash in a quoted filter value is removed before the regex "
    "sees it, so \\. is any character and \\d is the letter d (write \\\\ for a backslash)",
    "invalid": "it is not a valid POSIX regular expression, so it never matches (rsyslog only "
    "says so in its own log when the first message arrives)",
    "perl": "\\d, \\n or \\t are the plain letters d, n and t in a POSIX regular expression",
}


def _regex_lint(parsed: dict) -> tuple[list[dict], list[dict]]:
    items, notes = [], []
    for rule in parsed["rules"]:
        if rule.get("disabled"):
            continue
        reasons: list[str] = []
        examples: list[str] = []
        props: list[str] = []
        unanchored = False
        for c in _regex_conditions(rule["filter"]):
            if c.get("evaluable") is False:
                continue
            ere = c["operator"] == "ereregex"
            parsed_re = _regex(c["value"], ere)
            props.append(c["property"])
            if parsed_re is None:
                reasons.append("invalid")
                continue
            tree, ere_chars, perl = parsed_re
            start, end = _anchored(tree)
            own = _compiled(c["pattern"], bool(c.get("ignoreCase"))) if c.get("pattern") else None
            if _glob_star(tree):
                reasons.append("glob")
                examples.extend(_glob_examples(tree, end, own))
            marked, loose = _mark_loose(tree)
            if loose:
                reasons.append("dots")
                unanchored = unanchored or not (start and end)
                examples.extend(_dot_examples(marked, start, end, own))
            if c.get("backslashLost"):
                reasons.append("backslash")
            if ere_chars and not ere:
                reasons.append("ere")
            if perl:
                reasons.append("perl")
            if _leading_dot_star(tree) and not start:
                notes.append(
                    {
                        "check": "leadingDotStar",
                        "line": rule["line"],
                        "message": f"Line {rule['line']} ({c['property']}): the .* at the start "
                        "of the regex changes nothing, as the match is not anchored.",
                    }
                )
        if not reasons:
            continue
        texts = []
        for r in dict.fromkeys(reasons):
            text = _REGEX_REASONS[r]
            if r == "dots":
                text = text.format(
                    anchor=", and ^ and $ to match the whole value" if unanchored else ""
                )
            texts.append(text)
        item: dict[str, Any] = {
            "check": "rsyslogRegex",
            "line": rule["line"],
            "message": f"The regex on line {rule['line']} ({', '.join(dict.fromkeys(props))}) may "
            "not do what was meant: " + "; ".join(texts) + ".",
        }
        if examples:
            item["examples"] = _unique(examples, 5)
        _attach(item, rule)
        items.append(item)
    for tpl in parsed["templates"]:
        if tpl.get("disabled"):
            continue
        for part in tpl.get("parts", []):
            rx = part.get("regex")
            if (
                rx
                and _regex(rx["expression"], rx["ere"]) is None
                and rx["expression"] == _clean(rx["expression"])
            ):
                items.append(
                    {
                        "check": "rsyslogRegex",
                        "line": tpl["line"],
                        "message": f"Template {tpl['name']} (line {tpl['line']}): the regex taken "
                        f"from {part['property']} " + _REGEX_REASONS["invalid"] + ".",
                    }
                )
                break
    return items, notes


def _glob_examples(tree: tuple, anchored_end: bool, own: re.Pattern[str] | None) -> list[str]:
    try:
        base = _choices(tree)[0]
    except _NoSamples:
        return []
    out = [base] + ([] if anchored_end else [base + "x"])
    return [x for x in out if own is None or own.search(x)]


def _dot_examples(marked: tuple, start: bool, end: bool, own: re.Pattern[str] | None) -> list[str]:
    try:
        base = _choices(marked)[0]
    except _NoSamples:
        return []
    written = base.replace("\x00", ".")
    out = [base.replace("\x00", "x")]
    if not start and written:
        out.append(("1" if written[0].isdigit() else "x") + written)
    if not end and written:
        out.append(written + ("0" if written[-1].isdigit() else "x"))
    return [x for x in out if x != written and (own is None or own.search(x))]


_MESSAGE_PROPS = {"msg", "rawmsg", "rawmsg-after-pri", "structured-data", "jsonmesg"}
_SENDER_PROPS = {"hostname", "source", "programname", "syslogtag", "app-name", "procid", "msgid"}


def _from_message(prop: str) -> bool:
    return prop in _MESSAGE_PROPS or prop.startswith("$!") or prop.startswith("$.")


def _path_lint(parsed: dict) -> tuple[list[dict], list[dict]]:
    items, notes = [], []
    templates = _templates(parsed)
    seen: set[str] = set()
    for rule in parsed["rules"]:
        if rule.get("disabled"):
            continue
        for a in rule["actions"]:
            if a["type"] != "dynafile" or a.get("dead") or a["template"] in seen:
                continue
            seen.add(a["template"])
            tpl = templates.get(a["template"])
            if tpl is None:
                continue
            props = [p for p in tpl.get("parts", []) if "property" in p]
            raw = [
                p["property"]
                for p in props
                if _from_message(p["property"]) and not p.get("secpath")
            ]
            key = a.get("destination")
            if raw:
                item = {
                    "check": "rsyslogPathFromMessage",
                    "line": tpl["line"],
                    "message": f"The path template {tpl['name']} (line {tpl['line']}) takes a "
                    "folder or file name from the message text "
                    f"({', '.join(dict.fromkeys(raw))}) without secpath-replace or secpath-drop: "
                    "a crafted message can write outside the folder or create any number of "
                    "folders and files.",
                }
                if key:
                    item["destination"] = key
                items.append(item)
            sender = [p["property"] for p in props if p["property"] in _SENDER_PROPS]
            if sender:
                note = {
                    "check": "hostFromSender",
                    "line": tpl["line"],
                    "message": f"The path template {tpl['name']} (line {tpl['line']}) names "
                    f"folders or files after {', '.join(dict.fromkeys(sender))}, which the "
                    "sender sets; "
                    "FROMHOST is the name of the address the message came from.",
                }
                if key:
                    note["destination"] = key
                notes.append(note)
            if any(p.get("regex", {}).get("nomatch") == "DFLT" for p in props):
                note = {
                    "check": "noMatchFolder",
                    "line": tpl["line"],
                    "message": f"The path template {tpl['name']} (line {tpl['line']}): when its "
                    "regex does not match, the name written is **NO MATCH** (DFLT).",
                }
                if key:
                    note["destination"] = key
                notes.append(note)
    return items, notes


def _templates(parsed: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for t in parsed["templates"]:
        if not t.get("disabled"):
            out.setdefault(t["name"], t)
    return out


def _mode(value: str | None) -> int | None:
    if not value or not re.fullmatch(r"0?[0-7]{3,4}", value):
        return None
    return int(value, 8)


def _file_mode_lint(parsed: dict) -> tuple[list[dict], list[dict]]:
    g, gl = parsed["globals"], parsed.get("globalLines", {})
    umask = _mode(g.get("umask"))
    modes: list[tuple[str, int | None]] = []
    if g.get("fileCreateMode"):
        modes.append((g["fileCreateMode"], gl.get("fileCreateMode")))
    for rule in parsed["rules"]:
        if not rule.get("disabled"):
            for a in rule["actions"]:
                if a.get("fileCreateMode"):
                    modes.append((a["fileCreateMode"], rule["line"]))
    if not modes and umask == 0:
        modes.append(("0644", None))
    items, notes = [], []
    for text, line in modes:
        mode = _mode(text)
        if mode is None:
            continue
        effective = mode & ~umask if umask is not None else mode
        what = []
        if effective & 0o004:
            what.append("every local user can read them")
        if effective & 0o002:
            what.append("every local user can change them")
        if effective & 0o111:
            what.append("they are marked executable")
        if not what:
            continue
        where = f"mode {text}" + (f" (line {line})" if line else " (the default)")
        if umask == 0:
            where += f" and the umask is 0000 (line {gl.get('umask')})"
        items.append(
            {
                "check": "rsyslogFileMode",
                "line": line or gl.get("umask"),
                "message": f"Log files are created with {where}: {' and '.join(what)}. Mode "
                "0640 with group splunk is enough for the forwarder.",
            }
        )
        break
    dmode = _mode(g.get("dirCreateMode"))
    if dmode is not None and (dmode & ~(umask or 0)) & 0o005:
        notes.append(
            {
                "check": "dirMode",
                "line": gl.get("dirCreateMode"),
                "message": f"Folders are created with mode {g['dirCreateMode']} (line "
                f"{gl.get('dirCreateMode')}): every local user can list them. 0750 is enough.",
            }
        )
    return items, notes


_BUILTIN_TEMPLATE = re.compile(r"^RSYSLOG_")


def _template_lint(parsed: dict, other_templates: tuple[str, ...]) -> list[dict]:
    templates = _templates(parsed)
    items = []
    seen: set[tuple[str, int]] = set()
    for rule in parsed["rules"]:
        if rule.get("disabled"):
            continue
        for a in rule["actions"]:
            names = [a.get("template")] if a["type"] == "dynafile" else []
            names.append(a.get("format"))
            for name in names:
                if not name or _BUILTIN_TEMPLATE.match(name) or (name, rule["line"]) in seen:
                    continue
                seen.add((name, rule["line"]))
                tpl = templates.get(name)
                if tpl is None and name in other_templates:
                    continue
                if tpl is None:
                    message = (
                        f"The rule on line {rule['line']} uses template {name}, which no file "
                        "read defines: rsyslog turns that action off."
                    )
                elif tpl["line"] > rule["line"]:
                    message = (
                        f"The rule on line {rule['line']} uses template {name} before it is "
                        f"defined (line {tpl['line']}): rsyslog only finds templates defined "
                        "earlier, so it turns that action off."
                    )
                else:
                    continue
                items.append(
                    {"check": "rsyslogTemplateMissing", "line": rule["line"], "message": message}
                )
    return items


def _general_notes(parsed: dict) -> list[dict]:
    notes: list[dict] = []
    for rule in parsed["rules"]:
        for line in rule.get("extraStopLines", []):
            notes.append(
                {
                    "check": "duplicateStop",
                    "line": line,
                    "message": f"Line {line}: a second stop straight after a stop does nothing.",
                }
            )
        for a in rule["actions"]:
            if a.get("dead"):
                notes.append(
                    {
                        "check": "deadAction",
                        "line": a.get("line"),
                        "message": f"Line {a.get('line')}: this action comes after stop and "
                        "never runs.",
                    }
                )
    disabled = [r["line"] for r in parsed["rules"] if r.get("disabled")]
    if disabled:
        notes.append(
            {
                "check": "commentedOut",
                "line": disabled[0],
                "message": f"Commented-out rule{'s' if len(disabled) > 1 else ''} on "
                f"{_lines(disabled)} {'are' if len(disabled) > 1 else 'is'} shown for reference; "
                f"{'they do' if len(disabled) > 1 else 'it does'} not run.",
            }
        )
    for t in parsed["templates"]:
        if not t.get("disabled") and not t.get("used"):
            notes.append(
                {
                    "check": "unusedTemplate",
                    "line": t["line"],
                    "message": f"Template {t['name']} (line {t['line']}) is defined but no rule in "
                    "this file uses it.",
                }
            )
    seen: dict[str, int] = {}
    for t in parsed["templates"]:
        if t.get("disabled"):
            continue
        if t["name"] in seen:
            notes.append(
                {
                    "check": "duplicateTemplate",
                    "line": t["line"],
                    "message": f"Template {t['name']} is defined again on line {t['line']}; "
                    f"rsyslog keeps the first one (line {seen[t['name']]}).",
                }
            )
        else:
            seen[t["name"]] = t["line"]
    rulesets = {r["name"] for r in parsed["rulesets"]}
    for listener in parsed["listeners"]:
        what = f"The {listener['protocol']} listener on line {listener['line']}"
        rs = listener.get("ruleset")
        if not rs:
            notes.append(
                {
                    "check": "listenerNoRuleset",
                    "line": listener["line"],
                    "message": f"{what} has no ruleset: its messages go to the default ruleset.",
                }
            )
        elif rs not in rulesets and rs != DEFAULT_RULESET:
            notes.append(
                {
                    "check": "rulesetUndefined",
                    "line": listener["line"],
                    "message": f"{what} uses ruleset {rs}, which this file does not define.",
                }
            )
        interval, burst = listener.get("rateLimitInterval"), listener.get("rateLimitBurst")
        if interval and interval != "0":
            per = ""
            if interval.isdigit() and (burst or "10000").isdigit() and int(interval):
                per = f" (about {int(burst or '10000') // int(interval)} a second)"
            notes.append(
                {
                    "check": "rateLimit",
                    "line": listener["line"],
                    "message": f"{what} drops messages beyond {burst or '10000'} every {interval} "
                    f"seconds{per}.",
                }
            )
        elif listener["protocol"] == "udp":
            notes.append(
                {
                    "check": "noRateLimit",
                    "line": listener["line"],
                    "message": f"{what} has no rate limit"
                    + (
                        " (legacy listeners never have one)"
                        if listener["syntax"] == "legacy"
                        else ""
                    )
                    + ": a flood from one sender reaches the rules and files unthrottled.",
                }
            )
    g, gl = parsed["globals"], parsed.get("globalLines", {})
    if g.get("preserveCase", "").lower() == "off":
        notes.append(
            {
                "check": "preserveCase",
                "line": gl.get("preserveCase"),
                "message": f"preserveCase is off (line {gl.get('preserveCase')}): FROMHOST is "
                "lower-cased, so folder names and Splunk host values taken from it are lower case.",
            }
        )
    for rs in parsed["rulesets"]:
        if rs["name"] == DEFAULT_RULESET and rs.get("queue"):
            notes.append(
                {
                    "check": "defaultRulesetQueue",
                    "line": rs["line"],
                    "message": f"$RulesetCreateMainQueue on line {rs['line']} comes before any "
                    "$RuleSet, so it gives the default ruleset its own queue.",
                }
            )
    if parsed.get("rulesetAtEnd"):
        name = parsed["rulesetAtEnd"]
        line = next((r["line"] for r in parsed["rulesets"] if r["name"] == name), None)
        notes.append(
            {
                "check": "rulesetLeaks",
                "line": line,
                "message": f"The file ends with ruleset {name} still current: rules in files read "
                "after this one (such as the distribution's own rules in rsyslog.conf) are added "
                "to it. End the file with $RuleSet RSYSLOG_DefaultRuleset, or use ruleset() { }.",
            }
        )
    # only the default ruleset and one left current at the end take rules from later files
    open_rulesets = {DEFAULT_RULESET, parsed.get("rulesetAtEnd")}
    for rules in _by_ruleset(parsed["rules"]):
        last = rules[-1]
        if (
            last["ruleset"] in open_rulesets
            and _filter_logic(last["filter"])[0] == "true"
            and not last["stop"]
            and _writes_file(last)
        ):
            note = {
                "check": "catchAllNoStop",
                "line": last["line"],
                "message": f"The catch-all on line {last['line']} has no stop: rules added to this "
                "ruleset later (by files read after this one) get every message too.",
            }
            _attach(note, last)
            notes.append(note)
    if parsed.get("includes"):
        notes.append(
            {
                "check": "includeNotRead",
                "message": "This file includes other files ("
                + ", ".join(parsed["includes"])
                + "); they are not read from here. Add them to the files to read to see their "
                "rules.",
            }
        )
    if parsed.get("unparsed"):
        lines = parsed.get("unparsedLines") or []
        notes.append(
            {
                "check": "unparsed",
                "line": lines[0] if lines else None,
                "message": f"{parsed['unparsed']} "
                + ("statements were" if parsed["unparsed"] > 1 else "statement was")
                + " not recognised and left out"
                + (f" ({_lines(lines)})" if lines else "")
                + ".",
            }
        )
    return notes


def _strip_none(items: list[dict]) -> list[dict]:
    """Items without empty keys, each once (a listener on two ports gives the same note)."""
    out: list[dict] = []
    for i in items:
        item = {k: v for k, v in i.items() if v is not None}
        if item not in out:
            out.append(item)
    return out


def lint(parsed: dict, other_templates: tuple[str, ...] = ()) -> tuple[list[dict], list[dict]]:
    """Findings and notes for one parsed file. ``other_templates`` names templates other
    files read define (so a rule using one is not reported as missing)."""
    status, items = _shadowing(parsed)
    items += _no_stop(parsed, status)
    regex_items, notes = _regex_lint(parsed)
    items += regex_items
    path_items, path_notes = _path_lint(parsed)
    items += path_items
    notes += path_notes
    mode_items, mode_notes = _file_mode_lint(parsed)
    items += mode_items
    notes += mode_notes
    items += _template_lint(parsed, tuple(other_templates))
    notes += _general_notes(parsed)
    order = {c: i for i, c in enumerate(CHECKS)}
    items.sort(key=lambda i: (i.get("line") or 0, order.get(i["check"], 99)))
    notes.sort(key=lambda i: i.get("line") or 0)
    return _strip_none(items), _strip_none(notes)


# --------------------------------------------------------------------------------------
# Destinations

_HOST_PROPS = {
    "hostname": "hostname",
    "source": "hostname",
    "fromhost": "fromhost",
    "fromhost-ip": "fromhost-ip",
}


def _path_parts(parts: list[dict]) -> list[dict]:
    out: list[dict] = []
    for p in parts:
        if "text" in p:
            if out and "text" in out[-1]:
                out[-1] = {"text": out[-1]["text"] + p["text"]}
            else:
                out.append({"text": p["text"]})
        elif "property" in p:
            out.append({"property": p["property"]})
    return out


def _segments(parts: list[dict]) -> list[list[dict]] | None:
    """The path split on "/" (properties kept whole); None for a relative path."""
    if not parts or "text" not in parts[0] or not parts[0]["text"].startswith("/"):
        return None
    segs: list[list[dict]] = [[]]
    for p in parts:
        if "text" in p:
            pieces = p["text"].split("/")
            for j, piece in enumerate(pieces):
                if j:
                    segs.append([])
                if piece:
                    segs[-1].append({"text": piece})
        else:
            segs[-1].append(p)
    return segs[1:]


def _host_segment(tpl_parts: list[dict], parts: list[dict]) -> tuple[str | None, int | None]:
    segs = _segments(parts)
    if not segs:
        return None, None
    full = [p for p in tpl_parts if "property" in p]
    index = 0
    for n, seg in enumerate(segs, 1):
        props = [p for p in seg if "property" in p]
        if len(seg) == 1 and props:
            original = full[index] if index < len(full) else {}
            prop = props[0]["property"]
            if prop in _HOST_PROPS and not original.get("regex") and not original.get("from"):
                return _HOST_PROPS[prop], n
            if _from_message(prop) and original.get("regex"):
                return prop, n
        index += len(props)
    return None, None


def _glob(parts: list[dict]) -> str:
    out = ""
    for p in parts:
        if "text" in p:
            out += p["text"]
        elif not out.endswith("*"):
            out += "*"
    return out


def _statuses(parsed: dict) -> dict[int, str]:
    status, _ = _shadowing(parsed)
    return status


def destinations(parsed: dict, linted: tuple[list[dict], list[dict]] | None = None) -> list[dict]:
    """One entry per file, dynafile template and forward target the rules write to (rules that
    are only commented out create none), with its rules and their status, the glob path a
    monitor input needs, the 1-based segment holding the sender's name, and its own lint
    and notes. ``linted`` is ``lint(parsed)`` when already computed."""
    items, notes = linted if linted is not None else lint(parsed)
    status = _statuses(parsed)
    templates = _templates(parsed)
    last_in_ruleset = {rules[-1]["order"] for rules in _by_ruleset(parsed["rules"])}
    out: dict[str, dict] = {}
    for rule in parsed["rules"]:
        for a in rule["actions"]:
            key = a.get("destination")
            if not key:
                continue
            d = out.get(key)
            if d is None:
                d = out[key] = _destination(parsed["path"], key, a, templates)
            if any(r["order"] == rule["order"] for r in d["rules"]):
                continue
            state = "disabled" if rule.get("disabled") else status.get(rule["order"], "ok")
            d["rules"].append(
                {
                    "order": rule["order"],
                    "ruleset": rule["ruleset"],
                    "line": rule["line"],
                    "filter": rule["filter"],
                    "stop": rule["stop"],
                    "status": state,
                }
            )
            f = rule["filter"]
            if not rule.get("disabled") and (
                (f is not None and f.get("kind") == "selector" and f.get("all"))
                or (f is None and rule["order"] in last_in_ruleset)
            ):
                d["catchAll"] = True
    for d in out.values():
        d["lint"] = [i for i in items if i.get("destination") == d["key"]]
        d["notes"] = [n for n in notes if n.get("destination") == d["key"]]
    return json.loads(json.dumps(list(out.values())))


def _destination(path: str, key: str, action: dict, templates: dict[str, dict]) -> dict:
    d: dict[str, Any] = {"key": key, "config": path, "kind": action["type"]}
    if action["type"] == "forward":
        proto = action.get("protocol") or "udp"
        d.update(
            name=f"Forward over {proto.upper()} to port {action.get('port') or '514'}",
            displayName=f"Forward ({proto})",
            protocol=proto,
            target=action.get("target"),
            port=action.get("port"),
        )
    elif action["type"] == "file":
        p = action["path"]
        d.update(
            name=p,
            displayName=p.rsplit("/", 1)[-1] or p,
            template=None,
            pathTemplate=p,
            pathParts=[{"text": p}],
            globPath=p,
            directory=p.rsplit("/", 1)[0] or "/",
            hostProperty=None,
            hostSegment=None,
            dynamic=[],
        )
    else:
        name = action["template"]
        tpl = templates.get(name)
        tpl_parts = tpl.get("parts", []) if tpl else []
        parts = _path_parts(tpl_parts)
        host_prop, host_seg = _host_segment(tpl_parts, parts)
        if host_seg is not None:
            segs = _segments(parts) or []
            target = segs[host_seg - 1][0]
            for p in parts:
                if p is target:
                    p["host"] = True
        prefix = parts[0]["text"] if parts and "text" in parts[0] else ""
        if len(parts) == 1 and "text" in parts[0]:
            directory = prefix.rsplit("/", 1)[0] or "/"
        else:
            directory = prefix.rsplit("/", 1)[0] if "/" in prefix else ""
        d.update(
            name=tpl["text"] if tpl else name,
            displayName=name,
            template=name,
            pathTemplate=tpl["text"] if tpl else None,
            pathParts=parts,
            globPath=_glob(parts) if tpl else None,
            directory=directory or None,
            hostProperty=host_prop,
            hostSegment=host_seg,
            dynamic=list(dict.fromkeys(p["property"] for p in parts if "property" in p)),
        )
    d.update(rules=[], catchAll=False)
    return d


def sample_path(destination: dict, tokens: dict[str, str] | None = None) -> str | None:
    """A concrete path the destination could write, each property replaced by a token
    without "/" (``HOST_TOKEN`` for the sender's name), for matching monitor inputs. None
    for a forward target."""
    parts = destination.get("pathParts")
    if destination.get("kind") == "forward" or not parts:
        return None
    table = dict(SAMPLE_TOKENS, **(tokens or {}))
    host = destination.get("hostProperty")
    out = []
    for p in parts:
        if "text" in p:
            out.append(p["text"])
        elif p.get("host") or (host is not None and p["property"] == host):
            out.append(table.get("hostname", HOST_TOKEN).replace("/", "_"))
        else:
            prop = p["property"]
            token = table.get(prop) or table.get(prop.replace("-utc", "")) or "x"
            out.append(token.replace("/", "_"))
    return "".join(out)
