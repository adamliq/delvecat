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
- Email addresses in any kept value become ``<user>`` (in a name, which is a key,
  ``<user-1>``, ``<user-2>``... so two stay two); kept free text goes through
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
expression is not a plain and/or of comparisons (``evaluable`` is false then). A regex
condition marked ``tooComplex`` is kept as written but not converted or checked.

Any text, however large or odd, is read in a few seconds and a bounded amount of memory.
Only the first ``MAX_FILE_BYTES`` characters and the first ``_MAX_STATEMENTS`` statements
are read, and the rest is counted as not recognised; blocks and brackets nested more than
``MAX_NESTING`` deep are skipped and counted the same way; rules beyond ``MAX_RULES`` and
other objects beyond their own limits are not kept; regexes longer than a few thousand
characters are not checked; and the comparisons between rules stop after a fixed amount of
work. Each limit that was reached is listed in ``limits`` and lint says so in a note.
``parse``, ``lint``, ``destinations`` and ``sample_path`` never raise: an internal error is
reported in a note as well.
"""

from __future__ import annotations

import bisect
import contextlib
import contextvars
import functools
import heapq
import json
import re
from array import array
from collections.abc import Iterable, Iterator
from collections.abc import Set as AbstractSet
from typing import Any, Callable

DEFAULT_RSYSLOG_PATH = "/etc/rsyslog.d/remote.conf"
_ONE_PATH = r"/etc/rsyslog(?:\.conf|\.d/[A-Za-z0-9_.*-]+\.conf)"
# The files the Splunk app may read (the CLI reads any file the operator names).
RSYSLOG_PATH = re.compile(rf"^{_ONE_PATH}$")
RSYSLOG_PATHS = re.compile(rf"^\s*{_ONE_PATH}(?:\s*,\s*{_ONE_PATH})*\s*$")
MAX_FILES = 50
MAX_FILE_BYTES = 2 * 1024 * 1024

DEFAULT_RULESET = "RSYSLOG_DefaultRuleset"

# What one file can make the reader keep or do (see the module notes).
MAX_NESTING = 50  # blocks within blocks, brackets within an expression, groups in a regex
MAX_RULES = 10_000
_MAX_ACTIONS = 20_000  # kept for all rules together
_MAX_EXTRA_STOPS = 100  # lines of repeated stops kept for one rule
_MAX_TEMPLATES = 2_000
_MAX_TEMPLATE_PARTS = 20_000  # kept for all templates together
_MAX_LISTENERS = 1_000
_MAX_INCLUDES = 200
_MAX_RULESETS = 1_000
_MAX_MODULES = 200
_MAX_LEGACY_MODES = 1_000  # $FileCreateMode and $DirCreateMode lines kept
_MAX_NAME = 256  # names (rulesets, templates, modules) are cut to this length
_MAX_TEXT = 2_000  # an expression filter's text
_MAX_CONTEXT = 32  # enclosing conditions an action keeps before they are summed up
_MAX_CONDITIONS = 500  # conditions listed for one filter
_MAX_EXPR_TOKENS = 5_000  # longer expressions are kept but not evaluated
_MAX_FILTER_CHARS = 4_000_000  # filter text kept for all rules together
_MAX_REGEX = 4_096  # longer regexes are kept as written but not converted or checked
_REGEX_BUDGET = 500_000  # regex characters converted for one file
_MAX_NFA = 2_000  # states of one regex once its repetitions are written out
_MAX_SAMPLE = 256  # longest example string
_MAX_PER_CHECK = 500  # findings or notes of one kind listed for one file
# Units of comparison work each lint check may spend (about a microsecond each).
_WORK = {"shadow": 1_000_000, "noStop": 400_000, "regex": 400_000}

# Health check ids (findings).
CHECKS = (
    "rsyslogRuleShadowed",
    "rsyslogRegex",
    "rsyslogPathFromMessage",
    "rsyslogFileMode",
    "rsyslogTemplateMissing",
    "rsyslogFilterInvalid",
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

# "user:password@" after a URL scheme; see _strip_url_credentials.
_URL_USERINFO = re.compile(r"[^/\s:@]+(?::[^/\s@]*)?@")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789+.-")
# Parameter names never kept, whatever the allow-list says (belt and braces).
_SECRET_NAME = re.compile(
    r"(?i)(community|priv|cert|key|confparam|header|uid|user|pass|pwd|token|secret|"
    r"credential|auth)"
)
_SCRUB: list[Callable[..., str]] = []


def _scrubbers() -> list[Callable[..., str]]:
    # Imported on first use: the connectors package imports the build parts, one of which
    # imports this module.
    if not _SCRUB:
        from .connectors.splunk.security import scrub_text, sub_addresses

        _SCRUB.extend([sub_addresses, scrub_text])
    return _SCRUB


def _word_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def _strip_url_credentials(text: str) -> str:
    """``text`` with ``user:password@`` taken out of URLs: what
    ``re.sub(r"(?i)\\b([a-z][a-z0-9+.-]*://)[^/\\s:@]+(?::[^/\\s@]*)?@", r"\\1", text)``
    gives, in time linear in the length of the text (that regex is not, on a long run of
    letters and dots)."""
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    pos = 0
    for m in re.finditer("://", text):
        k = m.start()
        if k < pos:
            continue
        # The scheme is the run of scheme characters just before "://" (":" is not one, so
        # the runs before two "://" never overlap); it starts at a letter after a non-word
        # character, as \b[a-z] needs.
        r = k
        while r > pos and text[r - 1].lower() in _SCHEME_CHARS:
            r -= 1
        start = next(
            (
                j
                for j in range(r, k)
                if text[j].lower() in _SCHEME_CHARS
                and text[j].lower().isalpha()
                and (j == 0 or not _word_char(text[j - 1]))
            ),
            None,
        )
        if start is None:
            continue
        userinfo = _URL_USERINFO.match(text, k + 3)
        if userinfo is None:
            continue
        out.append(text[pos:start])
        out.append(text[start : k + 3])
        pos = userinfo.end()
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _clean(text: str | None) -> str | None:
    """``text`` with email addresses as ``<user>``, credential-like values replaced and
    ``user:password@`` taken out of URLs. Linear in the length of the text."""
    if not text:
        return text
    return _clean_short(text) if len(text) <= 256 else _scrubbed(text)


def _scrubbed(text: str) -> str:
    sub_addresses, scrub_text = _scrubbers()
    out = sub_addresses(text, "<user>")
    out = scrub_text(out)
    return _strip_url_credentials(out)


# the same short values (paths, property values) come back again and again
_clean_short = functools.lru_cache(maxsize=4_096)(_scrubbed)


# What a vendor's message format can hold: an API key or token written into the text
# (Datadog, Logz.io), an account id (a Loggly SD-ID), a JSON "token" field (HEC).
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
# runs of base64 (and base64url) characters: a key may hold "/" or "+"
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
# "key=...", "apikey: ...", "password=..." written into the text
_SECRET_ASSIGN = re.compile(
    r"(?i)((?<![A-Za-z0-9])(?:api[_-]?key|key|token|secret|passw(?:or)?d|pwd|auth)\s*[=:]\s*)"
    r"([^\s\"',;\]}\\%<]+)"
)
_SECRET_FIELD = re.compile(
    r'(\\?"[A-Za-z0-9_.-]{0,40}?(?:token|key|secret|passw(?:or)?d|auth[a-z]*)\\?"\s*:\s*\\?")'
    r'([^"\\]+)',
    re.I,
)


def _secret_run(m: re.Match[str]) -> str:
    """A long run that mixes digits, lower and upper case (or a very long one): a key or a
    token, letters only included (a Logz.io token)."""
    run = m.group(0)
    core = run.strip("+/=_-")
    kinds = sum(any(test(c) for c in core) for test in (str.isdigit, str.islower, str.isupper))
    if len(core) >= 20 and (kinds >= 2 or len(core) >= 40):
        return "<secret>"
    return run


def _masked(text: str) -> str:
    """``text`` (a template that is not a file path) with what looks like a key, a token
    or an account id replaced. Linear in the length of the text."""
    out = _SECRET_FIELD.sub(lambda m: m.group(1) + "<secret>", text)
    out = _SECRET_ASSIGN.sub(lambda m: m.group(1) + "<secret>", out)
    out = _UUID.sub("<id>", out)
    return _LONG_RUN.sub(_secret_run, out)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


# The pseudonym of each email address met in names while files are read (``same_users``).
_USERS: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "rsyslog_users", default=None
)


@contextlib.contextmanager
def same_users() -> Iterator[None]:
    """Files parsed inside give an email address in a name one pseudonym in all of them: a
    template one file defines is the one another file writes with."""
    token = _USERS.set({})
    try:
        yield
    finally:
        _USERS.reset(token)


def _user(address: str) -> str:
    """An email address in a name as a pseudonym: names are keys, so two addresses stay
    two names. Numbered in the order the files met them (``<user-1>``, ``<user-2>``): the
    same files give the same names in every build, with no key to keep, and the number
    says nothing about the address."""
    users = _USERS.get()
    if users is None:  # parse sets one; a caller outside it gets names of its own
        users = {}
    key = address.lower()
    if key not in users:
        users[key] = f"<user-{len(users) + 1}>"
    return users[key]


def _name(text: str) -> str:
    """A name (ruleset, template, module) as kept: at most ``_MAX_NAME`` characters, an
    email address in it as ``<user-…>`` (the same in each place the name is written)."""
    raw = text[: _MAX_NAME * 4]
    if "@" in raw:
        raw = _scrubbers()[0](raw, _user)
    return _cut(_clean(raw) or "", _MAX_NAME)


# --------------------------------------------------------------------------------------
# POSIX regular expressions (glibc BRE and ERE, GNU operators included)


class _RegexError(ValueError):
    """A pattern glibc's regcomp refuses."""


class _NoSamples(Exception):
    """A pattern too complex to give example strings for."""


class _TooComplex(Exception):
    """A pattern nested too deeply (or too large) to be read safely."""


# What _regex gives for a pattern too long or too deeply nested to analyse.
_COMPLEX: Any = ("complex",)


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
        # as glibc's parse_reg_exp: a back reference sees only the groups closed before
        # it in its own branch (or before the alternation)
        initial = set(self.closed)
        branches = [self._seq(depth)]
        while self._at_alt():
            self.i += 1 if self.ere else 2
            before, self.closed = self.closed, set(initial)
            branches.append(self._seq(depth))
            self.closed |= before
        return branches[0] if len(branches) == 1 else ("alt", branches)

    def _seq(self, depth: int) -> tuple:
        items: list[tuple] = []
        while self.i < self.n and not self._at_alt() and not self._at_close(depth):
            atom = self._atom(depth, items)
            if atom is None:
                continue
            stacked = False
            while True:
                start = self.i
                q = self._quantifier()
                if q is None:
                    break
                if stacked and not self.ere and (self.s[start] == "*" or self.s[start + 1] == "{"):
                    # glibc refuses * or \{ after another BRE quantifier
                    raise _RegexError("invalid preceding regular expression")
                stacked = True
                atom = ("rep", atom, q[0], q[1])
            items.append(atom)
        return ("seq", items)

    def _quantifiable(self, items: list[tuple]) -> bool:
        return bool(items) and items[-1][0] not in _ANCHORS

    def _atom(self, depth: int, items: list[tuple]) -> tuple | None:
        s, c = self.s, self.s[self.i]
        if c == "^" and (self.ere or not items):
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
        if depth >= MAX_NESTING:
            raise _TooComplex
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
        m = _INTERVAL.match(self.s, self.i)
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
            if c == "-" and not first and s[i + 1 : i + 2] != "]":
                # a - that cannot start a range must be last, as glibc wants
                raise _RegexError("invalid range end")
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
                if kind == "=":
                    ranges.append((ord(name), ord(name)))
                    continue
                lo = ord(name)
            else:
                lo = ord(c)
                i += 1
            if i + 1 < n and s[i] == "-" and s[i + 1] != "]":
                i += 1
                if s[i] == "[" and i + 1 < n and s[i + 1] in ".=:":
                    kind = s[i + 1]
                    end = s.find(kind + "]", i + 2)
                    if kind != "." or end < 0 or end != i + 3:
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


_INTERVAL = re.compile(r"(\d*)(,?)(\d*)")


def _read_regex(pattern: str, ere: bool) -> Any:
    p = _ReParser(pattern, ere)
    try:
        tree = p.parse()
    except _RegexError:
        return None
    except _TooComplex:
        return _COMPLEX
    return tree, p.ere_chars, p.perl_escapes


_read_short_regex = functools.lru_cache(maxsize=256)(_read_regex)


def _regex(pattern: str, ere: bool) -> Any:
    """(tree, ERE-only characters in a BRE, Perl-style escapes); None when glibc would
    refuse the pattern; ``_COMPLEX`` when it is longer than ``_MAX_REGEX`` characters or
    nests groups more than ``MAX_NESTING`` deep (kept as written, not analysed)."""
    if len(pattern) > _MAX_REGEX:
        return _COMPLEX
    # only short patterns are cached: a cache of long ones would hold a lot of memory
    return _read_short_regex(pattern, ere) if len(pattern) <= 512 else _read_regex(pattern, ere)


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
    and JavaScript ``RegExp``, or None when it is not a valid POSIX pattern (or is longer
    than ``_MAX_REGEX`` characters or nests groups more than ``MAX_NESTING`` deep)."""
    parsed = _regex(pattern, ere)
    if parsed is None or parsed is _COMPLEX:
        return None
    try:
        out = _emit(parsed[0])
        re.compile(out)
    except (re.error, RecursionError, OverflowError, ValueError):
        return None
    return out


# Matching a POSIX pattern without Python's backtracking engine, which can take exponential
# time (``(a|a)*b`` on a long run of "a"): a Thompson automaton over the parsed pattern,
# run one character at a time and cached as it goes, so a match takes time linear in the
# length of the string.
_CHAR, _SPLIT, _ASSERT, _MATCH = 0, 1, 2, 3
_CACHE_STATES = 4_096


class _Unsupported(Exception):
    """A pattern the automaton does not take (a back reference, or too many states)."""


_WORD_CHARS = frozenset("_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _ascii_word(c: str) -> bool:
    return c in _WORD_CHARS


class _Nfa:
    def __init__(self, tree: tuple, ignore_case: bool) -> None:
        self.kind: list[int] = []
        self.arg: list[Any] = []
        self.out: list[Any] = []
        self.icase = ignore_case
        self.accept = self._state(_MATCH, None, None)
        self.start = self._build(tree, self.accept)
        self.steps: dict[tuple, Any] = {}

    def _state(self, kind: int, arg: Any, out: Any) -> int:
        if len(self.kind) >= _MAX_NFA:
            raise _Unsupported
        self.kind.append(kind)
        self.arg.append(arg)
        self.out.append(out)
        return len(self.kind) - 1

    def _build(self, node: tuple, nxt: int) -> int:
        k = node[0]
        if k == "lit":
            return self._state(_CHAR, ("lit", node[1]), nxt)
        if k in ("any", "anyloose"):
            return self._state(_CHAR, ("any",), nxt)
        if k == "set":
            merged = _merged(node[2])
            test = ("set", node[1], [lo for lo, _ in merged], [hi for _, hi in merged])
            return self._state(_CHAR, test, nxt)
        if k == "seq":
            for item in reversed(node[1]):
                nxt = self._build(item, nxt)
            return nxt
        if k == "alt":
            starts = [self._build(b, nxt) for b in node[1]]
            s = starts[-1]
            for first in reversed(starts[:-1]):
                s = self._state(_SPLIT, first, s)
            return s
        if k == "group":
            return self._build(node[1], nxt)
        if k == "rep":
            child, lo, hi = node[1], node[2], node[3]
            if hi is None:
                loop = self._state(_SPLIT, None, nxt)
                self.arg[loop] = self._build(child, loop)
                s = loop
            else:
                s = nxt
                for _ in range(hi - lo):
                    s = self._state(_SPLIT, self._build(child, s), nxt)
            for _ in range(lo):
                s = self._build(child, s)
            return s
        if k in _ANCHORS:
            return self._state(_ASSERT, k, nxt)
        raise _Unsupported  # back references

    def _takes(self, test: tuple, c: str) -> bool:
        if test[0] == "any":
            return True
        chars = (c, c.swapcase()) if self.icase and c.isascii() and c.isalpha() else (c,)
        if test[0] == "lit":
            return test[1] in chars
        _, neg, los, his = test
        hit = False
        for ch in chars:
            i = bisect.bisect_right(los, ord(ch)) - 1
            if i >= 0 and ord(ch) <= his[i]:
                hit = True
                break
        return hit != neg

    def _closure(self, seeds: Iterable[int], prev_word: bool, first: bool, c: str | None) -> set:
        next_word = c is not None and _ascii_word(c)
        seen: set[int] = set()
        stack = list(seeds)
        kind, arg, out = self.kind, self.arg, self.out
        while stack:
            s = stack.pop()
            if s in seen:
                continue
            seen.add(s)
            k = kind[s]
            if k == _SPLIT:
                stack.append(out[s])
                stack.append(arg[s])
            elif k == _ASSERT:
                a = arg[s]
                if (
                    (a == "bol" and first)
                    or (a == "eol" and c is None)
                    or (a == "wordb" and prev_word != next_word)
                    or (a == "nwordb" and prev_word == next_word)
                    or (a == "wstart" and not prev_word and next_word)
                    or (a == "wend" and prev_word and not next_word)
                ):
                    stack.append(out[s])
        return seen

    def search(self, text: str, spend: Callable[[int], None]) -> bool:
        """Whether the pattern matches anywhere in ``text`` (POSIX regexec, unanchored).
        ``spend`` is told the work done: a step already cached costs one unit, a new one
        the states it visits and a few more."""
        cur: frozenset = frozenset()
        prev_word = False
        steps = self.steps
        hits = 0
        first = True
        for c in text:
            key = (cur, prev_word, first, c)
            nxt = steps.get(key)
            if nxt is None:
                seen = self._closure(cur | {self.start}, prev_word, first, c)
                spend(len(seen) + 8 + hits)
                hits = 0
                if self.accept in seen:
                    nxt = True
                else:
                    nxt = frozenset(
                        self.out[s]
                        for s in seen
                        if self.kind[s] == _CHAR and self._takes(self.arg[s], c)
                    )
                if len(steps) >= _CACHE_STATES:
                    steps.clear()
                steps[key] = nxt
            else:
                hits += 1
            if nxt is True:
                spend(hits)
                return True
            cur = nxt
            prev_word = c in _WORD_CHARS
            first = False
        seen = self._closure(cur | {self.start}, prev_word, first, None)
        spend(len(seen) + 1 + hits)
        return self.accept in seen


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


class _Samples:
    """Up to ``_SAMPLE_CAP`` distinct strings, none longer than ``_MAX_SAMPLE``, in the
    order they were added."""

    def __init__(self) -> None:
        self.items: list[str] = []
        self.seen: set[str] = set()

    def add(self, x: str) -> bool:
        """False once full."""
        if len(self.items) >= _SAMPLE_CAP:
            return False
        if len(x) <= _MAX_SAMPLE and x not in self.seen:
            self.seen.add(x)
            self.items.append(x)
        return len(self.items) < _SAMPLE_CAP


def _choices(node: tuple) -> list[str]:
    """Example strings for ``node`` (see above); raises _NoSamples when there are none or
    the shortest is longer than ``_MAX_SAMPLE``."""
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
    out = _Samples()
    if k == "alt":
        for b in node[1]:
            if not all(out.add(x) for x in _choices(b)):
                break
    elif k == "seq":
        parts = [_choices(x) for x in node[1]]
        firsts = [p[0] for p in parts]
        base = "".join(firsts)
        if len(base) > _MAX_SAMPLE:
            raise _NoSamples
        ends = []
        offset = 0
        for f in firsts:
            offset += len(f)
            ends.append(offset)
        out.add(base)
        full = False
        for idx, p in enumerate(parts):
            for alt in p[1:]:
                if not out.add(base[: ends[idx] - len(firsts[idx])] + alt + base[ends[idx] :]):
                    full = True
                    break
            if full:
                break
        if not full:
            out.add("".join(p[-1] for p in parts))
    elif k == "rep":
        lo, hi = node[2], node[3]
        child = _choices(node[1])
        if lo > 64 or len(child[0]) * lo > _MAX_SAMPLE:
            raise _NoSamples
        out.add(child[0] * lo)
        if hi is None or hi > lo:
            out.add(child[0] * (lo + 1))
        reps = max(lo, 1)
        if hi is None or hi >= reps:
            for c in child[1:]:
                if not out.add(c + child[0] * (reps - 1)):
                    break
    else:
        raise _NoSamples
    if not out.items:
        raise _NoSamples
    return out.items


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

_TRAILING_SPACE = " \t\v\f"
_NEWLINES = re.compile(r"\r\n?")
# white space at the end of a line (tried only where a run of it starts, so it is linear)
_LINE_END_SPACE = re.compile(r"(?<![ \t\v\f])[ \t\v\f]+$", re.M)
_LINE_BREAK = re.compile(r"\n")
_NON_SPACE = re.compile(r"\S")


def _count_lines(text: str) -> int:
    """Physical lines: ends of line are CR LF, CR or LF; a last empty line is not one."""
    text = _NEWLINES.sub("\n", text)
    return text.count("\n") + (1 if text and not text.endswith("\n") else 0)


def _logical_text(text: str) -> tuple[str, int, list[int], list[int]]:
    """The text as rsyslog reads it: trailing white space removed and lines ending in a
    backslash joined to the next one. Returns the logical lines joined by "\\n", the number
    of physical lines, and where line numbers shift: from logical line ``shift_at[k]``
    (0-based) on, the physical line number is ``shift_by[k]`` more than its position."""
    if text.startswith("\ufeff"):
        text = text[1:]
    text = _NEWLINES.sub("\n", text)
    physical = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    if text.endswith("\n"):
        text = text[:-1]
    text = _LINE_END_SPACE.sub("", text)
    n = len(text)
    if "\\\n" not in text and not text.endswith("\\"):
        return text, physical, [], []
    pieces: list[str] = []
    shift_at: list[int] = []
    shift_by: list[int] = []
    pos = logical = extra = 0
    while pos <= n:
        j = text.find("\\\n", pos)
        if j < 0:
            if not text.endswith("\\"):
                break
            j = n - 1
        start = text.rfind("\n", pos, j) + 1 or pos
        pieces.append(text[pos:start])
        logical += text.count("\n", pos, start)
        end = text.find("\n", start)
        end = n if end < 0 else end
        # rsyslog drops the last character of what it has read so far and appends the next
        # line, while that ends in a backslash. Pieces and how much of each is left keep
        # this linear however many lines are joined.
        first = text[start:end]
        stack = [[first, len(first)]]
        joined = 0
        while stack and stack[-1][0][stack[-1][1] - 1] == "\\":
            stack[-1][1] -= 1
            if stack[-1][1] == 0:
                stack.pop()
            if end >= n:
                break
            nxt_end = text.find("\n", end + 1)
            nxt_end = n if nxt_end < 0 else nxt_end
            nxt = text[end + 1 : nxt_end].lstrip(_TRAILING_SPACE)
            end = nxt_end
            joined += 1
            if nxt:
                stack.append([nxt, len(nxt)])
        pieces.append("".join(piece[:kept] for piece, kept in stack))
        logical += 1
        if joined:
            extra += joined
            shift_at.append(logical)
            shift_by.append(extra)
        pos = end + 1
        if pos <= n:
            pieces.append("\n")
    if pos <= n:
        pieces.append(text[pos:])
    return "".join(pieces), physical, shift_at, shift_by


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


_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{2}|[0-7]{3}|.)", re.S)


def _unescape(body: str, table: dict[str, str]) -> str:
    if "\\" not in body:
        return body

    def one(m: re.Match[str]) -> str:
        d = m.group(1)
        if d[0] in table:
            # a one-character escape wins over \x.. and \ooo (\x is not in either table)
            return table[d[0]] + d[1:]
        if len(d) == 3 and d[0] == "x":
            return chr(int(d[1:], 16))
        if len(d) == 3:
            return chr(int(d, 8) & 0xFF)
        return "\\" + d  # rsyslog refuses these; keep them as written

    return _ESCAPE.sub(one, body)


_ANY_ESCAPE = re.compile(r"\\(.)", re.S)


def _unescape_all(body: str) -> str:
    """Legacy property filter values: ``\\X`` is ``X`` for every X."""
    return _ANY_ESCAPE.sub(r"\1", body)


# --------------------------------------------------------------------------------------
# Expressions (RainerScript)

_EXPR_TOKEN = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<comment>/\*.*?\*/)
    | (?P<num>0x[0-9A-Fa-f]+|\d+)
    | (?P<var>\$[$!./]?[@A-Za-z_]*[!@A-Za-z0-9\-_.\[\]]*)
    | (?P<op>==|!=|<>|<=|>=|[=<>+\-&*/%()\[\],;])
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


def _closing(s: str, q: str, i: int, end: int) -> int:
    """The first ``q`` in ``s[i:end]`` that no backslash escapes, or -1 (a string's end, found
    without a regex: one that takes a string a character at a time holds memory for each)."""
    while True:
        j = s.find(q, i, end)
        if j < 0:
            return -1
        k = j
        while k > i and s[k - 1] == "\\":
            k -= 1
        if (j - k) % 2 == 0:
            return j
        i = j + 1


class _ExprError(ValueError):
    pass


class _TooDeep(_ExprError):
    """Brackets, calls or ``not`` nested more than ``MAX_NESTING`` deep."""


# Converts a POSIX regex for a filter: (pattern for Python and JavaScript or None, whether
# it was left unconverted because it is too long or complex).
_Convert = Callable[[str, bool], "tuple[str | None, bool]"]


def _plain_convert(value: str, ere: bool) -> tuple[str | None, bool]:
    return regex_to_python(value, ere), _regex(value, ere) is _COMPLEX


class _Expr:
    """Precedence climbing with rsyslog's levels: and/or (one level), comparisons,
    + - &, * / %, unary not and -. Nesting deeper than ``MAX_NESTING`` raises _TooDeep;
    a chain of the same and/or is one node, however long."""

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.t = tokens
        self.i = 0
        self.depth = 0

    def parse(self) -> tuple:
        node = self._bool()
        if self.i != len(self.t):
            raise _ExprError("unexpected token")
        return node

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise _TooDeep("nested too deeply")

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
        wrapped = 0
        while self._word() in ("and", "or"):
            op = self._word() or ""
            self.i += 1
            right = self._cmp()
            if left[0] == op:
                left[1].append(right)
            else:
                # "a or b and c" is "(a or b) and c": each change of operator is one level
                self._enter()
                wrapped += 1
                left = (op, [left, right])
        self.depth -= wrapped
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
        if self._word() == "not" or self._op() == "-":
            kind = "not" if self._word() == "not" else "neg"
            self.i += 1
            self._enter()
            node = (kind, self._unary())
            self.depth -= 1
            return node
        return self._primary()

    def _primary(self) -> tuple:
        tok = self._peek()
        if tok is None:
            raise _ExprError("expression ends early")
        kind, text = tok
        self.i += 1
        if kind == "op" and text == "(":
            self._enter()
            node = self._bool()
            if self._op() != ")":
                raise _ExprError("missing )")
            self.i += 1
            self.depth -= 1
            return ("paren", node)
        if kind == "op" and text == "[":
            self._enter()
            items = []
            while self._op() != "]":
                items.append(self._primary())
                if self._op() == ",":
                    self.i += 1
                elif self._op() != "]":
                    raise _ExprError("missing ]")
            self.i += 1
            self.depth -= 1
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
            self._enter()
            args = []
            while self._op() != ")":
                args.append(self._bool())
                if self._op() == ",":
                    self.i += 1
                elif self._op() != ")":
                    raise _ExprError("missing )")
            self.i += 1
            self.depth -= 1
            return ("call", text.lower(), args)
        raise _ExprError("unexpected token")


def _expr_text(tokens: list[tuple[str, str]]) -> str:
    """The expression written out again, one space between tokens; cut at ``_MAX_TEXT``."""
    out: list[str] = []
    size = 0
    prev: tuple[str, str] | None = None
    for kind, text in tokens:
        tight = prev is not None and (
            prev[1] in ("(", "[")
            or text in (")", "]", ",")
            or (text == "(" and prev[0] == "word" and prev[1].lower() not in ("and", "or", "not"))
        )
        if out and not tight:
            out.append(" ")
            size += 1
        out.append(text)
        size += len(text)
        prev = (kind, text)
        if size > _MAX_TEXT:
            break
    return _cut("".join(out), _MAX_TEXT)


def _var_property(text: str) -> str:
    name = _name(text[1:])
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


def _logic(node: tuple, convert: _Convert = _plain_convert) -> tuple:
    """A filter tree: ("cond", dict), ("and"|"or", [...]), ("not", x), ("true",) or
    ("opaque",)."""
    node = _strip_paren(node)
    k = node[0]
    if k in ("and", "or"):
        return (k, [_logic(x, convert) for x in node[1]])
    if k == "not":
        return ("not", _logic(node[1], convert))
    if k == "cmp":
        return _cmp_logic(node[1], _strip_paren(node[2]), _strip_paren(node[3]), convert)
    if k == "call" and node[1] in ("re_match", "re_match_i") and len(node[2]) == 2:
        var, pat = _strip_paren(node[2][0]), _strip_paren(node[2][1])
        if var[0] == "var" and pat[0] == "str":
            return (
                "cond",
                _condition(
                    _var_property(var[1]),
                    "ereregex",
                    False,
                    pat[1],
                    node[1] == "re_match_i",
                    convert,
                ),
            )
    return ("opaque",)


def _cmp_logic(op: str, left: tuple, right: tuple, convert: _Convert) -> tuple:
    if op not in _CMP_OPERATOR:
        return ("opaque",)
    operator, negate, icase = _CMP_OPERATOR[op]
    if left[0] == "str" and right[0] == "var" and operator == "isequal":
        left, right = right, left
    if left[0] != "var":
        return ("opaque",)
    prop = _var_property(left[1])
    if right[0] == "str":
        return ("cond", _condition(prop, operator, negate, right[1], icase, convert))
    if right[0] == "array" and not negate and all(_strip_paren(x)[0] == "str" for x in right[1]):
        if len(right[1]) > _MAX_CONDITIONS:
            return ("opaque",)
        values = [_strip_paren(x)[1] for x in right[1]]
        return (
            "or",
            [("cond", _condition(prop, operator, False, v, icase, convert)) for v in values],
        )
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
    """The conditions of a filter tree as a plain list that must all hold ("all") or of
    which one must ("any"); None when it is not that simple or has more than
    ``_MAX_CONDITIONS``."""
    t = _flatten(_nnf(t))
    if t[0] == "cond":
        return [t[1]], "all"
    if t[0] == "true":
        return [], "all"
    if t[0] in ("and", "or") and len(t[1]) <= _MAX_CONDITIONS and all(x[0] == "cond" for x in t[1]):
        return [x[1] for x in t[1]], ("all" if t[0] == "and" else "any")
    return None, "all"


def _condition(
    prop: str,
    op: str,
    negate: bool,
    value: str,
    icase: bool = False,
    convert: _Convert = _plain_convert,
) -> dict:
    clean = _clean(value) or ""
    c: dict[str, Any] = {"property": prop, "operator": op, "negate": negate, "value": clean}
    if icase:
        c["ignoreCase"] = True
    unchecked = False
    if op in ("regex", "ereregex"):
        if clean == value:
            c["pattern"], unchecked = convert(value, op == "ereregex")
        else:
            c["pattern"] = None
        if unchecked:
            c["tooComplex"] = True
    if clean != value or unchecked:
        c["evaluable"] = False
    return c


def _expression_filter(conds: list[dict] | None, match: str, text: str) -> dict:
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


def _piece(logic: tuple, text: str) -> dict:
    """One condition an action is under (an ``if``, an ``else``, a filter line): its tree,
    its text, its own filter and its conditions as a plain list (``norm``)."""
    conds, match = _conditions(logic)
    return {
        "logic": logic,
        "text": text,
        "norm": (conds, match),
        "filter": _expression_filter(conds, match, text),
    }


def _join_texts(texts: list[str]) -> str:
    out: list[str] = []
    size = 0
    for t in texts:
        piece = f"({t})" if " or " in t else t
        out.append(piece)
        size += len(piece) + 5
        if size > _MAX_TEXT:
            break
    return _cut(" and ".join(out), _MAX_TEXT)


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
# ``:property, [!]operator, "value"`` up to the opening quote of the value
_PROPFILT = re.compile(r':(?P<prop>\$?[A-Za-z\-]+) *, *(?P<neg>!?)(?P<op>[A-Za-z_]+) *, *"')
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
    "parsesuccess",
    "timereceived",
    # system properties (msg.c propNames)
    "$now",
    "$year",
    "$month",
    "$day",
    "$hour",
    "$hhour",
    "$qhour",
    "$minute",
    "$wday",
    "$now-utc",
    "$year-utc",
    "$month-utc",
    "$day-utc",
    "$hour-utc",
    "$hhour-utc",
    "$qhour-utc",
    "$minute-utc",
    "$wday-utc",
    "$now-unixtimestamp",
    "$myhostname",
    "$bom",
    "$uptime",
}
# rsyslog reads the property and the operation in lower case (DecodePropFilter)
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
    message. None when a facility or severity name is unknown (or it is too long to be
    one)."""
    if len(text) > _MAX_TEXT:
        return None
    every = _selects_all(text)
    return None if every is None else {"kind": "selector", "text": text, "all": every}


@functools.lru_cache(maxsize=256)
def _selects_all(text: str) -> bool | None:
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
    return all(m == 0xFF for m in masks.values())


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


# (compiled once: Python's own cache of compiled patterns is shared with the regexes of
# the file being read, which would push these out)
_TARGET = re.compile(r"[^ \t;]*")
_FORMAT = re.compile(r"[^ \t#]*")
_HOST = re.compile(r"[^:;#\s]*")
_PORT = re.compile(r"[^;#\s]*")
_MODULE_ACTION = re.compile(r":([A-Za-z0-9_]+):(.*)", re.S)
_RELP_TARGET = re.compile(r"([^:;#\s]+)(?::([^;#\s]*))?")
_USER_LIST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_\-+,;]*(?:[ \t#]|$)")


def _target_and_format(t: str, strict: bool) -> tuple[str, dict] | None:
    m = _TARGET.match(t)
    target = m.group(0)
    rest = t[m.end() :].lstrip(" \t")
    if rest.startswith(";"):
        after = rest[1:].lstrip(" \t")
        fm = _FORMAT.match(after)
        tail = after[fm.end() :].lstrip(" \t")
        if strict and tail and not tail.startswith("#"):
            return None  # words after the template name: prose, not an action
        return target, ({"format": _name(fm.group(0))} if fm.group(0) else {})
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
        m = _HOST.match(t[i:])
        host, i = m.group(0), i + m.end()
    if not host:
        return None
    port = "514"
    if t[i : i + 1] == ":":
        m = _PORT.match(t[i + 1 :])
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
        return {"type": "dynafile", "template": _name(tf[0]), **tf[1]}
    if t.startswith("@"):
        return _forward(t, strict)
    m = _MODULE_ACTION.match(t)
    if m:
        module = m.group(1).lower()
        if module == "omfwd":
            return None
        if module == "omrelp":
            rm = _RELP_TARGET.match(m.group(2))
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
    if bare_words and not strict and _USER_LIST.match(t):
        return {"type": "other", "module": "omusrmsg"}
    return None


_BACKSLASHES = re.compile(r"\\+")


def _lost_backslash(raw: str) -> bool:
    """Whether a backslash in a quoted filter value comes before anything but " or \\ (it
    is dropped, not kept): a run of an odd number of them followed by another character."""
    for m in _BACKSLASHES.finditer(raw):
        if (m.end() - m.start()) % 2 and m.end() < len(raw) and raw[m.end()] != '"':
            return True
    return False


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
            act = {"type": "dynafile", "template": _name(dyna)}
        elif file:
            act = {"type": "file", "path": _clean(file)}
        else:
            act = {"type": "other", "module": "omfile"}
        if act["type"] != "other":
            # its defaults come from module(load="builtin:omfile"), not $FileCreateMode
            act["syntax"] = "rainerscript"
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
        act["format"] = _name(fmt)
    return act


# --------------------------------------------------------------------------------------
# Templates

_NOMATCH = ("DFLT", "BLANK", "ZERO", "FIELD")


_PROPERTY_END = re.compile(r"[:%]")
_PERCENT = re.compile(r"%")


def _small_int(text: str) -> int | None:
    """``text`` as a number when it is 1 to 9 ASCII digits (``int`` on a long or non-ASCII
    digit string is slow, or raises)."""
    return int(text) if _DIGITS.fullmatch(text) else None


_DIGITS = re.compile(r"[0-9]{1,9}")


def _template_property(s: str, i: int, convert: _Convert) -> tuple[int, dict, str]:
    """The property part starting after ``%`` at ``i``: (end index, part, text as written)."""
    n = len(s)
    start = i - 1

    def stop(pos: int) -> int:
        m = _PROPERTY_END.search(s, pos)
        return m.start() if m else n

    j = stop(i)
    part: dict[str, Any] = {"property": _name(s[i:j].strip().lower())}
    if j >= n or s[j] == "%":
        end = min(j + 1, n)
        return end, part, s[start:end]
    k = stop(j + 1)
    frm = s[j + 1 : k]
    if k >= n or s[k] == "%":
        end = min(k + 1, n)
        return end, part, s[start:end]
    if frm.startswith("R"):
        last = s.find("--end", k + 1)
        if last < 0:
            # rsyslog drops the regex and reads the rest as text; the regex (it can name
            # devices or customers) is not kept
            return n, dict(part, invalid=True), s[start : k + 1] + "…"
        part["regex"] = _template_regex(frm, s[k + 1 : last], convert)
        k = last + 5
    else:
        k2 = stop(k + 1)
        part["from"], part["to"] = _cut(frm, 64), _cut(s[k + 1 : k2], 64)
        k = k2
    if k < n and s[k] == ":":
        k2 = stop(k + 1)
        options = _cut(s[k + 1 : k2].strip().lower(), _MAX_NAME)
        if options:
            part["options"] = options
            opts = {o.strip() for o in options.split(",")}
            if "secpath-drop" in opts:
                part["secpath"] = "drop"
            elif "secpath-replace" in opts:
                part["secpath"] = "replace"
        k = k2
        if k < n and s[k] == ":":
            m = _PERCENT.search(s, k)
            k = m.start() if m else n
    end = min(k + 1, n)
    return end, part, s[start:end]


def _template_regex(frm: str, expression: str, convert: _Convert) -> dict:
    ere, sub, nomatch, match = False, 0, "DFLT", 0
    seen_sub = seen_nomatch = False
    for tok in (t.strip() for t in frm.split(",")[1:]):
        up = tok.upper()
        number = _small_int(tok)
        if up in ("BRE", "ERE"):
            ere = up == "ERE"
        elif up in _NOMATCH:
            nomatch, seen_nomatch = up, True
        elif number is not None:
            if not seen_sub and not seen_nomatch:
                sub, seen_sub = number, True
            else:
                match = number
    return _regex_part(expression, ere, sub, nomatch, match, convert)


def _regex_part(
    expression: str, ere: bool, sub: int, nomatch: str, match: int, convert: _Convert
) -> dict:
    clean = _clean(expression) or ""
    pattern, unchecked = convert(expression, ere) if clean == expression else (None, False)
    out: dict[str, Any] = {
        "expression": clean,
        "pattern": pattern,
        "ere": ere,
        "submatch": sub,
        "nomatch": nomatch,
    }
    if match:
        out["match"] = match
    if unchecked:
        out["tooComplex"] = True
    return out


_LEGACY_CONST = {"n": "\n", "r": "\r", "\\": "\\", "%": "%", '"': '"'}
_LEGACY_SPECIAL = re.compile(r'["%\\]')
_LEGACY_NUMBER = re.compile(r"\d{1,3}")


def _template_string(
    s: str, i: int, legacy: bool, convert: _Convert = _plain_convert, max_parts: int = 1_000
) -> tuple[list[dict], str, int, bool, bool]:
    """Parts and text of a template string from ``i``: (parts, text, end, closed, cut short).
    A legacy string ends at an unescaped quote and unescapes its constant parts; property
    parts are taken as written. After ``max_parts`` parts the rest is left out."""
    parts: list[dict] = []
    text: list[str] = []
    const: list[str] = []

    def flush() -> None:
        if const:
            parts.append({"text": _clean("".join(const))})
            const.clear()

    n = len(s)
    closed = short = False
    special = _LEGACY_SPECIAL if legacy else _PERCENT
    while i < n:
        m = special.search(s, i)
        j = m.start() if m else n
        if j > i:
            const.append(s[i:j])
            text.append(s[i:j])
            i = j
            if i >= n:
                break
        if len(parts) >= max_parts:
            short = True
            break
        c = s[i]
        if c == '"':
            i += 1
            closed = True
            break
        if c == "%":
            flush()
            i, part, raw = _template_property(s, i + 1, convert)
            parts.append(part)
            text.append(raw)
            continue
        # a backslash in a legacy string
        if i + 1 >= n:
            const.append(c)
            text.append(c)
            i += 1
            continue
        num = _LEGACY_NUMBER.match(s, i + 1)
        if num:
            ch = chr(min(int(num.group(0)), 255))
            i = num.end()
        else:
            ch = _LEGACY_CONST.get(s[i + 1], s[i + 1])
            i += 2
        const.append(ch)
        text.append(ch)
    flush()
    joined = "".join(text)
    return parts, _clean(joined + ("…" if short else "")) or "", i, closed, short


_LIST_PROPERTY_OPTIONS = {
    "dateformat": lambda v: "date-" + v.lower(),
    "caseconversion": lambda v: {"lower": "lowercase", "upper": "uppercase"}.get(v.lower(), ""),
}


def _list_property(params: dict[str, Any], convert: _Convert) -> tuple[dict, str]:
    name = _name(_value(params.get("name")))
    part: dict[str, Any] = {"property": name.lower()}
    options = [
        _cut(f(_value(params[k])), 64) for k, f in _LIST_PROPERTY_OPTIONS.items() if params.get(k)
    ]
    secure = _value(params.get("securepath")).lower()
    if secure in ("drop", "replace"):
        part["secpath"] = secure
        options.append("secpath-" + secure)
    if _value(params.get("position.relativetoend")).lower() in ("on", "yes", "1"):
        options.append("pos-end-relative")
    options = [o for o in options if o]
    if options:
        part["options"] = ",".join(options)
    # a field or a position cut, written as the string form writes it (%msg:F,44:3%)
    field = _small_int(_value(params.get("field.number")))
    frm = _small_int(_value(params.get("position.from")))
    to = _small_int(_value(params.get("position.to")))
    if field is not None:
        delim = _small_int(_value(params.get("field.delimiter")))
        part["from"], part["to"] = f"F,{9 if delim is None else delim}", str(field)
    elif frm is not None or to is not None:
        part["from"] = str(frm if frm is not None else 1)
        part["to"] = str(to) if to is not None else "$"
    expr = _value(params.get("regex.expression"))
    if expr:
        ere = _value(params.get("regex.type")).upper() == "ERE"
        sub = _small_int(_value(params.get("regex.submatch")))
        nomatch = _value(params.get("regex.nomatchmode")).upper()
        match = _small_int(_value(params.get("regex.match")))
        part["regex"] = _regex_part(
            expr,
            ere,
            sub or 0,
            nomatch if nomatch in _NOMATCH else "DFLT",
            match or 0,
            convert,
        )
        r = part["regex"]
        text = f"%{name}:R,{'ERE' if ere else 'BRE'},{r['submatch']},{r['nomatch']}:"
        text += f"{r['expression']}--end%"
    elif "from" in part:
        text = f"%{name}:{part['from']}:{part['to']}" + (f":{part['options']}%" if options else "%")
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
    "escapecontrolcharactertab": "escapeControlCharacterTab",
    "escape8bitcharactersonreceive": "escape8BitCharactersOnReceive",
    "controlcharacterescapeprefix": "controlCharacterEscapePrefix",
    "droptrailinglfonreception": "dropTrailingLfOnReception",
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
    "parser.escapecontrolcharactertab": "escapeControlCharacterTab",
    "parser.escape8bitcharactersonreceive": "escape8BitCharactersOnReceive",
    "parser.controlcharacterescapeprefix": "controlCharacterEscapePrefix",
    "parser.droptrailinglfonreception": "dropTrailingLfOnReception",
    "abortonuncleanconfig": "abortOnUncleanConfig",
    "dynafile.dangerouspermitpathescape": "dangerousPermitPathEscape",
}
# module(load="builtin:omfile") settings apply to action() only; $FileCreateMode and the
# other legacy settings to the legacy actions after them
_OMFILE_MODULE = {
    **{k: "omfile." + v for k, v in _FILE_PARAMS.items()},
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


# rsyslog reads a call's ruleset name up to the first other character, which must then
# start something else ("call a@b" is an error, not a call of "a")
_CALL_NAME = re.compile(r"\s*([A-Za-z][A-Za-z0-9\-_.]*)(?![^\s};#])")
_SPACE = re.compile(r"[ \t\n\v\f\r]+")
_ARRAY_ITEM = re.compile(r"[^\s,\]]+")
_BARE_VALUE = re.compile(r"[^\s)]+")
_JUNK = re.compile(r"[^\s}]+")
_DIRECTIVE = re.compile(r"\$([A-Za-z]+)")
_BRACE_SCAN = re.compile(r"[{}\"'#]|/\*")
_TEMPLATE_DIRECTIVE = re.compile(r"\$template(?![A-Za-z])", re.I)
_BLOCK_WORDS = _OBJECTS | {"if", "stop", "call", "continue", "foreach"}
# Words a commented-out rule can start with (anything else is plain comment text).
_RULE_WORDS = {"if", "foreach", "continue", "set", "reset", "unset"}
_MAX_ARRAY = 1_000  # items kept from one parameter array
_MAX_STATEMENTS = 30_000  # statements and comment lines read for one file
_CONTENT_LINE = re.compile(r"^[ \t]*[^ \t#\n]", re.M)
_MAX_COMMENT_RULES = 20_000  # comment lines read to see whether they are rules
_EXPR_WORK = 3_000_000  # expression tokens read for one file


class _Budget:
    """What is left for one file, shared with the readers of commented-out rules."""

    def __init__(self) -> None:
        self.regex = _REGEX_BUDGET
        self.tokens = _EXPR_WORK
        self.filter_chars = _MAX_FILTER_CHARS
        self.comments = _MAX_COMMENT_RULES


def _selector_piece(sel: dict) -> dict:
    return {
        "logic": ("true",) if sel["all"] else ("opaque",),
        "text": sel["text"],
        "norm": ([], "all") if sel["all"] else (None, "all"),
        "filter": sel,
    }


def _negated(piece: dict) -> dict:
    return _piece(("not", piece["logic"]), _cut(f"not ({piece['text']})", _MAX_TEXT))


# The conditions an action is under, once there are ``_MAX_CONTEXT`` of them.
_MORE = _piece(("opaque",), "…")


def _may_be_rule(text: str) -> bool:
    """Whether a comment can be a commented-out rule or template at all (most are text)."""
    c = text[0]
    if c in ":*":
        return True
    if c == "$":
        return _TEMPLATE_DIRECTIVE.match(text) is not None
    if _PRIFILT.match(text):
        return True
    w = _WORD.match(text)
    return w is not None and w.group(0).lower() in _RULE_WORDS


class _Parser:
    def __init__(self, text: str, strict: bool = False, budget: _Budget | None = None) -> None:
        self.strict = strict
        self.budget = budget or _Budget()
        self.s, self.physical, self.shift_at, self.shift_by = _logical_text(text)
        self.n = len(self.s)
        # where each logical line starts (an array: a file can have a million lines)
        self.starts = array("q", [0])
        self.starts.extend(m.end() for m in _LINE_BREAK.finditer(self.s))
        self.first_line, self.first_text = -1, 0
        # where the last of each closing quote or comment end is: a token that opens one
        # after it cannot be closed, so is not read to the end of the text again and again
        self.closers = {q: self.s.rfind(q) for q in ('"', "'", "`", "*/")}
        self.dead: dict[str, bytearray] = {}
        self.i = 0
        self.depth = 0
        self.items_left = _MAX_STATEMENTS
        self.stopped = False
        self.listeners: list[dict] = []
        self.globals: dict[str, str] = {}
        self.global_lines: dict[str, int] = {}
        self.legacy_modes: list[dict] = []  # each $FileCreateMode and $DirCreateMode
        self.modules: list[str] = []
        self.module_set: set[str] = set()
        self.rulesets: dict[str, dict] = {}
        self.templates: list[dict] = []
        self.parts_left = _MAX_TEMPLATE_PARTS
        self.rules: list[dict] = []
        self.actions = 0
        self.includes: list[str] = []
        self.unparsed_count = 0
        self.unparsed_lines: list[int] = []
        self.limits: dict[str, dict] = {}
        self.ctx_cache: dict[int, tuple[tuple, dict | None, int]] = {}
        self.ruleset = DEFAULT_RULESET
        self.last_rule: dict | None = None
        self.last_disabled: tuple[dict, int] | None = None
        self.bind: dict[str, str] = {}
        self.udp_address: str | None = None
        self.tcp_tls = False

    # -- positions, limits and what was not recognised

    def line_of(self, pos: int) -> int:
        idx = max(bisect.bisect_right(self.starts, pos) - 1, 0)
        if self.shift_at:
            k = bisect.bisect_right(self.shift_at, idx) - 1
            if k >= 0:
                return idx + 1 + self.shift_by[k]
        return idx + 1

    def _eol(self, pos: int) -> int:
        j = self.s.find("\n", pos)
        return self.n if j < 0 else j

    def _at_line_start(self, pos: int) -> bool:
        """Whether only white space comes before ``pos`` on its line."""
        idx = max(bisect.bisect_right(self.starts, pos) - 1, 0)
        if idx != self.first_line:
            m = _NON_SPACE.search(self.s, self.starts[idx])
            self.first_line, self.first_text = idx, (m.start() if m else self.n)
        return pos <= self.first_text

    def _limit(self, kind: str, line: int) -> None:
        entry = self.limits.get(kind)
        if entry is None:
            self.limits[kind] = {"kind": kind, "line": line, "count": 1}
        else:
            entry["count"] += 1

    def _room(self, kind: str, have: int, cap: int, line: int) -> bool:
        if have < cap:
            return True
        self._limit(kind, line)
        return False

    def _unparsed_line(self, line: int) -> None:
        self.unparsed_count += 1
        if len(self.unparsed_lines) < 1_000:
            self.unparsed_lines.append(line)

    def _unparsed(self, start: int) -> None:
        self._unparsed_line(self.line_of(start))
        self.i = max(self._eol(start), start + 1)

    def _stop_reading(self) -> None:
        """After ``_MAX_STATEMENTS``: the rest of the file is counted, not read."""
        if not self.stopped:
            self.stopped = True
            line = self.line_of(self.i)
            self._limit("statements", line)
            rest = sum(1 for _ in _CONTENT_LINE.finditer(self.s, self.i))
            self.unparsed_count += max(rest, 1)
            if len(self.unparsed_lines) < 1_000:
                self.unparsed_lines.append(line)
        self.i = self.n

    def _left_out(self, rest: str, joined: bool) -> None:
        """Text after the first ``MAX_FILE_BYTES`` characters: counted, not read. ``joined``
        when the cut was not at the end of a line."""
        line = max(self.physical + (0 if joined else 1), 1)
        self._limit("size", line)
        if "\r" in rest:
            rest = _NEWLINES.sub("\n", rest)
        self.physical += rest.count("\n") + (0 if rest.endswith("\n") else 1) - joined
        if joined:  # the line cut in two was read (and counted) as far as the cut
            j = rest.find("\n")
            rest = rest[j + 1 :] if j >= 0 else ""
        counted = sum(1 for _ in _CONTENT_LINE.finditer(rest))
        self.unparsed_count += counted if joined else max(counted, 1)
        if len(self.unparsed_lines) < 1_000:
            self.unparsed_lines.append(line)

    def _too_deep(self, line: int) -> None:
        """A block nested more than ``MAX_NESTING`` deep: skipped and counted."""
        self._limit("nesting", line)
        start = self.i
        self._unparsed_line(self.line_of(start))
        if self.s[start] == "{":
            self._skip_braces()
        else:
            self.i = max(self._eol(start), start + 1)

    def _skip_braces(self) -> None:
        """From a ``{`` to its closing brace (or the end), without reading what is inside."""
        s, n = self.s, self.n
        depth = 0
        i = self.i
        while True:
            m = _BRACE_SCAN.search(s, i)
            if not m:
                self.i = n
                return
            tok, i = m.group(0), m.end()
            if tok == "{":
                depth += 1
            elif tok == "}":
                depth -= 1
                if depth <= 0:
                    self.i = i
                    return
            elif tok in "\"'":
                j = _closing(s, tok, i, n)
                i = n if j < 0 else j + 1
            elif tok == "#":
                i = self._eol(i)
            else:
                j = s.find("*/", i)
                i = n if j < 0 else j + 2

    def _skip(self, statement: bool = False) -> None:
        s, n = self.s, self.n
        while True:
            m = _SPACE.match(s, self.i)
            if m:
                self.i = m.end()
            if self.i >= n:
                return
            c = s[self.i]
            if c == "#":
                start = self.i
                self.i = self._eol(start)
                if statement and not self.strict and self._at_line_start(start):
                    if self.items_left <= 0:
                        self.i = start
                        self._stop_reading()
                        return
                    self.items_left -= 1
                    self._commented(s[start + 1 : self.i], self.line_of(start))
            elif c == "/" and s.startswith("/*", self.i):
                j = s.find("*/", self.i + 2)
                self.i = n if j < 0 else j + 2
            else:
                return

    # -- regexes and filters, within this file's budget

    def _convert(self, value: str, ere: bool) -> tuple[str | None, bool]:
        if len(value) > _MAX_REGEX:
            return None, True
        cost = len(value) + 64  # reading, writing out and compiling one takes about this
        if self.budget.regex < cost:
            self._limit("regexes", self.line_of(self.i))
            return None, True
        self.budget.regex -= cost
        out = regex_to_python(value, ere)
        return out, out is None and _regex(value, ere) is _COMPLEX

    def _ctx(self, ctx: tuple, piece: dict, line: int) -> tuple:
        """``ctx`` with one more condition; past ``_MAX_CONTEXT`` the rest are summed up as
        one that is not known."""
        if len(ctx) < _MAX_CONTEXT - 1:
            return ctx + (piece,)
        if len(ctx) == _MAX_CONTEXT - 1:
            self._limit("conditions", line)
            return ctx + (_MORE,)
        return ctx

    def _filter(self, ctx: tuple, line: int) -> dict | None:
        """The filter of a rule under ``ctx``, within the file's budget for filter text
        (the actions of one block share it, so it is made once)."""
        if not ctx:
            return None
        hit = self.ctx_cache.get(id(ctx))
        if hit is None or hit[0] is not ctx:
            hit = [ctx, None, sum(_piece_weight(p) for p in ctx)]
            if len(self.ctx_cache) > 10_000:
                self.ctx_cache.clear()
            self.ctx_cache[id(ctx)] = hit
        weight = hit[2]
        if weight <= 1_024 or self.budget.filter_chars >= weight:
            self.budget.filter_chars -= weight
            if hit[1] is None:
                hit[1] = _filter_from_ctx(ctx)
            return hit[1]
        self._limit("filters", line)
        return _slim(ctx)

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
            if self.items_left <= 0:
                self._stop_reading()
                return False
            self.items_left -= 1
            if self.s[self.i] == "}":
                self.i += 1
                if top:
                    self._unparsed_line(self.line_of(self.i - 1))
                    continue
                return True
            start = self.i
            _, group = self._statement(ctx, ruleset, group, line if first else None)
            if self.i <= start:
                self._unparsed(start)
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
            pf = self._propfilt(start)
            if pf:
                self._property_filter(pf, ctx, ruleset, line)
                return "filter", None
            m = _PRIFILT.match(s, start)
            sel = _selector(m.group(0)) if m else None
            if m and sel is not None:
                self.i = m.end()
                self.last_rule = None
                self._block(self._ctx(ctx, _selector_piece(sel), line), ruleset, line)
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
                cm = _CALL_NAME.match(s, w.end())
                if cm:
                    self.i = cm.end()
                    act = {"type": "call", "ruleset": _name(cm.group(1))}
                    return "action", self._add(group, ctx, ruleset, act, block_line or line, line)
            if word in ("set", "reset", "unset") and self._skip_expression(w.end(), ";"):
                return "other", group
            if word == "call_indirect" and self._skip_expression(w.end(), ";"):
                act = {"type": "call"}
                return "action", self._add(group, ctx, ruleset, act, block_line or line, line)
            if word == "foreach" and self._skip_expression(w.end(), "do"):
                self.last_rule = None
                piece = _piece(("opaque",), "foreach")
                self._block(self._ctx(ctx, piece, line), ruleset, line)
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
        if self.depth >= MAX_NESTING:
            self._too_deep(line)
            return
        self.depth += 1
        try:
            self._block_body(ctx, ruleset, line)
        finally:
            self.depth -= 1

    def _block_body(self, ctx: tuple, ruleset: str | None, line: int) -> None:
        s = self.s
        if s[self.i] == "{":
            self.i += 1
            if not self._statements(ctx, ruleset, line) and not self.stopped:
                self._unparsed_line(self.line_of(self.n - 1))
            return
        start = self.i
        w = _WORD.match(s, start)
        if (
            (w and w.group(0).lower() in _BLOCK_WORDS)
            or (self._at_line_start(start) and (self._propfilt(start) or _PRIFILT.match(s, start)))
            or s[start] in "$&"
        ):
            self._statement(ctx, ruleset, None, line)
            if self.i <= start:
                self._unparsed(start)
            return
        act = _legacy_action(s[start : self._eol(start)], self.strict, bare_words=True)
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
                "filter": None,
                "actions": [],
                "stop": False,
                "disabled": False,
            }
            if self._room("rules", len(self.rules), MAX_RULES, line):
                rule["filter"] = self._filter(ctx, line)
                refused = next((p["refused"] for p in ctx if p.get("refused")), None)
                if refused is not None:
                    # rsyslog turns the filter and what it applies to off
                    rule["disabled"] = True
                    rule["refused"] = refused
                self.rules.append(rule)
                self._ruleset(rs, line)
            else:
                rule["dropped"] = True
        self._append(rule, action, action_line)
        self.last_rule = rule
        return rule

    def _append(self, rule: dict, action: dict, line: int) -> None:
        if rule.get("dropped"):
            return
        if action["type"] in ("stop", "discard"):
            if rule["stop"]:
                rule["extraStops"] = rule.get("extraStops", 0) + 1
                lines = rule.setdefault("extraStopLines", [])
                if len(lines) < _MAX_EXTRA_STOPS:
                    lines.append(line)
                return
            rule["stop"] = True
            rule["actions"].append(action)
            return
        if not self._room("actions", self.actions, _MAX_ACTIONS, line):
            return
        self.actions += 1
        if rule["stop"]:
            action = dict(action, dead=True, line=line)
        rule["actions"].append(action)

    def _chain(self, rule: dict, line: int) -> bool:
        """``& action``: one more action for the rule before it."""
        self._skip()
        if self.i >= self.n:
            return False
        start = self.i
        w = _WORD.match(self.s, start)
        word = w.group(0).lower() if w else ""
        if word == "stop":
            self.i = w.end()
            self._append(rule, {"type": "stop"}, line)
            return True
        if word == "call":
            cm = _CALL_NAME.match(self.s, w.end())
            if cm:
                self.i = cm.end()
                self._append(rule, {"type": "call", "ruleset": _name(cm.group(1))}, line)
                return True
        if word == "action":
            j = w.end()
            while j < self.n and self.s[j] in " \t\n":
                j += 1
            if j < self.n and self.s[j] == "(":
                self.i = j + 1
                params, _ = self._params()
                self._append(rule, _rs_action(params), line)
                return True
        act = _legacy_action(self.s[start : self._eol(start)], self.strict, bare_words=True)
        if act is None:
            return False
        self.i = self._eol(start)
        self._append(rule, act, line)
        return True

    def _propfilt(self, start: int) -> tuple[re.Match[str], int] | None:
        """A property filter at ``start``: the match up to the value's opening quote and
        the position of its closing quote (on the same line)."""
        if self.s[start] != ":":
            return None
        m = _PROPFILT.match(self.s, start)
        if not m:
            return None
        close = _closing(self.s, '"', m.end(), self._eol(start))
        return (m, close) if close >= 0 else None

    def _property_filter(
        self, pf: tuple[re.Match[str], int], ctx: tuple, ruleset: str | None, line: int
    ) -> None:
        m, close = pf
        prop, op = m.group("prop").lower(), m.group("op").lower()
        if self.strict and (prop not in _PROPERTIES or op not in _FILTER_OPERATORS):
            self._unparsed(m.start())
            return
        raw = self.s[m.end() : close]
        neg = bool(m.group("neg"))
        cond = _condition(_name(prop), _name(op), neg, _unescape_all(raw), convert=self._convert)
        text = _clean(self.s[m.start() : close + 1].strip()) or ""
        f = {"kind": "property", **cond, "text": text}
        if op in ("regex", "ereregex") and _lost_backslash(raw):
            f["backslashLost"] = True
        piece = {"logic": ("cond", cond), "text": text, "norm": ([cond], "all"), "filter": f}
        if op not in _FILTER_OPERATORS:
            # "contains_i" (or a typo) is an error to rsyslog; "IsEqual" is not
            piece["refused"] = {"line": line, "operator": _name(m.group("op"))}
        elif prop not in _PROPERTIES:
            # "fromhostip": msgPropDescrFill refuses it the same way
            piece["refused"] = {"line": line, "property": _name(m.group("prop"))}
        self.i = close + 1
        self.last_rule = None
        self._block(self._ctx(ctx, piece, line), ruleset, line)

    def _skip_expression(self, pos: int, until: str) -> int | None:
        """Tokens from ``pos`` up to the word or character ``until``; returns the position
        after it (or None)."""
        tokens = self._expr_tokens(pos, until)
        if tokens is None:
            return None
        self.i = tokens[1]
        return tokens[1]

    def _expr_tokens(self, pos: int, until: str) -> tuple[list[tuple[str, str]], int] | None:
        """The tokens from ``pos`` to the word or character ``until`` and the position after
        it; None when it does not come. Where a search failed is remembered, so text with
        many an ``if`` and no ``then`` is not read again for each one. Only the first
        ``_MAX_EXPR_TOKENS`` (and one more) are kept."""
        dead = self.dead.get(until)
        if dead is None:
            dead = self.dead[until] = bytearray(self.n + 1)
        s, n, closers, budget = self.s, self.n, self.closers, self.budget
        tokens: list[tuple[str, str]] = []
        i = pos
        while i < n:
            if dead[i]:
                break
            dead[i] = 1
            if budget.tokens <= 0:
                self._limit("expressions", self.line_of(pos))
                break
            budget.tokens -= 1
            c = s[i]
            if (c in closers and closers[c] <= i) or (
                c == "/" and s.startswith("/*", i) and closers["*/"] <= i + 1
            ):
                break  # a string or comment that is never closed
            if c in "'\"`":
                j = s.find(c, i + 1) if c == "`" else _closing(s, c, i + 1, n)
                if j < 0:
                    break
                kind, text, i = "str", s[i : j + 1], j + 1
            else:
                m = _EXPR_TOKEN.match(s, i)
                if not m:
                    break
                i = m.end()
                kind = m.lastgroup or ""
                if kind in ("ws", "comment"):
                    continue
                text = m.group(0)
            if (kind == "word" and text.lower() == until) or (kind == "op" and text == until):
                dead[pos:i] = bytes(i - pos)
                return tokens, i
            if len(tokens) <= _MAX_EXPR_TOKENS:
                tokens.append((kind, text))
        return None

    def _expr_piece(self, tokens: list[tuple[str, str]], line: int) -> dict | None:
        text = _expr_text(tokens)
        if len(tokens) > _MAX_EXPR_TOKENS:
            if self.strict:
                return None
            self._limit("expressions", line)
            self._unparsed_line(line)
            return _piece(("opaque",), text)
        try:
            logic = _logic(_Expr(tokens).parse(), self._convert)
        except _TooDeep:
            if self.strict:
                return None
            self._limit("nesting", line)
            self._unparsed_line(line)
            logic = ("opaque",)
        except _ExprError:
            if self.strict:
                return None
            logic = ("opaque",)
        return _piece(logic, text)

    def _if(self, ctx: tuple, ruleset: str | None, line: int) -> bool:
        """``if ... then`` and its ``else if`` and ``else`` branches (read in a loop, so a
        long chain is not a deep one). False when the first condition cannot be read."""
        first = True
        while True:
            start = self.i
            found = self._expr_tokens(start, "then")
            if found is not None and ("op", "=") in found[0]:
                found = None  # "=" only assigns (set $x = ...); rsyslog refuses it here
            piece = None if found is None else self._expr_piece(found[0], line)
            if found is None or piece is None:
                if first:
                    return False
                self._unparsed(start)
                return True
            self.i = found[1]
            self._block(self._ctx(ctx, piece, line), ruleset, line)
            save = self.i
            self._skip()
            w = _WORD.match(self.s, self.i)
            if not (w and w.group(0).lower() == "else"):
                self.i = save
                return True
            self.i = w.end()
            ctx = self._ctx(ctx, _negated(piece), line)
            self._skip()
            w2 = _WORD.match(self.s, self.i)
            if not (w2 and w2.group(0).lower() == "if"):
                self._block(ctx, ruleset, self.line_of(w.start()))
                return True
            self.i = w2.end()
            line = self.line_of(w2.start())
            first = False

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
                    item = self._param_value()
                else:
                    m = _ARRAY_ITEM.match(s, self.i)
                    item = m.group(0) if m else ""
                    self.i = m.end() if m else self.i + 1
                if len(items) < _MAX_ARRAY:
                    items.append(item)
        m = _BARE_VALUE.match(s, self.i)
        if not m:
            return ""
        self.i = m.end()
        return m.group(0)

    def _quoted(self) -> str:
        s = self.s
        j = _closing(s, '"', self.i + 1, self.n)
        if j < 0:
            j = self.n
        body = s[self.i + 1 : j]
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
            rs_name = _name(_value(params.get("name"))) or "unnamed"
            entry = self._ruleset(rs_name, line)
            qtype = _value(params.get("queue.type")).lower()
            if any(k.startswith("queue.") for k in params) and qtype != "direct":
                entry["queue"] = True
            self._skip()
            if self.i < self.n and self.s[self.i] == "{":
                if self.depth >= MAX_NESTING:
                    self._too_deep(line)
                else:
                    self.i += 1
                    self.depth += 1
                    try:
                        if not self._statements((), rs_name, None) and not self.stopped:
                            self._unparsed_line(self.line_of(self.n - 1))
                    finally:
                        self.depth -= 1
        elif name == "include":
            file = _value(params.get("file"))
            if file and self._room("includes", len(self.includes), _MAX_INCLUDES, line):
                self.includes.append(_cut(_clean(file) or "", _MAX_TEXT))
            elif not file and "text" in params:
                self._unparsed_line(line)  # configuration text given inline is not read
        elif name in ("property", "constant"):
            self._unparsed_line(line)
        return "other", group

    def _global(self, key: str, value: Any, line: int) -> None:
        v = _value(value)
        if v and not _SECRET_NAME.search(key):
            self.globals[key] = _cut(_clean(v) or "", _MAX_TEXT)
            self.global_lines[key] = line

    def _add_module(self, name: str, line: int) -> None:
        if (
            name
            and name not in self.module_set
            and self._room("modules", len(self.modules), _MAX_MODULES, line)
        ):
            self.module_set.add(name)
            self.modules.append(name)

    def _module(self, params: dict[str, Any], line: int) -> None:
        load = _name(_value(params.get("load")))
        if not load:
            return
        self._add_module(load, line)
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
            if not self._room("listeners", len(self.listeners), _MAX_LISTENERS, line):
                return
            listener: dict[str, Any] = {"protocol": proto}
            if isinstance(port, str) and port:
                listener["port"] = _name(port)
            for key, out in (
                ("address", "address"),
                ("ruleset", "ruleset"),
                ("ratelimit.interval", "rateLimitInterval"),
                ("ratelimit.burst", "rateLimitBurst"),
            ):
                v = _value(params.get(key))
                if v:
                    listener[out] = _name(_clean(v) or "")
            listener["line"] = line
            listener["syntax"] = "rainerscript"
            self.listeners.append(listener)

    def _template_parts(self, text: str, start: int, legacy: bool, line: int) -> tuple:
        parts, out, end, closed, short = _template_string(
            text, start, legacy, self._convert, max(self.parts_left, 0)
        )
        self.parts_left -= len(parts)
        if short:
            self._limit("templates", line)
        return parts, out, end, closed

    def _rs_template(self, params: dict[str, Any], line: int) -> None:
        name = _name(_value(params.get("name")))
        kind = _name(_value(params.get("type")).lower()) or "string"
        parts: list[dict] = []
        text = ""
        if kind == "string":
            parts, text, _, _ = self._template_parts(_value(params.get("string")), 0, False, line)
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
                    self._unparsed_line(self.line_of(self.i))
                    junk = _JUNK.match(self.s, self.i)
                    self.i = junk.end() if junk else self.i + 1
                    continue
                self.i = j + 1
                p, _ = self._params()
                if not self._room("templates", 0, self.parts_left, line):
                    continue
                self.parts_left -= 1
                if word == "constant":
                    value = _clean(_unescape(_value(p.get("value")), _LEGACY_CONST)) or ""
                    parts.append({"text": value})
                    pieces.append(value)
                else:
                    part, raw = _list_property(p, self._convert)
                    parts.append(part)
                    pieces.append(raw)
            if kind == "list":
                text = "".join(pieces)
        if not self._room("templates", len(self.templates), _MAX_TEMPLATES, line):
            return
        tpl: dict[str, Any] = {
            "name": name,
            "line": line,
            "kind": kind,
            "text": text,
            "parts": parts,
        }
        options = [
            _name(k[7:]) for k in params if k.startswith("option.") and _value(params[k]) == "on"
        ][:20]
        if options:
            tpl["options"] = options
        self.templates.append(tpl)

    # -- legacy directives

    def _directive(self, ruleset: str | None) -> None:
        start = self.i
        end = self._eol(start)
        m = _DIRECTIVE.match(self.s, start)
        if not m:
            self._unparsed(start)
            return
        name = m.group(1).lower()
        rest = self.s[m.end() : end]
        self.i = end
        line = self.line_of(start)
        if self.strict and name != "template":
            self._unparsed_line(line)
            return
        if name == "template":
            self._legacy_template(rest, line)
            return
        words = rest.split(None, 1)
        value = _name(words[0]) if words and not words[0].startswith("#") else ""
        if name == "ruleset":
            self.ruleset = value or DEFAULT_RULESET
            self._ruleset(self.ruleset, line)
            self.last_rule = None
        elif name == "rulesetcreatemainqueue":
            if value.lower() == "on":
                self._ruleset(self.ruleset, line)["queue"] = True
        elif name == "modload":
            self._add_module(value[:-3] if value.endswith(".so") else value, line)
        elif name == "includeconfig":
            if value and self._room("includes", len(self.includes), _MAX_INCLUDES, line):
                self.includes.append(_clean(value) or "")
        elif name in _LEGACY_BIND:
            if value:
                self.bind[_LEGACY_BIND[name]] = _name(value)
        elif name == "udpserveraddress":
            self.udp_address = None if value in ("", "*") else value
        elif name == "resetconfigvariables":
            # omfile's legacy settings go back to rsyslog's defaults (the umask stays)
            if len(self.legacy_modes) < _MAX_LEGACY_MODES:
                self.legacy_modes.append(
                    {"fileCreateMode": "0644", "dirCreateMode": "0700", "line": line, "reset": True}
                )
        elif name == "inputtcpserverstreamdrivermode":
            self.tcp_tls = value == "1"
        elif name in _LEGACY_RUN:
            if not self._room("listeners", len(self.listeners), _MAX_LISTENERS, line):
                return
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
            key = _LEGACY_GLOBALS[name]
            # rsyslog gives each legacy action the one in effect where it stands
            if (
                key in ("fileCreateMode", "dirCreateMode")
                and self.global_lines.get(key) == line
                and len(self.legacy_modes) < _MAX_LEGACY_MODES
            ):
                self.legacy_modes.append({key: self.globals[key], "line": line})

    def _legacy_template(self, rest: str, line: int) -> None:
        comma = rest.find(",")
        # rsyslog keeps blanks before the comma as part of the name
        name = _name(rest[:comma].lstrip()) if comma >= 0 else ""
        if not name:
            self._unparsed_line(line)
            return
        body = rest[comma + 1 :].lstrip()
        tpl: dict[str, Any] = {"name": name, "line": line}
        if body.startswith("="):
            tpl.update(kind="plugin", text="", parts=[])
        elif body.startswith('"'):
            parts, text, end, closed = self._template_parts(body, 1, True, line)
            if self.strict and not closed:
                self._unparsed_line(line)
                return
            tpl.update(kind="string", text=text, parts=parts)
            options = [
                o.strip().lower()
                for o in body[end:].split(",")
                if o.strip().lower()
                in ("stdsql", "sql", "json", "jsonf", "jsonftree", "nosql", "casesensitive")
            ]
            if options:
                tpl["options"] = options[:20]
        else:
            # rsyslog silently leaves out a template whose text is not quoted
            self._unparsed_line(line)
            return
        if self._room("templates", len(self.templates), _MAX_TEMPLATES, line):
            self.templates.append(tpl)

    def _ruleset(self, name: str, line: int) -> dict:
        # rsyslog compares ruleset names without regard to case
        entry = self.rulesets.get(name.lower())
        if entry is None:
            entry = {"name": name, "queue": False, "line": line}
            if self._room("rulesets", len(self.rulesets), _MAX_RULESETS, line):
                self.rulesets[name.lower()] = entry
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
            sub = self._sub(text[1:], line)
            if sub is None:
                return
            chained: dict[str, Any] = {"actions": [], "stop": False}
            if not sub._chain(chained, line):
                return
            sub._skip()
            if sub.i < sub.n or not self._sub_ok(sub, line):
                return
            for act in chained["actions"]:
                self._append(prev[0], act, line)
            self.last_disabled = (prev[0], line)
            return
        if not _may_be_rule(text):
            return
        sub = self._sub(text, line)
        if sub is None:
            return
        sub.ruleset = self.ruleset
        sub.run()
        if sub.unparsed_count or sub.listeners or sub.globals or sub.includes:
            return
        if not self._sub_ok(sub, line):
            return
        if len(sub.rules) == 1 and not sub.templates:
            rule = sub.rules[0]
            if rule["filter"] is None or not rule["actions"]:
                return
            if not self._room("rules", len(self.rules), MAX_RULES, line):
                return
            rule.update(order=len(self.rules) + 1, ruleset=self.ruleset, line=line, disabled=True)
            self.rules.append(rule)
            self.last_disabled = (rule, line)
        elif len(sub.templates) == 1 and not sub.rules:
            if not self._room("templates", len(self.templates), _MAX_TEMPLATES, line):
                return
            # only what it is: its text is a comment, and comments can hold anything
            tpl = {k: v for k, v in sub.templates[0].items() if k in ("name", "kind")}
            tpl.update(text="", parts=[], line=line, disabled=True)
            self.templates.append(tpl)

    def _sub(self, text: str, line: int) -> _Parser | None:
        """A strict reader for a comment, sharing this file's budget."""
        if self.budget.comments <= 0:
            self._limit("comments", line)
            return None
        self.budget.comments -= 1
        return _Parser(text, strict=True, budget=self.budget)

    def _sub_ok(self, sub: _Parser, line: int) -> bool:
        """Whether a comment was read within the limits (a limit it reached counts here)."""
        for kind in sub.limits:
            self._limit(kind, line)
        return not sub.limits

    # -- the result

    def result(self, path: str, mask: bool = True) -> dict:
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
            "unparsed": self.unparsed_count,
        }
        if self.unparsed_lines:
            out["unparsedLines"] = sorted(set(self.unparsed_lines))[:50]
        if self.legacy_modes:
            out["legacyModes"] = self.legacy_modes
        if self.ruleset.lower() != DEFAULT_RULESET.lower():
            out["rulesetAtEnd"] = self.ruleset
        if self.limits:
            out["limits"] = sorted(self.limits.values(), key=lambda x: (x["line"], x["kind"]))
        if mask:
            mask_formats(out, path_templates(out))
        return out


def path_templates(parsed: dict) -> set[str]:
    """The names of the templates the file's enabled rules write files with (dynaFile)."""
    return {
        a["template"]
        for r in parsed.get("rules") or ()
        if not r.get("disabled")
        for a in r.get("actions") or ()
        if a.get("type") == "dynafile" and a.get("template")
    }


def mask_formats(parsed: dict, paths: AbstractSet[str]) -> None:
    """Mask, in place, the text of every template not named in ``paths`` (the templates
    any file read writes files with): a message format, not a path, can carry the key or
    token a vendor wants."""
    for t in parsed.get("templates") or ():
        if t.get("name") in paths:
            continue
        if t.get("text"):
            t["text"] = _masked(t["text"])
        for part in t.get("parts") or []:
            if part.get("text"):
                part["text"] = _masked(part["text"])


def _weight(f: dict | None) -> int:
    """About how many characters a filter takes when kept."""
    if f is None:
        return 0
    w = 64 + len(f.get("text") or "")
    if f["kind"] == "property":
        w += len(f.get("value") or "") + len(f.get("pattern") or "")
    for c in f.get("conditions") or ():
        w += 64 + len(c.get("value") or "") + len(c.get("pattern") or "")
    return w


def _piece_weight(piece: dict) -> int:
    w = piece.get("weight")
    if w is None:
        w = piece["weight"] = _weight(piece["filter"])
    return w


def _slim(ctx: tuple) -> dict:
    """A filter kept as its (shortened) text only, once the file's filters take too much."""
    return {
        "kind": "expression",
        "text": _cut(_join_texts([p["text"] for p in ctx]), 256),
        "conditions": None,
        "evaluable": False,
    }


def _filter_from_ctx(ctx: tuple) -> dict | None:
    """The filter of an action under the conditions in ``ctx`` (outermost first)."""
    if not ctx:
        return None
    if len(ctx) == 1:
        return ctx[0]["filter"]
    conds: list[dict] | None = []
    for p in ctx:
        own, match = p["norm"]
        if own is None or match == "any" or conds is None:
            conds = None
            break
        conds.extend(own)
        if len(conds) > _MAX_CONDITIONS:
            conds = None
            break
    return _expression_filter(conds, "all", _join_texts([p["text"] for p in ctx]))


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


def parse(text: str | bytes, path: str, mask: bool = True) -> dict:
    """The configuration in ``text`` (one file, read from ``path``) as plain dicts: listeners,
    globals (allow-listed), modules, rulesets, templates with their parts, rules in
    evaluation order, includes (not followed) and how many statements were not recognised.
    Never raises: what could not be read is counted as not recognised and listed in
    ``limits``. Templates this file does not write files with are masked (``mask_formats``);
    with ``mask=False`` the caller masks them once it knows the templates other files
    write files with. Files parsed inside one ``same_users`` name each email address
    alike."""
    if _USERS.get() is None:
        with same_users():
            return parse(text, path, mask)
    try:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", "replace")
        rest, joined = "", False
        if len(text) > MAX_FILE_BYTES:
            text, rest, joined = _first_part(text)
        p = _Parser(text)
    except Exception:  # noqa: BLE001 - the reader must not stop a build
        return _unreadable(path, text)
    try:
        p.run()
    except Exception:  # noqa: BLE001
        p._limit("error", p.line_of(min(p.i, max(p.n - 1, 0))))
        p._unparsed_line(p.line_of(min(p.i, max(p.n - 1, 0))))
    if rest:
        try:
            p._left_out(rest, joined)
        except Exception:  # noqa: BLE001
            p._limit("error", p.physical)
    try:
        return json.loads(json.dumps(p.result(path, mask)))
    except Exception:  # noqa: BLE001
        return _unreadable(path, text)


def _first_part(text: str) -> tuple[str, str, bool]:
    """``text`` cut after the last end of line in its first ``MAX_FILE_BYTES`` characters
    (one file's worth), the rest, and whether the cut is inside a line."""
    cut = max(text.rfind("\n", 0, MAX_FILE_BYTES), text.rfind("\r", 0, MAX_FILE_BYTES)) + 1
    if cut <= 0:
        return text[:MAX_FILE_BYTES], text[MAX_FILE_BYTES:], True
    if text[cut - 1] == "\r" and text.startswith("\n", cut):
        cut += 1
    return text[:cut], text[cut:], False


def _unreadable(path: str, text: Any) -> dict:
    """What ``parse`` returns when the text could not be read at all."""
    try:
        lines = _count_lines(text) if isinstance(text, str) else 0
    except Exception:  # noqa: BLE001
        lines = 0
    return {
        "path": path,
        "lines": lines,
        "listeners": [],
        "globals": {},
        "globalLines": {},
        "modules": [],
        "rulesets": [],
        "templates": [],
        "rules": [],
        "includes": [],
        "unparsed": max(lines, 1),
        "limits": [{"kind": "error", "line": 1, "count": 1}],
    }


# --------------------------------------------------------------------------------------
# Evaluating filters on sample messages

_ALIASES = {
    "source": "hostname",
    "timestamp": "timereported",
    "syslogpriority": "syslogseverity",
    "syslogpriority-text": "syslogseverity-text",
}
_MAX_RULE_CONDITIONS = 64  # a filter with more conditions gets no sample messages
_MAX_MATCHER_STATES = 200_000  # automaton states kept at once for one file
_MAX_LISTED = 10  # line numbers or names listed in one message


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


_MAX_COVER_VARS = 6
_MAX_COVER_RULES = 16


def _cond_key(c: dict) -> tuple:
    return (
        _prop(c["property"]),
        c["operator"],
        c.get("value") or "",
        bool(c.get("ignoreCase")),
    )


def _cond_vars(logic: tuple) -> frozenset | None:
    """The conditions of a filter tree as keys, or None when one cannot be told apart
    from another written differently (its value was not kept as written)."""
    if logic[0] == "cond":
        c = logic[1]
        return None if c.get("evaluable") is False else frozenset([_cond_key(c)])
    if logic[0] in ("and", "or"):
        out: set = set()
        for x in logic[1]:
            sub = _cond_vars(x)
            if sub is None:
                return None
            out |= sub
        return frozenset(out)
    return None


def _holds(logic: tuple, value: dict) -> bool:
    if logic[0] == "cond":
        return value[_cond_key(logic[1])] != bool(logic[1].get("negate"))
    if logic[0] == "and":
        return all(_holds(x, value) for x in logic[1])
    if logic[0] == "or":
        return any(_holds(x, value) for x in logic[1])
    return False


def _example(sample: dict[str, str]) -> str:
    if len(sample) == 1:
        return _cut(next(iter(sample.values())), _MAX_SAMPLE)
    return _cut(" ".join(f"{k}={v}" for k, v in sorted(sample.items())), _MAX_SAMPLE)


def _names(names: Iterable[str]) -> str:
    """Names (properties, files) for a message, each once, the first few only."""
    unique = list(dict.fromkeys(names))
    shown = ", ".join(unique[:_MAX_LISTED])
    return shown + (f" and {len(unique) - _MAX_LISTED} more" if len(unique) > _MAX_LISTED else "")


def _rule_props(f: dict | None) -> str:
    if f is None:
        return "no filter"
    if f.get("kind") == "selector":
        return "every message" if f.get("all") else "selector"
    if f.get("kind") == "property":
        return f["property"]
    conds = f.get("conditions")
    if conds:
        return _names(c["property"] for c in conds)
    return "expression"


def _lines(lines: Iterable[int], total: int | None = None) -> str:
    """ "line 4", "lines 4, 7 and 9", or the first few and how many more (``total`` is how
    many there are when ``lines`` holds only the first)."""
    ls = sorted(set(lines))
    more = max((total if total is not None else len(ls)) - _MAX_LISTED, 0)
    shown = [str(x) for x in ls[:_MAX_LISTED]]
    if more:
        return "lines " + ", ".join(shown) + f" and {more} more"
    if len(shown) == 1:
        return f"line {shown[0]}"
    return "lines " + ", ".join(shown[:-1]) + " and " + shown[-1]


def _writes_file(
    rule: dict, stopping: AbstractSet[str] = frozenset(), off: AbstractSet[int] = frozenset()
) -> bool:
    """The rule writes a file before it ends (``stopping``: rulesets a call of which
    ends the run, see ``_always_stopping``; ``off``: ids of the actions rsyslog turns off,
    see ``_actions_off``)."""
    for a in rule["actions"]:
        if a.get("dead") or id(a) in off:
            continue
        if a["type"] in ("file", "dynafile"):
            return True
        if a["type"] == "call" and (a.get("ruleset") or "").lower() in stopping:
            return False
    return False


def _by_ruleset(rules: list[dict]) -> list[list[dict]]:
    groups: dict[str, list[dict]] = {}
    for r in rules:
        if not r.get("disabled"):
            groups.setdefault(r["ruleset"].lower(), []).append(r)
    return list(groups.values())


def _always_stopping(parsed: dict) -> set[str]:
    """Rulesets (lower case) that end every message they get: one without its own queue
    (so a call runs it in place) with a rule that matches everything and stops, or calls
    such a ruleset. A stop there ends the caller's run too."""
    queued = {r["name"].lower() for r in parsed["rulesets"] if r.get("queue")}
    out: set[str] = set()
    callers: dict[str, set[str]] = {}  # ruleset called by a catch-all -> rulesets calling it
    for rules in _by_ruleset(parsed["rules"]):
        name = rules[0]["ruleset"].lower()
        if name in queued:
            continue
        for r in rules:
            if _filter_logic(r["filter"])[0] != "true":
                continue
            if r["stop"]:
                out.add(name)
            for a in r["actions"]:
                if a["type"] == "call" and not a.get("dead") and a.get("ruleset"):
                    callers.setdefault(a["ruleset"].lower(), set()).add(name)
    todo = list(out)
    while todo:
        for name in callers.get(todo.pop(), ()):
            if name not in out:
                out.add(name)
                todo.append(name)
    return out


def _ends(rule: dict, stopping: set[str]) -> bool:
    """The rule stops, or calls a ruleset that always stops."""
    return rule["stop"] or any(
        a["type"] == "call" and not a.get("dead") and (a.get("ruleset") or "").lower() in stopping
        for a in rule["actions"]
    )


def _attach(item: dict, rule: dict) -> None:
    if rule.get("destination"):
        item["destination"] = rule["destination"]


class _OutOfWork(Exception):
    """A check has done all the comparisons it may do for one file."""


class _StopIndex:
    """The earlier rules of a ruleset that stop, by the properties their filter needs, so a
    rule is only compared with those that can match its messages. A plain ``isequal`` is
    looked up by its value."""

    def __init__(self) -> None:
        self.size = 0
        self.entries: list[tuple[dict, tuple]] = []
        self.equal: dict[tuple[str, str], tuple[int, int]] = {}
        self.groups: dict[frozenset, list[tuple[int, int]]] = {}
        self.anyof: dict[str, list[tuple[int, int]]] = {}

    def add(self, rule: dict, logic: tuple) -> None:
        entry = (rule["order"], len(self.entries))
        self.entries.append((rule, logic))
        self.size += 1
        if logic[0] == "cond":
            c = logic[1]
            if (
                c["operator"] == "isequal"
                and not c.get("negate")
                and not c.get("ignoreCase")
                and c.get("evaluable") is not False
            ):
                self.equal.setdefault((_prop(c["property"]), c.get("value") or ""), entry)
            else:
                self.groups.setdefault(frozenset([_prop(c["property"])]), []).append(entry)
        elif logic[0] == "and":
            props = frozenset(_prop(x[1]["property"]) for x in logic[1])
            self.groups.setdefault(props, []).append(entry)
        elif logic[0] == "or":
            for p in dict.fromkeys(_prop(x[1]["property"]) for x in logic[1]):
                self.anyof.setdefault(p, []).append(entry)
        # a filter that cannot be evaluated never surely matches: it is left out

    def first(self, known: dict[str, str], checker: _Checker) -> dict | None:
        """The first rule that surely matches the message ``known``."""
        keys = frozenset(known)
        best: tuple[int, int] | None = None
        for p in keys:
            hit = self.equal.get((p, known[p]))
            if hit is not None and (best is None or hit < best):
                best = hit
        checker.spend(1 + len(self.groups))
        lists = [entries for props, entries in self.groups.items() if props <= keys]
        lists += [self.anyof[p] for p in keys if p in self.anyof]
        last = None
        for entry in heapq.merge(*lists):
            if best is not None and entry >= best:
                break
            if entry == last:
                continue
            last = entry
            if checker.match(self.entries[entry[1]][1], known) is True:
                best = entry
                break
        return None if best is None else self.entries[best[1]][0]


class _Checker:
    """The comparisons lint makes for one parsed file. Each check may spend a fixed amount
    of work (``_WORK``); one that runs out stops and says where. Each regex is read and
    turned into an automaton once."""

    def __init__(self, parsed: dict) -> None:
        self.parsed = parsed
        self.matchers: dict[tuple, Any] = {}
        self.states = 0
        self.trees: dict[tuple, Any] = {}
        self.tree_chars = 0
        self.samples: dict[int, Any] = {}
        self.cond_cache: dict[tuple, list[str] | None] = {}
        self.left = 0
        self.at: int | None = None
        self.stopped: dict[str, int | None] = {}
        self.padded: set[str] = set()
        self.stopping = _always_stopping(parsed)
        self.off: AbstractSet[int] = frozenset()

    def start(self, check: str) -> None:
        self.left = _WORK[check]
        self.at = None

    def spend(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise _OutOfWork

    def tree(self, value: str, ere: bool) -> Any:
        """``_regex`` for this file: each pattern is read once (long ones are not cached
        across files)."""
        key = (value, ere)
        if key in self.trees:
            return self.trees[key]
        self.spend(1 + len(value) // 2)
        parsed = _regex(value, ere)
        self.tree_chars += len(value)
        if self.tree_chars > _MAX_MATCHER_STATES * 10:
            self.trees.clear()
            self.tree_chars = len(value)
        self.trees[key] = parsed
        return parsed

    def matcher(self, c: dict) -> Any:
        """The automaton for a regex condition; False for a pattern rsyslog refuses (it
        never matches); None when it cannot be checked."""
        key = (c.get("value") or "", c["operator"] == "ereregex", bool(c.get("ignoreCase")))
        if key in self.matchers:
            return self.matchers[key]
        parsed = self.tree(key[0], key[1])
        m: Any
        if parsed is None:
            m = False
        elif parsed is _COMPLEX:
            m = None
        else:
            try:
                m = _Nfa(parsed[0], key[2])
            except (_Unsupported, RecursionError):
                m = None
        if m:
            self.spend(len(m.kind))
            self.states += len(m.kind)
            if self.states > _MAX_MATCHER_STATES:
                self.matchers.clear()
                self.states = len(m.kind)
        self.matchers[key] = m
        return m

    def cond_match(self, c: dict, msg: dict[str, str]) -> bool | None:
        prop = _prop(c["property"])
        if prop not in msg or c.get("evaluable") is False:
            return None
        self.spend(1)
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
            m = self.matcher(c)
            if m is None:
                return None
            r = m is not False and m.search(msg[prop], self.spend)
        else:
            return None
        return r != bool(c.get("negate"))

    def match(self, t: tuple, msg: dict[str, str]) -> bool | None:
        k = t[0]
        if k == "true":
            return True
        if k == "cond":
            return self.cond_match(t[1], msg)
        if k == "and":
            unknown = False
            for x in t[1]:
                r = self.match(x, msg)
                if r is False:
                    return False
                unknown = unknown or r is None
            return None if unknown else True
        if k == "or":
            unknown = False
            for x in t[1]:
                r = self.match(x, msg)
                if r is True:
                    return True
                unknown = unknown or r is None
            return None if unknown else False
        return None

    def cond_samples(self, c: dict) -> list[str] | None:
        """Strings a condition is written to match (worked out once for each condition:
        a guard's are asked for again with each later rule)."""
        key = (c["operator"], c.get("value") or "", c.get("evaluable") is False)
        if key not in self.cond_cache:
            self.cond_cache[key] = self._cond_samples(c)
        return self.cond_cache[key]

    def _cond_samples(self, c: dict) -> list[str] | None:
        op, value = c["operator"], c.get("value") or ""
        if c.get("evaluable") is False or len(value) > _MAX_REGEX:
            return None
        if op in ("isequal", "contains", "startswith", "endswith"):
            if not value and op != "isequal":
                return None
            return [value, *self._pad(op, value)]
        if op == "isempty":
            return [""]
        if op in ("regex", "ereregex"):
            parsed = self.tree(value, op == "ereregex")
            if parsed is None or parsed is _COMPLEX:
                return None
            self.spend(1 + len(value) // 2)
            try:
                found = _choices(parsed[0])
            except (_NoSamples, RecursionError):
                return None
            # padded copies go near the front so the sample cap never drops them
            return _unique([found[0], *self._pad(op, found[0]), *found[1:]])
        return None

    def _pad(self, op: str, value: str) -> list[str]:
        """Longer values the condition also takes: a rule written for "fw" also catches
        "fwx", which an earlier rule for exactly "fw" does not. Samples a condition does
        not match are dropped later."""
        if op == "startswith":
            out = [value + "x"]
        elif op == "endswith":
            out = ["x" + value]
        elif op in ("contains", "regex", "ereregex"):
            out = ["x" + value, value + "x"]
        else:
            out = []
        out = [x for x in out if len(x) <= _MAX_SAMPLE]
        self.padded.update(out)
        return out

    def _plain_examples(self, samples: list[dict[str, str]]) -> list[str]:
        """Examples for a finding, leaving out padded samples while there are others."""
        plain = [s for s in samples if not self.padded.intersection(s.values())]
        return _unique([_example(s) for s in plain or samples], 5)

    def rule_samples(self, rule: dict) -> list[tuple[dict[str, str], dict[str, str]]] | None:
        """Messages a rule is written to match: (the properties its own filter sets, those
        plus the ones it only requires not to match). None for a catch-all or a filter that
        cannot be evaluated."""
        key = rule["order"]
        if key not in self.samples:
            self.samples[key] = self._rule_samples(rule["filter"])
        return self.samples[key]

    def _rule_samples(self, f: dict | None) -> list[tuple[dict[str, str], dict[str, str]]] | None:
        t = _filter_logic(f)
        if t[0] not in ("cond", "and", "or"):
            return None
        conds = [t[1]] if t[0] == "cond" else [x[1] for x in t[1]]
        if len(conds) > _MAX_RULE_CONDITIONS:
            return None
        mode = "any" if t[0] == "or" else "all"
        props = [_prop(c["property"]) for c in conds]
        gens = [None if c.get("negate") else self.cond_samples(c) for c in conds]
        msgs: list[dict[str, str]] = []
        most = 4 * _SAMPLE_CAP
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
                    if len(msgs) < most:
                        msgs.append(dict(base, **{_prop(c["property"]): x}))
        else:
            if any(not g for g in gens):
                return None
            for c, g in zip(conds, gens):
                for x in g or ():
                    if len(msgs) < most:
                        msgs.append(dict({p: "" for p in props}, **{_prop(c["property"]): x}))
        known = {_prop(c["property"]) for c in conds if not c.get("negate")}
        out: list[tuple[dict[str, str], dict[str, str]]] = []
        for m in msgs:
            if self.match(t, m) is True:
                pair = ({k: v for k, v in m.items() if k in known and (mode == "all" or v)}, m)
                if pair not in out:
                    out.append(pair)
                    if len(out) >= _SAMPLE_CAP:
                        break
        return out or None

    # -- rules that never match what they were written for

    def shadowing(self) -> tuple[dict[int, str], list[dict]]:
        """Rule status by order ("shadowed", "partlyShadowed") and the findings."""
        self.start("shadow")
        status: dict[int, str] = {}
        items: list[dict] = []
        try:
            for rules in _by_ruleset(self.parsed["rules"]):
                self._shadow_ruleset(rules, status, items)
        except _OutOfWork:
            self.stopped["shadow"] = self.at
        return status, items

    def _shadow_ruleset(self, rules: list[dict], status: dict[int, str], items: list) -> None:
        index = _StopIndex()
        catch: str | None = None
        stops: list[tuple[dict, tuple, frozenset]] = []
        by_key: dict[tuple, list[int]] = {}
        for later in rules:
            self.at = later["line"]
            self.spend(1)
            if catch is not None:
                status[later["order"]] = "shadowed"
                item: dict[str, Any] = {
                    "check": "rsyslogRuleShadowed",
                    "line": later["line"],
                    "order": later["order"],
                    "message": f"The rule on line {later['line']} never runs: {catch}.",
                }
                _attach(item, later)
                items.append(item)
            elif index.size:
                self._shadowed_by(later, index, status, items)
            if catch is None and _ends(later, self.stopping):
                logic = _filter_logic(later["filter"])
                if logic[0] == "true":
                    catch = (
                        f"the rule on line {later['line']} matches every message and "
                        f"{self._how_it_stops(later)}"
                    )
                else:
                    index.add(later, logic)
                    covering = self._covering(later, logic, stops, by_key)
                    if covering:
                        catch = (
                            f"the rules on {_lines(r['line'] for r in covering)} between them "
                            "match every message and stop"
                        )

    def _covering(
        self,
        rule: dict,
        logic: tuple,
        stops: list[tuple[dict, tuple, frozenset]],
        by_key: dict[tuple, list[int]],
    ) -> list[dict] | None:
        """Earlier rules that stop and, with ``rule``, match every message whatever it holds
        (an if and its else that both stop); None when there are none. Each condition is
        taken as free to be true or false, so conditions that cannot both hold only make
        this find fewer. ``by_key``: the last ``_MAX_COVER_RULES`` of ``stops`` (by index)
        with each condition."""
        names = _cond_vars(logic)
        if names is None or len(names) > _MAX_COVER_VARS:
            return None
        mine = (rule, logic, names)
        near = sorted({i for k in names for i in by_key.get(k, ())})[-_MAX_COVER_RULES:]
        self.spend(1 + len(near))
        group = [stops[i] for i in near]
        for k in names:
            recent = by_key.setdefault(k, [])
            recent.append(len(stops))
            if len(recent) > _MAX_COVER_RULES:
                del recent[0]
        stops.append(mine)
        if not group:
            return None
        names = names.union(*(e[2] for e in group))
        if len(names) > _MAX_COVER_VARS:
            return None
        group.append(mine)
        order = sorted(names)
        values = [
            {k: bool(b >> i & 1) for i, k in enumerate(order)} for b in range(1 << len(order))
        ]

        def covers(rules: list[tuple[dict, tuple, frozenset]]) -> bool:
            self.spend(len(rules) * len(values))
            return all(any(_holds(e[1], v) for e in rules) for v in values)

        if not covers(group):
            return None
        # leave out rules not needed to cover everything
        for e in list(group[:-1]):
            rest = [x for x in group if x is not e]
            if covers(rest):
                group = rest
        return [e[0] for e in group]

    def _how_it_stops(self, rule: dict) -> str:
        if rule["stop"]:
            return "stops"
        called = next(
            a["ruleset"]
            for a in rule["actions"]
            if a["type"] == "call" and (a.get("ruleset") or "").lower() in self.stopping
        )
        return f"calls ruleset {called}, which stops"

    def _shadowed_by(
        self, later: dict, index: _StopIndex, status: dict[int, str], items: list
    ) -> None:
        samples = self.rule_samples(later)
        if not samples:
            return
        by: list[dict] = []
        orders: set[int] = set()
        caught: list[dict[str, str]] = []
        for known, _ in samples:
            e = index.first(known, self)
            if e is not None and self._gets_past(later, known, e, index):
                e = None
            if e is not None:
                if e["order"] not in orders:
                    orders.add(e["order"])
                    by.append(e)
                caught.append(known)
        if not caught:
            return
        props = _rule_props(later["filter"])
        their = _names(_rule_props(e["filter"]) for e in by)
        which = "the rule on " if len(by) == 1 else "the rules on "
        which += _lines([e["line"] for e in by])
        es = "es" if len(by) == 1 else ""
        item: dict[str, Any] = {
            "check": "rsyslogRuleShadowed",
            "line": later["line"],
            "order": later["order"],
        }
        if len(caught) == len(samples):
            status[later["order"]] = "shadowed"
            item["message"] = (
                f"The rule on line {later['line']} ({props}) never matches what it was "
                f"written for: {which} ({their}) catch{es} the same messages first and stop"
                + ("s." if len(by) == 1 else ".")
            )
        else:
            status[later["order"]] = "partlyShadowed"
            item["partly"] = True
            item["message"] = (
                f"The rule on line {later['line']} ({props}) is partly shadowed: {which} "
                f"({their}) catch{es} some of the messages it was written for first and stop"
                + ("s." if len(by) == 1 else ".")
            )
        item["examples"] = self._plain_examples(caught)
        _attach(item, later)
        items.append(item)

    def _gets_past(self, later: dict, known: dict[str, str], stop: dict, index: _StopIndex) -> bool:
        """Whether ``known``, given what a negated condition of ``stop`` asks for (a guard
        such as ``if not ($msg contains "CEF:") then stop``), still matches ``later`` and
        gets past every earlier stop: the sample was caught only for lacking it."""
        logic = _filter_logic(stop["filter"])
        if logic[0] == "cond":
            conds = [logic[1]]
        elif logic[0] in ("and", "or"):
            conds = [x[1] for x in logic[1]]
        else:
            return False
        t = _filter_logic(later["filter"])
        for c in conds:
            prop = _prop(c["property"])
            if not c.get("negate") or prop not in known:
                continue
            wanted = self.cond_samples(c)
            for s in (wanted or [])[:3]:
                v = known[prop]
                for x in dict.fromkeys((s + v, v + s, s)):
                    if len(x) > _MAX_SAMPLE:
                        continue
                    self.spend(1)
                    msg = dict(known, **{prop: x})
                    if self.match(t, msg) is True and index.first(msg, self) is None:
                        return True
        return False

    # -- rules that write a file and let messages go on to another that does too

    def no_stop(self, status: dict[int, str]) -> list[dict]:
        self.start("noStop")
        items: list[dict] = []
        try:
            for rules in _by_ruleset(self.parsed["rules"]):
                self._no_stop_ruleset(rules, status, items)
        except _OutOfWork:
            self.stopped["noStop"] = self.at
        return items

    def _no_stop_ruleset(self, rules: list[dict], status: dict[int, str], items: list) -> None:
        logic = [_filter_logic(r["filter"]) for r in rules]
        live = [status.get(r["order"]) != "shadowed" for r in rules]
        writes = [_writes_file(r, self.stopping, self.off) for r in rules]
        writers = [i for i in range(len(rules)) if live[i] and writes[i]]
        ends = [_ends(r, self.stopping) for r in rules]
        catch_stops = [i for i in range(len(rules)) if ends[i] and logic[i][0] == "true"]
        for idx, rule in enumerate(rules):
            if ends[idx] or not live[idx] or not writes[idx]:
                continue
            self.at = rule["line"]
            self.spend(1)
            examples: list[dict[str, str]] = []
            if logic[idx][0] == "true":
                # every later rule that writes, up to the first later catch-all that stops
                s = bisect.bisect_right(catch_stops, idx)
                end = catch_stops[s] if s < len(catch_stops) else len(rules) - 1
                a, b = bisect.bisect_right(writers, idx), bisect.bisect_right(writers, end)
                dup = [rules[w] for w in writers[a : min(b, a + _MAX_LISTED)]]
                total = b - a
            else:
                dup, examples = self._duplicates(rules, idx, logic)
                total = len(dup)
            if not dup:
                continue
            lines = _lines([d["line"] for d in dup], total)
            many = total > 1
            if logic[idx][0] == "true":
                message = (
                    f"The rule on line {rule['line']} matches every message and has no stop, so "
                    f"what the rule{'s' if many else ''} on {lines} store"
                    f"{'' if many else 's'} is kept twice (and indexed twice if both folders "
                    "are monitored)."
                )
            else:
                message = (
                    f"The rule on line {rule['line']} ({_rule_props(rule['filter'])}) writes its "
                    f"messages to a file and has no stop, so the rule{'s' if many else ''} on "
                    f"{lines} store{'' if many else 's'} them too: they are kept twice, and "
                    "indexed twice if both folders are monitored."
                )
            item: dict[str, Any] = {
                "check": "rsyslogNoStop",
                "line": rule["line"],
                "message": message,
            }
            if examples:
                item["examples"] = self._plain_examples(examples)
            _attach(item, rule)
            items.append(item)

    def _duplicates(
        self, rules: list[dict], idx: int, logic: list[tuple]
    ) -> tuple[list[dict], list[dict[str, str]]]:
        samples = self.rule_samples(rules[idx])
        runs: list[dict[str, str] | None] = [known for known, _ in samples] if samples else [None]
        dup: list[dict] = []
        seen: set[int] = set()
        examples: list[dict[str, str]] = []
        for known in runs:
            for j in range(idx + 1, len(rules)):
                other, ol = rules[j], logic[j]
                self.spend(1)
                if known is None:
                    hit = True if ol[0] == "true" else None
                else:
                    hit = self.match(ol, known)
                if hit is True:
                    if _writes_file(other, self.stopping, self.off) and other["order"] not in seen:
                        seen.add(other["order"])
                        dup.append(other)
                        if known is not None:
                            examples.append(known)
                    if _ends(other, self.stopping):
                        break
                elif hit is None and _ends(other, self.stopping):
                    break
        return dup, examples

    # -- regexes that may not do what was meant

    def regexes(self) -> tuple[list[dict], list[dict]]:
        self.start("regex")
        items: list[dict] = []
        notes: list[dict] = []
        try:
            for rule in self.parsed["rules"]:
                if not rule.get("disabled"):
                    self.at = rule["line"]
                    self._rule_regexes(rule, items, notes)
            for tpl in self.parsed["templates"]:
                if not tpl.get("disabled"):
                    self.at = tpl["line"]
                    self._template_regexes(tpl, items, notes)
        except _OutOfWork:
            self.stopped["regex"] = self.at
        return items, notes

    def _rule_regexes(self, rule: dict, items: list, notes: list) -> None:
        reasons: list[str] = []
        examples: list[str] = []
        props: list[str] = []
        unchecked: list[str] = []
        unanchored = False
        for c in _regex_conditions(rule["filter"]):
            self.spend(1)
            if c.get("tooComplex"):
                unchecked.append(c["property"])
                continue
            if c.get("evaluable") is False:
                continue
            ere = c["operator"] == "ereregex"
            parsed_re = self.tree(c["value"], ere)
            if parsed_re is _COMPLEX:
                unchecked.append(c["property"])
                continue
            props.append(c["property"])
            if parsed_re is None:
                reasons.append("invalid")
                continue
            tree, ere_chars, perl = parsed_re
            start, end = _anchored(tree)
            m = self.matcher(c)
            own: Callable[[str], bool] | None = None
            if m:
                own = functools.partial(m.search, spend=self.spend)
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
        if unchecked:
            notes.append(
                {
                    "check": "regexNotChecked",
                    "line": rule["line"],
                    "message": f"The regex on line {rule['line']} ({_names(unchecked)}) was not "
                    "checked: it is very long or deeply nested, or comes after the most regexes "
                    "checked for one file. It is kept as written.",
                }
            )
        if not reasons:
            return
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
            "message": f"The regex on line {rule['line']} ({_names(props)}) may not do what was "
            "meant: " + "; ".join(texts) + ".",
        }
        if examples:
            item["examples"] = _unique(examples, 5)
        _attach(item, rule)
        items.append(item)

    def _template_regexes(self, tpl: dict, items: list, notes: list) -> None:
        unchecked = False
        for part in tpl.get("parts", []):
            rx = part.get("regex")
            self.spend(1)
            if part.get("invalid"):
                items.append(
                    {
                        "check": "rsyslogRegex",
                        "line": tpl["line"],
                        "message": f"Template {tpl['name']} (line {tpl['line']}): the regex taken "
                        f"from {part['property']} has no --end, so rsyslog uses all of "
                        f"{part['property']} and writes the rest of the template as text.",
                    }
                )
                break
            if not rx:
                continue
            if rx.get("tooComplex"):
                unchecked = True
                continue
            parsed_re = self.tree(rx["expression"], rx["ere"])
            if parsed_re is _COMPLEX:
                unchecked = True
            elif parsed_re is None and rx["expression"] == _clean(rx["expression"]):
                items.append(
                    {
                        "check": "rsyslogRegex",
                        "line": tpl["line"],
                        "message": f"Template {tpl['name']} (line {tpl['line']}): the regex taken "
                        f"from {part['property']} " + _REGEX_REASONS["invalid"] + ".",
                    }
                )
                break
        if unchecked:
            notes.append(
                {
                    "check": "regexNotChecked",
                    "line": tpl["line"],
                    "message": f"A regex in template {tpl['name']} (line {tpl['line']}) was not "
                    "checked: it is very long or deeply nested, or comes after the most regexes "
                    "checked for one file. It is kept as written.",
                }
            )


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


def _glob_examples(tree: tuple, anchored_end: bool, own: Callable[[str], bool] | None) -> list[str]:
    try:
        base = _choices(tree)[0]
    except (_NoSamples, RecursionError):
        return []
    out = [base] + ([] if anchored_end else [base + "x"])
    return [x for x in out if own is None or own(x)]


def _dot_examples(
    marked: tuple, start: bool, end: bool, own: Callable[[str], bool] | None
) -> list[str]:
    try:
        base = _choices(marked)[0]
    except (_NoSamples, RecursionError):
        return []
    written = base.replace("\x00", ".")
    out = [base.replace("\x00", "x")]
    if not start and written:
        out.append(("1" if written[0].isdigit() else "x") + written)
    if not end and written:
        out.append(written + ("0" if written[-1].isdigit() else "x"))
    return [x for x in out if x != written and (own is None or own(x))]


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


_MODE = re.compile(r"0?[0-7]{3,4}")


def _mode(value: str | None) -> int | None:
    if not value or not _MODE.fullmatch(value):
        return None
    return int(value, 8)


def _file_modes(parsed: dict, key: str, default: str) -> list[tuple[str, int | None]]:
    """The modes (``key``: fileCreateMode or dirCreateMode) the file actions use, each
    with the line that sets it (None: rsyslog's default), in line order. An action() has
    its own, else the omfile module's; a legacy action the $FileCreateMode (or
    $DirCreateMode) in effect where it stands; else rsyslog's default."""
    g, gl = parsed["globals"], parsed.get("globalLines", {})
    module = (g.get("omfile." + key), gl.get("omfile." + key))
    # a $ResetConfigVariables entry stands for rsyslog's default (no line to blame)
    history = [
        (m["line"], m[key], bool(m.get("reset")))
        for m in parsed.get("legacyModes") or ()
        if m.get(key)
    ]
    lines = [h[0] for h in history]
    found: dict[tuple[str, int | None], None] = {}
    for rule in parsed["rules"]:
        if rule.get("disabled"):
            continue
        for a in rule["actions"]:
            if a["type"] not in ("file", "dynafile") or a.get("dead"):
                continue
            if a.get("syntax") == "rainerscript":
                if a.get(key):
                    found.setdefault((a[key], rule["line"]))
                elif module[0]:
                    found.setdefault(module)
                else:
                    found.setdefault((default, None))
                continue
            at = bisect.bisect_left(lines, rule["line"])
            if at and not history[at - 1][2]:
                found.setdefault((history[at - 1][1], history[at - 1][0]))
            else:
                found.setdefault((default, None))
    return sorted(found, key=lambda m: (m[1] is None, m[1] or 0))


def _file_mode_lint(parsed: dict) -> tuple[list[dict], list[dict]]:
    g, gl = parsed["globals"], parsed.get("globalLines", {})
    umask = _mode(g.get("umask"))
    # rsyslog's own default only counts when the umask surely leaves it as it is
    modes = [m for m in _file_modes(parsed, "fileCreateMode", "0644") if m[1] or umask == 0]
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
        if len(items) >= _MAX_LISTED:
            break
    for text, line in _file_modes(parsed, "dirCreateMode", "0700"):
        dmode = _mode(text)
        if line is not None and dmode is not None and (dmode & ~(umask or 0)) & 0o005:
            notes.append(
                {
                    "check": "dirMode",
                    "line": line,
                    "message": f"Folders are created with mode {text} (line {line}): every "
                    "local user can list them. 0750 is enough.",
                }
            )
            break
    return items, notes


_BUILTIN_TEMPLATE = re.compile(r"^RSYSLOG_")


def _template_problems(
    parsed: dict, other_templates: AbstractSet[str]
) -> Iterator[tuple[dict, dict, str, dict | None, dict | None]]:
    """(rule, action, template name, the template if defined only after the rule, one
    whose name is that name and a blank) for each template an enabled rule's action uses
    that rsyslog does not find: rsyslog turns those actions off."""
    templates = _templates(parsed)
    spaced_names: dict[str, dict] = {}
    for n, t in templates.items():
        if n != n.rstrip():
            spaced_names.setdefault(n.rstrip(), t)
    for rule in parsed["rules"]:
        if rule.get("disabled"):
            continue
        for a in rule["actions"]:
            names = [a.get("template")] if a["type"] == "dynafile" else []
            names.append(a.get("format"))
            for name in names:
                if not name or _BUILTIN_TEMPLATE.match(name):
                    continue
                tpl = templates.get(name)
                if tpl is None and name in other_templates:
                    continue
                if tpl is not None and tpl["line"] <= rule["line"]:
                    continue
                yield rule, a, name, tpl, None if tpl is not None else spaced_names.get(name)


def _actions_off(parsed: dict, other_templates: AbstractSet[str]) -> set[int]:
    """The ids of the actions rsyslog turns off for want of a template."""
    return {id(a) for _, a, *_ in _template_problems(parsed, other_templates)}


def _template_lint(parsed: dict, other_templates: AbstractSet[str]) -> list[dict]:
    items = []
    seen: set[tuple[str, int]] = set()
    for rule, _, name, tpl, spaced in _template_problems(parsed, other_templates):
        if (name, rule["line"]) in seen:
            continue
        seen.add((name, rule["line"]))
        if tpl is None and spaced is not None:
            message = (
                f"The rule on line {rule['line']} uses template {name}, but the "
                f'template on line {spaced["line"]} is named "{spaced["name"]}" (with '
                "the blank before its comma): rsyslog does not find it and turns that "
                "action off."
            )
        elif tpl is None:
            message = (
                f"The rule on line {rule['line']} uses template {name}, which no file "
                "read defines: rsyslog turns that action off."
            )
        else:
            message = (
                f"The rule on line {rule['line']} uses template {name} before it is "
                f"defined (line {tpl['line']}): rsyslog only finds templates defined "
                "earlier, so it turns that action off."
            )
        items.append({"check": "rsyslogTemplateMissing", "line": rule["line"], "message": message})
    return items


def _refused_lint(parsed: dict) -> list[dict]:
    """Property filters rsyslog refuses: it turns them and their actions off."""
    items: list[dict] = []
    seen: set[int] = set()
    for rule in parsed["rules"]:
        refused = rule.get("refused")
        if not refused or refused["line"] in seen:
            continue
        seen.add(refused["line"])
        if refused.get("property"):
            what = f"property {refused['property']}, which rsyslog does not know"
        else:
            what = (
                f"compare operation {refused.get('operator')}, which rsyslog does not know (it "
                "takes contains, isequal, startswith, endswith, regex, ereregex and isempty)"
            )
        item = {
            "check": "rsyslogFilterInvalid",
            "line": refused["line"],
            "message": f"The filter on line {refused['line']} uses {what}: rsyslog turns the "
            "filter and its actions off.",
        }
        _attach(item, rule)
        items.append(item)
    return items


def _unparsed_lines(lines: list[int]) -> str:
    """The lines with statements not recognised; ``parse`` lists the first 50 only."""
    if len(lines) < 50:
        return _lines(lines)
    return "first on " + _lines(lines[:_MAX_LISTED])


def _general_notes(
    parsed: dict,
    stopping: AbstractSet[str] | None = None,
    status: dict[int, str] | None = None,
    off: AbstractSet[int] = frozenset(),
) -> _Capped:
    """``stopping``: ``_always_stopping(parsed)`` when known; ``status``: the shadow
    check's rule status; ``off``: ``_actions_off``."""
    notes = _Capped()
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
    disabled = [r["line"] for r in parsed["rules"] if r.get("disabled") and not r.get("refused")]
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
    rulesets = {r["name"].lower() for r in parsed["rulesets"]}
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
        elif rs.lower() not in rulesets and rs.lower() != DEFAULT_RULESET.lower():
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
        if rs["name"].lower() == DEFAULT_RULESET.lower() and rs.get("queue"):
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
        line = next(
            (r["line"] for r in parsed["rulesets"] if r["name"].lower() == name.lower()), None
        )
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
    open_rulesets = {DEFAULT_RULESET.lower(), (parsed.get("rulesetAtEnd") or "").lower()}
    if stopping is None:
        stopping = _always_stopping(parsed)
    for rules in _by_ruleset(parsed["rules"]):
        last = rules[-1]
        if (
            last["ruleset"].lower() in open_rulesets
            and _filter_logic(last["filter"])[0] == "true"
            # a rule no message reaches passes none on either
            and (status or {}).get(last["order"]) != "shadowed"
            and not _ends(last, stopping)
            and _writes_file(last, stopping, off)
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
                + _names(parsed["includes"])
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
                + (f" ({_unparsed_lines(lines)})" if lines else "")
                + ".",
            }
        )
    return notes


class _Capped(list):
    """Items of which only the first ``_MAX_PER_CHECK`` of each check are kept; the rest
    are only counted (a file can repeat one thing many thousand times)."""

    def __init__(self) -> None:
        super().__init__()
        self.counts: dict[str, int] = {}

    def append(self, item: Any) -> None:
        c = item.get("check")
        n = self.counts.get(c, 0) + 1
        self.counts[c] = n
        if n <= _MAX_PER_CHECK or c in _UNCAPPED:
            super().append(item)


# A rule's destination shows whether it is shadowed, so these are never cut short (there is
# at most one for each rule kept).
_UNCAPPED = {"rsyslogRuleShadowed"}

_LIMIT_TEXT = {
    "nesting": "Blocks or brackets nested more than {nesting} deep were skipped{at}; what they "
    "hold counts as not recognised.",
    "rules": "Only the first {rules} rules are kept; {count} more were left out{at}.",
    "actions": "Only the first {actions} actions are kept; {count} more were left out{at}.",
    "conditions": "Some actions are under more than {context} conditions{at}; the ones past "
    "that are taken as unknown, so those rules are not evaluated.",
    "expressions": "Some expressions are too long to read in full{at}; they are kept as written "
    "but not evaluated.",
    "regexes": "This file has more regexes than are checked for one file; the rest are kept as "
    "written but not checked{at}.",
    "filters": "The rules' filters hold more text than is kept for one file; the rest keep a "
    "shortened text and are not evaluated{at}.",
    "templates": "Only the first {templates} templates and {parts} template parts are kept; the "
    "rest were left out{at}.",
    "listeners": "Only the first {listeners} listeners are kept; {count} more were left out{at}.",
    "includes": "Only the first {includes} includes are kept; {count} more were left out{at}.",
    "rulesets": "Only the first {rulesets} rulesets are kept; {count} more were left out{at}.",
    "modules": "Only the first {modules} modules are kept; {count} more were left out{at}.",
    "comments": "Only the first {comments} comment lines were read to find commented-out "
    "rules{at}.",
    "statements": "Only the first {statements} statements and comment lines are read; the "
    "rest of the file{at} counts as not recognised.",
    "size": "Only the first {size} MB of this file are read; the rest{at} counts as not "
    "recognised.",
}
_LIMIT_NUMBERS = {
    "nesting": MAX_NESTING,
    "rules": MAX_RULES,
    "actions": _MAX_ACTIONS,
    "context": _MAX_CONTEXT,
    "templates": _MAX_TEMPLATES,
    "parts": _MAX_TEMPLATE_PARTS,
    "listeners": _MAX_LISTENERS,
    "includes": _MAX_INCLUDES,
    "rulesets": _MAX_RULESETS,
    "modules": _MAX_MODULES,
    "comments": _MAX_COMMENT_RULES,
    "statements": _MAX_STATEMENTS,
    "size": MAX_FILE_BYTES // (1024 * 1024),
}
_STOPPED_TEXT = {
    "shadow": "The check for shadowed rules stopped{at}: this file has too many rules to "
    "compare them all, so the rules from there on were not checked.",
    "noStop": "The check for rules without stop stopped{at}: this file has too many rules to "
    "compare them all, so the rules from there on were not checked.",
    "regex": "The regex checks stopped{at}: this file has too many regexes to check them all, "
    "so the rules and templates from there on were not checked.",
}


def _limit_notes(parsed: dict) -> list[dict]:
    """A note for each limit the reader reached (see ``parse``)."""
    notes: list[dict] = []
    for lim in parsed.get("limits") or []:
        kind, line = lim.get("kind"), lim.get("line")
        at = f" (first on line {line})" if line else ""
        if kind == "error":
            notes.append(
                {
                    "check": "readError",
                    "line": line,
                    "message": "Part of this file could not be read because of an internal "
                    f"error{at}; it counts as not recognised.",
                }
            )
            continue
        text = _LIMIT_TEXT.get(
            kind, "Part of this file was left out: it is larger than what is read for one file{at}."
        )
        notes.append(
            {
                "check": "readLimit",
                "line": line,
                "message": text.format(at=at, count=lim.get("count", 1), **_LIMIT_NUMBERS),
            }
        )
    return notes


def _stopped_notes(stopped: dict[str, int | None]) -> list[dict]:
    return [
        {
            "check": "checkStopped",
            "line": line,
            "message": _STOPPED_TEXT[check].format(at=f" at line {line}" if line else ""),
        }
        for check, line in stopped.items()
    ]


def _finish(items: list[dict], kind: str) -> tuple[list[dict], list[dict]]:
    """Items without empty keys, each once (a listener on two ports gives the same note),
    and at most ``_MAX_PER_CHECK`` of each check; then notes saying how many were left out."""
    counts = dict(getattr(items, "counts", {}))
    out: list[dict] = []
    seen: set[str] = set()
    kept: dict[str, int] = {}
    for i in items:
        item = {k: v for k, v in i.items() if v is not None}
        key = json.dumps(item, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        c = item.get("check")
        kept[c] = kept.get(c, 0) + 1
        if kept[c] <= _MAX_PER_CHECK or c in _UNCAPPED:
            out.append(item)
    cut = []
    for c in sorted(set(kept) | set(counts), key=str):
        n = max(kept.get(c, 0), counts.get(c, 0))
        if n > _MAX_PER_CHECK and c not in _UNCAPPED:
            cut.append(
                {
                    "check": "listCut",
                    "message": f"Only the first {_MAX_PER_CHECK} of {n} {c} {kind} are listed.",
                }
            )
    return out, cut


def lint(parsed: dict, other_templates: tuple[str, ...] = ()) -> tuple[list[dict], list[dict]]:
    """Findings and notes for one parsed file. ``other_templates`` names templates other
    files read define (so a rule using one is not reported as missing). Never raises: a
    check that fails is named in a ``checkError`` note, and one that has too much to compare
    stops and says so in a ``checkStopped`` note."""
    try:
        return _lint(parsed, tuple(other_templates))
    except Exception:  # noqa: BLE001 - the checks must not stop a build
        return [], [
            {
                "check": "checkError",
                "message": "The checks could not be run on this file because of an internal error.",
            }
        ]


def _lint(parsed: dict, other_templates: tuple[str, ...]) -> tuple[list[dict], list[dict]]:
    checker = _Checker(parsed)
    failed: list[str] = []
    others = frozenset(other_templates)

    def step(name: str, fn: Callable[..., Any], *args: Any) -> Any:
        try:
            return fn(*args)
        except Exception:  # noqa: BLE001
            failed.append(name)
            return None

    items: list[dict] = []
    notes = _Capped()
    checker.off = step("templates", _actions_off, parsed, others) or frozenset()
    status, shadowed = step("shadowed rules", checker.shadowing) or ({}, [])
    items += shadowed
    items += step("rules without stop", checker.no_stop, status) or []
    for name, fn, args in (
        ("regexes", checker.regexes, ()),
        ("paths", _path_lint, (parsed,)),
        ("file modes", _file_mode_lint, (parsed,)),
    ):
        found, noted = step(name, fn, *args) or ([], [])
        items += found
        for n in noted:
            notes.append(n)
    items += step("templates", _template_lint, parsed, others) or []
    items += step("filters", _refused_lint, parsed) or []
    general = step("notes", _general_notes, parsed, checker.stopping, status, checker.off)
    for n in general or []:
        notes.append(n)
    for name, c in (general.counts if general is not None else {}).items():
        notes.counts[name] = max(notes.counts.get(name, 0), c)
    for n in (step("limits", _limit_notes, parsed) or []) + _stopped_notes(checker.stopped):
        notes.append(n)
    if failed:
        notes.append(
            {
                "check": "checkError",
                "message": "Some checks could not be run on this file because of an internal "
                f"error ({', '.join(failed)}); the findings may be incomplete.",
            }
        )
    order = {c: i for i, c in enumerate(CHECKS)}
    items.sort(key=lambda i: (i.get("line") or 0, order.get(i["check"], 99)))
    notes.sort(key=lambda i: i.get("line") or 0)
    found, items_cut = _finish(items, "findings")
    noted, notes_cut = _finish(notes, "notes")
    return found, noted + items_cut + notes_cut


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
    texts: list[str] = []
    for p in parts:
        if "text" in p:
            texts.append(p["text"])
        elif "property" in p:
            if texts:
                out.append({"text": "".join(texts)})
                texts = []
            out.append({"property": p["property"]})
    if texts:
        out.append({"text": "".join(texts)})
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
    fallback: tuple[str | None, int | None] = (None, None)
    for n, seg in enumerate(segs, 1):
        props = [p for p in seg if "property" in p]
        if len(seg) == 1 and props:
            original = full[index] if index < len(full) else {}
            prop = props[0]["property"]
            if prop in _HOST_PROPS and not original.get("regex") and not original.get("from"):
                return _HOST_PROPS[prop], n
            # a value cut from the message stands in only when no folder is the host
            if _from_message(prop) and original.get("regex") and fallback[1] is None:
                fallback = (prop, n)
        index += len(props)
    return fallback


def _glob(parts: list[dict]) -> str:
    out: list[str] = []
    star = False
    for p in parts:
        if "text" in p:
            out.append(p["text"])
            star = p["text"].endswith("*") or (star and not p["text"])
        elif not star:
            out.append("*")
            star = True
    return "".join(out)


def _statuses(items: list[dict]) -> dict[int, str]:
    """Rule status by order, from the shadow findings."""
    status: dict[int, str] = {}
    for i in items:
        if i.get("check") == "rsyslogRuleShadowed" and isinstance(i.get("order"), int):
            status[i["order"]] = "partlyShadowed" if i.get("partly") else "shadowed"
    return status


def destinations(parsed: dict, linted: tuple[list[dict], list[dict]] | None = None) -> list[dict]:
    """One entry per file, dynafile template and forward target the rules write to (rules that
    are only commented out create none), with its rules and their status, the glob path a
    monitor input needs, the 1-based segment holding the sender's name, whether it gets
    messages from other machines (``remote``: a rule in a ruleset a network listener feeds,
    a rule that tests the sender, or a file per sender), ``templateMissing`` when no rule
    finds its template (rsyslog writes nothing then), and its own lint and notes.
    ``linted`` is ``lint(parsed)`` when already computed. A template marked ``elsewhere``
    (from another file read) counts as defined before every rule. Never raises: an entry
    that cannot be made is left out."""
    try:
        return _destinations(parsed, linted)
    except Exception:  # noqa: BLE001 - must not stop a build
        return []


# Properties that name the sender: a rule that tests one, or a path made of one, is for
# messages from other machines.
_ORIGIN_PROPS = frozenset({"hostname", "source", "fromhost", "fromhost-ip"})


def _tests_sender(f: dict | None) -> bool:
    if not isinstance(f, dict):
        return False
    if f.get("kind") == "property":
        return str(f.get("property") or "").lower() in _ORIGIN_PROPS
    if f.get("kind") != "expression":
        return False
    conds = f.get("conditions")
    if isinstance(conds, list):
        return any(
            isinstance(c, dict) and str(c.get("property") or "").lower() in _ORIGIN_PROPS
            for c in conds
        )
    text = str(f.get("text") or "").lower()
    return any("$" + p in text for p in _ORIGIN_PROPS)


def calls(configs: Iterable[dict]) -> list[list[str]]:
    """The calls the enabled rules of the parsed files make: [ruleset, ruleset called], in
    lower case (rsyslog's rulesets are shared by every file it reads)."""
    out: dict[tuple[str, str], None] = {}
    for parsed in configs:
        for r in parsed.get("rules") or ():
            if r.get("disabled"):
                continue
            for a in r["actions"]:
                if a["type"] == "call" and a.get("ruleset") and not a.get("dead"):
                    out.setdefault((r["ruleset"].lower(), a["ruleset"].lower()))
    return [list(x) for x in out]


def _remote_rulesets(parsed: dict) -> set[str]:
    """Rulesets (lower case) that get messages from a network listener: the one it names
    (the default ruleset when it names none), and those they call (here, or in the other
    files read: ``callsElsewhere``)."""
    found = {str(x.get("ruleset") or DEFAULT_RULESET).lower() for x in parsed["listeners"]}
    calls_from: dict[str, set[str]] = {}
    for caller, called in [*calls([parsed]), *(parsed.get("callsElsewhere") or ())]:
        calls_from.setdefault(caller, set()).add(called)
    todo = list(found)
    while todo:
        for name in calls_from.get(todo.pop(), ()):
            if name not in found:
                found.add(name)
                todo.append(name)
    return found


def _destinations(parsed: dict, linted: tuple[list[dict], list[dict]] | None) -> list[dict]:
    items, notes = linted if linted is not None else lint(parsed)
    status = _statuses(items)
    templates = _templates(parsed)
    last_in_ruleset = {rules[-1]["order"] for rules in _by_ruleset(parsed["rules"])}
    remote_rulesets = _remote_rulesets(parsed)
    out: dict[str, dict] = {}
    listed: dict[str, set[int]] = {}
    written: set[str] = set()  # dynafiles an enabled rule finds the template of
    for rule in parsed["rules"]:
        for a in rule["actions"]:
            key = a.get("destination")
            if not key:
                continue
            try:
                d = out.get(key)
                if d is None:
                    d = out[key] = _destination(parsed["path"], key, a, templates)
                    listed[key] = set()
                if not rule.get("disabled"):
                    if rule["ruleset"].lower() in remote_rulesets or _tests_sender(rule["filter"]):
                        d["remote"] = True
                    tpl = templates.get(a["template"]) if a["type"] == "dynafile" else None
                    # rsyslog finds a template defined earlier (or in another file read)
                    if tpl is not None and (tpl.get("elsewhere") or tpl["line"] <= rule["line"]):
                        written.add(key)
                if rule["order"] in listed[key]:
                    continue
                listed[key].add(rule["order"])
                state = (
                    "refused"
                    if rule.get("refused")
                    else "disabled"
                    if rule.get("disabled")
                    else status.get(rule["order"], "ok")
                )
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
            except Exception:  # noqa: BLE001
                continue
    own_items: dict[str, list[dict]] = {}
    own_notes: dict[str, list[dict]] = {}
    for i in items:
        if i.get("destination") in out:
            own_items.setdefault(i["destination"], []).append(i)
    for n in notes:
        if n.get("destination") in out:
            own_notes.setdefault(n["destination"], []).append(n)
    kept = []
    for key, d in out.items():
        if d["kind"] == "dynafile" and key not in written:
            d["templateMissing"] = True  # rsyslog turns its actions off: it writes nothing
        if d.get("hostSegment") is not None or any(p.get("host") for p in d.get("pathParts", [])):
            d["remote"] = True  # a file per sender
        d["lint"] = own_items.get(key, [])
        d["notes"] = own_notes.get(key, [])
        try:
            kept.append(json.loads(json.dumps(d)))
        except Exception:  # noqa: BLE001
            continue
    return kept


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
        else:
            # the sender's name in part of a folder or file name (%HOSTNAME%.log): only a
            # host_regex can take it
            whole = [x for x in tpl_parts if "property" in x]
            mine = [x for x in parts if "property" in x]
            for orig, p in zip(whole, mine):
                prop = p["property"]
                if prop in _HOST_PROPS and not orig.get("regex") and not orig.get("from"):
                    p["host"] = True
                    host_prop = _HOST_PROPS[prop]
                    break
        # the sender's name written again (/%FROMHOST%/%FROMHOST%_x.log): a host_regex may
        # take it from there too
        whole = [x for x in tpl_parts if "property" in x]
        mine = [x for x in parts if "property" in x]
        for orig, p in zip(whole, mine):
            if (
                host_prop is not None
                and not p.get("host")
                and _HOST_PROPS.get(p["property"]) == host_prop
                and not orig.get("regex")
                and not orig.get("from")
                and not orig.get("options")
            ):
                p["sameHost"] = True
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
    d.update(rules=[], catchAll=False, remote=False)
    return d


def sample_path(destination: dict, tokens: dict[str, str] | None = None) -> str | None:
    """A concrete path the destination could write, each property replaced by a token
    without "/" (``HOST_TOKEN`` for the sender's name), for matching monitor inputs. None
    for a forward target (or anything else it cannot make a path of)."""
    try:
        return _sample_path(destination, tokens)
    except Exception:  # noqa: BLE001 - must not stop a build
        return None


# Sender names a host folder can hold, by the property it is made of.
_HOST_VALUES = {
    "fromhost-ip": ("10.1.2.3",),
    "hostname": ("fw01", "fw01.example.com", "10.1.2.3"),
    "fromhost": ("fw01", "fw01.example.com", "10.1.2.3"),
}


def host_samples(destination: dict) -> list[tuple[str, list[tuple[int, int]]]]:
    """Paths the destination could write with a real-looking sender name where the path
    holds it: (path, where the name starts and ends: in the host folder first, then each
    place it is written again). Empty when it has no host folder."""
    try:
        parts = destination.get("pathParts") or []
        host = destination.get("hostProperty")
        if destination.get("kind") == "forward" or not any(p.get("host") for p in parts):
            return []
        out = []
        for value in _HOST_VALUES.get(str(host), ("fw01",)):
            text = ""
            spans: list[tuple[int, int]] = []
            for p in parts:
                if "text" in p:
                    text += p["text"]
                    continue
                if p.get("host") or p.get("sameHost"):
                    span = (len(text), len(text) + len(value))
                    spans.insert(0 if p.get("host") else len(spans), span)
                    text += value
                    continue
                prop = p["property"]
                token = SAMPLE_TOKENS.get(prop) or SAMPLE_TOKENS.get(prop.replace("-utc", ""))
                text += (token or "x").replace("/", "_")
            out.append((text, spans))
        return out
    except Exception:  # noqa: BLE001 - must not stop a build
        return []


def _sample_path(destination: dict, tokens: dict[str, str] | None) -> str | None:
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
