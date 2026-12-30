"""A small, forgiving SPL analyzer that finds what a search reads, writes and uses.

It does not validate SPL. It walks the pipeline (including ``[subsearches]``),
expands macros when given a resolver, and reports references to catalogued
objects: indexes, sourcetypes, eventtypes, tags, macros, lookups, data models
and saved searches.

Known limits: ``map search="..."`` strings and dynamically built searches are
not followed; dashboard tokens (``$tok$``) are reported as dynamic.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING

from .sql import tables as _sql_tables

if TYPE_CHECKING:
    from .spl_fields import FieldAnalysis

MAX_MACRO_DEPTH = 10

# (edge type, target type, name, is wildcard pattern)
Reference = tuple[str, str, str, bool]


@dataclass
class SplAnalysis:
    refs: set[Reference] = field(default_factory=set)
    macros: list[str] = field(default_factory=list)  # macros used directly (resolved names)
    unresolved_macros: list[str] = field(default_factory=list)
    implicit_index: bool = False  # a base search without an index constraint
    dynamic: bool = False  # contains $tokens$
    warnings: list[str] = field(default_factory=list)
    fields: FieldAnalysis | None = None  # field-level lineage
    commands: set[str] = field(default_factory=set)  # every command run after a pipe
    # Data model datasets searched, as Model.Dataset (or Model.Parent.Child).
    datasets: set[str] = field(default_factory=set)
    # Data models searched for their accelerated summaries only (summariesonly=true).
    summaries_only: set[str] = field(default_factory=set)
    # Splunk REST endpoints called with | rest, as /services/<collection>.
    rest_endpoints: set[str] = field(default_factory=set)

    def merge(self, other: SplAnalysis) -> None:
        if other.fields is not None:
            if self.fields is None:
                self.fields = other.fields
            else:
                if self.fields.source != other.fields.source and other.fields.source == "events":
                    self.fields.source = "events"
                self.fields.merge(other.fields)
        self.refs |= other.refs
        self.commands |= other.commands
        self.datasets |= other.datasets
        self.summaries_only |= other.summaries_only
        self.rest_endpoints |= other.rest_endpoints
        for m in other.unresolved_macros:
            if m not in self.unresolved_macros:
                self.unresolved_macros.append(m)
        self.implicit_index |= other.implicit_index
        self.dynamic |= other.dynamic
        self.warnings.extend(w for w in other.warnings if w not in self.warnings)


# --- scanning helpers -------------------------------------------------------------------


_STRUCTURE = {sep: re.compile(r'["`\\()\[\]' + re.escape(sep) + "]") for sep in ("|", ",", "[")}


def _scan(s: str, sep: str = "["):
    """Yield (index, char, depth) for structural characters outside quotes and backticks:
    parentheses, brackets and ``sep``. ``depth`` counts open () and [] so callers can
    find top-level separators.

    Jumps from one interesting character to the next with a regex instead of walking
    every character, which matters on catalogs with tens of thousands of searches.
    """
    depth = 0
    quote = None
    skip_to = -1
    pattern = _STRUCTURE.get(sep) or re.compile(r'["`\\()\[\]' + re.escape(sep) + "]")
    for m in pattern.finditer(s):
        i = m.start()
        if i < skip_to:
            continue
        c = s[i]
        if quote:
            if c == "\\" and quote == '"':
                skip_to = i + 2
            elif c == quote:
                quote = None
            continue
        if c in ('"', "`"):
            quote = c
        elif c == "\\":
            continue
        elif c in "([":
            yield i, c, depth
            depth += 1
        elif c in ")]":
            depth = max(0, depth - 1)
            yield i, c, depth
        else:
            yield i, c, depth


def split_top(s: str, sep: str) -> list[str]:
    """Split on ``sep`` outside quotes, backticks, parentheses and brackets."""
    if sep not in s:
        return [s]
    if not any(c in s for c in '"`(['):
        return s.split(sep)
    parts, start = [], 0
    for i, c, depth in _scan(s, sep):
        if c == sep and depth == 0:
            parts.append(s[start:i])
            start = i + 1
    parts.append(s[start:])
    return parts


def _subsearches(s: str) -> tuple[str, list[str]]:
    """Take out the ``[ ... ]`` groups that are not inside another one (those inside
    parentheses included); return the remaining text and their contents.

    Each group leaves an empty quoted string behind: a term standing for what the
    subsearch returns, so ``NOT [ ... ] index=a`` still negates the subsearch alone.
    """
    if "[" not in s:
        return s, []
    out, subs = [], []
    start = 0
    last = 0
    brackets = 0  # open [ (parentheses do not count)
    for i, c, _ in _scan(s):
        if c == "[":
            if brackets == 0:
                start = i
            brackets += 1
        elif c == "]" and brackets:
            brackets -= 1
            if brackets == 0:
                out.append(s[last:start])
                subs.append(s[start + 1 : i])
                last = i + 1
    out.append(s[last:])
    return ' "" '.join(out), subs


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return v


# --- macro expansion ----------------------------------------------------------------------

MacroResolver = Callable[[str], "tuple[str, list[str]] | tuple[str, list[str], bool] | None"]
"""Given a macro name such as ``"rare_port_threshold(1)"``, return (definition, arg names),
or (definition, arg names, is eval macro)."""

_STRING_LITERAL = re.compile(r'^"(?:[^"\\]|\\.)*"$', re.S)
_NUMBER = re.compile(r"^-?\d+(?:\.\d+)?$")
_BRANCHING = re.compile(r"^(if|case)\s*\((.*)\)$", re.S | re.I)


def _eval_text(expr: str) -> str | None:
    """The text an eval expression gives when it is a constant: a string literal, string
    literals joined with ``.``, or a number. None: only known when the search runs."""
    expr = expr.strip()
    if _NUMBER.match(expr):
        return expr
    parts = [p.strip() for p in split_top(expr, ".")]
    if parts and all(_STRING_LITERAL.match(p) for p in parts):
        return "".join(_unquote(p) for p in parts)
    return None


def _balanced(s: str) -> bool:
    """Whether every ")" outside quotes closes a "(" of ``s`` itself."""
    depth = 0
    for _, c, _ in _scan(s, "("):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def eval_macro_readings(expr: str) -> list[str] | None:
    """What an eval macro (iseval=1) puts in the search: Splunk evaluates its definition
    and pastes the result, so a quoted string gives its text, and ``if()`` or ``case()``
    with constant branches give one of them (all are returned, as alternatives). None when
    the result depends on something only known at run time."""
    text = _eval_text(expr)
    if text is not None:
        return [text]
    m = _BRANCHING.match(expr.strip())
    if not m or not _balanced(m.group(2)):
        return None  # e.g. if(...) . lower(x): the last ")" is not the if's own
    args = split_top(m.group(2), ",")
    # if(cond, then, else); case(cond1, value1, cond2, value2, ...)
    values = args[1:3] if m.group(1).lower() == "if" else args[1::2]
    if not values or (m.group(1).lower() == "if" and len(args) != 3):
        return None
    readings = [_eval_text(v) for v in values]
    if any(r is None for r in readings):
        return None
    return list(dict.fromkeys(r for r in readings if r is not None))


def eval_macro_spl(expr: str) -> str:
    """The SPL that stands for an eval macro's result while analysing: its one reading,
    its readings joined with OR when they are search terms (so each one's index= counts),
    or a dynamic marker when it is not known before the search runs."""
    readings = eval_macro_readings(expr)
    if readings is None:
        return " $dynamic$ "
    if len(readings) == 1:
        return readings[0]
    if any(len(split_top(r, "|")) > 1 for r in readings):
        # Different pipelines cannot be joined into one: read the first, the rest are
        # only known when the search runs.
        return f"{readings[0]} $dynamic$ "
    return " OR ".join(f"( {r} )" for r in readings)


_MACRO_CALL = re.compile(r"^\s*([\w.:-]+)\s*(?:\((.*)\))?\s*$", re.S)


_MACRO_CHARS = re.compile(r'[\\"`]')


def _macro_spans(s: str) -> list[tuple[int, int]]:
    """Positions of `...` macro calls outside double quotes (jumping from one backslash,
    quote or backtick to the next rather than walking every character)."""
    if "`" not in s:
        return []
    spans: list[tuple[int, int]] = []
    quote, start, skip = False, None, -1
    for m in _MACRO_CHARS.finditer(s):
        i = m.start()
        if i < skip:
            continue
        c = s[i]
        if c == "\\":
            if quote:
                skip = i + 2  # an escaped character inside quotes
            continue
        if c == '"':
            if start is None:
                quote = not quote
        elif not quote:
            if start is None:
                start = i
            else:
                spans.append((start, i))
                start = None
    return spans


_COMMENT = re.compile(r"```.*?```", re.S)


def strip_comments(spl: str) -> str:
    """Remove SPL comments (```like this```)."""
    return _COMMENT.sub(" ", spl)


# A $token$ (a dashboard input, an alert's $result.field$): one in a macro call makes
# what the macro runs known only at run time. A lone "$" (a regex end anchor) is not one.
_DOLLAR_TOKEN = re.compile(r"\$[A-Za-z_][\w.:-]*\$")


def expand_macros(
    spl: str, resolve: MacroResolver | None, depth: int = 0, *, unresolved_mark: str = " "
) -> tuple[str, list[str], list[str]]:
    """Expand `macro` and `macro(args)` calls.

    Returns (expanded SPL, macros used at this level, unresolved macros at any level).
    Unresolved macros are replaced by ``unresolved_mark`` (a space) so the rest still parses.
    """
    used: list[str] = []
    unresolved: list[str] = []
    spl = strip_comments(spl)
    if depth > MAX_MACRO_DEPTH:
        return spl, used, ["(macro nesting too deep)"]
    out, last = [], 0
    for start, end in _macro_spans(spl):
        out.append(spl[last:start])
        last = end + 1
        call = spl[start + 1 : end]
        m = _MACRO_CALL.match(call)
        if _DOLLAR_TOKEN.search(call):  # built from tokens: what it runs is only known at run time
            out.append(" $dynamic$ ")
            if not m:  # the name too: nothing more to know
                continue
            # Only the arguments: the macro is known, and its body keeps the token text.
        if not m:
            unresolved.append(spl[start + 1 : end])
            out.append(unresolved_mark)
            continue
        name, raw_args = m.group(1), m.group(2)
        args = [a.strip() for a in split_top(raw_args, ",")] if raw_args is not None else []
        if raw_args is not None and raw_args.strip() == "":
            args = []
        full = f"{name}({len(args)})" if args else name
        used.append(full)
        found = resolve(full) if resolve else None
        if not found:
            unresolved.append(full)
            out.append(unresolved_mark)
            continue
        definition, arg_names = found[0], found[1]
        is_eval = len(found) > 2 and bool(found[2])
        for arg_name, value in zip(arg_names, args):
            definition = definition.replace(f"${arg_name}$", _unquote(value))
        if is_eval:
            # Splunk evaluates an eval macro and pastes the result, not the expression.
            definition = eval_macro_spl(definition)
        inner, _, inner_unresolved = expand_macros(
            definition, resolve, depth + 1, unresolved_mark=unresolved_mark
        )
        unresolved.extend(u for u in inner_unresolved if u not in unresolved)
        out.append(f" {inner} ")
    out.append(spl[last:])
    return "".join(out), used, unresolved


# --- search terms ---------------------------------------------------------------------------


# An unescaped double quote (the tokenizer's quote toggle) at the end of the match: one
# after an even number of backslashes, as _scan reads it ("C:\\" ends at its last quote);
# whitespace that ``=``, ``!=``, ``<=`` or ``>=`` sticks to, other whitespace runs, and
# tokens.
_QUOTE = re.compile(r'(?<!\\)(?:\\\\)*"')
_EQ_SPACE = re.compile(r"(?<==)\s+|\s+(?=[!<>]?=)")
_SPACE = re.compile(r"\s+")
_PIECE = re.compile(r"[()]|[^\s()]+")


@lru_cache(maxsize=8192)
def _tokens(s: str) -> tuple[str, ...]:
    """Split a search clause into terms, parentheses and quoted strings.

    Whitespace around ``=``, ``!=``, ``<=`` and ``>=`` is removed first, so
    ``index = web`` and ``bytes >= 100`` are one term each.
    Text between unescaped double quotes stays whole and joins the term it touches.
    (Cached: the same clause is tokenized for terms and for fields.)
    """
    if '"' not in s:
        text = _SPACE.sub(" ", _EQ_SPACE.sub("", s))
        return tuple(_PIECE.findall(text))
    # Unquoted and quoted stretches, alternately; a quote opens or closes a stretch.
    marks = [m.end() - 1 for m in _QUOTE.finditer(s)]
    parts, quoted, last = [], False, 0
    for at in [*marks, len(s)]:
        chunk = s[last:at]
        if quoted:
            parts.append((True, chunk))
        else:
            parts.append((False, _SPACE.sub(" ", _EQ_SPACE.sub("", chunk))))
        if at < len(s):
            parts.append((True, '"'))
        quoted = not quoted
        last = at + 1
    tokens: list[str] = []
    cur = ""
    for is_quoted, chunk in parts:
        if is_quoted:
            cur += chunk
            continue
        for m in re.finditer(r"[()]|\s+|[^\s()]+", chunk):
            piece = m.group()
            if piece in ("(", ")"):
                if cur:
                    tokens.append(cur)
                    cur = ""
                tokens.append(piece)
            elif piece[0].isspace():
                if cur:
                    tokens.append(cur)
                    cur = ""
            else:
                cur += piece
    if cur:
        tokens.append(cur)
    return tuple(tokens)


_TERM = re.compile(r"^([A-Za-z_][\w.]*)(::|!=|=)(.*)$", re.S)

# search-term key → (edge type, target type)
_TERM_TARGETS = {
    "index": ("reads", "index"),
    "sourcetype": ("reads", "sourcetype"),
    "source": ("reads", "source"),
    "eventtype": ("uses", "eventtype"),
    "tag": ("uses", "tag"),
}


def _search_terms(clause: str, out: SplAnalysis) -> bool:
    """Collect references from search terms; return True if a positive index term exists."""
    tokens = _tokens(clause)
    has_index = False
    group_neg = [False]
    negate_next = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        upper = tok.upper()
        if upper == "NOT":
            negate_next = not negate_next
        elif tok == "(":
            group_neg.append(group_neg[-1] ^ negate_next)
            negate_next = False
        elif tok == ")":
            if len(group_neg) > 1:
                group_neg.pop()
        elif upper in ("OR", "AND"):
            pass
        elif (
            i + 2 < len(tokens) and tokens[i + 1].upper() == "IN" and tokens[i + 2] == "("
        ):  # key IN (a, b)
            key = tok.lower()
            values, j = [], i + 3
            while j < len(tokens) and tokens[j] != ")":
                values.extend(v for v in tokens[j].split(",") if v)
                j += 1
            negated = group_neg[-1] ^ negate_next
            negate_next = False
            if key in _TERM_TARGETS and not negated:
                for v in values:
                    has_index |= _add_term(key, v, out)
            i = j
        else:
            m = _TERM.match(tok)
            negated = group_neg[-1] ^ negate_next
            negate_next = False
            if m and not negated and m.group(2) != "!=":
                key, op, value = m.group(1).lower(), m.group(2), m.group(3)
                if op == "::" and key == "tag":  # tag::<field>=<tag>
                    _, _, value = value.partition("=")
                elif op == "::" and key not in ("index", "sourcetype", "eventtype"):
                    key = ""
                if key in _TERM_TARGETS:
                    has_index |= _add_term(key, value, out)
        i += 1
    return has_index


def _add_term(key: str, raw: str, out: SplAnalysis) -> bool:
    value = _unquote(raw)
    if not value:
        return False
    if "$" in value:
        out.dynamic = True
        return key == "index"
    edge_type, target = _TERM_TARGETS[key]
    out.refs.add((edge_type, target, value, any(c in value for c in "*?")))
    return key == "index"


# --- commands -----------------------------------------------------------------------------

GENERATING = {
    "tstats",
    "mstats",
    "metadata",
    "metasearch",
    "inputlookup",
    "inputcsv",
    "makeresults",
    "rest",
    "datamodel",
    "pivot",
    "from",
    "savedsearch",
    "loadjob",
    "dbinspect",
    "eventcount",
    "dbxquery",
    "mcatalog",
    "gentimes",
    "union",
    "multisearch",
    "set",
    "search",
}


def _rest_endpoint(args: str, out: SplAnalysis) -> None:
    """``| rest <path> [options]``: the endpoint it reads (the path may carry a query
    string, so it is not told apart from options by "=" alone)."""
    from .rest_endpoints import endpoint_key

    for t in _tokens(args):
        value = _unquote(t)
        if not (value.startswith("/") or "=" not in value.split("?", 1)[0]):
            continue
        if value in ("(", ")"):
            continue
        if "$" in value or "`" in value:
            out.dynamic = True
            return
        if key := endpoint_key(value):
            out.rest_endpoints.add(key)
            out.refs.add(("reads", "restEndpoint", key, False))
        return


def _positional(args: str) -> list[str]:
    """Arguments that are not ``key=value`` options."""
    return [_unquote(t) for t in _tokens(args) if "=" not in t and t not in ("(", ")")]


def _options(args: str) -> dict[str, str]:
    opts = {}
    for t in _tokens(args):
        m = _TERM.match(t)
        if m and m.group(2) == "=":
            opts[m.group(1).lower()] = _unquote(m.group(3))
    return opts


_DATAMODEL_MODES = {"search", "flat", "acceleration_search", "summariesonly"}
_SUMMARIES_ONLY = re.compile(r"\bsummariesonly\s*=\s*\"?(t|true|1)\b", re.I)
_DATAMODEL_ARG = re.compile(r"datamodel\s*[=:]\s*\"?([\w.-]+)", re.I)
# from <kind>:<name>, the name quoted when it has spaces (savedsearch:"Web - Errors").
_FROM_ARG = re.compile(
    r"^\s*(datamodel|lookup|inputlookup|savedsearch)\s*:\s*(\"(?:[^\"\\]|\\.)*\"|[^\s\"|]+)", re.I
)


def _command(name: str, args: str, out: SplAnalysis) -> None:
    def ref(edge: str, target: str, value: str | None) -> None:
        if not value:
            return
        if "$" in value:
            out.dynamic = True
            return
        out.refs.add((edge, target, value, False))

    def model(path: str | None, dataset: str | None = None) -> None:
        """A data model read, with the dataset when the search names one."""
        if not path:
            return
        path = path.strip("\"'")
        if dataset and "$" not in dataset and "." not in path:
            path = f"{path}.{dataset.strip(chr(34))}"
        ref("reads", "dataModel", path.split(".")[0])
        if "." in path and "$" not in path:
            out.datasets.add(path)

    def from_dataset(text: str) -> None:
        """<kind>:<name>, as | from and | union name a dataset."""
        m = _FROM_ARG.match(text)
        if m:
            kind, value = m.group(1).lower(), _unquote(m.group(2))
            if kind == "datamodel":
                model(value)
            elif kind in ("lookup", "inputlookup"):
                ref("reads", "lookup", value)
            else:
                ref("reads", "savedSearch", value)

    if name == "search":
        _search_terms(args, out)
    elif name in (
        "tstats",
        "mstats",
        "mcatalog",  # | mcatalog values(metric_name) WHERE index=em_metrics
        "metadata",
        "metasearch",
        "eventcount",
        "dbinspect",
    ):
        _search_terms(re.sub(r"(?i)\b(from|by|groupby)\b.*?(?=\bwhere\b|$)", " ", args), out)
        only = name == "tstats" and _SUMMARIES_ONLY.search(args)
        for m in _DATAMODEL_ARG.finditer(args):
            model(m.group(1).rstrip("."))
            if only and "$" not in m.group(1):
                out.summaries_only.add(m.group(1).strip("\"'").split(".")[0])
            # where nodename=Root.Child: a dataset below the one in from datamodel=
            node = _options(args).get("nodename")
            if node and "$" not in node:
                out.datasets.add(f"{m.group(1).split('.')[0]}.{node}")
        if name == "metadata" or name == "eventcount":
            # index= is a search term above too; a wildcard one (index=*, index=web*) is a
            # pattern there and must not come back as an exact index name.
            index = _options(args).get("index")
            if index and not any(c in index for c in "*?"):
                ref("reads", "index", index)
    elif name == "rest":
        _rest_endpoint(args, out)
    elif name in ("datamodel", "pivot"):
        pos = _positional(args)
        second = pos[1] if len(pos) > 1 else None
        if second and second.lower() in _DATAMODEL_MODES:
            second = None  # | datamodel Model search: no dataset named
        model(pos[0] if pos else None, second)
        if (
            name == "datamodel"
            and pos
            and "$" not in pos[0]
            # the mode word, or the summariesonly=true option of the search modes
            and (
                any(p.lower() == "summariesonly" for p in pos[1:3]) or _SUMMARIES_ONLY.search(args)
            )
        ):
            out.summaries_only.add(pos[0].strip("\"'").split(".")[0])
    elif name == "from":
        from_dataset(args)
    elif name == "union":
        # | union datamodel:X savedsearch:Y [search ...]: each named dataset as | from reads
        # it (the subsearches are followed with the pipeline).
        for t in _tokens(args):
            from_dataset(t)
    elif name == "sendalert":
        # | sendalert <action> param.<name>=...: runs the alert action as a configured
        # action.<name> does (knowledge._action_lineage), with what risk and notable write.
        pos = _positional(args)
        action = pos[0] if pos else None
        ref("triggers", "adaptiveResponseAction", action)
        if action in ("risk", "notable"):
            ref("writes", "index", _options(args).get("param.index") or action)
    elif name == "lookup":
        pos = _positional(args)
        ref("uses", "lookup", pos[0] if pos else None)
    elif name == "inputlookup":
        pos = _positional(re.split(r"(?i)\bwhere\b", args)[0])
        ref("reads", "lookup", pos[0] if pos else None)
    elif name == "outputlookup":
        pos = _positional(args)
        ref("writes", "lookup", pos[0] if pos else None)
    elif name in ("collect", "mcollect"):
        ref(
            "writes",
            "index",
            _options(args).get("index") or ("summary" if name == "collect" else None),
        )
    elif name == "dbxquery":
        opts = _options(args)
        conn = opts.get("connection")
        ref("uses", "dbConnection", conn)
        if conn and "$" not in conn:
            for t in [opts["table"]] if opts.get("table") else _sql_tables(opts.get("query")):
                ref("reads", "externalTable", f"{conn}/{t}")
    elif name == "dbxoutput":
        ref("writes", "dbOutput", _options(args).get("output"))
    elif name == "dbxlookup":
        ref("uses", "dbLookup", _options(args).get("lookup"))
    elif name in ("fit", "apply", "summary"):
        # MLTK: fit <Algorithm> ... into [app:]<model> trains the model, apply [app:]<model>
        # applies it, summary [app:]<model> shows it (mltk.py).
        from .mltk import first_arg, fit_target

        # (a $token$ model is no name: model_name drops it)
        model = fit_target(args)[1] if name == "fit" else first_arg(args)
        edge = {"fit": "writes", "apply": "reads", "summary": "uses"}[name]
        ref(edge, "mltkModel", model)
    elif name == "savedsearch":
        pos = _positional(args)
        ref("reads", "savedSearch", pos[0] if pos else None)
    elif name == "loadjob":
        spec = _options(args).get("savedsearch")
        if spec:
            # user:app:name, the name free to hold colons ("Web: Errors"); or a bare name.
            parts = spec.split(":", 2)
            ref("reads", "savedSearch", parts[2] if len(parts) == 3 else spec)


def analyze(
    spl: str | None,
    resolve_macro: MacroResolver | None = None,
    *,
    fragment: bool = False,
) -> SplAnalysis:
    """Analyze an SPL string.

    ``fragment`` marks SPL that is not a complete search (macro bodies, eventtype
    searches, data model constraints, dashboard post-process searches): a missing
    index there is expected and is not reported, and one that starts with a command
    (``stats count by host``) runs it, as a subsearch does.
    """
    out = SplAnalysis()
    if not spl or not spl.strip():
        return out
    expanded, used, unresolved = expand_macros(
        spl, resolve_macro, unresolved_mark=f" {_UNRESOLVED} "
    )
    base_unresolved = _UNRESOLVED in _base_clause(expanded)
    expanded = expanded.replace(_UNRESOLVED, " ")
    out.macros = list(dict.fromkeys(used))
    for m in used:
        out.refs.add(("uses", "macro", m, False))
    out.unresolved_macros = list(dict.fromkeys(unresolved))
    if "$dynamic$" in expanded:
        out.dynamic = True
        expanded = expanded.replace("$dynamic$", " ")
    if fragment:
        expanded = as_pipeline(expanded)
    _analyze_pipeline(expanded, out, fragment=fragment, base_unresolved=base_unresolved)
    from .spl_fields import analyze_fields  # imports helpers from this module

    out.fields = analyze_fields(expanded)
    return out


# What an unresolved macro becomes while analysing, until the base search is looked at.
_UNRESOLVED = "\x00"


def _base_clause(spl: str) -> str:
    """The base search's own terms (no subsearches): "" when the SPL starts with a pipe."""
    text = spl.strip()
    if text.startswith("|"):
        return ""
    segments = split_top(text, "|")
    return _subsearches(segments[0])[0] if segments else ""


_COMMAND_NAME = re.compile(r"^[a-z_][a-z0-9_]*\Z")

# Commands that run their [ ... ] on the results so far: it is not a search of its own.
ON_RESULTS = frozenset({"appendpipe", "foreach"})


def command_and_args(segment: str) -> tuple[str, str]:
    """A pipeline segment's command name (lower case) and its arguments. The name ends
    at any whitespace: a newline or a tab as much as a space."""
    parts = segment.split(maxsplit=1)
    if not parts:
        return "", ""
    return parts[0].lower(), parts[1] if len(parts) > 1 else ""


def as_pipeline(spl: str) -> str:
    """``spl`` with the leading pipe Splunk assumes when it starts with a known command
    (other than ``search``) instead of search terms: a subsearch, a macro body or a
    dashboard post-process search such as ``inputlookup bad_ips.csv | fields ip`` or
    ``stats count by host`` runs that command."""
    from .spl_fields import COMMANDS  # the field analysis knows the most commands

    text = spl.lstrip()
    name = command_and_args(text)[0]
    if name != "search" and name in COMMANDS:
        return "| " + text
    return spl


def _analyze_pipeline(
    spl: str, out: SplAnalysis, *, fragment: bool, base_unresolved: bool = False
) -> None:
    """``base_unresolved``: the base search had a macro that could not be expanded, which
    may well name the index."""
    text = spl.strip()
    starts_with_pipe = text.startswith("|")
    segments = split_top(text[1:] if starts_with_pipe else text, "|")
    for n, segment in enumerate(segments):
        body, subs = _subsearches(segment)
        stripped = body.strip()
        name, rest = command_and_args(stripped)
        on_results = name in ON_RESULTS and (n > 0 or starts_with_pipe)
        for sub in subs:
            # appendpipe and foreach work on results: no index to name there
            _analyze_pipeline(as_pipeline(sub), out, fragment=on_results)
        if not stripped:
            continue
        if n == 0 and not starts_with_pipe:
            # A base search: "search" is optional.
            clause = rest if name == "search" else stripped
            # Only this clause's own terms say where it reads: not a subsearch's.
            own = SplAnalysis()
            has_index = _search_terms(clause, own)
            out.refs |= own.refs
            out.dynamic |= own.dynamic
            uses_knowledge = any(r[1] in ("eventtype", "tag") for r in own.refs)
            if (
                not has_index
                and not fragment
                and not uses_knowledge
                and not out.dynamic
                and not base_unresolved
            ):
                out.implicit_index = True
        else:
            if _COMMAND_NAME.match(name):
                out.commands.add(name)
            _command(name, rest, out)


# --- costly patterns ------------------------------------------------------------------------

_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
# A term or value starting with a wildcard (*error, host=*web): the index cannot narrow it.
_LEADING_WILDCARD = re.compile(r"(?:^|[\s(=])\*[^\s*()=|]")
# Commands that aggregate regardless of order (not streamstats: it needs its order).
_AGGREGATING = frozenset({"stats", "chart", "timechart", "top", "rare"})


def costly_patterns(spl: str | None) -> list[str]:
    """Patterns that make a search do far more work than it needs, in words: a term that
    starts with a wildcard in the base search, join/append/appendcols with a subsearch,
    transaction, a "| search" right after the base search (its terms belong there), and
    dedup or sort before stats. Quoted strings and subsearches are not taken for terms;
    "| search" after other commands (filtering results) is fine."""
    text = strip_comments(spl or "").strip()
    if not text:
        return []
    piped = text.startswith("|")
    segments = split_top(text[1:] if piped else text, "|")
    parts = [_subsearches(seg) for seg in segments]
    names = [command_and_args(body.strip())[0] for body, _ in parts]
    found: list[str] = []
    if not piped:
        name, rest = command_and_args(parts[0][0].strip())
        clause = rest if name == "search" else parts[0][0]
        if _LEADING_WILDCARD.search(_QUOTED.sub(' "" ', clause)):
            found.append(
                "a term starting with a wildcard in the base search (the index cannot help)"
            )
    joins = sorted(
        {
            n
            for i, (n, (_, subs)) in enumerate(zip(names, parts))
            if n in ("join", "append", "appendcols") and subs and (i or piped)
        }
    )
    if joins:
        found.append(f"{', '.join(joins)} with a subsearch (limited and run separately)")
    if "transaction" in names[0 if piped else 1 :]:
        found.append("transaction (holds events in memory: stats by the same fields is cheaper)")
    if not piped and len(names) > 1 and names[1] == "search":
        found.append('"| search" right after the base search (put its terms in the base search)')
    first_agg = next((i for i, n in enumerate(names) if n in _AGGREGATING and (i or piped)), None)
    if first_agg is not None:
        before = sorted(
            {n for n in names[1 if not piped else 0 : first_agg] if n in ("dedup", "sort")}
        )
        if before:
            found.append(
                f"{' and '.join(before)} before {names[first_agg]} "
                "(work the aggregation does not need)"
            )
    return found
