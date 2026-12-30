"""Streaming metric alerts (metric_alerts.conf, Splunk 8.0 and later): REST
``/servicesNS/-/-/alerts/metric_alerts``, GET only. Each alert is kept with the metric
indexes it reads, its dimension filter and group-by fields, its condition (an eval
expression), its trigger settings and the NAMES of the alert actions it runs. The
actions' own settings (``action.<name>.<param>``: recipients, webhook URLs, keys) are
never read into the catalog, nor hashed: an action is kept by name only.

Where the endpoint is not there (no metric alerts on this Splunk, a Splunk Cloud stack
that does not offer it) or the account may not read it, the part is skipped quietly,
as other optional parts are."""

from __future__ import annotations

import re
from typing import Any

from ...fingerprint import fingerprint
from ...hidden_text import has_hidden_chars
from ...model import ExtractResult
from ...splunk_rest import as_bool, iter_entries
from .common import NS, Ctx, add_ko, content, ref, split_list

ENDPOINT = f"{NS}/alerts/metric_alerts"

_MAX_TEXT = 4000  # a filter or condition longer than this is cut (and says so)
_MAX_LIST = 100
# An action's on/off flag: action.<name> (never action.<name>.<param>).
_ACTION_FLAG = re.compile(r"^action\.([A-Za-z0-9_][A-Za-z0-9_-]{0,99})$")
_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,199}$")
# A metric index as metric_alerts.conf may name it: a name or a wildcard (metrics_*).
_INDEX = re.compile(r"^[A-Za-z0-9_*][A-Za-z0-9_.:*-]{0,199}$")
# A Splunk time span: 5m, 1h, 30s, 2d (or a number of seconds).
_SPAN = re.compile(r"^\d{1,9}\s*[a-z]{0,8}$", re.IGNORECASE)
# trigger.threshold: a count of evaluations, optionally "in" a period ("3 in 5m").
_THRESHOLD = re.compile(r"^(\d{1,6})(?:\s*(?:in|,|/)\s*(\d{1,9}\s*[a-z]{0,8}))?$", re.IGNORECASE)
_MODES = ("once", "always")


def _text(v: Any) -> tuple[str | None, bool]:
    """A filter or condition as written (None when unset or holding hidden characters),
    and whether it was cut."""
    if not isinstance(v, str) or not v.strip() or has_hidden_chars(v):
        return None, False
    t = v.strip()
    return (t[:_MAX_TEXT], True) if len(t) > _MAX_TEXT else (t, False)


def _names(v: Any) -> list[str]:
    return [n for n in split_list(v) if _NAME.match(n)][:_MAX_LIST]


def _indexes(v: Any) -> tuple[list[str], int]:
    """The metric indexes an alert names (wildcards kept as written) and how many other
    values it holds that cannot be read as an index name (counted, not kept)."""
    values = split_list(v)
    kept = [n for n in values if _INDEX.match(n)]
    return kept[:_MAX_LIST], len(values) - len(kept)


def is_pattern(name: str) -> bool:
    return "*" in name


def _span(v: Any) -> str | None:
    t = str(v).strip() if v is not None else ""
    return t if t and t != "0" and _SPAN.match(t) else None


def _int(v: Any) -> int | None:
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def action_names(c: dict[str, Any]) -> list[str]:
    """The alert actions an alert runs, by name: those in ``actions`` and those switched on
    by ``action.<name> = 1``. Nothing else of an action is looked at."""
    names = list(_names(c.get("actions")))
    for k, v in c.items():
        m = _ACTION_FLAG.match(k)
        if m and as_bool(v) and m.group(1) not in names:
            names.append(m.group(1))
    return sorted(names)[:_MAX_LIST]


def trigger(c: dict[str, Any]) -> dict[str, Any]:
    """Trigger settings: the threshold (a count of evaluations, and the period they fall
    in where it says one), suppression, expiry and per-group settings."""
    out: dict[str, Any] = {}
    raw = str(c.get("trigger.threshold") or "").strip()
    if m := _THRESHOLD.match(raw):
        out["thresholdCount"] = int(m.group(1))
        if m.group(2):
            out["thresholdPeriod"] = m.group(2).replace(" ", "")
    elif raw.lower() in _MODES:
        out["thresholdMode"] = raw.lower()
    if (period := _span(c.get("trigger.period"))) and "thresholdPeriod" not in out:
        out["thresholdPeriod"] = period
    if s := _span(c.get("trigger.suppress")):
        out["suppress"] = s
    if x := _span(c.get("trigger.expires")):
        out["expires"] = x
    if (n := _int(c.get("trigger.max_tracked"))) is not None:
        out["maxTracked"] = n
    for key, name in (
        ("trigger.evaluation_per_group", "evaluationPerGroup"),
        ("trigger.action_per_group", "actionPerGroup"),
    ):
        if c.get(key) not in (None, ""):
            out[name] = as_bool(c.get(key))
    return out


def settings(c: dict[str, Any]) -> dict[str, Any]:
    """The kept settings of one metric alert's REST content."""
    filter_, filter_cut = _text(c.get("filter"))
    condition, condition_cut = _text(c.get("condition"))
    indexes, unread = _indexes(c.get("metric_indexes"))
    props: dict[str, Any] = {
        "metricIndexes": indexes or None,
        # values of metric_indexes that are not an index name or wildcard (left out)
        "unreadIndexes": unread or None,
        "filter": filter_,
        "groupby": _names(c.get("groupby")) or None,
        "condition": condition,
        "trigger": trigger(c) or None,
        "actions": action_names(c),
        "truncated": [k for k, cut in (("filter", filter_cut), ("condition", condition_cut)) if cut]
        or None,
    }
    return {k: v for k, v in props.items() if v is not None}


def _hashed(c: dict[str, Any]) -> dict[str, Any]:
    """What the fingerprint covers: every setting but the actions' own (by name only)."""
    return {k: v for k, v in c.items() if not k.startswith("action.") or _ACTION_FLAG.match(k)}


def extract_metric_alerts(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, ENDPOINT):
        c = content(e)
        label, _ = _text(c.get("label"))
        ent = add_ko(
            ctx,
            out,
            "metricAlert",
            e,
            display_name=label if label and label != e["name"] else None,
            properties=settings(c),
            fingerprinted=False,
        )
        if fp := fingerprint("metricAlert", _hashed(c)):
            ent["fingerprint"] = fp
        props = ent.get("properties") or {}
        for index in props.get("metricIndexes") or []:
            out.refs.append(ref(ent["id"], "index", index, "reads", pattern=is_pattern(index)))
        for action in props.get("actions") or []:
            out.refs.append(ref(ent["id"], "adaptiveResponseAction", action, "triggers"))
        n += 1
    return n
