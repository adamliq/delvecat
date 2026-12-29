"""What changed between builds, and the open findings: for the REST endpoint
(/services/delvecat/catalog ?builds, ?changes, ?findings) and the offline CLI commands
``changes`` and ``findings``.

Read only, from the bundle's own sections (changes, changeHistory, health,
resolvedFindings) and, for acknowledgements, the app's delvecat_acks collection (or an
export of it). Changes over several builds are combined the way the Changes page does it:
added then removed is nothing; removed and added again, or changed in several builds, is
modified; a setting changed twice shows its first before and its last after.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from .compat import UTC, parse_iso

SEVERITY = {"warning": 1, "critical": 2}


class ReportError(ValueError):
    pass


def _when(text: str) -> datetime:
    """An ISO date or date-time; one without an offset is UTC."""
    t = parse_iso(text)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


# --- builds and changes --------------------------------------------------------------------


def builds(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """The changes of this build and the earlier ones kept, newest first (as the Changes
    page's buildChanges)."""
    c = bundle.get("changes")
    if not c:
        return []
    out = [{**c, "generatedAt": bundle.get("generatedAt")}]
    out += [h for h in bundle.get("changeHistory") or [] if h.get("generatedAt")]
    return out


def points(steps: list[dict[str, Any]]) -> list[str]:
    """The times a catalog can be compared at, newest first: point i is after build i;
    the last point is before the oldest build kept."""
    if not steps:
        return []
    return [str(b["generatedAt"]) for b in steps] + [str(steps[-1]["previousGeneratedAt"])]


def build_list(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """The kept builds, newest first: when each was made and how much it changed."""
    steps = builds(bundle)
    out = []
    for n, b in enumerate(steps):
        out.append(
            {
                "n": n,
                "generatedAt": b["generatedAt"],
                "previousGeneratedAt": b["previousGeneratedAt"],
                "added": len(b.get("added") or []),
                "modified": len(b.get("modified") or []),
                "removed": len(b.get("removed") or []),
            }
        )
    if steps:
        out.append({"n": len(steps), "generatedAt": steps[-1]["previousGeneratedAt"]})
    return out


def _point(value: str | None, pts: list[str], default: int, what: str) -> int:
    """A point by number (builds back from the latest) or by its generatedAt."""
    if value in (None, ""):
        return default
    v = str(value).strip()
    if v.isdigit():
        n = int(v)
        if n >= len(pts):
            raise ReportError(
                f"{what} must be 0 to {len(pts) - 1}: {len(pts) - 1} builds are kept."
            )
        return n
    if v in pts:
        return pts.index(v)
    try:
        at = _when(v)
    except ValueError:
        raise ReportError(f"{what} must be a number of builds back or a generatedAt.") from None
    for i, p in enumerate(pts):
        try:
            if _when(p) == at:
                return i
        except ValueError:
            continue
    raise ReportError(f"No kept build was made at {v}: ask ?builds=1 for the ones kept.")


def _list_change(r: dict[str, Any]) -> tuple[list[Any], list[Any]] | None:
    if "added" in r or "removed" in r:
        return list(r.get("added") or []), list(r.get("removed") or [])

    def as_list(v: Any) -> list[Any] | None:
        if v is None:
            return []
        if isinstance(v, list):
            return v
        if isinstance(v, str) and v.startswith("[") and v.endswith("]"):
            try:
                x = json.loads(v)
            except ValueError:
                return None
            return x if isinstance(x, list) else None
        return None

    a, b = as_list(r.get("before")), as_list(r.get("after"))
    if a is None or b is None:
        return None
    if not isinstance(r.get("before"), (list, str)) and not isinstance(r.get("after"), (list, str)):
        return None
    was, now = {str(x) for x in a}, {str(x) for x in b}
    return [x for x in b if str(x) not in was], [x for x in a if str(x) not in now]


def combine(steps: list[dict[str, Any]], to: int, frm: int) -> dict[str, Any]:
    """What changed between point ``frm`` (older) and point ``to`` (newer), as one
    difference (as the Changes page's combineChanges and combineRelationships)."""
    if not (frm > to >= 0) or frm > len(steps):
        raise ReportError("from must be further back than to (from=1 is the latest build).")
    track: dict[str, dict[str, Any]] = {}
    removed_info: dict[str, dict[str, Any]] = {}
    counts: dict[str, dict[str, int]] = {}
    net: dict[tuple[str, str, str], str] = {}
    any_rel = False

    def note(oid: str, kind: str, step: dict[str, Any]) -> None:
        t = track.get(oid)
        if t is None:
            t = track[oid] = {"first": kind, "last": kind, "rows": {}, "partial": False}
            t["readded"] = False
        else:
            if t["last"] == "removed" and kind == "added":
                t["readded"] = True
            t["last"] = kind
        if kind != "modified":
            return
        rows = (step.get("details") or {}).get(oid)
        if rows is None:
            t["partial"] = True
        for r in rows or []:
            had = t["rows"].get(r["key"])
            nxt: dict[str, Any] = {
                "key": r["key"],
                "before": had["before"] if had else r.get("before"),
                "after": r.get("after"),
            }
            items = _list_change(r)
            if items is not None:
                add = [str(x) for x in (had or {}).get("added") or []]
                rem = [str(x) for x in (had or {}).get("removed") or []]
                for x in map(str, items[0]):
                    if x in rem:
                        rem.remove(x)
                    elif x not in add:
                        add.append(x)
                for x in map(str, items[1]):
                    if x in add:
                        add.remove(x)
                    elif x not in rem:
                        rem.append(x)
                nxt["added"], nxt["removed"] = sorted(add), sorted(rem)
            t["rows"][r["key"]] = nxt

    for s in reversed(steps[to:frm]):  # oldest first
        for r in s.get("removed") or []:
            note(r["id"], "removed", s)
            removed_info[r["id"]] = r
        for oid in s.get("added") or []:
            note(oid, "added", s)
        for oid in s.get("modified") or []:
            note(oid, "modified", s)
        rel = s.get("relationships")
        if rel:
            any_rel = True
            for t, c in (rel.get("counts") or {}).items():
                x = counts.setdefault(t, {"added": 0, "removed": 0})
                x["added"] += c.get("added") or 0
                x["removed"] += c.get("removed") or 0
            for state in ("added", "removed"):
                for link in rel.get(state) or []:
                    k = (link["from"], link["type"], link["to"])
                    if k in net and net[k] != state:
                        del net[k]
                    else:
                        net[k] = state

    added: list[str] = []
    modified: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for oid, t in track.items():
        at_start, at_end = t["first"] != "added", t["last"] != "removed"
        if not at_start and at_end:
            added.append(oid)
        elif at_start and not at_end:
            removed.append(removed_info[oid])
        elif at_start and at_end:
            rows = [
                r
                for r in t["rows"].values()
                if (
                    len(r.get("added") or []) + len(r.get("removed") or []) > 0
                    if "added" in r
                    else json.dumps(r.get("before"), sort_keys=True)
                    != json.dumps(r.get("after"), sort_keys=True)
                )
            ]
            if not rows and not t["partial"] and not t["readded"]:
                continue
            m: dict[str, Any] = {"id": oid, "settings": rows}
            if t["partial"]:
                m["partial"] = True
            if t["readded"]:
                m["readded"] = True
            modified.append(m)
    out: dict[str, Any] = {
        "from": steps[frm - 1]["previousGeneratedAt"],
        "to": steps[to]["generatedAt"],
        "builds": frm - to,
        "added": added,
        "modified": modified,
        "removed": removed,
    }
    if any_rel:
        out["relationships"] = {
            "counts": counts,
            "added": [dict(zip(("from", "type", "to"), k)) for k, s in net.items() if s == "added"],
            "removed": [
                dict(zip(("from", "type", "to"), k)) for k, s in net.items() if s == "removed"
            ],
        }
    return out


def change_rows(
    bundle: dict[str, Any], frm: str | None = None, to: str | None = None
) -> dict[str, Any]:
    """The combined changes as one row per object (added, modified or removed), with its
    type and name, and the settings that changed for a modified one."""
    steps = builds(bundle)
    if not steps:
        raise ReportError("This catalog has no changes: it was built without --previous.")
    pts = points(steps)
    t = _point(to, pts, 0, "to")
    f = _point(frm, pts, t + 1, "from")
    c = combine(steps, t, f)
    by_id = {e["id"]: e for e in bundle.get("entities") or []}

    def describe(oid: str) -> dict[str, Any]:
        e = by_id.get(oid) or {}
        return {k: e[k] for k in ("type", "name", "instance", "app") if e.get(k) is not None}

    rows: list[dict[str, Any]] = [{"change": "added", "id": i, **describe(i)} for i in c["added"]]
    for m in c["modified"]:
        rows.append({"change": "modified", **m, **describe(m["id"])})
    for r in c["removed"]:
        rows.append({"change": "removed", **{k: v for k, v in r.items() if v is not None}})
    rel = c.get("relationships")
    return {
        "from": c["from"],
        "to": c["to"],
        "builds": c["builds"],
        "counts": {
            "added": len(c["added"]),
            "modified": len(c["modified"]),
            "removed": len(c["removed"]),
        },
        **({"relationships": rel["counts"]} if rel else {}),
        "rows": rows,
    }


# --- findings ------------------------------------------------------------------------------


def _worse(ack: dict[str, Any], status: str) -> bool:
    """Whether the finding got worse since it was acknowledged. An acknowledgement that
    records no (known) status is never taken as worse, as in the web page's isHandled."""
    was = SEVERITY.get(str(ack.get("status")))
    return was is not None and SEVERITY.get(status, 0) > was


def _handled(ack: dict[str, Any] | None, status: str, now: datetime) -> bool:
    """As the web page's isHandled: accepted, or snoozed until a time not yet passed, and
    not got worse since."""
    if not ack:
        return False
    if _worse(ack, status):
        return False
    if ack.get("state") == "accepted":
        return True
    try:
        return bool(ack.get("until")) and _when(str(ack["until"])) > now
    except ValueError:
        return False


def _ack_state(ack: dict[str, Any] | None, status: str, now: datetime) -> str | None:
    if not ack:
        return None
    if not _handled(ack, status, now):
        if _worse(ack, status):
            return "worse since acknowledged"
        return "snooze ended"
    return "accepted" if ack.get("state") == "accepted" else "snoozed"


def _owner_of(e: dict[str, Any]) -> list[str]:
    a = e.get("annotations") or {}
    return [x for x in [e.get("owner"), *(a.get("owners") or [])] if x]


def finding_rows(
    bundle: dict[str, Any],
    params: dict[str, str],
    acks: list[dict[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Open findings, filtered: severity (at least: warning or critical), owner (the
    Splunk owner or an owner team), app, instance, check (comma-separated), since (first
    seen at or after), type, and acknowledged=0 (leave out findings an acknowledgement
    handles); and the findings this build resolved, filtered the same way. A resolved
    finding's instance and owner are those of its object in this build; for an object
    this build no longer has, the instance comes from its id and the owner is not known,
    so an owner filter leaves it out."""
    now = now or datetime.now(UTC)
    severity = (params.get("severity") or "").strip().lower()
    if severity and severity not in SEVERITY:
        raise ReportError("severity must be warning or critical.")
    least = SEVERITY.get(severity, 1)
    checks = set(filter(None, (params.get("check") or "").split(",")))
    types = set(filter(None, (params.get("type") or "").split(",")))
    owner, app, instance = params.get("owner"), params.get("app"), params.get("instance")
    since = None
    if params.get("since"):
        try:
            since = _when(params["since"])
        except ValueError:
            raise ReportError("since must be an ISO date or date-time.") from None
    handled_too = params.get("acknowledged", "1") != "0"
    by_key = {(a.get("entity"), a.get("check")): a for a in acks or []}

    def keep(e: dict[str, Any], check: str, status: str, first: str | None) -> bool:
        if SEVERITY.get(status, 0) < least:
            return False
        if checks and check not in checks:
            return False
        if types and e.get("type") not in types:
            return False
        if instance and e.get("instance") != instance:
            return False
        if app and e.get("app") != app:
            return False
        if owner and owner not in _owner_of(e):
            return False
        if since is not None:
            try:
                if not first or _when(first) < since:
                    return False
            except ValueError:
                return False
        return True

    rows: list[dict[str, Any]] = []
    for e in bundle.get("entities") or []:
        for c in (e.get("health") or {}).get("checks") or []:
            status = c.get("status")
            if status not in SEVERITY or not keep(e, c["check"], status, c.get("since")):
                continue
            ack = by_key.get((e["id"], c["check"]))
            state = _ack_state(ack, status, now)
            handled = _handled(ack, status, now)
            if handled and not handled_too:
                continue
            row = {
                "id": e["id"],
                "type": e.get("type"),
                "name": e.get("name"),
                "instance": e.get("instance"),
                "app": e.get("app"),
                "check": c["check"],
                "severity": status,
                "message": c.get("message"),
                "since": c.get("since"),
                # The key the Health and Checks pages explain the check and its fix under.
                "advice": c["check"],
                "ack": state,
                "handled": handled,
            }
            if ack and ack.get("until"):
                row["ackUntil"] = ack["until"]
            rows.append({k: v for k, v in row.items() if v is not None})
    rows.sort(key=lambda r: (-SEVERITY[r["severity"]], r["check"], r["id"]))
    resolved = []
    now_by_id = {e["id"]: e for e in bundle.get("entities") or []}
    instance_ids = sorted(
        {str(i["id"]) for i in bundle.get("instances") or [] if i.get("id")}
        | {str(e["instance"]) for e in now_by_id.values() if e.get("instance")},
        key=len,
        reverse=True,  # the longest first, where one id starts another
    )
    for r in bundle.get("resolvedFindings") or []:
        cur = now_by_id.get(r["id"])
        inst = (cur or {}).get("instance") or next(
            (i for i in instance_ids if str(r["id"]).startswith(i + ":")), None
        )
        e = {**r, "instance": inst, "owner": (cur or {}).get("owner")}
        if cur and cur.get("annotations"):
            e["annotations"] = cur["annotations"]
        if keep(e, r["check"], r.get("status", ""), r.get("since")):
            resolved.append({**r, "severity": r.get("status")})
    return {"rows": rows, "resolved": resolved}


def open_at_least(rows: list[dict[str, Any]], severity: str) -> int:
    """Findings at or above this severity that no acknowledgement handles."""
    least = SEVERITY[severity]
    return sum(1 for r in rows if SEVERITY.get(r["severity"], 0) >= least and not r.get("handled"))


# --- output ------------------------------------------------------------------------------


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return str(v)


def _settings_text(rows: list[dict[str, Any]]) -> str:
    out = []
    for r in rows:
        if "added" in r:
            parts = [f"+{x}" for x in r.get("added") or []] + [
                f"-{x}" for x in r.get("removed") or []
            ]
            out.append(f"{r['key']}: {', '.join(parts)}")
        else:
            out.append(f"{r['key']}: {_cell(r.get('before'))} -> {_cell(r.get('after'))}")
    return "; ".join(out)


CHANGE_COLUMNS = ["change", "type", "name", "instance", "app", "id", "settings"]
FINDING_COLUMNS = [
    "severity", "check", "type", "name", "instance", "app", "id", "since", "ack", "message",
]  # fmt: skip


def _flat(row: dict[str, Any], cols: list[str]) -> list[str]:
    return [
        _settings_text(row["settings"])
        if c == "settings" and row.get("settings")
        else _cell(row.get(c))
        for c in cols
    ]


# What a spreadsheet would run as a formula at the start of a cell: =, +, -, @, and a
# tab or carriage return before one (code points 9 and 13).
_FORMULA_START = {ord("="), ord("+"), ord("-"), ord("@"), 9, 13}


def _csv_safe(v: str) -> str:
    """A CSV cell spreadsheets show as text: one that starts like a formula gets a ' first
    (the rule of cli._csv_safe)."""
    return "'" + v if v and ord(v[0]) in _FORMULA_START else v


def to_csv(rows: list[dict[str, Any]], cols: list[str]) -> str:
    buf = io.StringIO()
    # QUOTE_ALL: before Python 3.12 the writer leaves a cell holding a lone carriage
    # return unquoted when the line ends in a newline, which breaks the row on reading.
    w = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_ALL)
    w.writerow(cols)
    for r in rows:
        # A cell that a spreadsheet would run as a formula is quoted with a leading '.
        w.writerow([_csv_safe(v) for v in _flat(r, cols)])
    return buf.getvalue()


def _md_cell(v: str) -> str:
    # One line per row: line breaks and other control characters become spaces.
    v = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in v)
    return v.replace("|", "\\|")


def to_markdown(rows: list[dict[str, Any]], cols: list[str], title: str) -> str:
    lines = [f"# {title}", ""]
    if not rows:
        return "\n".join([*lines, "None.", ""])
    lines.append("| " + " | ".join(cols) + " |")
    lines.append("|" + "---|" * len(cols))
    for r in rows:
        lines.append("| " + " | ".join(_md_cell(v) for v in _flat(r, cols)) + " |")
    return "\n".join([*lines, ""])
