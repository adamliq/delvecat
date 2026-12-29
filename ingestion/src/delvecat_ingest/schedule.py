"""The app's two scheduled reports, written for the Build page by ``/delvecat/schedule``.

Both reports are owned by ``nobody``, so Splunk runs them as its system user. If a
publisher could write their search text, they could run any search with the system
user's rights. So publishers never write the search: they send the options the Build page
offers (on or off, when, and the build or import options), this module checks each one and
writes the search itself, always ``| delvecatbuild ...`` (optionally sending the catalog on
with ``send=true | collect index=...``, and how: relay, force, keepalive) or
``| delvecatimport ...``. The searches it writes are the ones the Build page wrote before
(web/src/lib/splunkBuild.ts ``buildSearch`` and importSchedule.ts ``importSearch``); tests
keep the two the same.

Only these two reports are ever written, and only their schedule, search and on/off.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from .connectors.splunk.acs_allowlists import valid_stack
from .exchange import HOST_NAME, INDEX_NAME, MAX_EXPANDED, MAX_PARTS
from .rsyslog import MAX_FILES, RSYSLOG_PATH
from .sending import KEEP_ALIVE_DAYS, MAX_KEEP_ALIVE

BUILD_REPORT = "Licoryx Delvecat - scheduled build"
IMPORT_REPORT = "Licoryx Delvecat - scheduled import"
REPORTS = {"build": BUILD_REPORT, "import": IMPORT_REPORT}

INSTANCE = re.compile(r"^[A-Za-z0-9_-]{1,200}$")
# No $ in the address: see _clean.
WEB_URL = re.compile(r"^https?://[^\s$`]{1,2000}$")
# What a field-discovery index may be (letters, digits, _ - and * wildcards).
FIELD_INDEX = re.compile(r"^[A-Za-z0-9_*-]{1,80}$")
MAX_TIMEOUT = 86400
MAX_TEXT = 200


class ScheduleError(ValueError):
    """Options the reports cannot be written with; the message says which and why."""


def report_path(app: str, name: str) -> str:
    return f"/servicesNS/nobody/{app}/saved/searches/{quote(name, safe='')}"


def schedule_allowlist(app: str) -> tuple[re.Pattern[str], ...]:
    """The only writes ``/delvecat/schedule`` makes: a POST to each of the app's own two
    scheduled reports, by their exact names; no other saved search, and no deletes."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", app):
        raise ValueError(f"invalid app name {app!r}")
    return tuple(
        re.compile(rf"^POST {re.escape(report_path(app, name))}/?$") for name in REPORTS.values()
    )


def spl_quote(value: str) -> str:
    """A value in double quotes for SPL, with backslashes and quotes escaped (as the Build
    page's splQuote does)."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _clean(value: str, label: str) -> str:
    # A $ is refused too: Splunk fills $name$ tokens into a saved search when it is
    # dispatched (args.name=...), after the quotes here were written, so a token inside
    # them could let whoever dispatches the report put any search text there.
    if "`" in value or "$" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ScheduleError(f"{label} may not hold $, backticks or control characters.")
    return value


def _text(value: Any, label: str, longest: int = MAX_TEXT) -> str:
    """Free text that goes into the search in quotes. Control characters, backticks and $ are
    refused: a backtick starts a macro, a line break could start another command, and a $
    makes a token that dispatch fills in."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ScheduleError(f"{label} must be text.")
    value = value.strip()
    if len(value) > longest:
        raise ScheduleError(f"{label} is too long (at most {longest} characters).")
    return _clean(value, label)


def _bool(value: Any, label: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ScheduleError(f"{label} must be true or false.")
    return value


def _names(value: Any, label: str) -> list[str]:
    """Comma-separated names (indexes, rsyslog files, hosts), trimmed, each once, in order.
    Refused as _text refuses, though the whole list may be longer than one value."""
    if value is None:
        return []
    if not isinstance(value, str) or len(value) > 20000:
        raise ScheduleError(f"{label} must be text, comma-separated.")
    _clean(value, label)
    out: list[str] = []
    for part in value.split(","):
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out


def check_cron(cron: Any) -> str:
    """A cron expression as Splunk runs one: five fields (minute hour day month weekday),
    the minute and hour in the simple forms (as importSchedule.ts cronProblem checks)."""
    if not isinstance(cron, str) or len(cron) > 200:
        raise ScheduleError("The schedule must be a cron expression.")
    fields = cron.split()
    ok = (
        len(fields) == 5
        and _cron_field(fields[0], 59)
        and _cron_field(fields[1], 23)
        and all(re.fullmatch(r"[A-Za-z0-9*,/-]+", f) for f in fields[2:])
    )
    if not ok:
        raise ScheduleError(
            "Not a cron expression: five fields, minute hour day month weekday "
            "(for example 37 * * * *)."
        )
    return " ".join(fields)


def _cron_field(field: str, top: int) -> bool:
    for part in field.split(","):
        m = re.fullmatch(r"(\*|(\d+)(?:-(\d+))?)(?:/(\d+))?", part)
        if not m:
            return False
        start = 0 if m.group(1) == "*" else int(m.group(2))
        if m.group(1) == "*":
            end = top
        elif m.group(3) is not None:
            end = int(m.group(3))
        else:
            end = top if m.group(4) else start
        step = int(m.group(4)) if m.group(4) else 1
        if step < 1 or start > end or end > top:
            return False
    return True


def build_search(options: Any, send_index: Any = None, send: Any = None) -> str:
    """``| delvecatbuild`` with these options (the Build page's), each checked; with
    ``send_index``, then sent to that index (``send=true | collect index=``), as ``send``
    says (see send_args)."""
    from .inapp import NEEDS, PARTS, REMOVED_PARTS

    if not isinstance(options, dict):
        raise ScheduleError("options must be an object.")
    o = options
    parts_given = o.get("parts")
    if not isinstance(parts_given, list) or not parts_given:
        raise ScheduleError("Select at least one part.")
    parts: list[str] = []
    for p in parts_given:
        if not isinstance(p, str) or p not in PARTS or p in REMOVED_PARTS:
            raise ScheduleError(f"Not a part: {str(p)[:80]}.")
        if p not in parts:
            parts.append(p)
    # What the chosen parts need runs too, as a build started from the page.
    for p in list(parts):
        for need in NEEDS.get(p, ()):
            if need not in parts:
                parts.append(need)

    timeout = o.get("searchTimeout", 300)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0 <= timeout <= MAX_TIMEOUT
    ):
        raise ScheduleError(f"searchTimeout must be 0 to {MAX_TIMEOUT} seconds.")
    redact = o.get("redact") or "none"
    if redact not in ("none", "internal"):
        raise ScheduleError("redact must be none or internal.")
    args = [
        f"parts={spl_quote(','.join(parts))}",
        f"searchtimeout={int(timeout + 0.5)}",  # rounded as the page rounds it
        f"redact={redact}",
    ]

    if "fields" in parts_given:
        indexes = _names(o.get("fieldIndexes"), "fieldIndexes")
        if bad := [i for i in indexes if not FIELD_INDEX.match(i)]:
            raise ScheduleError(f"Not index names: {', '.join(bad[:5])}.")
        if indexes:
            args.append(f"fieldindexes={spl_quote(','.join(indexes))}")
    if "rsyslog" in parts_given:
        paths = _names(o.get("rsyslogPaths"), "rsyslogPaths")
        if bad := [p for p in paths if not RSYSLOG_PATH.match(p)]:
            raise ScheduleError(f"Not files the app may read: {', '.join(bad[:5])}.")
        if len(paths) > MAX_FILES:
            raise ScheduleError(f"At most {MAX_FILES} rsyslog files.")
        if paths:
            args.append(f"rsyslogpaths={spl_quote(','.join(paths))}")
    if "acsAllowlists" in parts_given:
        stack = _text(o.get("acsStack"), "acsStack").lower()
        if stack and not valid_stack(stack):
            raise ScheduleError("Not a stack name.")
        if stack:
            args.append(f"acsstack={stack}")

    instance = _text(o.get("instance"), "instance")
    if instance and not INSTANCE.match(instance):
        raise ScheduleError("instance: letters, digits, _ and - only.")
    if instance:
        args.append(f"instance={spl_quote(instance)}")
    name = _text(o.get("instanceName"), "instanceName")
    if name:
        args.append(f"instancename={spl_quote(name)}")
    role = o.get("role") or ""
    if role not in ("", "master", "slave"):
        raise ScheduleError("role must be master, slave or empty.")
    if role:
        args.append(f"role={role}")
    host = _text(o.get("hostName"), "hostName")
    if host and not HOST_NAME.match(host):
        raise ScheduleError("Not a host name (letters, digits, dots, - and _).")
    if host:
        args.append(f"hostname={spl_quote(host)}")
    web_url = _text(o.get("webUrl"), "webUrl", 2000)
    if web_url and not WEB_URL.match(web_url):
        raise ScheduleError("webUrl must be an http or https address.")
    if web_url:
        args.append(f"weburl={spl_quote(web_url)}")
    if _bool(o.get("replaceSmaller"), "replaceSmaller"):
        args.append("replacesmaller=true")

    import_index = _text(o.get("importIndex"), "importIndex")
    if import_index:
        if not INDEX_NAME.match(import_index):
            raise ScheduleError("importIndex is not an index name.")
        args.append(f"importindex={import_index}")
        hosts = _hosts(o.get("importHosts"))
        # Not given (older options): as the hosts say, as the Build page does.
        import_new = o.get("importNew")
        if _bool(import_new, "importNew") if import_new is not None else bool(hosts):
            args.append("importnew=true")
            if hosts:
                args.append(f"importhosts={spl_quote(','.join(hosts))}")
        args.extend(_limits(o))
    search = "| delvecatbuild " + " ".join(args)
    if send_index is not None and send_index != "":
        if not isinstance(send_index, str) or not INDEX_NAME.match(send_index):
            raise ScheduleError("The index to send to is not an index name.")
        search += (
            "".join(f" {a}" for a in send_args(send)) + f" send=true | collect index={send_index}"
        )
    elif send not in (None, {}):
        raise ScheduleError("The sending options need an index to send to.")
    return search


def send_args(send: Any) -> list[str]:
    """How a scheduled build sends, from ``{"relay": "a,b", "force": bool, "keepAliveDays":
    n}``, checked: the imported stacks it relays too (by id), whether it sends even when
    nothing changed, and how many days it may go without sending an unchanged catalog
    (written only when not the default)."""
    if send is None:
        return []
    if not isinstance(send, dict):
        raise ScheduleError("send must be an object.")
    if unknown := set(send) - {"relay", "force", "keepAliveDays"}:
        raise ScheduleError(f"Not a sending option: {sorted(unknown)[0][:40]}.")
    args = []
    relay = _names(send.get("relay"), "relay")
    if bad := [i for i in relay if not INSTANCE.match(i)]:
        raise ScheduleError(f"Not instance ids: {', '.join(bad[:5])}.")
    if relay:
        args.append(f"relay={spl_quote(','.join(relay))}")
    if _bool(send.get("force"), "force"):
        args.append("force=true")
    days = send.get("keepAliveDays")
    if days is not None:
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_KEEP_ALIVE:
            raise ScheduleError(f"keepAliveDays must be a whole number from 1 to {MAX_KEEP_ALIVE}.")
        if days != KEEP_ALIVE_DAYS:
            args.append(f"keepalive={days}")
    return args


# The size limits for copies read from the index, as | delvecatbuild and | delvecatimport
# take them (maxparts=, and maxsize= in MB): written only when not the defaults.
MAX_PARTS_TOP = 1_000_000
MAX_SIZE_TOP = 100_000


def _limits(o: dict[str, Any]) -> list[str]:
    out = []
    for key, arg, top, default in (
        ("maxParts", "maxparts", MAX_PARTS_TOP, MAX_PARTS),
        ("maxSizeMb", "maxsize", MAX_SIZE_TOP, MAX_EXPANDED // 1_000_000),
    ):
        value = o.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= top:
            raise ScheduleError(f"{key} must be a whole number from 1 to {top:,}.")
        if value != default:
            out.append(f"{arg}={value}")
    return out


def _hosts(value: Any) -> list[str]:
    hosts = _names(value, "importHosts")
    if bad := [h for h in hosts if not HOST_NAME.match(h)]:
        raise ScheduleError(f"Not host names: {', '.join(bad[:5])}.")
    return hosts


def import_search(options: Any) -> str:
    """``| delvecatimport`` with these options (index, importNew, importHosts, and the size
    limits maxParts and maxSizeMb), checked."""
    if not isinstance(options, dict):
        raise ScheduleError("options must be an object.")
    index = _text(options.get("index"), "index")
    if not INDEX_NAME.match(index):
        raise ScheduleError("Not an index name (letters, digits, _ and -, up to 80 characters).")
    args = [f"index={index}"]
    if _bool(options.get("importNew"), "importNew"):
        args.append("importnew=true")
        if hosts := _hosts(options.get("importHosts")):
            args.append(f"importhosts={spl_quote(','.join(hosts))}")
    args.extend(_limits(options))
    return "| delvecatimport " + " ".join(args)


def schedule_fields(body: Any) -> tuple[str, dict[str, str]]:
    """The report to write and what to write to it, from a request body:
    ``{"report": "build" | "import", "enabled": bool, "cron": "...", "options": {...},
    "sendIndex": "..."}`` (sendIndex: build only). Turning off writes only ``disabled``,
    so the search and time saved before stay."""
    if not isinstance(body, dict):
        raise ScheduleError("The body must be a JSON object.")
    which = body.get("report")
    if which not in REPORTS:
        raise ScheduleError("report must be build or import.")
    enabled = body.get("enabled")
    if not isinstance(enabled, bool):
        raise ScheduleError("enabled must be true or false.")
    if not enabled:
        return REPORTS[which], {"disabled": "1"}
    cron = check_cron(body.get("cron"))
    if which == "build":
        search = build_search(body.get("options"), body.get("sendIndex"), body.get("send"))
    else:
        if body.get("sendIndex") not in (None, "") or body.get("send") is not None:
            raise ScheduleError("sendIndex and send are for the scheduled build only.")
        search = import_search(body.get("options"))
    return REPORTS[which], {
        "search": search,
        "cron_schedule": cron,
        "is_scheduled": "1",
        "disabled": "0",
    }


def save_schedule(transport: Any, app: str, body: Any) -> dict[str, Any]:
    """Write one of the two reports as the request asks; what was written, for the page."""
    name, fields = schedule_fields(body)
    resp = transport.request("POST", report_path(app, name), data={**fields, "output_mode": "json"})
    if resp.status_code == 404:
        raise ScheduleError(f'The report "{name}" is not in this app.')
    if resp.status_code >= 400:
        try:
            messages = [m.get("text", "") for m in resp.json().get("messages") or []]
        except Exception:  # noqa: BLE001 - an error page: say only the status
            messages = []
        detail = "; ".join(m for m in messages if m)[:300]
        raise RuntimeError(
            f"Splunk did not save the schedule (HTTP {resp.status_code})"
            + (f": {detail}" if detail else ".")
        )
    out: dict[str, Any] = {"report": name, "enabled": fields["disabled"] == "0"}
    if "search" in fields:
        out.update(search=fields["search"], cron=fields["cron_schedule"])
    return out
