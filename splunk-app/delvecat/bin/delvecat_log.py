"""The app's own log: $SPLUNK_HOME/var/log/splunk/delvecat.log, which Splunk indexes into
_internal like its other logs there (index=_internal source=*delvecat.log), so admins and
Splunk Cloud support can find a scheduled build or import that failed, a KV store that
refused a write or a schedule that was not saved, after the search job has expired.

One line per REST call or command run (what, who, the outcome, how long, the search id)
and, on an unexpected error, where it happened. Never a token, a session key or what the
caller sent: the reason an endpoint gives for a refusal is logged (the handler wrote it),
and the message of a failed build or import (the Build page shows it too), but an
endpoint's unexpected error only as its type and where it happened (files, lines and
functions), since the text of an error can quote a token.

Logging never stops what is logged: when the folder is not there (the tests, a machine
without Splunk) or cannot be written, the lines go nowhere.
"""

import contextlib
import json
import logging
import logging.handlers
import os
import threading
import time
import traceback

FILE = "delvecat.log"
# Splunk's own logs rotate at about this size; five files keep a few weeks of a busy app.
MAX_BYTES = 5_000_000
BACKUPS = 4
# A value longer than this is cut: a line is for finding a failure, not for its data.
MAX_VALUE = 500

INFO, ERROR = logging.INFO, logging.ERROR
# A payload larger than this (a catalog file being imported can be many MB) is not decoded
# again just for the log line: the handler, which decodes it anyway, passes the body to
# noted() instead, so the persistent process never holds two decoded copies.
SMALL_PAYLOAD = 65536

_state = {"logger": None}
# The call being handled on this thread: its what() and the fields noted() picked.
_call = threading.local()


def logger():
    """The app's logger, set up once per process (a REST handler's process lives on)."""
    if _state["logger"] is not None:
        return _state["logger"]
    log = logging.getLogger("delvecat.app")
    log.setLevel(logging.INFO)
    # Not also into search.log or splunkd's stderr through the root logger.
    log.propagate = False
    # Its own handlers only: a handler something else put on this logger (a test runner
    # capturing logs) must not stop the file from being written.
    if not any(getattr(h, "delvecat_own", False) for h in log.handlers):
        home = os.environ.get("SPLUNK_HOME")
        folder = os.path.join(home, "var", "log", "splunk") if home else ""
        if folder and os.path.isdir(folder):
            with contextlib.suppress(OSError):
                handler = logging.handlers.RotatingFileHandler(
                    os.path.join(folder, FILE),
                    maxBytes=MAX_BYTES,
                    backupCount=BACKUPS,
                    encoding="utf-8",
                    delay=True,
                )
                handler.setFormatter(
                    logging.Formatter("%(asctime)s %(levelname)s pid=%(process)d %(message)s")
                )
                handler.delvecat_own = True
                log.addHandler(handler)
        if not log.handlers:
            quiet = logging.NullHandler()
            quiet.delvecat_own = True
            log.addHandler(quiet)
    _state["logger"] = log
    return log


def _value(value):
    """A value Splunk's automatic key=value extraction reads whole: control characters
    (a line break would start a forged line) become spaces, and a value with spaces,
    quotes or = is quoted (its own double quotes made single)."""
    text = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in str(value))
    text = text[:MAX_VALUE]
    if text and not any(c in text for c in ' "=,'):
        return text
    return '"' + text.replace('"', "'") + '"'


def line(action, outcome, **fields):
    """The text of one line: action=... outcome=... then the fields given, empty ones left out."""
    parts = [f"action={_value(action)}", f"outcome={_value(outcome)}"]
    parts += [f"{k}={_value(v)}" for k, v in fields.items() if v is not None and v != ""]
    return " ".join(parts)


def event(action, outcome, level=logging.INFO, **fields):
    with contextlib.suppress(Exception):
        logger().log(level, line(action, outcome, **fields))


def where(exc):
    """Where an error happened, innermost first (file:line function), without its text."""
    frames = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ else []
    return " < ".join(
        f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in reversed(frames[-12:])
    )


def failure(action, exc, **fields):
    """An unexpected error: its type and where it happened (see where), never its text."""
    event(action, "error", logging.ERROR, error=type(exc).__name__, where=where(exc), **fields)


def handled(action, in_string, handle, what=None, quiet=False):
    """Run a REST handler's handle(in_string) and log one line of its reply: the status,
    who called, how long it took and, for a refusal, the reason the reply gave the caller.
    ``what(body)`` picks fields from the JSON body for the line; it must return only words
    from a known set (never the body's other values: a token, a catalog). ``quiet`` logs
    only replies that are errors (a read-only endpoint that scripts call often)."""
    began = time.monotonic()
    user, extra = "", {}
    _call.what, _call.extra = what, None
    with contextlib.suppress(Exception):
        request = json.loads(in_string)
        user = str((request.get("session") or {}).get("user") or "")
        payload = request.get("payload") or "{}"
        if what is not None and len(payload) <= SMALL_PAYLOAD:
            body = json.loads(payload)
            extra = what(body) if isinstance(body, dict) else {}
    try:
        try:
            reply = handle(in_string)
        finally:
            if _call.extra is not None and not extra:
                extra = _call.extra
            _call.what, _call.extra = None, None
    except Exception as exc:
        failure(action, exc, user=user, duration=round(time.monotonic() - began, 3), **extra)
        raise
    with contextlib.suppress(Exception):
        status = int(reply.get("status") or 0)
        if quiet and status < 400:
            return reply
        error = None
        # The text of a refusal (4xx) is one the handler wrote; that of a failure (5xx)
        # may hold an unexpected error's own text, which can quote a token: its type and
        # place are logged by failure() instead.
        if 400 <= status < 500:
            with contextlib.suppress(Exception):
                error = json.loads(reply.get("payload") or "{}").get("error")
        event(
            action,
            "ok" if status < 400 else ("refused" if status < 500 else "failed"),
            logging.INFO if status < 500 else logging.ERROR,
            status=status,
            user=user,
            duration=round(time.monotonic() - began, 3),
            error=error,
            **extra,
        )
    return reply


def noted(body):
    """From a handler that has decoded its body: the fields for the log line, picked by the
    what() given to handled() (used when handled() left a large payload alone)."""
    what = getattr(_call, "what", None)
    if what is not None and isinstance(body, dict) and getattr(_call, "extra", None) is None:
        with contextlib.suppress(Exception):
            _call.extra = what(body)


def pick(body, key, allowed):
    """``body[key]`` when it is one of ``allowed``, else nothing (for handled's what)."""
    value = body.get(key)
    return value if isinstance(value, str) and value in allowed else None
