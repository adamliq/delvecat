"""REST endpoint /services/delvecat/schedule: turn the app's two scheduled reports on or
off, and set when they run and with which options (the Build page's Schedule and
Scheduled import panels).

POST a JSON body:
  {"report": "build", "enabled": true, "cron": "17 2 * * *",
   "options": {"parts": [...], "searchTimeout": 300, ...}, "sendIndex": "delvecat_exchange"}
  {"report": "import", "enabled": true, "cron": "7,22,37,52 * * * *",
   "options": {"index": "delvecat_exchange", "importNew": false, "importHosts": ""}}
  {"report": "build" | "import", "enabled": false} turns it off (its search and time stay).
  {"probe": true} only answers 200 to a caller who may use it (the Build page's Setup card).

The reports run as Splunk's system user, so nobody but an admin may write their search
text (metadata/default.meta). This handler writes it for catalog publishers and admins:
it takes only the options above, checks each one, and writes the search itself
(delvecat_ingest.schedule), to these two reports only, with Splunk's own system session
(passSystemAuth). The caller's roles are checked first, with the caller's own session.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

import delvecat_log  # noqa: E402
from delvecat_connectivity import _caller, _reply, may_publish  # noqa: E402
from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from delvecat_ingest.schedule import (  # noqa: E402
    ScheduleError,
    save_schedule,
    schedule_allowlist,
)
from delvecat_ingest.transport import HttpTransport  # noqa: E402

APP = "delvecat"


def _system(rest_uri, system_key):
    return HttpTransport(
        rest_uri,
        system_key,
        auth_prefix="Splunk ",
        verify=False,  # this splunkd, on its own address
        trust_env=False,
        timeout=60,
        retries=1,
        allowed_writes=schedule_allowlist(APP),
    )


def _what(body):
    """For the log line: which report, turned on or off (nothing else from the body)."""
    enabled = body.get("enabled")
    return {
        "report": delvecat_log.pick(body, "report", ("build", "import")),
        "enabled": str(enabled).lower() if isinstance(enabled, bool) else None,
    }


class ScheduleHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        return delvecat_log.handled("schedule", in_string, self._handle, what=_what)

    def _handle(self, in_string):
        try:
            request = json.loads(in_string)
        except ValueError:
            return _reply(400, {"error": "Bad request."})
        if request.get("method") != "POST":
            return _reply(405, {"error": "Use POST."})
        session = request.get("session") or {}
        rest_uri = (request.get("server") or {}).get("rest_uri", "https://127.0.0.1:8089")
        try:
            caller = _caller(rest_uri, session.get("authtoken", ""))
        except Exception:  # noqa: BLE001
            return _reply(403, {"error": "Could not check your roles."})
        if not may_publish(caller):
            return _reply(
                403,
                {
                    "error": "Only catalog publishers (delvecat_publisher) and admins "
                    "can schedule builds and imports."
                },
            )
        try:
            body = json.loads(request.get("payload") or "{}")
        except ValueError:
            return _reply(400, {"error": "The body must be JSON."})
        if body.get("probe") is True:
            # The Build page's Setup card: this endpoint is loaded (a restart after an
            # install or upgrade loads it) and lets this caller in. Nothing is written.
            return _reply(200, {"loaded": True})
        system_key = request.get("system_authtoken") or ""
        if not system_key:
            return _reply(500, {"error": "The app's schedule endpoint has no system session."})
        transport = None
        try:
            transport = _system(rest_uri, system_key)
            return _reply(200, save_schedule(transport, APP, body))
        except ScheduleError as exc:
            return _reply(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - errors name the report, never the session
            delvecat_log.failure("schedule", exc)
            return _reply(
                502,
                {"error": f"The schedule was not saved: {type(exc).__name__}: {str(exc)[:300]}"},
            )
        finally:
            if transport is not None:
                transport.close()
