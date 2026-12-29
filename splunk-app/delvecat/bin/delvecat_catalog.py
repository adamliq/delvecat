"""REST endpoint /services/delvecat/catalog: read the published catalog from scripts.

GET (output_mode=json), read-only:
  ?type=index,sourcetype&instance=&app=&name=<part of the name>&limit=100&offset=0
      objects, a page at a time (fields=full for whole objects)
  ?id=<object id>             one object with its incoming and outgoing relationships
  ?upstream=<id>&depth=3      what it depends on (a search: its macros, indexes, ...)
  ?downstream=<id>&depth=3    what depends on it (an index: the searches reading it, ...)
  ?builds=1                   the builds kept with the catalog (generatedAt, newest first)
  ?changes=1&from=<n|generatedAt>&to=<n|generatedAt>&change=added,modified,removed&type=
      what changed between two kept builds, one row per object (from=1: the latest build)
  ?findings=1&severity=warning|critical&owner=&app=&instance=&check=&type=&since=<iso>
      open findings (severity: at least this), with first seen, advice key and the
      acknowledgement from the app's delvecat_acks collection; and those this build resolved
Lists are paged: limit (1 to 1,000, default 100) and offset.
The catalog is read with the caller's own session, so the app's collection permissions
decide who may use this (as for the app's page). The decoded catalog is kept in this
process for the current generation; the pointer is read again on every request.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

import delvecat_log  # noqa: E402
from delvecat_connectivity import _reply  # noqa: E402
from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from delvecat_ingest.publish import Unreadable, data_path, read_published  # noqa: E402
from delvecat_ingest.query import CatalogIndex, QueryError  # noqa: E402
from delvecat_ingest.transport import (  # noqa: E402
    EndpointForbidden,
    EndpointNotFound,
    HttpTransport,
)

APP = "delvecat"
COLLECTION = "delvecat_catalog"
ACKS = "delvecat_acks"
_cache = {"key": None, "index": None}


def _params(request):
    q = request.get("query") or []
    if isinstance(q, dict):
        return {str(k): str(v) for k, v in q.items()}
    return {str(k): str(v) for k, v in q if k != "output_mode"}


def _acks(local):
    """The app's acknowledged and snoozed findings (its own collection, read with the
    caller's session); None when they cannot be read, so findings show no ack state."""
    try:
        rows = local.get(data_path(APP, ACKS), params={"limit": 50000})
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(rows, list):
        return None
    keep = ("entity", "check", "state", "until", "status")
    return [{k: r.get(k) for k in keep} for r in rows if isinstance(r, dict)]


class CatalogHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        # Scripts may call it often: only the replies that are errors are logged.
        return delvecat_log.handled("catalog", in_string, self._handle, quiet=True)

    def _handle(self, in_string):
        try:
            request = json.loads(in_string)
        except ValueError:
            return _reply(400, {"error": "Bad request."})
        if request.get("method") != "GET":
            return _reply(405, {"error": "Use GET."})
        session = request.get("session") or {}
        rest_uri = (request.get("server") or {}).get("rest_uri", "https://127.0.0.1:8089")
        local = HttpTransport(
            rest_uri,
            session.get("authtoken", ""),
            auth_prefix="Splunk ",
            verify=False,  # this splunkd, on its own address
            trust_env=False,
            timeout=600,
            allowed_writes=(),  # read-only
        )
        try:
            pointer = local.get(data_path(APP, COLLECTION) + "/current")
        except (EndpointNotFound, EndpointForbidden):
            return _reply(
                403,
                {"error": "No catalog you may read: ask an admin for the delvecat_user role."},
            )
        except Exception as exc:  # noqa: BLE001
            return _reply(502, {"error": f"Could not read the catalog: {type(exc).__name__}"})
        key = (pointer.get("generation"), pointer.get("sha256"))
        if _cache["key"] != key:
            try:
                bundle = read_published(local, APP, COLLECTION, strict=True)
            except Unreadable as exc:
                return _reply(
                    409,
                    {
                        "error": f"The catalog cannot be read whole ({exc.reason}): it may be "
                        "being replaced, so try again in a minute."
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return _reply(502, {"error": f"Could not read the catalog: {type(exc).__name__}"})
            if bundle is None:
                return _reply(409, {"error": "The catalog changed while it was read: try again."})
            _cache["key"], _cache["index"] = key, CatalogIndex(bundle)
        params = _params(request)
        acks = _acks(local) if params.get("findings") == "1" else None
        try:
            result = _cache["index"].query(params, acks)
        except QueryError as exc:
            return _reply(400, {"error": str(exc)})
        return _reply(
            200,
            {
                "generation": pointer.get("generation"),
                "generatedAt": pointer.get("generatedAt"),
                **result,
            },
        )
