"""REST endpoint /services/delvecat/transfer: import a catalog into this stack's app.

POST a JSON body:
  {"source": "file", "data": "<base64 of the .json or .json.gz>", "mode": "combine"}
  {"source": "stack", "url": "https://host:8089", "token": "...", "verify": true,
   "mode": "combine"}
  {"source": "index", "index": "delvecat_exchange", "action": "list"} lists the catalogs
   other stacks sent there (| delvecatexport | collect); with "generation": "<copy>"
   and "host": "<the host that sent it>" instead of "action", imports that copy.
{"action": "remove", "instance": "<id>"} publishes the catalog without an imported
instance, and keeps it out of builds and checks that add new stacks from an index;
{"action": "ignore", "instance": "<id>", "host": "<host>"} keeps a stack not imported yet
out of them, and {"action": "unignore", "instance": "<id>"} lets them take it again (an
import of it does too).
{"action": "verifySent"} looks in the index for the copy this stack noted it sent last
(read-only, with your session); {"action": "checkMaster", "url": "https://master:8089",
"token": "...", "verify": true} reads what the main stack's scheduled import last said of
this stack's copies (its small indexImport document only).
mode "combine" keeps this stack's instances and takes the imported ones (an instance in
both is replaced); "replace" publishes the imported catalog alone. Only catalog
publishers and admins may call it. The other stack is only read; the token is used
for that and never stored, logged or returned. An import or a removal is refused
(409) while a build runs or another import holds the catalog.
"""

import contextlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

import delvecat_log  # noqa: E402
from delvecat_connectivity import _caller, _reply, may_publish, stack_ca  # noqa: E402
from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from delvecat_ingest.connectivity import remote_transport  # noqa: E402
from delvecat_ingest.exchange import (  # noqa: E402
    DEFAULT_INDEX,
    check_index,
    import_offer,
    index_events,
    offers,
)
from delvecat_ingest.publish import Busy, holder, read_status  # noqa: E402
from delvecat_ingest.sending import master_view, read_last_sent, verify_sent  # noqa: E402
from delvecat_ingest.transfer import (  # noqa: E402
    TransferError,
    decline,
    decode_upload,
    fetch_remote,
    import_catalog,
    parse_catalog,
    read_declined,
    remove_instance,
    undecline,
)
from delvecat_ingest.transport import HttpTransport, publish_allowlist  # noqa: E402

APP = "delvecat"
COLLECTION = "delvecat_catalog"


def _sentence(text):
    return f"{text[:1].upper()}{text[1:]}."


def _local(rest_uri, session_key):
    return HttpTransport(
        rest_uri,
        session_key,
        auth_prefix="Splunk ",
        verify=False,  # this splunkd, on its own address
        trust_env=False,
        timeout=600,
        allowed_writes=publish_allowlist(APP, COLLECTION),
    )


def _what(body):
    """For the log line: the kind of request (nothing else from the body: it can hold a
    token or a whole catalog)."""
    return {
        "source": delvecat_log.pick(body, "source", ("file", "stack", "index")),
        "request": delvecat_log.pick(
            body, "action", ("list", "remove", "ignore", "unignore", "verifySent", "checkMaster")
        ),
        "mode": delvecat_log.pick(body, "mode", ("combine", "replace")),
    }


class TransferHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        return delvecat_log.handled("transfer", in_string, self._handle, what=_what)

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
                    "can import catalogs."
                },
            )
        try:
            body = json.loads(request.get("payload") or "{}")
        except ValueError:
            return _reply(400, {"error": "The body must be JSON."})
        delvecat_log.noted(body)  # a file import's body is too large to decode twice
        local = _local(rest_uri, session.get("authtoken", ""))
        try:
            if body.get("source") == "index" and body.get("action") == "list":
                # What other stacks sent to the index (read-only, with your session).
                index = check_index(str(body.get("index") or DEFAULT_INDEX))
                found = offers(local, index)
                reply: dict = {"index": index, "offers": found}
                # The stacks kept out of builds that add new ones (removed, or ignored here).
                with contextlib.suppress(Exception):  # only to say so on the page
                    reply["declined"] = list(read_declined(local, APP, COLLECTION).values())
                if not found:  # an empty index, or one this person cannot see
                    with contextlib.suppress(Exception):  # only to explain an empty list
                        reply["indexEvents"] = index_events(local, index)
                return _reply(200, reply)
            # What this stack sent last, looked for in the index and asked of the main stack:
            # read-only, and not held up by a build.
            if body.get("action") == "verifySent":
                last = read_last_sent(local, APP, COLLECTION)
                return _reply(200, {"lastSent": last, "verify": verify_sent(local, last)})
            if body.get("action") == "checkMaster":
                last = read_last_sent(local, APP, COLLECTION)
                if not last or not last.get("instances"):
                    raise TransferError("No copy sent from here is noted yet: send one first.")
                # The address checked and pinned, and the CA stores trusted, as for the
                # connection test (delvecat_ingest.connectivity).
                remote = remote_transport(
                    str(body.get("url") or ""),
                    str(body.get("token") or ""),
                    verify=body.get("verify", True) is not False,
                    timeout=60,
                    ca_file=stack_ca(rest_uri, session.get("authtoken", "")),
                )
                try:
                    view = master_view(remote, last["instances"], APP, COLLECTION)
                finally:
                    remote.close()
                return _reply(200, {"lastSent": last, "master": view})
            # Only the app's list of stacks kept out is written, not the catalog: not held
            # up by a build.
            if body.get("action") in ("ignore", "unignore"):
                instance = str(body.get("instance") or "")
                if body["action"] == "unignore":
                    undecline(local, [instance], APP, COLLECTION)
                    return _reply(200, {"unignored": instance})
                sender = body.get("host")
                entry = decline(
                    local,
                    instance,
                    session.get("user") or "",
                    sender[:253] if isinstance(sender, str) else None,
                    APP,
                    COLLECTION,
                    how="ignored",
                )
                return _reply(200, {"ignored": entry})
            # Before reading another stack or a big file: refused at once while a build runs
            # (its search still running) or another import holds the catalog, as a build
            # refuses; one that died does not hold it. The import holds it itself, below.
            if who := holder(local, read_status(local, APP, COLLECTION)):
                return _reply(409, {"error": _sentence(who)})
            if body.get("action") == "remove":
                return _reply(
                    200,
                    remove_instance(
                        local,
                        str(body.get("instance") or ""),
                        session.get("user") or "",
                        APP,
                        COLLECTION,
                    ),
                )
            source = body.get("source")
            if source == "index":
                sender = body.get("host")
                return _reply(
                    200,
                    import_offer(
                        local,
                        check_index(str(body.get("index") or DEFAULT_INDEX)),
                        str(body.get("generation") or ""),
                        session.get("user") or "",
                        str(body.get("mode") or "combine"),
                        APP,
                        COLLECTION,
                        host=sender if isinstance(sender, str) else None,
                    ),
                )
            if source == "file":
                bundle = parse_catalog(decode_upload(str(body.get("data") or "")))
                origin = "file " + str(body.get("filename") or "")[:120]
            elif source == "stack":
                remote = remote_transport(
                    str(body.get("url") or ""),
                    str(body.get("token") or ""),
                    verify=body.get("verify", True) is not False,
                    timeout=300,
                    ca_file=stack_ca(rest_uri, session.get("authtoken", "")),
                )
                try:
                    bundle = fetch_remote(remote, APP, COLLECTION)
                finally:
                    remote.close()
                origin = "stack " + str(remote.target)
            else:
                return _reply(400, {"error": "source must be file, stack or index."})
            summary = import_catalog(
                local,
                bundle,
                str(body.get("mode") or "combine"),
                session.get("user") or "",
                origin,
                APP,
                COLLECTION,
            )
        except Busy as exc:
            return _reply(409, {"error": _sentence(str(exc))})
        except (TransferError, ValueError) as exc:
            return _reply(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - errors name hosts and paths, never the token
            delvecat_log.failure("transfer", exc)
            return _reply(
                502, {"error": f"The import failed: {type(exc).__name__}: {str(exc)[:300]}"}
            )
        return _reply(200, summary)
