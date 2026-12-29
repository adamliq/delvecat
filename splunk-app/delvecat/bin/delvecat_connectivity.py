"""REST endpoint /services/delvecat/connectivity: test the connection from this Splunk
to another stack that has the app installed (see delvecat_ingest.connectivity).

POST a JSON body {"url": "https://host:8089", "token": "...", "verify": true}. Only
catalog publishers and admins may call it (may_publish, which the transfer and schedule
endpoints use too). The token is used for the test's
requests to the other stack and is never stored, logged or returned.
"""

import json
import os
import ssl
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

import delvecat_log  # noqa: E402
from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from delvecat_ingest.connectivity import check_stack  # noqa: E402
from delvecat_ingest.trust import splunk_root_ca  # noqa: E402

ALLOWED_ROLES = {"admin", "sc_admin", "delvecat_publisher"}
# The app's own capability (default/authorize.conf), held by delvecat_publisher and admin
# and so by every role that imports one of them: current-context lists inherited
# capabilities, but only the roles given to the person directly.
PUBLISH_CAPABILITY = "delvecat_publish"


def _app_version():
    for name in ("local", "default"):
        path = os.path.join(HERE, "..", name, "app.conf")
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    key, _, value = line.partition("=")
                    if key.strip() == "version" and value.strip():
                        return value.strip()
        except OSError:
            continue
    return None


def _caller(rest_uri, session_key):
    """The caller's roles (given directly) and capabilities (inherited ones too), asked of
    this splunkd with the caller's own session."""
    req = urllib.request.Request(
        rest_uri.rstrip("/") + "/services/authentication/current-context?output_mode=json",
        headers={"Authorization": "Splunk " + session_key},
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # this splunkd, on its own address
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        data = json.loads(resp.read())
    content = data["entry"][0]["content"]
    return {
        "roles": set(content.get("roles") or []),
        "capabilities": set(content.get("capabilities") or []),
    }


def stack_ca(rest_uri, session_key):
    """This Splunk's sslRootCAPath, read (never changed) with the caller's session: the
    connection test and imports trust the CA that signs this stack's own certificates
    (other than Splunk's default one, see delvecat_ingest.trust). None when unreadable."""
    from delvecat_ingest.transport import HttpTransport

    try:
        local = HttpTransport(
            rest_uri,
            session_key,
            auth_prefix="Splunk ",
            verify=False,  # this splunkd, on its own address
            trust_env=False,
            timeout=10,
            retries=0,
            allowed_writes=(),
        )
    except ValueError:
        return None
    try:
        return splunk_root_ca(local)
    finally:
        local.close()


def may_publish(caller):
    """Whether the caller may publish: one of the allowed roles given directly (sc_admin,
    which the app cannot give its capability to without creating that role where there is
    none), or the app's capability, which a role importing delvecat_publisher or admin
    inherits. Exact names only: a role called delvecat_publisher_old is not the role."""
    return bool(caller.get("roles", set()) & ALLOWED_ROLES) or PUBLISH_CAPABILITY in caller.get(
        "capabilities", set()
    )


def _reply(status, body):
    return {
        "status": status,
        "payload": json.dumps(body),
        "headers": {"Content-Type": "application/json"},
    }


class ConnectivityHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        return delvecat_log.handled("connectivity", in_string, self._handle)

    def _handle(self, in_string):
        try:
            request = json.loads(in_string)
        except ValueError:
            return _reply(400, {"error": "Bad request."})
        if request.get("method") != "POST":
            return _reply(405, {"error": "Use POST."})
        session = request.get("session") or {}
        server = request.get("server") or {}
        try:
            caller = _caller(
                server.get("rest_uri", "https://127.0.0.1:8089"), session.get("authtoken", "")
            )
        except Exception:  # noqa: BLE001 - answer without details
            return _reply(403, {"error": "Could not check your roles."})
        if not may_publish(caller):
            return _reply(
                403,
                {
                    "error": "Only catalog publishers (delvecat_publisher) and admins "
                    "can test connections."
                },
            )
        try:
            body = json.loads(request.get("payload") or "{}")
        except ValueError:
            return _reply(400, {"error": "The body must be JSON."})
        try:
            timeout = min(30.0, max(2.0, float(body.get("timeout") or 10)))
        except (TypeError, ValueError):
            timeout = 10.0
        try:
            result = check_stack(
                str(body.get("url") or ""),
                str(body.get("token") or "") or None,
                verify=body.get("verify", True) is not False,
                timeout=timeout,
                local_version=_app_version(),
                ca_file=stack_ca(
                    server.get("rest_uri", "https://127.0.0.1:8089"), session.get("authtoken", "")
                ),
            )
        except Exception as exc:  # noqa: BLE001 - never the details: they may quote the token
            delvecat_log.failure("connectivity", exc)
            return _reply(500, {"error": f"The test stopped unexpectedly ({type(exc).__name__})."})
        return _reply(200, result)
