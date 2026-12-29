"""Whether this Splunk's KV store can take the app's catalog, asked before a build, an
import or an export starts.

The app keeps its catalog and every status document in the KV store. When the KV store is
turned off (``[kvstore] disabled = true`` in server.conf, common on heavy forwarders) or
not ready, each request to it fails, and a build used to stop with a generic HTTP error
after its retries, without even a failed status for the Build page (that write fails too).
This says why in one sentence, before anything is read or claimed.
"""

from __future__ import annotations

from typing import Any

KVSTORE_STATUS = "/services/kvstore/status"
# Statuses that will not change by waiting: the alert of a scheduled report fires at once
# on these, rather than after several failures in a row (whose count, kept in the KV store,
# cannot be read while it is down).
LASTING = ("disabled", "failed")


class KVStoreNotReady(RuntimeError):
    """The KV store cannot take the catalog. ``status`` is what Splunk said of it."""

    def __init__(self, message: str, status: str) -> None:
        super().__init__(message)
        self.status = status


def kvstore_status(transport: Any) -> str | None:
    """The KV store's status as this splunkd reports it ("ready", "starting", "failed",
    "disabled"...), or None when it cannot be asked: a person who may not read the status
    endpoint, or an older Splunk without it. Then nothing is stopped here, and the KV store
    requests themselves say what is wrong."""
    try:
        body = transport.get(KVSTORE_STATUS)
    except Exception:  # noqa: BLE001 - not known: let the build go on and find out
        return None
    try:
        current = ((body.get("entry") or [{}])[0].get("content") or {}).get("current") or {}
    except (AttributeError, IndexError, TypeError):
        return None
    disabled = str(current.get("disabled", "")).strip().lower() in ("1", "true", "yes")
    if disabled:
        return "disabled"
    status = str(current.get("status") or "").strip().lower()
    return status or None


def check_kvstore(transport: Any, nothing: str = "Nothing was built.") -> None:
    """Raise KVStoreNotReady when the KV store is known not to be ready; ``nothing`` ends
    the message (what did not happen)."""
    status = kvstore_status(transport)
    if status in (None, "ready"):
        return
    if status == "disabled":
        raise KVStoreNotReady(
            "The KV store is turned off on this Splunk ([kvstore] disabled = true in "
            "server.conf, as on many heavy forwarders). Licoryx Delvecat keeps its catalog "
            "there: turn the KV store on and restart Splunk. " + nothing,
            status,
        )
    raise KVStoreNotReady(
        f"The KV store is not ready (Splunk reports it as {status}): Licoryx Delvecat keeps "
        "its catalog there. Try again once it is ready (| rest /services/kvstore/status, or "
        "the Monitoring Console's KV Store pages); if it stays so, see mongod.log. " + nothing,
        status,
    )
