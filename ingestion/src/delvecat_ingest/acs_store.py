"""Splunk Cloud IP allow list subnets read from ACS by a build in the Splunk app: kept in the
app's KV store collection as documents of kind ``cloudIpAllowlist`` with ``source: acs``,
next to the subnets imported on the Build page (which this never touches). They never go
in the catalog.

Each feature and IP version ACS answered in full replaces that stack's earlier ACS-read
subnets for it; one ACS did not answer keeps what an earlier build read. Every delete
names the kind, the source, the stack, the feature and the IP version.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from .publish import data_path

KIND = "cloudIpAllowlist"
SOURCE = "acs"
BATCH = 500


def doc_key(stack: str, feature: str, cidr: str) -> str:
    """Like the Build page import's keys (``ipallow-…``), but its own: an ACS-read subnet
    and the same subnet imported are two documents."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", stack)
    return f"ipallow-acs-{feature}~{safe}~{cidr.replace('/', '_').replace(':', '_')}"


def documents(
    read: dict[str, Any], stack: str, by: str, at: str | None = None
) -> list[dict[str, Any]]:
    at = at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    docs: dict[str, dict[str, Any]] = {}
    for r in read.get("rows") or []:
        key = doc_key(stack, r["feature"], r["subnet"])
        docs[key] = {
            "_key": key,
            "kind": KIND,
            "source": SOURCE,
            "feature": r["feature"],
            "subnet": r["subnet"],
            "ipVersion": int(r["ipVersion"]),
            "stack": stack,
            "acsStack": read.get("stack"),
            "by": by,
            "at": at,
        }
    return list(docs.values())


def replace(
    transport: Any,
    read: dict[str, Any],
    stack: str,
    by: str,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
) -> int:
    """Replace ``stack``'s ACS-read subnets for what ``read`` read in full; returns how many
    are kept now."""
    if not stack:
        raise ValueError("no stack to keep the subnets under")
    data = data_path(app, collection)
    for feature, version in read.get("read") or []:
        query = {
            "kind": KIND,
            "source": SOURCE,
            "stack": stack,
            "feature": feature,
            "ipVersion": int(version),
        }
        resp = transport.request(
            "DELETE", data, params={"query": json.dumps(query), "output_mode": "json"}
        )
        if resp.status_code not in (200, 204, 404):
            code = resp.status_code
            raise RuntimeError(
                f"could not remove the earlier {feature} IPv{version} subnets (HTTP {code})"
            )
    docs = documents(read, stack, by)
    for i in range(0, len(docs), BATCH):
        resp = transport.request(
            "POST",
            f"{data}/batch_save",
            content=json.dumps(docs[i : i + BATCH]),
            headers={"Content-Type": "application/json"},
            params={"output_mode": "json"},
        )
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"could not keep the IP allow list subnets read (HTTP {resp.status_code})"
            )
    return len(docs)
