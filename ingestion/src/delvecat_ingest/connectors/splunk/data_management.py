"""Data Management metadata catalog (mdc API): the objects Data Management knows about
(federated datasets on Amazon S3 and Azure, indexes, pipelines, destinations...).

Splunk Cloud serves it on the tenant's API host (``tenantHostname`` of the tenant object,
e.g. ``acme.api.scs.splunk.com``), under the build account's namespace in the launcher app
(``https://<tenantHostname>/servicesNS/<user>/launcher/mdc/v1alpha2/catalog-objects``, as
Splunk Web asks it). The build's credential goes there only when that host is a Splunk
Cloud API host (``<name>.api.scs.splunk.com``). When it refuses the credential or cannot be
reached, the same path on the management port is asked, then ``-/splunk-data-management``
(earlier releases). Splunk Enterprise 10.4 has the app but not the service (404: the part
is skipped). GET only.

Each object is read once more with ``extended=true`` for what describes it: its fields and
their types, data format and source, the connection it reads through, where its files are
(bucket and prefix), how it is partitioned by time, whether discovery is healthy and which
roles it is shared with. Never kept: email addresses (who created or updated it), AWS
account ids, ARNs (key and queue policies) or the users it is shared with.

The Splunk Cloud tenant (``server/scs/tenantinfo``) is a ``splunkCloudTenant`` object:
tenant, stack, region, API host name, and the build and version of the service; not its
account ids.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from ...model import ExtractResult, entity, fqn
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, epoch_to_iso, ref

PATHS = (
    "/servicesNS/{user}/launcher/mdc/v1alpha2/catalog-objects",
    "/servicesNS/-/splunk-data-management/mdc/v1alpha2/catalog-objects",
)
TENANT = "/servicesNS/-/-/server/scs/tenantinfo"
# The tenant's API host (tenantHostname), where Splunk Web reads the catalog. The build's
# credential goes there only when it is a Splunk Cloud API host, whatever the answer says.
TENANT_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.api\.scs\.splunk\.com")
FIELDS = "id,name,resourceName,kind,type,namespace,createdBy,created"
PAGE = 100
MAX_PAGES = 500
# Objects read again for their details (fields, status, location): at most this many.
MAX_DETAILS = 2000
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Discovery states that mean the dataset is fine.
HEALTHY = frozenset({"HEALTHY", "DONE", "OK", "ACTIVE"})


def _items(body: Any) -> list[dict[str, Any]]:
    if isinstance(body, list):
        return [x for x in body if isinstance(x, dict)]
    if isinstance(body, dict):
        for key in ("data", "items", "results", "objects", "entry"):
            if isinstance(body.get(key), list):
                return [x for x in body[key] if isinstance(x, dict)]
    return []


def _person(v: Any) -> str | None:
    """A user name, never an email address (people's addresses are not collected) or an
    app client id (a long hex string)."""
    if not isinstance(v, str) or not v.strip():
        return None
    v = v.strip()
    if _EMAIL.match(v) or re.fullmatch(r"[0-9a-f]{20,}", v):
        return None
    return v


def _user(ctx: Ctx) -> str:
    if "mdc-user" not in ctx.cache:
        name = None
        try:
            e = ctx.transport.get("/services/authentication/current-context")["entry"][0]
            name = (e.get("content") or {}).get("username")
        except (EndpointNotFound, EndpointForbidden, KeyError, IndexError, TypeError):
            pass
        ctx.cache["mdc-user"] = str(name) if name else "nobody"
    return ctx.cache["mdc-user"]


def _tenant(ctx: Ctx, out: ExtractResult) -> str | None:
    """The Splunk Cloud tenant this stack belongs to, as an object of its own: its API host
    name, region, tenant and stack names, and the build and version of the service that
    answered. Its account ids are not kept."""
    try:
        body = ctx.transport.get(TENANT, {"output_mode": "json"})
        c = ((body.get("entry") or [{}])[0].get("content") or {}) if isinstance(body, dict) else {}
    except (EndpointNotFound, EndpointForbidden, AttributeError, IndexError, TypeError):
        return None
    if not isinstance(c, dict) or not c.get("tenant"):
        return None
    gen = body.get("generator") if isinstance(body.get("generator"), dict) else {}
    out.entities.append(
        entity(
            id=fqn(ctx.instance, "splunkCloudTenant", str(c["tenant"])),
            type="splunkCloudTenant",
            name=str(c["tenant"]),
            instance=ctx.instance,
            properties={
                "tenantHostname": c.get("tenantHostname") or None,
                "ecRegion": c.get("ecRegion") or None,
                "tenant": c.get("tenant"),
                "cloudStack": c.get("cloudStack") or None,
                "build": gen.get("build") or None,
                "version": gen.get("version") or None,
            },
        )
    )
    host = str(c.get("tenantHostname") or "").strip().lower()
    return host if TENANT_HOST.fullmatch(host) else None


def _json(v: Any) -> dict[str, Any]:
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and v.strip().startswith("{"):
        try:
            x = json.loads(v)
            return x if isinstance(x, dict) else {}
        except ValueError:
            return {}
    return {}


def _time(v: Any) -> str | None:
    """Epoch milliseconds (as the catalog gives them) or text, as ISO time."""
    if isinstance(v, (int, float)) and v > 10**11:
        return epoch_to_iso(v / 1000)
    if isinstance(v, (int, float)):
        return epoch_to_iso(v)
    return str(v) if v else None


def _details(d: dict[str, Any]) -> dict[str, Any]:
    """What an object's extended record says about it (none of its secrets or people)."""
    props = d.get("properties") if isinstance(d.get("properties"), dict) else {}
    fields = d.get("fieldSchema") if isinstance(d.get("fieldSchema"), dict) else {}
    where = props.get("datasetConfig") if isinstance(props.get("datasetConfig"), dict) else {}
    crawler = props.get("crawlerConfig") if isinstance(props.get("crawlerConfig"), dict) else {}
    status = crawler.get("status") if isinstance(crawler.get("status"), dict) else {}
    life = status.get("lifecycleDiscoveryDetails") or {}
    search = props.get("searchConfig") if isinstance(props.get("searchConfig"), dict) else {}
    parts = search.get("timePartitions") if isinstance(search.get("timePartitions"), dict) else {}
    tf = search.get("timefield") if isinstance(search.get("timefield"), dict) else {}
    partition = _json((props.get("dataPartition") or {}).get("partitionSchema"))
    ext = d.get("extended") if isinstance(d.get("extended"), dict) else {}
    shared_roles = {
        k.removesuffix("SharedRoles"): sorted(str(r) for r in v)
        for k, v in ext.items()
        if k.endswith("SharedRoles") and isinstance(v, list) and v
    }
    shared_users = sum(
        len(v) for k, v in ext.items() if k.endswith("SharedUsers") and isinstance(v, list)
    )
    return {
        "fields": {str(k): str(v) for k, v in fields.items()} or None,
        "fieldsFrom": d.get("dataSchemaSource") or None,
        "dataFormat": d.get("dataFormat") or None,
        "dataSource": d.get("dataSource") or None,
        "connection": d.get("connectionName") or None,
        "capabilities": [str(x) for x in d.get("supportedCapabilities") or []] or None,
        "state": d.get("_status") or None,
        "storage": where.get("type") or None,
        "bucket": where.get("bucket") or where.get("container") or None,
        "prefix": where.get("bucketKey") or where.get("prefix") or where.get("directory") or None,
        "storageAccount": where.get("storageAccount") or None,
        "storageAccountType": where.get("storageAccountType") or None,
        "compression": props.get("compressionType") or None,
        "partitionFields": sorted((partition.get("properties") or {}).keys()) or None,
        "partitionLayout": (props.get("dataPartition") or {}).get("directoryFormat") or None,
        "timeField": tf.get("fieldName") or None,
        "timePartitions": parts.get("fields") or None,
        "timePartitionFormats": parts.get("formats") or None,
        "searchable": search.get("isActive") if isinstance(search.get("isActive"), bool) else None,
        "discovery": status.get("lifecycleDiscovery") or status.get("initialDiscovery") or None,
        "schemaInference": status.get("schemaInference") or None,
        "lastDiscovered": life.get("lastSuccessfulAt") or None,
        "hasUsableData": status.get("hasUsableData")
        if isinstance(status.get("hasUsableData"), bool)
        else None,
        "schemaUpdated": props.get("dataSchemaLastUpdated") or None,
        "visibility": props.get("visibility") or None,
        "routingPrefix": (props.get("routingConfig") or {}).get("filePrefix") or None,
        "sharedWithRoles": shared_roles or None,
        "sharedWithUsers": shared_users or None,
    }


def extract_catalog_objects(ctx: Ctx, out: ExtractResult) -> int:
    host = _tenant(ctx, out)
    # The requesting user's name as Splunk Web writes it in the path (an @ as it is).
    user = quote(_user(ctx), safe="@")
    # The tenant's API host first (as Splunk Web asks it), then the management port.
    tried = [f"https://{host}{PATHS[0].format(user=user)}"] if host else []
    tried += [p.format(user=user) for p in PATHS]
    path = None
    first: Any = None
    for i, p in enumerate(tried):
        try:
            first = ctx.transport.get(
                p, {"fields": FIELDS, "sort": "created DESC", "count": PAGE, "offset": 0}
            )
        except (EndpointNotFound, EndpointForbidden):
            if i < len(tried) - 1:
                continue
            raise
        except Exception:  # the tenant host not reachable from here: the management port
            if host and i == 0:
                continue
            raise
        path = p
        break
    if path is None:
        raise EndpointNotFound(tried[-1])
    n = 0
    details = 0
    seen = 0
    body = first
    for page in range(MAX_PAGES):
        if page:
            try:
                body = ctx.transport.get(
                    path,
                    {
                        "fields": FIELDS,
                        "sort": "created DESC",
                        "count": PAGE,
                        "offset": page * PAGE,
                    },
                )
            except EndpointNotFound:
                break
        items = _items(body)
        seen += len(items)
        # How many there are ({"data": [...], "total": 4}): no page asked past the last.
        total = body.get("total") if isinstance(body, dict) else None
        for o in items:
            name = o.get("name") or o.get("resourceName") or o.get("id")
            if not name:
                continue
            extra: dict[str, Any] = {}
            d: dict[str, Any] = {}
            if o.get("id") and details < MAX_DETAILS:
                details += 1
                try:
                    body = ctx.transport.get(
                        f"{path}/{quote(str(o['id']), safe='')}", {"extended": "true"}
                    )
                    d = body if isinstance(body, dict) else {}
                except (EndpointNotFound, EndpointForbidden):
                    d = {}
                extra = _details(d) if d else {}
            key = o.get("resourceName") or o.get("id") or name
            eid = fqn(ctx.instance, "dmCatalogObject", str(key))
            kind = str(o.get("kind") or "")
            out.entities.append(
                entity(
                    id=eid,
                    type="dmCatalogObject",
                    name=str(name),
                    instance=ctx.instance,
                    owner=_person(d.get("owner")) or _person(o.get("createdBy")),
                    description=d.get("description") or d.get("summary") or None,
                    updatedAt=_time(d.get("updated")),
                    properties={
                        "catalogId": o.get("id") or None,
                        "resourceName": o.get("resourceName") or None,
                        "kind": kind or None,
                        "objectType": o.get("type") or None,
                        "family": o.get("objectFamily") or d.get("objectFamily") or None,
                        "namespace": o.get("namespace") or None,
                        "createdBy": _person(o.get("createdBy")),
                        "created": _time(o.get("created")),
                        **extra,
                    },
                )
            )
            # An index the catalog describes is the index itself.
            if "index" in kind.lower():
                out.refs.append(ref(eid, "index", str(name), "mapsTo"))
            n += 1
        if len(items) < PAGE or (isinstance(total, int) and seen >= total):
            break
    return n
