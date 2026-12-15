"""Variants of the demo search head, so the public demo shows pages that need more than
one build or more than one stack (Changes, Stacks).

    uv run python tools/demo_variants.py earlier PART OUT --days 7
    uv run python tools/demo_variants.py staging PART OUT
    uv run python tools/demo_variants.py when PART --days 7

``earlier`` writes the search head as it might have looked ``--days`` before the part
was built, ``staging`` a staging
stack's search head (built from the same fixtures under another instance id) with a few
knowledge objects changed, and ``when`` prints the time ``--days`` before the part was
built (for ``merge --generated-at``). Everything comes from the fixtures and made-up edits: no
real data. Objects that are not there are named; a fixture change that removes one
skips that edit.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from delvecat_ingest.bundle import content_hash, load_bundle, write_bundle
from delvecat_ingest.health import evaluate_health

Edit = Callable[[dict[str, Any]], None]


def _restamp(e: dict[str, Any], label: str, groups: tuple[str, ...]) -> None:
    """Give an edited object a new settings fingerprint (as Splunk's would change) and
    content hash (what a later build compares)."""
    fp = e.get("fingerprint")
    if not fp:
        e["contentHash"] = content_hash(e)
        return
    h = lambda s: hashlib.sha256(f"{e['id']}|{label}|{s}".encode()).hexdigest()[:16]  # noqa: E731
    fp["all"] = h("all")
    for g in groups:
        if g in fp.get("groups", {}):
            fp["groups"][g] = h(g)
    e["contentHash"] = content_hash(e)


def _props(**values: Any) -> Edit:
    def edit(e: dict[str, Any]) -> None:
        e.setdefault("properties", {}).update(values)

    return edit


def _search(old: str, new: str) -> Edit:
    def edit(e: dict[str, Any]) -> None:
        p = e.setdefault("properties", {})
        p["search"] = p.get("search", "").replace(old, new)

    return edit


def _top(**values: Any) -> Edit:
    def edit(e: dict[str, Any]) -> None:
        e.update(values)

    return edit


# Per variant: objects to drop, objects to edit (id, edits, fingerprint groups) and
# objects to add (copy of an id, new name, edits). Ids without the instance prefix.
VARIANTS: dict[str, dict[str, Any]] = {
    "earlier": {
        "drop": [
            "savedSearch:acme_secops/Ops - Disk Full (copy)",
            "dashboard:acme_web/web_explorer",
            "macro:acme_web/web_status_buckets",
        ],
        "edit": [
            (
                "savedSearch:acme_secops/Firewall - Denied Outbound to Rare Ports",
                [_props(earliestTime="-24h", cronSchedule="0 * * * *")],
                ("dispatch", "schedule"),
            ),
            (
                "savedSearch:acme_secops/Auth - Failures by Tag",
                [_search("stats count", "stats count, dc(user) AS users")],
                ("search",),
            ),
            (
                "macro:acme_secops/rare_port_threshold(1)",
                [_props(definition="where count < 3")],
                ("macro",),
            ),
            ("savedSearch:acme_secops/SOC - Blocked Threat Hosts", [_top(disabled=True)], ()),
        ],
        "add": [
            (
                "savedSearch:acme_secops/Auth - Failures by Tag",
                "Legacy - Nightly VPN Summary",
                [_props(search="index=vpn sourcetype=vpn:session | stats count by user")],
            ),
        ],
    },
    "staging": {
        "drop": [
            "dashboard:acme_web/storefront_health",
            "macro:acme_secops/secops_only_filter",
            "lookup:TA-acme-firewall/asset_owners",
        ],
        "edit": [
            (
                "savedSearch:acme_secops/Firewall - Denied Outbound to Rare Ports",
                [_search("| stats", "| where dest_port > 1024 | stats")],
                ("search",),
            ),
            (
                "savedSearch:acme_secops/Ops - Disk Full",
                [_props(cronSchedule="*/30 * * * *", earliestTime="-30m")],
                ("dispatch", "schedule"),
            ),
            (
                "macro:acme_secops/rare_port_threshold(1)",
                [_props(definition="where count < 10")],
                ("macro",),
            ),
            (
                "correlationSearch:DA-ESS-ContentUpdate/ESCU - Rare Outbound Port Traffic",
                [_top(disabled=True)],
                (),
            ),
            ("savedSearch:acme_secops/Auth - Failures by Tag", [_top(sharing="app")], ()),
            # Another Splunk Cloud stack: its pipelines have their own ids.
            (
                "dmPipeline:ingest-pipeline-normalize",
                [_props(pipelineId="pipe-ingest-stg-001")],
                (),
            ),
            ("dmPipeline:edge-pipeline-filter", [_props(pipelineId="pipe-edge-stg-001")], ()),
        ],
        "add": [
            (
                "savedSearch:acme_secops/Auth - Failures by Tag",
                "Staging - Test Alert",
                [_props(search="index=_internal log_level=ERROR | stats count by component")],
            ),
        ],
    },
}


def _own_server(bundle: dict[str, Any]) -> dict[str, Any]:
    """The staging part is built from the same fixtures, so it has the search head's
    server name and GUID: the merge would rightly take the two for one machine. Give
    it its own (both are opaque tokens, replaced wherever they appear)."""
    props = bundle["instances"][0].get("properties", {})
    text = json.dumps(bundle)
    for key in ("serverName", "guid"):
        old = props.get(key)
        if old:
            digits = iter(hashlib.sha256(f"staging|{old}".encode()).hexdigest())
            new = "".join(c if c == "-" else next(digits) for c in old)
            text = text.replace(old, new.upper() if old.isupper() else new)
    return json.loads(text)


# The staging stack's machine is also the indexer cluster's manager, and carries less than
# the production search head (so the two servers' pages differ). Made up, as a build on a
# cluster manager would record it.
_STAGING_CLUSTER = {
    "label": "acme_idx", "replicationFactor": 2, "searchFactor": 2,
    "replicationFactorMet": False, "searchFactorMet": False,
    "maintenanceMode": False, "indexingReady": True,
}  # fmt: skip
_STAGING_PEERS = {
    "acme-idx01": {"clusterPeerStatus": "Up", "searchable": True, "buckets": 1184, "site": "site1"},
    "acme-idx02": {
        "clusterPeerStatus": "Down",
        "searchable": False,
        "buckets": 1102,
        "site": "site2",
    },
}
_STAGING_HEC_DROP = {"payments_api", "mobile_app", "legacy_iot"}


def _staging_machine(bundle: dict[str, Any]) -> None:
    inst = bundle["instances"][0]
    inst["roles"] = sorted({*inst.get("roles", []), "cluster_manager"})
    props = inst.setdefault("properties", {})
    props["indexerCluster"] = dict(_STAGING_CLUSTER)
    if daily := props.get("licenseDaily"):
        daily["counts"] = [round(c * 0.3, 1) for c in daily["counts"]]
    owners = {e.get("app") for e in bundle["entities"] if e["type"] != "app"}
    apps = sorted(
        e["name"] for e in bundle["entities"] if e["type"] == "app" and e["name"] not in owners
    )
    drop_apps = set(apps[::2])  # half the apps nothing else belongs to
    keep = []
    for e in bundle["entities"]:
        p = e.setdefault("properties", {})
        if e["type"] == "app" and e["name"] in drop_apps:
            continue
        if (
            e["type"] == "input"
            and p.get("kind") == "http"
            and e["name"].replace("http://", "") in _STAGING_HEC_DROP
        ):
            continue
        if (
            e["type"] == "index"
            and not e["name"].startswith("_")
            and (p.get("observed") or {}).get("totalEventCount") == 0
        ):
            continue  # staging has no empty user indexes
        if e["type"] == "splunkServer":
            if p.get("thisServer"):
                p["roles"] = sorted({*p.get("roles", []), "cluster_manager"})
            elif e["name"] in _STAGING_PEERS:
                extra = dict(_STAGING_PEERS[e["name"]])
                p["site"] = extra.pop("site")
                p["roles"] = sorted({*p.get("roles", []), "cluster_peer"})
                p.setdefault("observed", {}).update(extra)
        keep.append(e)
    gone = {e["id"] for e in bundle["entities"]} - {e["id"] for e in keep}
    # Links to a dropped index stay open, as a build without that index leaves them: the
    # merge then links them to the index of that name on another stack.
    by_id = {e["id"]: e for e in bundle["entities"]}
    refs = bundle.setdefault("references", [])
    for x in bundle["edges"]:
        to = by_id.get(x["to"])
        if x["from"] not in gone and to is not None and x["to"] in gone and to["type"] == "index":
            target = {"type": "index", "name": to["name"]}
            refs.append({"known": x["from"], "edgeType": x["type"], "target": target,
                         "knownIsFrom": True, "origin": x.get("origin", "config")})  # fmt: skip
    bundle["entities"] = keep
    bundle["edges"] = [x for x in bundle["edges"] if x["from"] not in gone and x["to"] not in gone]


def vary(bundle: dict[str, Any], name: str) -> dict[str, Any]:
    spec = VARIANTS[name]
    inst = bundle["instances"][0]["id"]
    by_id = {e["id"]: e for e in bundle["entities"]}
    full = lambda short: f"{inst}:{short}"  # noqa: E731
    drop = {full(s) for s in spec["drop"]} & by_id.keys()
    bundle["entities"] = [e for e in bundle["entities"] if e["id"] not in drop]
    bundle["edges"] = [x for x in bundle["edges"] if x["from"] not in drop and x["to"] not in drop]
    changed: set[str] = set()
    for short, edits, groups in spec["edit"]:
        e = by_id.get(full(short))
        if e is None or e["id"] in drop:
            continue
        for edit in edits:
            edit(e)
        _restamp(e, name, groups)
        changed.add(e["id"])
    for short, new_name, edits in spec["add"]:
        src = by_id.get(full(short))
        if src is None:
            continue
        e = copy.deepcopy(src)
        e["id"] = e["id"].rsplit("/", 1)[0] + "/" + new_name
        e["name"] = new_name
        for k in ("lineage", "usage"):
            e.pop(k, None)
        for edit in edits:
            edit(e)
        _restamp(e, name + new_name, ("search",))
        bundle["entities"].append(e)
        changed.add(e["id"])
    bundle.pop("edgeTable", None)
    _rejudge(bundle, changed)
    return bundle


def _rejudge(bundle: dict[str, Any], changed: set[str]) -> None:
    """Health of the edited objects as the build would judge them after the edits (a search
    disabled here keeps no findings from before). Judged on a copy, and only the edited
    objects take the result: the others keep what their build found."""
    if not changed:
        return
    report = bundle.get("ingestionReport") or []
    available = {
        r["connector"].split(".", 1)[1]
        for r in report
        if r.get("status") == "ok" and r["connector"].startswith("splunk.")
    }
    since = (bundle["instances"][0].get("properties") or {}).get("schedulerLogSince")
    ents = copy.deepcopy(bundle["entities"])
    evaluate_health(ents, bundle["generatedAt"], since, bundle["edges"], available)
    judged = {e["id"]: e.get("health") for e in ents}
    for e in bundle["entities"]:
        if e["id"] in changed:
            if judged.get(e["id"]):
                e["health"] = judged[e["id"]]
            else:
                e.pop("health", None)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("kind", choices=("earlier", "staging", "when"))
    ap.add_argument("part", type=Path)
    ap.add_argument("out", type=Path, nargs="?")
    ap.add_argument("--days", type=int, default=7)
    args = ap.parse_args()
    bundle = load_bundle(args.part)
    at = datetime.fromisoformat(bundle["generatedAt"].replace("Z", "+00:00"))
    when = (at - timedelta(days=args.days)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if args.kind == "when":
        print(when)
        return
    if args.out is None:
        ap.error("OUT is needed")
    if args.kind == "earlier":
        vary(bundle, "earlier")
        bundle["generatedAt"] = when
    else:
        bundle = vary(_own_server(bundle), "staging")
        _staging_machine(bundle)
    write_bundle(bundle, args.out)
    print(f"wrote {args.out}: {len(bundle['entities'])} entities, {len(bundle['edges'])} edges")


if __name__ == "__main__":
    main()
