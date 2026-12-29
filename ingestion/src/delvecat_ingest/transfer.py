"""Move a catalog between stacks: read it (from a file, or from another stack's app),
then combine it with this stack's catalog or replace it, and publish.

Combining keeps this stack's instances and takes the imported ones; an instance in
both (a stack exported again) is replaced by the imported copy, so importing the
same stack every day refreshes it. The other stack is only read (its published
catalog, GETs only); the token is used for those reads and never stored.

An import or a removal holds the app's status document while it writes (as a build
does): it is refused while a build or another import runs, and a build waits for it.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from .bulk import bulk
from .bundle import (
    apply_versions,
    change_history,
    expand_bundle,
    relationship_changes,
    supported_version,
)
from .compat import UTC
from .governance import apply_governance
from .health import imported_stack_checks
from .integrity import integrity_problems
from .merge import MergeError, fold, merge_bundles, unfold
from .publish import (
    Claim,
    PublishError,
    Unreadable,
    data_path,
    publish_bundle,
    read_published,
    save_doc,
)
from .quality import apply_quality
from .transport import EndpointNotFound

MAX_UNCOMPRESSED = 1_500_000_000  # a catalog this big would not load in a browser anyway


class TransferError(ValueError):
    pass


def parse_catalog(data: bytes) -> dict[str, Any]:
    """A catalog file: JSON, or JSON gzipped (as Export downloads it)."""
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data = f.read(MAX_UNCOMPRESSED + 1)
        except (OSError, EOFError) as exc:
            raise TransferError(f"Not a valid gzip file: {exc}.") from None
        if len(data) > MAX_UNCOMPRESSED:
            raise TransferError("The catalog is too large to import.")
    try:
        bundle = json.loads(data)
    except ValueError:
        raise TransferError("Not a catalog: the file is not JSON.") from None
    check_catalog(bundle)
    return expand_bundle(bundle)


def check_catalog(bundle: Any) -> None:
    if not isinstance(bundle, dict) or not supported_version(bundle.get("schemaVersion")):
        raise TransferError("Not a Licoryx Delvecat catalog (no supported schemaVersion).")
    if bundle.get("shards"):
        raise TransferError(
            "This catalog is split into shard files: export it from the app, or build it "
            "without --shard."
        )
    if isinstance(bundle.get("edgeTable"), dict) and not isinstance(bundle.get("edges"), list):
        bundle["edges"] = []
    for key in ("instances", "entities", "edges"):
        if not isinstance(bundle.get(key), list):
            raise TransferError(f"Not a catalog: no {key} list.")
    if not bundle["instances"]:
        raise TransferError("The catalog has no instances.")
    if problems := integrity_problems(bundle):
        raise TransferError(
            "The catalog does not hold together, so it was not imported: "
            + "; ".join(problems)
            + ". Export it again from a current Licoryx Delvecat."
        )


MAX_WEB_URL = 2000


def safe_web_url(url: Any) -> bool:
    """Whether an instance's webUrl can be the address of its "Open in Splunk" links: an
    http or https address with a host, no spaces or control characters, at most 2,000
    characters."""
    if not isinstance(url, str) or not 0 < len(url) <= MAX_WEB_URL:
        return False
    if any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def drop_unsafe_web_urls(bundle: dict[str, Any]) -> list[str]:
    """Leave out, in place, the webUrl of each instance that is no web address
    (safe_web_url): an imported catalog's webUrl becomes the link every viewer follows
    with the search text in it. Returns the names of the instances that lost it."""
    dropped = []
    for inst in bundle.get("instances") or []:
        if isinstance(inst, dict) and "webUrl" in inst and not safe_web_url(inst["webUrl"]):
            inst.pop("webUrl")
            dropped.append(str(inst.get("name") or inst.get("id") or "?")[:200])
    return dropped


def decode_upload(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise TransferError("The upload is not valid base64.") from None


def _source(ref: dict[str, Any], instance_of: dict[str, Any]) -> str:
    """The instance an open reference comes from: that of the object it starts from
    (``known``), whose id begins with its instance."""
    known = str(ref.get("known") or "")
    return str(instance_of.get(known) or known.split(":", 1)[0])


# What a catalog defines for the whole catalog, and what names each item.
_DEFINITIONS = (
    ("glossary", "term"),
    ("classifications", "name"),
    ("structuredProperties", "id"),
    ("domains", "name"),
    ("dataProducts", "name"),
)


def _named(key: str, name: Any) -> str:
    return str(name).lower() if key == "glossary" else str(name)  # terms match without case


def defined_by(bundle: dict[str, Any]) -> dict[str, list[str]]:
    """The glossary terms, classifications, structured properties, domains and data
    products a catalog defines (recorded on its instances when it is imported)."""
    out = {}
    for key, field in _DEFINITIONS:
        items = bundle.get(key) or []
        names = sorted({str(x[field]) for x in items if isinstance(x, dict) and x.get(field)})
        if names:
            out[key] = names
    return out


def _in_use(bundle: dict[str, Any]) -> dict[str, set[str]]:
    """The definitions the objects of ``bundle`` use (by their annotations)."""
    used: dict[str, set[str]] = {key: set() for key, _ in _DEFINITIONS}
    for e in bundle["entities"]:
        ann = e.get("annotations") or {}
        used["glossary"].update(_named("glossary", t) for t in ann.get("glossaryTerms") or [])
        for key in ("classifications", "stopsClassifications"):
            used["classifications"].update(map(str, ann.get(key) or []))
        used["structuredProperties"].update(map(str, ann.get("properties") or {}))
        used["dataProducts"].update(map(str, ann.get("dataProducts") or []))
        if ann.get("domain"):
            used["domains"].add(str(ann["domain"]))
    return used


def _drop_definitions(out: dict[str, Any], drop: dict[str, set[str]], gone: set[str]) -> None:
    """Take out of ``out`` the definitions that only the instances taken out brought
    (``drop``), unless an object left uses them, and the data products' assets among the
    objects ``gone``: a product left with none goes too, one with assets left stays (they
    came from a stack left)."""
    used = _in_use(out)
    if out.get("dataProducts"):
        products = []
        for p in out["dataProducts"]:
            assets = [a for a in p.get("assets") or [] if a not in gone]
            name = str(p.get("name"))
            if len(assets) < len(p.get("assets") or []):
                p = {**p, "assets": assets}
                if not assets:
                    continue
            elif not assets and name in drop.get("dataProducts", set()) - used["dataProducts"]:
                continue
            products.append(p)
        out["dataProducts"] = products
    products = out.get("dataProducts") or []
    used["domains"].update(str(p["domain"]) for p in products if p.get("domain"))
    for key, field in _DEFINITIONS:
        if key == "dataProducts" or not out.get(key) or not drop.get(key):
            continue

        def keeps(x: dict[str, Any], key: str = key, field: str = field) -> bool:
            names = [x.get(field), *(x.get("synonyms") or [])]
            return _named(key, x.get(field)) not in drop[key] or any(
                _named(key, n) in used[key] for n in names
            )

        while True:  # a domain left keeps its parent
            kept = [x for x in out[key] if keeps(x)]
            parents = {str(x["parent"]) for x in kept if key == "domains" and x.get("parent")}
            if parents <= used[key]:
                break
            used[key] |= parents
        out[key] = kept
    for key, _ in _DEFINITIONS:
        if key in out and not out[key]:
            out.pop(key)


def without_instances(bundle: dict[str, Any], ids: set[str]) -> dict[str, Any]:
    """The bundle less the objects, relationships, reports and open references of these
    instances. Indexes folded across instances (see merge) are unfolded first, so that the
    instances left get back what they had on their own, then folded again among them.
    Of imported instances, what they alone defined for the whole catalog (glossary terms,
    domains, data products, ...) goes too, unless an object left uses it, and so do the
    data products' assets among their objects."""
    base = unfold(bundle)
    instance_of = {e["id"]: e.get("instance") for e in base["entities"]}
    gone = {i for i, inst in instance_of.items() if inst in ids}
    out = dict(base)
    out["instances"] = [i for i in base["instances"] if i["id"] not in ids]
    out["entities"] = [e for e in base["entities"] if e["id"] not in gone]
    out["edges"] = [x for x in base["edges"] if x["from"] not in gone and x["to"] not in gone]
    out["ingestionReport"] = [
        r for r in base.get("ingestionReport", []) if r.get("instance") not in ids
    ]
    # They would be resolved again by the next merge, bringing back what their instance no
    # longer has (a role's index grant removed since, say).
    if "references" in base:
        out["references"] = [r for r in base["references"] if _source(r, instance_of) not in ids]
    out.pop("mergedFrom", None)
    imported = {
        i["id"]: i["imported"] for i in base["instances"] if i["id"] in ids and i.get("imported")
    }
    if imported:
        drop: dict[str, set[str]] = {}
        for note in imported.values():
            for key, names in (note.get("defines") or {}).items():
                drop.setdefault(key, set()).update(_named(key, n) for n in names)
        for inst in out["instances"]:  # also brought by a stack left
            for key, names in ((inst.get("imported") or {}).get("defines") or {}).items():
                drop.get(key, set()).difference_update(_named(key, n) for n in names)
        objects = {i for i, inst in instance_of.items() if inst in imported}
        _drop_definitions(out, drop, objects)
    return fold(out)


@bulk
def combine(
    current: dict[str, Any] | None,
    imported: dict[str, Any],
    mode: str = "combine",
    now: datetime | None = None,
    previous: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The catalog to publish, and what happened (for the page). Versions, first-seen
    dates, findings and the history of changes carry on from ``previous``: by default
    ``current``, the catalog published here."""
    if mode not in ("combine", "replace"):
        raise TransferError("Mode must be combine or replace.")
    new_ids = {i["id"] for i in imported["instances"]}
    summary: dict[str, Any] = {
        "mode": mode,
        "importedInstances": sorted(new_ids),
        "before": len((current or {}).get("entities", [])),
    }
    if mode == "replace" or not current:
        result = imported
    else:
        if imported.get("redaction") or current.get("redaction"):
            raise TransferError(
                "A redacted catalog cannot be combined (names are pseudonymised): "
                "replace instead, or export catalogs built without redaction."
            )
        # An import never replaces this stack's own instances (built here, not imported):
        # the catalog would lose them, and the next build would drop the import.
        own = {i["id"] for i in current["instances"] if not i.get("imported")}
        clash = sorted(new_ids & own)
        if clash:
            raise TransferError(
                f"The imported catalog has instance {', '.join(clash)}, which this stack "
                "builds itself: importing it would replace this stack's own objects. Build "
                "the other stack with its own instance name (the instance setting of its "
                "build), export it again and import that."
            )
        kept = without_instances(current, new_ids)
        summary["replacedInstances"] = sorted(new_ids & {i["id"] for i in current["instances"]})
        summary["keptInstances"] = sorted(i["id"] for i in kept["instances"])
        if not kept["instances"]:
            result = imported
        else:
            result = _merge(
                [("this stack", kept), ("imported", imported)],
                now,
                current if previous is None else previous,
            )
    summary["after"] = len(result["entities"])
    summary["instances"] = [
        {"id": i["id"], "name": i.get("name") or i["id"]} for i in result["instances"]
    ]
    return result, summary


def _merge(
    parts: list[tuple[str, dict[str, Any]]], now: datetime | None, previous: dict[str, Any] | None
) -> dict[str, Any]:
    try:
        return merge_bundles(parts, generated_at=now or datetime.now(UTC), previous=previous)
    except MergeError as exc:
        raise TransferError(f"Cannot combine the catalogs: {exc}.") from None


def imports_kept(
    previous: dict[str, Any] | None, bundle: dict[str, Any], keep: bool = True
) -> tuple[set[str], str | None]:
    """The instances imported into the ``previous`` catalog that a build of this stack's
    ``bundle`` keeps, and why it keeps none of them when some were imported."""
    imported = imported_instances(previous, {i["id"] for i in bundle["instances"]})
    if not imported:
        return set(), None
    if why := imports_refused(previous, bundle, keep):
        return set(), why
    return imported, None


def imports_refused(
    previous: dict[str, Any] | None, bundle: dict[str, Any], keep: bool = True
) -> str | None:
    """Why a build of this stack's ``bundle`` takes no stack from others (kept or new)."""
    if not keep:
        return "keepimported=false builds this stack alone"
    if (previous or {}).get("redaction") or bundle.get("redaction"):
        return "a redacted catalog keeps no stacks imported from others"
    return None


def rebuild(
    previous: dict[str, Any],
    bundle: dict[str, Any],
    imported: set[str],
    refresh: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]] | None = None,
    now: datetime | None = None,
    adjust: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """What a build on this stack publishes: its new ``bundle`` with the ``imported``
    instances of the ``previous`` catalog (``refresh`` may first replace them with newer
    copies, returning them and its reports; ``adjust`` may then change them in place,
    returning reports: the app versions checked here). Compared with the whole previous catalog,
    this stack's part included: its objects keep their versions and first-seen dates, its
    findings when they were first seen, and the history of changes goes on. Returns the
    catalog and the reports. With none ``imported``, ``refresh`` may still add stacks (a
    build allowing the hosts that send them); with none added, ``bundle`` is published as
    it is."""
    if not imported and refresh is None:
        return bundle, []
    kept = (
        without_instances(previous, {i["id"] for i in previous["instances"]} - imported)
        if imported
        else {"instances": [], "entities": [], "edges": []}
    )
    reports: list[dict[str, Any]] = []
    if refresh is not None:
        kept, reports = refresh(kept)
    if not kept["instances"]:
        return bundle, reports
    if adjust is not None:
        reports.extend(adjust(kept))
    # Each kept stack's copy, as old as it is now (builds and the scheduled import alike).
    imported_stack_checks(kept, now)
    # This stack first, as an import combines them.
    try:
        return _merge([("this stack", bundle), ("imported stacks", kept)], now, previous), reports
    except TransferError as exc:
        # An imported stack that clashes with this stack's part (refresh checks each copy
        # for that, but a stack kept from before may too) would fail this build and every
        # build after it: it is left out, and the report says so.
        kept, dropped = _without_clashes(bundle, kept, now, previous)
        own = sorted(i["id"] for i in bundle["instances"])
        for inst, why in dropped:
            reports.append(
                {
                    "connector": "imports.kept",
                    "status": "failed",
                    "message": f"{inst.get('name') or inst['id']}: left out of this build, it "
                    f"cannot be combined with this stack ({why}); import it again once it can",
                    **({"instance": own[0]} if own else {}),
                }
            )
        if not dropped:
            raise exc from None
        if not kept["instances"]:
            return bundle, reports
        return _merge([("this stack", bundle), ("imported stacks", kept)], now, previous), reports


def _without_clashes(
    bundle: dict[str, Any],
    kept: dict[str, Any],
    now: datetime | None,
    previous: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[tuple[dict[str, Any], str]]]:
    """``kept`` less the imported stacks that cannot be merged with ``bundle``, added one
    at a time (only when the merge of them all failed), and those left out, with why."""
    ids = [i["id"] for i in kept["instances"]]
    good: list[str] = []
    dropped: list[tuple[dict[str, Any], str]] = []
    for inst in kept["instances"]:
        trial = without_instances(kept, set(ids) - {*good, inst["id"]})
        try:
            _merge([("this stack", bundle), ("imported stacks", trial)], now, previous)
        except TransferError as exc:
            dropped.append((inst, str(exc).rstrip(".")[:300]))
            continue
        good.append(inst["id"])
    return without_instances(kept, set(ids) - set(good)), dropped


def _read_here(
    local: Any,
    app: str,
    collection: str,
    what: str,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any] | None:
    try:
        return read_published(local, app, collection, strict=True, progress=progress)
    except Unreadable as exc:
        raise TransferError(
            f"The catalog published here cannot be read whole ({exc.reason}): it may be "
            f"being replaced, so try again in a minute. {what}"
        ) from None
    except PublishError as exc:
        raise TransferError(str(exc)) from None


def import_catalog(
    local: Any,
    imported: dict[str, Any],
    mode: str,
    user: str,
    source: str,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    marker: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Combine or replace, then publish to this stack's app (``local`` is a transport
    allowed to write the app's collection only). ``marker`` adds to what each imported
    instance records about its import (an index import: the index, host and copy).
    Refused (Busy) while a build or another import holds the catalog."""
    check_catalog(imported)
    unsafe = drop_unsafe_web_urls(imported)
    imported = mark_imported(imported, source, user, marker)
    step = f"importing a catalog ({source[:200]})"
    with Claim(local, user, step, app=app, collection=collection) as held:
        # How far it is, for the Build page: reading this stack's catalog (to 30%),
        # comparing and combining (to 45%), writing the result (to 100%).
        held.progress(1, "reading this stack's catalog", now=True)
        held.span(1, 30)

        def reading(done: int, of: int) -> None:
            held.advance(done, of, f"reading this stack's catalog (part {done} of {of})")

        if mode == "replace":
            # Replaced whatever it holds: no need to read it whole.
            try:
                current = read_published(local, app, collection, progress=reading)
            except PublishError as exc:
                raise TransferError(str(exc)) from None
        else:
            # Not readable is not "nothing published": combining with nothing would
            # publish the imported stack alone.
            current = _read_here(
                local,
                app,
                collection,
                "Or choose Replace to publish the imported catalog alone.",
                reading,
            )
        held.progress(30, "comparing app versions with Splunkbase", now=True)
        checked = check_versions(local, imported)  # with this stack's Splunkbase catalogue
        held.progress(35, "combining the catalogs", now=True)
        result, summary = combine(current, imported, mode)
        held.progress(45, "writing the catalog", now=True)
        held.span(45, 99)
        if checked is not None:
            summary["splunkbase"] = checked
        pointer = publish_bundle(
            result,
            local,
            app,
            collection,
            extra={"publishedBy": user, "importedFrom": source[:200]},
            log=lambda _msg: None,
            hold=held,
        )
    summary["generation"] = pointer.get("generation")
    summary["source"] = source
    if unsafe:
        # Said on the Build page (with what an index copy left out): those stacks'
        # "Open in Splunk" links are not shown.
        summary.setdefault("leftOut", []).append(
            f"the web address of {', '.join(unsafe)}, which is not an http or https URL "
            "(its Open in Splunk links are not shown)"
        )
    # Imported by a person again: no longer kept out of builds that add new stacks.
    try:
        undecline(local, {i["id"] for i in imported["instances"]}, app, collection)
    except Exception:  # noqa: BLE001 - the import itself is done; the next one tries again
        summary["declinedKept"] = True
    return summary


def check_versions(local: Any, bundle: dict[str, Any]) -> dict[str, int] | None:
    """The apps and deployment apps of ``bundle`` (other stacks') compared with this stack's
    Splunkbase catalogue (the Splunkbase Version Catalog app), in place; None when this
    stack has no catalogue (or it cannot be read): they keep what their stack found."""
    from .connectors.splunkbase import read_catalogue, recheck_catalog

    try:
        catalogue = read_catalogue(local)
    except Exception:  # noqa: BLE001 - not installed here, or not readable by this person
        return None
    if not catalogue.records:
        return None
    return recheck_catalog(bundle, catalogue)


def versions_report(counts: dict[str, int] | None, own: str | None = None) -> dict[str, Any]:
    """The build report's line for ``check_versions`` on the stacks imported here."""
    r: dict[str, Any] = {"connector": "splunkbase.imported"}
    if own:
        r["instance"] = own
    if counts is None:
        return {
            **r,
            "status": "skipped",
            "message": "the imported stacks' apps were not compared with Splunkbase: no "
            "Splunkbase Version Catalog here (or it cannot be read)",
        }
    return {
        **r,
        "status": "ok",
        "counts": counts,
        "message": f"compared {counts['apps']} apps and {counts['deploymentApps']} deployment "
        f"apps of the imported stacks with Splunkbase: {counts['updatesAvailable']} with a "
        f"newer version, {counts['archived']} archived",
    }


def mark_imported(
    bundle: dict[str, Any], source: str, user: str, marker: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Mark the instances as imported, so a build on this stack keeps them (and only them),
    with what the catalog defines for the whole catalog (taken out with them). A marker's
    ``origins`` (instance id: where a relayed stack came from) go to those instances only."""
    at = datetime.now(UTC).isoformat(timespec="seconds")
    extra = dict(marker or {})
    origins = extra.pop("origins", None)
    origins = origins if isinstance(origins, dict) else {}
    note = {"from": source[:200], "at": at, "by": user, **extra}
    if defines := defined_by(bundle):
        note["defines"] = defines

    def marked(i: dict[str, Any]) -> dict[str, Any]:
        origin = origins.get(i.get("id"))
        return {**i, "imported": {**note, "origin": origin} if origin else note}

    return {**bundle, "instances": [marked(i) for i in bundle["instances"]]}


def fetch_remote(
    remote: Any, app: str = "delvecat", collection: str = "delvecat_catalog"
) -> dict[str, Any]:
    """The catalog published on another stack (``remote`` is a read-only transport)."""
    try:
        bundle = read_published(remote, app, collection, strict=True)
    except Unreadable:
        raise TransferError(
            "The other stack's catalog cannot be read whole: it may be being replaced there, "
            "so try again in a minute."
        ) from None
    except PublishError:
        raise TransferError(
            "Cannot read the other stack's catalog: install Licoryx Delvecat there, and use "
            "a token of an account with the delvecat_user or delvecat_publisher role."
        ) from None
    if bundle is None:
        raise TransferError("The other stack has no published catalog: build one there first.")
    check_catalog(bundle)
    return bundle


def imported_instances(bundle: dict[str, Any] | None, own: set[str]) -> set[str]:
    """Instances a build here keeps: those marked as imported, other than its own."""
    return {
        i["id"]
        for i in (bundle or {}).get("instances", [])
        if i.get("imported") and i["id"] not in own
    }


def after_removal(
    rest: dict[str, Any], current: dict[str, Any], now: datetime | None = None
) -> dict[str, Any]:
    """``rest`` (``current`` without some instances) as it is published: compared with
    ``current`` (versions go on, the objects taken out are listed as removed, the history
    of changes goes on), its governance and quality worked out again without them."""
    ts = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    generated = ts.isoformat().replace("+00:00", "Z")
    # Copies: the objects left are those of ``current``, which must stay as they were.
    out = {**rest, "entities": [dict(e) for e in rest["entities"]], "generatedAt": generated}
    out.pop("changeHistory", None)
    out["changes"] = apply_versions(out["entities"], generated, current)
    relationship_changes(out["changes"], out["entities"], out["edges"], current)
    if history := change_history(current):
        out["changeHistory"] = history
    apply_governance(out)
    apply_quality(out)
    return out


def remove_instance(
    local: Any,
    instance_id: str,
    user: str,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Publish this stack's catalog without an imported instance: its objects listed as
    removed in the changes, governance worked out again without them. Refused (Busy)
    while a build or an import holds the catalog."""
    step = f"removing {instance_id} from the catalog"
    with Claim(local, user, step, app=app, collection=collection) as held:
        current = _read_here(local, app, collection, "Nothing was removed.")
        if not current:
            raise TransferError("No catalog is published here.")
        inst = next((i for i in current["instances"] if i["id"] == instance_id), None)
        if inst is None:
            raise TransferError(f"No instance {instance_id} in this catalog.")
        if not inst.get("imported"):
            raise TransferError(
                f"{inst.get('name') or instance_id} was built here, not imported: "
                "build again instead."
            )
        rest = without_instances(current, {instance_id})
        if not rest["instances"]:
            raise TransferError("That is the only instance in the catalog: nothing would be left.")
        rest = after_removal(rest, current, now)
        pointer = publish_bundle(
            rest, local, app, collection,
            extra={"publishedBy": user, "removedInstance": instance_id}, log=lambda _m: None,
            hold=held,
        )  # fmt: skip
    # Removed on purpose: builds and checks that add new stacks from an index would
    # otherwise bring it straight back from its next copy.
    host = (inst.get("imported") or {}).get("host")
    try:
        decline(local, instance_id, user, host if isinstance(host, str) else None, app, collection)
        declined = True
    except Exception:  # noqa: BLE001 - it is removed; only coming back is not prevented
        declined = False
    return {
        "removed": instance_id,
        "declined": declined,
        "before": len(current["entities"]),
        "after": len(rest["entities"]),
        "instances": [{"id": i["id"], "name": i.get("name") or i["id"]} for i in rest["instances"]],
        "generation": pointer.get("generation"),
    }


# --- stacks kept out: removed, or ignored, by a person ----------------------------------

# The app's document listing them (in the catalog collection, as the build status is).
DECLINED = "declined"
MAX_DECLINED = 200


def _declined_id(text: str) -> bool:
    # An id of 1 to 200 characters with no control characters (compared by code point).
    return 0 < len(text) <= 200 and all(ord(c) >= 32 for c in text)


def read_declined(
    transport: Any, app: str = "delvecat", collection: str = "delvecat_catalog"
) -> dict[str, dict[str, Any]]:
    """The stacks a person removed from this catalog or chose to ignore, by id, with who
    did and when: builds and checks that add new stacks from an index leave them out until
    a person imports them again. The document is in a collection others can write, so what
    is not well formed is not used."""
    try:
        doc = transport.get(f"{data_path(app, collection)}/{DECLINED}")
    except EndpointNotFound:
        return {}
    items = doc.get("stacks") if isinstance(doc, dict) else None
    out: dict[str, dict[str, Any]] = {}
    for d in items[-MAX_DECLINED:] if isinstance(items, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str):
            continue
        if not _declined_id(d["id"]):
            continue
        out[d["id"]] = {
            "id": d["id"],
            **{
                k: str(d[k])[:200] for k in ("host", "at", "by", "how") if isinstance(d.get(k), str)
            },
        }
    return out


def _save_declined(
    transport: Any, stacks: dict[str, dict[str, Any]], app: str, collection: str
) -> None:
    save_doc(
        transport,
        {"_key": DECLINED, "stacks": list(stacks.values())[-MAX_DECLINED:]},
        app,
        collection,
    )


def decline(
    transport: Any,
    instance_id: str,
    user: str,
    host: str | None = None,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    how: str = "removed",
) -> dict[str, Any]:
    """Keep a stack out of builds and checks that add new stacks (``how``: removed from
    the catalog, or ignored on the Build page)."""
    if not isinstance(instance_id, str) or not _declined_id(instance_id):
        raise TransferError("Name the stack (instance) to ignore.")
    stacks = read_declined(transport, app, collection)
    stacks.pop(instance_id, None)  # moved to the end: the newest are kept
    entry = {
        "id": instance_id,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "by": str(user or "")[:200],
        "how": how,
        **({"host": host[:200]} if host else {}),
    }
    stacks[instance_id] = entry
    _save_declined(transport, stacks, app, collection)
    return entry


def undecline(
    transport: Any,
    ids: Any,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
) -> bool:
    """Let builds that add new stacks take these again (imported, or the Build page's
    undo). Writes only when one of them was kept out; returns whether one was."""
    stacks = read_declined(transport, app, collection)
    gone = [i for i in ids if i in stacks]
    for i in gone:
        stacks.pop(i)
    if gone:
        _save_declined(transport, stacks, app, collection)
    return bool(gone)
