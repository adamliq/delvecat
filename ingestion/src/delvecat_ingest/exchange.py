"""Catalogs between stacks through an index.

A stack with Licoryx Delvecat sends its catalog as events into an index that its normal
forwarding carries to a main stack; the main stack's app imports it from that index. No
credential is stored anywhere: the sending stack's search writes the events with
``| collect`` (as the person, or the scheduled report, running it) and the main stack
reads the index with its own session.

What is sent: the stack's own part of its published catalog (not the stacks it imported
itself, so two stacks importing each other do not pass catalogs back and forth; or the
instances named, to relay stacks behind it), without this stack's own history (changes
since its last build, health trend), as the app publishes it (JSON, gzip, base64) in
parts of 64 KB, and a manifest: the instances, when the catalog was built and sent, how
many parts, the sha256 of the compressed catalog and its sizes. As sourcetype stash
(``collect``'s default) it is not counted against the license.

What is imported: the newest complete copy of each stack (every part there, the sha256
matching); a newer copy still arriving, or with parts lost, is passed over, and parts a
forwarder sent twice are read once. The first import of a stack is a person's choice,
made seeing which host sent it, or made beforehand (builds with ``importnew`` add the new
stacks sent there, from the hosts named in ``importhosts`` only when given); builds with
``importindex`` then refresh it from that index, taking copies from that host only. A copy
of the stack sent from any other host is not taken (the build reports it), so whatever can
forward into the index cannot slip a catalog in for a stack already imported, nor hide or
spoil the copies of the host it was imported from: copies, and their parts, are told apart
by host. Nor does a copy bring in other stacks it holds: only those imported from that
host (or new ones, from an allowed host, or any) are taken. A copy that cannot be taken
(damaged, redacted, from a newer version) is reported, and the last one kept.

A main stack can also check the index between builds (``| delvecatimport``, the app's
scheduled import): the same refresh, imported into the published catalog without
building this stack, and published only when a copy was taken.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import gzip
import hashlib
import json
import math
import re
import time
from datetime import datetime
from typing import Any

from .bundle import expand_bundle, supported_version
from .compat import UTC
from .publish import (
    ENCODING,
    Busy,
    Claim,
    Unreadable,
    data_path,
    encode,
    holder,
    publish_bundle,
    published_generation,
    read_published,
    read_status,
    save_doc,
)
from .transfer import (
    TransferError,
    check_catalog,
    check_versions,
    combine,
    import_catalog,
    imported_instances,
    imports_refused,
    mark_imported,
    rebuild,
    versions_report,
    without_instances,
)
from .transport import EndpointNotFound

KIND = "delvecat_kind"
GEN = "delvecat_generation"
PART = "delvecat_part"
DATA = "delvecat_data"
MANIFEST = "delvecat_manifest"
INSTANCE = "delvecat_instance"
FORMAT = 1  # the manifest's layout: a newer importer reads older ones
PART_CHARS = 65536  # events this size pass every forwarding tier and parser unchanged
DEFAULT_INDEX = "delvecat_exchange"
LOOK_BACK = "-30d"  # how far back to look for copies (keep the index shorter than this)
INDEX_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$")
HOST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
# importhosts as the app's commands take it: host names, comma-separated.
HOST_LIST = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,252}\s*(,\s*|$))*$")
# Not sent: see export_rows.
OWN_HISTORY = ("changes", "changeHistory", "healthHistory", "resolvedFindings")
GENERATION = re.compile(r"^x\d{8}T\d{6}Z-[0-9a-f]{12}$")


class ExchangeError(TransferError):
    pass


def check_index(index: str) -> str:
    if not isinstance(index, str) or not INDEX_NAME.match(index):
        raise ExchangeError(f"Not an index name: {index!r} (letters, digits, _ and -).")
    return index


def own_instances(bundle: dict[str, Any]) -> set[str]:
    """The instances built on this stack (not imported from others)."""
    return {i["id"] for i in bundle.get("instances", []) if not i.get("imported")}


# --- sending -----------------------------------------------------------------------------


def export_rows(
    bundle: dict[str, Any],
    instances: set[str] | None = None,
    *,
    now: datetime | None = None,
    part_chars: int = PART_CHARS,
    sender: str | None = None,
) -> list[dict[str, Any]]:
    """The events that send ``bundle``'s own instances (or ``instances``, imported ones
    too, to relay them): a manifest, then the compressed catalog in parts. For
    ``| collect``: fields only; the commands returning them add ``_time``."""
    every = {i["id"] for i in bundle.get("instances", [])}
    chosen = own_instances(bundle) if instances is None else set(instances)
    if unknown := chosen - every:
        raise ExchangeError(f"No instance {', '.join(sorted(unknown))} in this catalog.")
    if not chosen:
        raise ExchangeError(
            "This catalog has no instance of its own (all were imported): build one here, or "
            "name the instances to send."
        )
    part = without_instances(bundle, every - chosen)
    # What this stack noted about its own imports is its business, not the receiver's, and
    # so is its own history (the changes since its last build and before, its health
    # trend): the main stack works those out for itself, and the changes alone can be as
    # big as the rest.
    part["instances"] = [{k: v for k, v in i.items() if k != "imported"} for i in part["instances"]]
    for own_history in OWN_HISTORY:
        part.pop(own_history, None)
    check_catalog(part)
    pieces, sha, size = encode(part, part_chars)
    when = (now or datetime.now(UTC)).astimezone(UTC)
    generation = f"x{when:%Y%m%dT%H%M%SZ}-{sha[:12]}"
    manifest = {
        "format": FORMAT,
        "generation": generation,
        "instances": [
            {k: i[k] for k in ("id", "name", "kind") if i.get(k)} for i in part["instances"]
        ],
        "generatedAt": part.get("generatedAt"),
        "sentAt": when.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "schemaVersion": part.get("schemaVersion"),
        "encoding": ENCODING,
        "sha256": sha,
        "bytes": size,
        "parts": len(pieces),
        "chars": sum(len(p) for p in pieces),
        "objects": len(part["entities"]),
        "relationships": len(part["edges"]),
        **({"sender": sender} if sender else {}),
    }
    ids = ",".join(sorted(chosen))
    # Without base64's "=" padding: Splunk's field extraction drops trailing "=" anyway.
    packed = (
        base64.b64encode(json.dumps(manifest, separators=(",", ":")).encode()).decode().rstrip("=")
    )
    # Every row has every field, in this order: search commands take their columns from
    # the first row (fields only later rows have would be dropped), and collect writes
    # them in this order, the small ones first. Empty ones are left out of the event.
    rows: list[dict[str, Any]] = [_row("manifest", generation, instance=ids, manifest=packed)]
    rows += [_row("part", generation, part=n, data=piece) for n, piece in enumerate(pieces, 1)]
    return rows


def _row(kind: str, generation: str, instance=None, part=None, manifest=None, data=None) -> dict:
    return {
        KIND: kind,
        GEN: generation,
        INSTANCE: instance,
        PART: part,
        MANIFEST: manifest,
        DATA: data,
    }


# --- finding and importing ---------------------------------------------------------------


def _padded(text: str) -> str:
    """Base64 with its "=" padding back (field extraction drops trailing "=")."""
    return text + "=" * (-len(text) % 4)


def _manifest(row: dict[str, Any]) -> dict[str, Any] | None:
    try:
        m = json.loads(base64.b64decode(_padded(str(row.get(MANIFEST) or "")), validate=True))
    except (ValueError, binascii.Error):
        return None
    if not isinstance(m, dict) or not GENERATION.match(str(m.get("generation") or "")):
        return None
    if m.get("generation") != row.get(GEN) or not isinstance(m.get("instances"), list):
        return None
    if not all(isinstance(i, dict) and i.get("id") for i in m["instances"]):
        return None
    if not isinstance(m.get("parts"), int) or m["parts"] < 1 or m.get("encoding") != ENCODING:
        return None
    return m


def _search(transport: Any, name: str, spl: str, earliest: str) -> list[dict[str, Any]]:
    return transport.search(name, spl, earliest, "now")


def _number(value: Any) -> int | None:
    """A part number as the parts search counts it: a whole number from 1 (anything else,
    a field with several values say, is not a part of ours)."""
    if isinstance(value, (list, tuple, dict)):
        return None
    try:
        n = float(str(value).strip())
    except ValueError:
        return None
    return int(n) if math.isfinite(n) and n >= 1 and n == int(n) else None


def _offer(m: dict[str, Any], host: str, counted: int, top: int) -> dict[str, Any]:
    """What the page and the build know of one copy: its manifest, and its parts here."""
    complete = counted == m["parts"] and top == m["parts"]
    return {
        "generation": m["generation"],
        "host": host,
        "instances": [{"id": i["id"], "name": i.get("name") or i["id"]} for i in m["instances"]],
        "generatedAt": m.get("generatedAt"),
        "sentAt": m.get("sentAt"),
        "objects": m.get("objects"),
        "relationships": m.get("relationships"),
        "bytes": m.get("bytes"),
        "parts": m["parts"],
        # Never all of them for a copy that is not complete (stray numbers count too).
        "received": min(counted, m["parts"] if complete else m["parts"] - 1),
        "sha256": m.get("sha256"),
        "schemaVersion": m.get("schemaVersion"),
        # A copy from a newer Licoryx Delvecat that this one cannot read: listed, not taken.
        "readable": supported_version(m.get("schemaVersion")),
        "complete": complete,
    }


def _manifests(
    transport: Any, index: str, earliest: str, generation: str | None = None
) -> list[tuple[dict[str, Any], str]]:
    """The manifests in ``index`` (of one copy only, given ``generation``), each once per
    host, as (manifest, host)."""
    only = f' {GEN}="{generation}"' if generation else ""
    rows = _search(
        transport,
        "exchange manifests",
        f'search index="{index}" {KIND}=manifest{only} '
        f"| fields host {GEN} {MANIFEST} | fields - _raw",
        earliest,
    )
    seen: set[tuple[str, str]] = set()
    out = []
    for r in rows:
        m = _manifest(r)
        host = str(r.get("host") or "")
        if m is None or (m["generation"], host) in seen:
            continue  # not a manifest of ours, or the same copy sent twice
        if generation and m["generation"] != generation:
            continue
        seen.add((m["generation"], host))
        out.append((m, host))
    return out


def _part_counts(
    transport: Any, index: str, generations: set[str], earliest: str
) -> dict[tuple[str, str], tuple[int, int]]:
    """(parts counted, highest part) of the copies named, by (generation, host). Only these
    copies' parts are read, not every copy of the last 30 days, and only their numbers
    (``fields`` first: the 64 KB each part holds is not extracted). Only whole numbers from
    1 count, so a stray number never stands in for a part that is missing."""
    if not generations:
        return {}
    named = ", ".join(f'"{g}"' for g in sorted(generations))  # each checked: x<time>-<hex>
    have: dict[tuple[str, str], tuple[int, int]] = {}
    for r in _search(
        transport,
        "exchange parts",
        f'search index="{index}" {KIND}=part {GEN} IN ({named}) '
        f"| fields {GEN} {PART} host | eval p=tonumber({PART}) "
        f"| where p>=1 AND p=floor(p) | stats dc(p) as parts max(p) as top by {GEN} host",
        earliest,
    ):
        counted, top = _number(r.get("parts")), _number(r.get("top"))
        if counted and top and str(r.get(GEN)) in generations:
            have[(str(r.get(GEN)), str(r.get("host") or ""))] = (counted, top)
    return have


def _complete(m: dict[str, Any], counts: tuple[int, int] | None) -> bool:
    return counts is not None and counts == (m["parts"], m["parts"])


ROUNDS = 3  # parts searches, newest copies first, before the rest are counted at once


def offers(
    transport: Any, index: str = DEFAULT_INDEX, earliest: str = LOOK_BACK
) -> list[dict[str, Any]]:
    """The newest complete copy of each stack sent to ``index`` by each host, newest first,
    with what is known about a newer copy still incomplete. Per host: a copy of a stack
    from somewhere else neither hides nor replaces the one from the host it came from."""
    check_index(index)
    # Copies are told apart by host too: the same copy sent again from another host is
    # listed as that host's, and neither hides the first nor mixes its parts in.
    by_stack: dict[tuple[tuple[str, ...], str], list[tuple[dict[str, Any], str]]] = {}
    for m, host in _manifests(transport, index, earliest):
        key = (tuple(sorted(i["id"] for i in m["instances"])), host)
        by_stack.setdefault(key, []).append((m, host))
    for copies in by_stack.values():
        copies.sort(key=lambda c: str(c[0].get("sentAt") or ""), reverse=True)
    # Parts are counted newest copy first: usually it is complete and no older copy is
    # read at all. A stack whose newest copy is still arriving goes on to the one before.
    have: dict[tuple[str, str], tuple[int, int]] = {}
    done: set[tuple[tuple[str, ...], str]] = set()
    depth = 0
    while len(done) < len(by_stack):
        last = depth >= ROUNDS - 1
        ask: set[str] = set()
        for key, copies in by_stack.items():
            if key not in done:
                ask.update(m["generation"] for m, _ in copies[depth : None if last else depth + 1])
        have.update(_part_counts(transport, index, ask, earliest))
        for key, copies in by_stack.items():
            if key in done:
                continue
            seen = copies[: depth + 1]
            if (
                last
                or len(seen) == len(copies)
                or any(_complete(m, have.get((m["generation"], h))) for m, h in seen)
            ):
                done.add(key)
        depth += 1
    out = []
    for copies in by_stack.values():
        listed = [
            _offer(m, h, *have.get((m["generation"], h), (0, 0)))
            for n, (m, h) in enumerate(copies)
            if n == 0 or (m["generation"], h) in have
        ]
        best = next((o for o in listed if o["complete"]), None)
        newest = listed[0]
        if best is None:
            out.append({**newest, "importable": False})
            continue
        entry = {**best, "importable": True}
        if newest is not best:
            entry["newerIncomplete"] = {
                k: newest[k] for k in ("generation", "host", "sentAt", "parts", "received")
            }
        out.append(entry)
    return sorted(out, key=lambda o: str(o.get("sentAt") or ""), reverse=True)


def index_events(transport: Any, index: str) -> int | None:
    """How many events ``index`` holds, from its metadata (no events are read); None when
    the index is not there or you may not search it (Splunk does not say which). For the
    page, when it finds no catalog there: an empty index, or one it cannot see."""
    check_index(index)
    rows = _search(
        transport,
        "exchange index",
        f'| eventcount summarize=false index="{index}" | stats sum(count) as count by index',
        "0",
    )
    counts = [_count(r.get("count")) for r in rows if str(r.get("index") or "") == index]
    return sum(c for c in counts if c is not None) if counts else None


def _count(value: Any) -> int | None:
    try:
        n = float(str(value).strip())
    except ValueError:
        return None
    return int(n) if math.isfinite(n) and n >= 0 else None


def find_offer(
    transport: Any,
    index: str,
    generation: str,
    host: str | None = None,
    earliest: str = LOOK_BACK,
) -> dict[str, Any]:
    """One copy the page listed, looked up again on its own: its manifest and its parts
    only, not every copy in the index."""
    check_index(index)
    if not GENERATION.match(str(generation or "")):
        raise ExchangeError(f"Not a copy sent by Licoryx Delvecat: {generation!r}.")
    found = [
        (m, h)
        for m, h in _manifests(transport, index, earliest, generation)
        if host is None or h == host
    ]
    if not found:
        raise ExchangeError(
            f"No copy {generation} in index {index} (it may have aged out of the index: "
            "look again)."
        )
    if len(found) > 1:
        raise ExchangeError(
            f"The copy {generation} was sent from several hosts "
            f"({', '.join(sorted(h for _, h in found))}): choose one."
        )
    m, h = found[0]
    have = _part_counts(transport, index, {generation}, earliest)
    offer = _offer(m, h, *have.get((generation, h), (0, 0)))
    return {**offer, "importable": offer["complete"]}


def fetch(
    transport: Any, index: str, offer: dict[str, Any], earliest: str = LOOK_BACK
) -> dict[str, Any]:
    """The catalog of one complete copy, checked (every part, the sha256). Its parts are
    taken from the host that sent its manifest only (compared here, not in the search:
    a host name is whatever the sender says, so it is kept out of the SPL)."""
    check_index(index)
    generation = str(offer.get("generation") or "")
    if not GENERATION.match(generation):
        raise ExchangeError(f"Not a copy sent by Licoryx Delvecat: {generation!r}.")
    rows = _search(
        transport,
        "exchange fetch",
        f'search index="{index}" {KIND}=part {GEN}="{generation}" '
        f"| dedup {PART} host | fields host {PART} {DATA} | fields - _raw",
        earliest,
    )
    sender = str(offer.get("host") or "")
    pieces: dict[int, str] = {}
    for r in rows:
        if sender and str(r.get("host") or "") != sender:
            continue
        n = _number(r.get(PART))
        if n is not None and isinstance(r.get(DATA), (str, type(None))):
            pieces.setdefault(n, str(r.get(DATA) or ""))
    count = int(offer["parts"])
    if missing := [n for n in range(1, count + 1) if n not in pieces]:
        raise ExchangeError(
            f"The copy {generation} is incomplete: {len(missing)} of {count} parts are not in "
            f"index {index} (still arriving, or lost on the way)."
        )
    try:
        text = _padded("".join(pieces[n] for n in range(1, count + 1)))
        packed = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise ExchangeError(f"The copy {generation} is damaged (not base64).") from None
    if hashlib.sha256(packed).hexdigest() != offer.get("sha256"):
        raise ExchangeError(f"The copy {generation} is damaged: its checksum does not match.")
    try:
        bundle = json.loads(gzip.decompress(packed))
    except (OSError, EOFError, ValueError):
        raise ExchangeError(f"The copy {generation} is damaged (not a gzipped catalog).") from None
    if not isinstance(bundle, dict):
        raise ExchangeError(f"The copy {generation} is not a catalog.")
    # As stored (compact) and as a catalog: a newer Licoryx Delvecat may change either.
    version = bundle.get("modelVersion", bundle.get("schemaVersion"))
    if not supported_version(bundle.get("schemaVersion")) or not supported_version(version):
        raise ExchangeError(
            f"The copy {generation} is a catalog of schema version {version}, which this "
            "version of Licoryx Delvecat cannot read: upgrade the app here."
        )
    try:
        bundle = expand_bundle(bundle)
    except (KeyError, TypeError, ValueError, IndexError):
        raise ExchangeError(f"The copy {generation} is damaged (its relationships).") from None
    check_catalog(bundle)
    try:
        got = sorted(str(i["id"]) for i in bundle["instances"])
    except (KeyError, TypeError):
        raise ExchangeError(f"The copy {generation} is damaged (instances without ids).") from None
    if got != sorted(i["id"] for i in offer["instances"]):
        raise ExchangeError(f"The copy {generation} holds other instances than its manifest says.")
    return bundle


def _marker(index: str, offer: dict[str, Any]) -> dict[str, Any]:
    return {
        "index": index,
        "host": offer["host"],
        "generation": offer["generation"],
        **({"sentAt": offer["sentAt"]} if offer.get("sentAt") else {}),
    }


def import_offer(
    local: Any,
    index: str,
    generation: str,
    user: str,
    mode: str = "combine",
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    *,
    host: str | None = None,
) -> dict[str, Any]:
    """Import one copy from the index (a person's choice: the Build page) and publish.
    ``host``: the host that sent it, as listed (the same copy can come from several)."""
    offer = find_offer(local, index, generation, host)
    if not offer["readable"]:
        raise ExchangeError(
            f"The copy {generation} is a catalog of schema version "
            f"{offer.get('schemaVersion')}, which this version of Licoryx Delvecat cannot "
            "read: upgrade the app here."
        )
    if not offer["importable"]:
        raise ExchangeError(
            f"The copy {generation} is still incomplete ({offer['received']} of "
            f"{offer['parts']} parts here): try again later."
        )
    current = read_published(local, app, collection)
    if clash := {i["id"] for i in offer["instances"]} & own_instances(current or {}):
        raise ExchangeError(
            f"{', '.join(sorted(clash))} is this stack's own catalog (it was sent from here): "
            "there is nothing to import."
        )
    bundle = fetch(local, index, offer)
    summary = import_catalog(
        local,
        bundle,
        mode,
        user,
        f"index {index}, sent by {offer['host'] or 'an unknown host'}",
        app,
        collection,
        marker=_marker(index, offer),
    )
    summary["host"] = offer["host"]
    summary["copy"] = offer["generation"]
    return summary


def _report(status: str, message: str, own: str | None = None) -> dict[str, Any]:
    r = {"connector": "exchange.refresh", "status": status, "message": message}
    return {**r, "instance": own} if own else r


def _why(exc: Exception) -> str:
    return str(exc).rstrip(".") or type(exc).__name__


def _ids(offer: dict[str, Any]) -> set[str]:
    return {x["id"] for x in offer["instances"]}


def _refreshed(
    transport: Any,
    kept: dict[str, Any],
    index: str,
    user: str,
    offer: dict[str, Any],
    ids: set[str],
) -> dict[str, Any]:
    """``kept`` with the stacks ``ids`` replaced by their copy in ``offer``. Any other stack
    the copy holds is left out: it was not imported from that host, or not at all."""
    fresh = fetch(transport, index, offer)
    if others := {i["id"] for i in fresh["instances"]} - ids:
        fresh = without_instances(fresh, others)
    fresh = mark_imported(
        fresh, f"index {index}, sent by {offer['host']}", user, _marker(index, offer)
    )
    # Nothing kept yet (the first stack added): the copy alone.
    return combine(kept if kept.get("instances") else None, fresh)[0]


def refresh(
    transport: Any,
    kept: dict[str, Any],
    index: str,
    user: str,
    own: str | None = None,
    why_not: str | None = None,
    *,
    new_hosts: Any = (),
    own_ids: Any = (),
    import_new: bool = False,
    found: list[dict[str, Any]] | None = None,
    take: bool = True,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """For a build with ``importindex``: replace the stacks imported from ``index`` with
    their newest complete copy sent by the same host. Of a copy that holds other stacks
    too, only those imported from that host are taken. A copy that cannot be read or
    combined is reported and the last one kept; so are all of them when the index cannot
    be searched. Returns the catalog of imported stacks and the reports for the build
    report, one per copy. ``why_not``: why the build keeps no imported stack to refresh.

    ``import_new`` (``importnew``, chosen by a person): also import the stacks not in the
    catalog yet, from their newest complete copy; from any host, or, given ``new_hosts``
    (``importhosts``, which imply it), only from these (named exactly, in any case). Never
    this stack's own (``own_ids``), nor one in the catalog already, so a host cannot
    replace a stack imported from another. A new stack sent by more than one of those
    hosts is left for a person to import from the Build page.

    ``found``: the copies offers() listed already (the index is not searched again).
    Without ``take``, nothing is fetched: what would be taken is reported "pending" and the
    rest as it would be, so that a check can tell whether anything is new before reading the
    whole catalog."""
    check_index(index)
    hosts = {h.casefold() for h in new_hosts if h}
    # None: from any host.
    allowed: set[str] | None = hosts or None
    adding = import_new or bool(hosts)
    targets = [
        i for i in kept.get("instances", []) if (i.get("imported") or {}).get("index") == index
    ]
    if why_not and adding:
        return kept, [_report("skipped", f"not refreshed or added: {why_not}", own)]
    if not targets and not adding:
        if why_not:
            return kept, [_report("skipped", f"not refreshed: {why_not}", own)]
        return kept, [
            _report(
                "skipped",
                f"no stack is imported from index {index} yet: import them once from the "
                "Build page (Imports, From an index), or have builds import new stacks "
                "(importnew)",
                own,
            )
        ]
    try:
        found = offers(transport, index) if found is None else found
    except Exception as exc:  # noqa: BLE001 - the build goes on with the copies it has
        return kept, [
            _report(
                "failed",
                f"could not look for {'new or ' if adding else ''}newer copies in index "
                f"{index} ({_why(exc)}); kept the imported stacks as they were",
                own,
            )
        ]
    mark = {i["id"]: i.get("imported") or {} for i in targets}
    name = {i["id"]: i.get("name") or i["id"] for i in targets}

    def names(ids: list[str]) -> str:
        return ", ".join(name[i] for i in ids)

    # What to say and do, copy by copy: each once, however many stacks it holds, in the
    # order of the stacks.
    plan: dict[tuple[str, ...], dict[str, Any]] = {}
    for inst in targets:
        host = mark[inst["id"]].get("host")
        mine = [o for o in found if inst["id"] in _ids(o)]
        same = [o for o in mine if o["host"] == host]
        other = [o for o in mine if o["host"] != host]
        if other and (not same or str(other[0].get("sentAt")) > str(same[0].get("sentAt"))):
            key = ("elsewhere", other[0]["generation"], other[0]["host"], str(host))
            step = plan.setdefault(key, {"ids": [], "offer": other[0], "host": host})
            step["ids"].append(inst["id"])
        # The newest complete copy from that host: a newer one still arriving (of this
        # stack alone, or with others) waits for the next build.
        offer = next((o for o in same if o.get("importable")), None)
        if offer is not None:
            key = ("take", offer["generation"], offer["host"])
            plan.setdefault(key, {"ids": [], "offer": offer})["ids"].append(inst["id"])
        elif same:
            plan.setdefault(("incomplete",), {"ids": []})["ids"].append(inst["id"])
        elif not other:
            plan.setdefault(("none",), {"ids": []})["ids"].append(inst["id"])

    reports = []
    for key, step in plan.items():
        ids = step["ids"]
        if key[0] == "elsewhere":
            reports.append(
                _report(
                    "skipped",
                    f"{names(ids)}: a newer copy came from "
                    f"{step['offer']['host'] or 'an unknown host'}, not from "
                    f"{step['host'] or 'the host it was imported from'}: not taken (import it "
                    "from the Build page if that host is right)",
                    own,
                )
            )
            continue
        if key[0] == "incomplete":
            message = f"{names(ids)}: the newest copy is still incomplete; kept the last one"
            reports.append(_report("skipped", message, own))
            continue
        if key[0] == "none":
            reports.append(_report("skipped", f"{names(ids)}: no copy in index {index}", own))
            continue
        offer = step["offer"]
        current = [i for i in ids if mark[i].get("generation") == offer["generation"]]
        stale = [i for i in ids if i not in current]
        if current:
            message = f"{names(current)}: up to date (copy sent {offer.get('sentAt')})"
            reports.append(_report("ok", message, own))
        if not stale:
            continue
        if not take:
            message = f"{names(stale)}: a newer copy, sent {offer.get('sentAt')}, to take"
            reports.append(_report("pending", message, own))
            continue
        try:
            kept = _refreshed(transport, kept, index, user, offer, set(stale))
        except Exception as exc:  # noqa: BLE001 - one bad copy must not fail the whole build
            message = f"{names(stale)}: {_why(exc)}; kept the last copy"
            reports.append(_report("failed", message, own))
            continue
        message = (
            f"{names(stale)}: refreshed with the copy sent {offer.get('sentAt')} "
            f"({offer.get('objects')} objects)"
        )
        reports.append(_report("ok", message, own))
    if adding:
        present = {i["id"] for i in kept.get("instances", [])} | set(own_ids)
        kept, added = _add_new(
            transport, kept, index, user, found, allowed, present, own, take=take
        )
        reports.extend(added)
    return kept, reports


def parse_hosts(text: str | None) -> list[str]:
    """``importhosts``: host names, comma-separated (each as the copies' host field says it,
    in any case). Refused when one is not a host name."""
    hosts = [h.strip() for h in (text or "").split(",") if h.strip()]
    if bad := [h for h in hosts if not HOST_NAME.match(h)]:
        raise ExchangeError(f"Not a host name: {', '.join(bad)} (letters, digits, dots, - and _).")
    return list(dict.fromkeys(hosts))


def _add_new(
    transport: Any,
    kept: dict[str, Any],
    index: str,
    user: str,
    found: list[dict[str, Any]],
    allowed: set[str] | None,
    present: set[str],
    own: str | None,
    *,
    take: bool = True,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """``kept`` with the stacks not in it yet that an allowed host (any, with ``allowed``
    None) sent (see refresh)."""
    reports: list[dict[str, Any]] = []
    which = "allowed hosts" if allowed is not None else "hosts"
    # New stack -> the copies holding it, from allowed hosts, newest first.
    by_stack: dict[str, list[dict[str, Any]]] = {}
    label: dict[str, str] = {}
    for o in found:
        if allowed is not None and str(o.get("host") or "").casefold() not in allowed:
            continue
        for inst in o["instances"]:
            if inst["id"] not in present:
                by_stack.setdefault(inst["id"], []).append(o)
                label.setdefault(inst["id"], inst.get("name") or inst["id"])
    plan: dict[tuple[str, ...], dict[str, Any]] = {}
    for sid, copies in by_stack.items():
        hosts = sorted({str(o["host"]) for o in copies})
        if len({h.casefold() for h in hosts}) > 1:
            plan.setdefault(("several", *hosts), {"ids": []})["ids"].append(sid)
            continue
        offer = next((o for o in copies if o.get("importable") and o.get("readable")), None)
        if offer is None:
            newer = any(o.get("importable") and not o.get("readable") for o in copies)
            why = "newer" if newer else "incomplete"
            plan.setdefault((why, hosts[0]), {"ids": []})["ids"].append(sid)
            continue
        key = ("take", offer["generation"], offer["host"])
        plan.setdefault(key, {"ids": [], "offer": offer})["ids"].append(sid)

    def names(ids: list[str]) -> str:
        return ", ".join(label[i] for i in ids)

    for key, step in plan.items():
        ids = step["ids"]
        if key[0] == "several":
            message = (
                f"{names(ids)}: new, sent by several {which} ({', '.join(key[1:])}): "
                "not added (import it from the Build page from the right host)"
            )
            reports.append(_report("skipped", message, own))
            continue
        if key[0] == "newer":
            message = (
                f"{names(ids)}: new, sent by {key[1]} from a newer Licoryx Delvecat: not "
                "added (upgrade the app here)"
            )
            reports.append(_report("skipped", message, own))
            continue
        if key[0] == "incomplete":
            message = f"{names(ids)}: new, sent by {key[1]}, still incomplete: next build"
            reports.append(_report("skipped", message, own))
            continue
        offer = step["offer"]
        if not take:
            message = f"{names(ids)}: new, sent by {offer['host']}, to add"
            reports.append(_report("pending", message, own))
            continue
        try:
            kept = _refreshed(transport, kept, index, user, offer, set(ids))
        except Exception as exc:  # noqa: BLE001 - one bad copy must not fail the whole build
            message = f"{names(ids)}: new, sent by {offer['host']}: {_why(exc)}; not added"
            reports.append(_report("failed", message, own))
            continue
        message = (
            f"{names(ids)}: added, sent by {offer['host']}"
            + (" (an allowed host)" if allowed is not None else "")
            + f", copy sent "
            f"{offer.get('sentAt')} ({offer.get('objects')} objects)"
        )
        reports.append(_report("ok", message, own))
    return kept, reports


# --- checking the index on a schedule (| delvecatimport) ---------------------------------

# The app's document for the last check (the Build page shows it). Not the "build" status:
# that one keeps the last build, whose options the Build page starts from.
CHECK = "indexImport"
# Lines of a build report that a check writes again: the refresh, and the imported
# stacks' apps compared with Splunkbase.
CHECK_REPORTS = ("exchange.refresh", "splunkbase.imported")
# The step a check's claim names, by which a build knows to wait for it (see wait_for_check).
CHECK_STEP = "importing catalog updates from index"
# How long a build waits for a check that is writing the catalog before it gives up.
CHECK_WAIT = 600  # seconds
CHECK_POLL = 2  # seconds between looks while it waits
_sleep = time.sleep  # (tests replace it)


def checking(status: dict[str, Any] | None) -> bool:
    """Whether ``status`` is the claim of a check (| delvecatimport) writing the catalog."""
    status = status or {}
    return status.get("state") == "importing" and str(status.get("step") or "").startswith(
        CHECK_STEP
    )


def wait_for_check(
    transport: Any,
    status: dict[str, Any] | None,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    *,
    wait: float = CHECK_WAIT,
    sleep: Any = None,
) -> dict[str, Any] | None:
    """For a build about to start: while a check holds the catalog to write what it took
    (it takes it only for that, after it has read the index), wait for it rather than fail,
    so that a scheduled build is not lost to a check that happened to be publishing. Up to
    ``wait`` seconds; returns the status as it is then, for the build to claim or refuse."""
    end = time.monotonic() + wait
    while checking(status) and holder(transport, status) and time.monotonic() < end:
        (sleep or _sleep)(CHECK_POLL)
        status = read_status(transport, app, collection)
    return status


def _seen_of(bundle: dict[str, Any], generation: Any) -> dict[str, Any] | None:
    """What a check needs of the catalog published as ``generation`` to tell whether the
    index holds anything new: this stack's own ids, and the imported stacks with their
    marks (a few lines however large the catalog)."""
    own = own_instances(bundle)
    if not generation or not own:
        return None
    return {
        "generation": str(generation),
        "own": sorted(own),
        "instances": [
            {"id": i["id"], "name": i.get("name") or i["id"], "imported": i.get("imported")}
            for i in bundle.get("instances", [])
            if i.get("id") not in own
        ],
    }


def _seen(doc: Any, generation: str | None) -> dict[str, Any] | None:
    """The last check's ``seen``, if it is of the catalog published now and well formed
    (the document is in a collection others can write: anything else is not used)."""
    seen = doc.get("seen") if isinstance(doc, dict) else None
    if not isinstance(seen, dict) or not generation or seen.get("generation") != generation:
        return None
    own, insts = seen.get("own"), seen.get("instances")
    if not (isinstance(own, list) and own and all(isinstance(i, str) for i in own)):
        return None
    if not isinstance(insts, list) or not all(
        isinstance(i, dict)
        and isinstance(i.get("id"), str)
        and isinstance(i.get("imported") or {}, dict)
        for i in insts
    ):
        return None
    return seen


def _last_check(transport: Any, app: str, collection: str) -> Any:
    try:
        return transport.get(f"{data_path(app, collection)}/{CHECK}")
    except EndpointNotFound:
        return None


def _stamp() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _imported_marks(bundle: dict[str, Any]) -> dict[str, tuple[Any, Any]]:
    """Each imported stack, and the copy it holds (generation, host)."""
    marks = {i["id"]: i.get("imported") or {} for i in bundle.get("instances", [])}
    return {i: (m.get("generation"), m.get("host")) for i, m in marks.items()}


def import_updates(
    local: Any,
    index: str,
    user: str,
    *,
    import_new: bool = False,
    new_hosts: Any = (),
    sid: str | None = None,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Look in ``index`` for newer copies of the stacks imported from it (from the same host
    only), and with ``import_new`` (or ``new_hosts``, which imply it) for new stacks, as a
    build with ``importindex`` does, and import them into the published catalog without
    building this stack: its own instances stay as they are. Publishes only when something
    was taken; otherwise writes nothing but the result.

    The index is read and the new catalog made before the catalog is held, so a build or an
    import is held up only while it is written; it is published only if nobody published
    meanwhile. Not run (skipped) while a build or an import holds the catalog. Returns what
    happened, as saved in the app's ``indexImport`` document for the Build page."""
    check_index(index)
    hosts = [h for h in new_hosts if h]
    adding = bool(import_new) or bool(hosts)
    result: dict[str, Any] = {
        "_key": CHECK,
        "sid": sid,
        "user": user,
        "index": index,
        "importNew": adding,
        "importHosts": hosts or None,
        "startedAt": _stamp(),
    }

    def done(state: str, message: str, reports: Any = (), **more: Any) -> dict[str, Any]:
        result.update(state=state, message=message, finishedAt=_stamp(), **more)
        result["reports"] = [{"status": r["status"], "message": r["message"]} for r in reports][:50]
        save_doc(local, result, app, collection)
        return result

    try:
        # What the last check knew of the catalog it saw, kept for the next one while that
        # catalog is the one published (it is checked against it before it is used).
        last = _last_check(local, app, collection)
        if isinstance(last, dict) and isinstance(last.get("seen"), dict):
            result["seen"] = last["seen"]
        if who := holder(local, read_status(local, app, collection)):
            return done("skipped", f"not checked: {who}")
        # Read before the catalog, so that a catalog published since is noticed.
        generation = published_generation(local, app, collection)
        # Most checks find nothing new: then the catalog (it can be large) is not read.
        seen = _seen(last, generation)
        found = None
        if seen is not None:
            try:
                found = offers(local, index)
            except Exception:  # noqa: BLE001 - the whole check below searches again, says why
                found = None
        if found is not None:
            stub = {"instances": seen["instances"], "entities": [], "edges": []}
            _, reports = refresh(
                local, stub, index, user, seen["own"][0], new_hosts=hosts,
                own_ids=seen["own"], import_new=adding, found=found, take=False,
            )  # fmt: skip
            if not any(r["status"] == "pending" for r in reports):
                return done("nothing", f"nothing new in index {index}", reports)
        try:
            current = read_published(local, app, collection, strict=True)
        except Unreadable as exc:
            return done("skipped", f"not checked: {exc} (it may be being replaced)")
        if current is None:
            return done("skipped", "not checked: no catalog is published here yet; build one")
        own = own_instances(current)
        if not own:
            return done(
                "skipped",
                "not checked: the catalog published here has no instance built here; build "
                "this stack first",
            )
        if why := imports_refused(current, current):
            return done("skipped", f"not checked: {why}")
        if seen := _seen_of(current, generation):
            result["seen"] = seen
        first = sorted(own)[0]
        imported = imported_instances(current, own)
        every = {i["id"] for i in current["instances"]}
        kept = (
            without_instances(current, every - imported)
            if imported
            else {"instances": [], "entities": [], "edges": []}
        )
        # The same refresh as a build's: newest complete copy, same host only; new stacks
        # only when asked, never this stack's own nor one imported already.
        fresh, reports = refresh(
            local, kept, index, user, first, new_hosts=hosts, own_ids=own,
            import_new=adding, found=found,
        )  # fmt: skip
        before, after = _imported_marks(kept), _imported_marks(fresh)
        added = sorted(set(after) - set(before))
        renewed = sorted(i for i in before if after.get(i) != before[i])
        if not added and not renewed:
            # A copy that could not be taken, or an index that could not be searched, is
            # not "nothing new": say why.
            if failed := [r for r in reports if r["status"] == "failed"]:
                return done("failed", f"nothing imported: {failed[0]['message']}", reports)
            return done("nothing", f"nothing new in index {index}", reports)
        reports.append(versions_report(check_versions(local, fresh), first))
        # This stack's part as published, less the lines this check writes again.
        mine = without_instances(current, imported) if imported else current
        mine = {
            **mine,
            "ingestionReport": [
                r
                for r in mine.get("ingestionReport", [])
                if r.get("connector") not in CHECK_REPORTS
            ],
        }
        # Compared with the whole catalog published: this stack's objects keep their versions
        # and first-seen dates, and the history of changes goes on, as after a build.
        bundle, _ = rebuild(current, mine, set(), lambda _none: (fresh, []), now=now)
        bundle["ingestionReport"] = [*bundle.get("ingestionReport", []), *reports]
        if current.get("build"):
            bundle["build"] = current["build"]  # the last build's time: this was no build
        name = {i["id"]: i.get("name") or i["id"] for i in fresh["instances"]}
        taken = {"added": [name[i] for i in added], "refreshed": [name[i] for i in renewed]}
        claim = Claim(local, user, f"{CHECK_STEP} {index}", app=app, collection=collection)
        try:
            claim.take()
        except Busy as exc:
            return done("skipped", f"updates found but not imported: {exc}", reports, **taken)
        try:
            if published_generation(local, app, collection) != generation:
                return done(
                    "skipped",
                    "updates found but not imported: the catalog was published again "
                    "meanwhile; the next check takes them",
                    reports,
                    **taken,
                )
            try:
                pointer = publish_bundle(
                    bundle,
                    local,
                    app,
                    collection,
                    extra={"publishedBy": user, "importedFrom": f"index {index}"},
                    log=lambda _m: None,
                    hold=claim,
                )
            except Busy as exc:
                # A build took the catalog between the claim and the switch: its turn.
                return done("skipped", f"updates found but not imported: {exc}", reports, **taken)
        finally:
            claim.release()
        if seen := _seen_of(bundle, pointer.get("generation")):
            result["seen"] = seen
        said = [
            f"added {', '.join(taken['added'])}" if added else "",
            f"refreshed {', '.join(taken['refreshed'])}" if renewed else "",
        ]
        return done(
            "imported",
            f"{' and '.join(s for s in said if s)} from index {index}",
            reports,
            generation=pointer.get("generation"),
            entities=pointer.get("entities"),
            **taken,
        )
    except Exception as exc:
        if "state" not in result:  # not when saving the result itself failed
            with contextlib.suppress(Exception):  # report the original error, not this one
                done("failed", str(exc)[:2000])
        raise
