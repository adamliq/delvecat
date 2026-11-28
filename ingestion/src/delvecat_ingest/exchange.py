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
made seeing which host sent it; builds with ``importindex`` then refresh it from that
index, taking copies from that host only. A copy of the stack sent from any other host is
not taken (the build reports it), so whatever can forward into the index cannot slip a
catalog in for a stack already imported, nor hide or spoil the copies of the host it was
imported from: copies, and their parts, are told apart by host.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import json
import re
from datetime import datetime
from typing import Any

from .bundle import expand_bundle
from .compat import UTC
from .publish import ENCODING, encode, read_published
from .transfer import (
    TransferError,
    check_catalog,
    combine,
    import_catalog,
    mark_imported,
    without_instances,
)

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
OWN_HISTORY = ("changes", "healthHistory", "resolvedFindings")  # not sent: see export_rows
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
    ``| collect``: fields only, no _time (collect stamps them now)."""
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
    # so is its own history (the changes since its last build, its health trend): the main
    # stack works those out for itself, and the changes alone can be as big as the rest.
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


def offers(
    transport: Any, index: str = DEFAULT_INDEX, earliest: str = LOOK_BACK
) -> list[dict[str, Any]]:
    """The newest complete copy of each stack sent to ``index`` by each host, newest first,
    with what is known about a newer copy still incomplete. Per host: a copy of a stack
    from somewhere else neither hides nor replaces the one from the host it came from."""
    check_index(index)
    rows = _search(
        transport,
        "exchange manifests",
        f'search index="{index}" {KIND}=manifest | fields host {GEN} {MANIFEST} | fields - _raw',
        earliest,
    )
    # Copies are told apart by host too: the same copy sent again from another host is
    # listed as that host's, and neither hides the first nor mixes its parts in.
    have = {
        (str(r.get(GEN)), str(r.get("host") or "")): int(r.get("parts") or 0)
        for r in _search(
            transport,
            "exchange parts",
            f'search index="{index}" {KIND}=part | stats dc({PART}) as parts by {GEN} host',
            earliest,
        )
    }
    seen: set[tuple[str, str]] = set()
    by_stack: dict[tuple[tuple[str, ...], str], list[dict[str, Any]]] = {}
    for r in rows:
        m = _manifest(r)
        host = str(r.get("host") or "")
        if m is None or (m["generation"], host) in seen:
            continue  # not a manifest of ours, or the same copy sent twice
        seen.add((m["generation"], host))
        key = (tuple(sorted(i["id"] for i in m["instances"])), host)
        offer = {
            "generation": m["generation"],
            "host": host,
            "instances": [
                {"id": i["id"], "name": i.get("name") or i["id"]} for i in m["instances"]
            ],
            "generatedAt": m.get("generatedAt"),
            "sentAt": m.get("sentAt"),
            "objects": m.get("objects"),
            "relationships": m.get("relationships"),
            "bytes": m.get("bytes"),
            "parts": m["parts"],
            "received": min(have.get((m["generation"], host), 0), m["parts"]),
            "sha256": m.get("sha256"),
            "schemaVersion": m.get("schemaVersion"),
        }
        offer["complete"] = offer["received"] == m["parts"]
        by_stack.setdefault(key, []).append(offer)
    out = []
    for copies in by_stack.values():
        copies.sort(key=lambda o: str(o.get("sentAt") or ""), reverse=True)
        best = next((o for o in copies if o["complete"]), None)
        newest = copies[0]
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
        try:
            pieces.setdefault(int(r[PART]), str(r.get(DATA) or ""))
        except (KeyError, ValueError):
            continue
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
        bundle = expand_bundle(json.loads(gzip.decompress(packed)))
    except (OSError, EOFError, ValueError):
        raise ExchangeError(f"The copy {generation} is damaged (not a gzipped catalog).") from None
    check_catalog(bundle)
    got = sorted(i["id"] for i in bundle["instances"])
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
    matches = [
        o
        for o in offers(local, index)
        if o["generation"] == generation and (host is None or o["host"] == host)
    ]
    if not matches:
        raise ExchangeError(
            f"No complete copy {generation} in index {index} (it may have been replaced by a "
            "newer one: look again)."
        )
    if len(matches) > 1:
        raise ExchangeError(
            f"The copy {generation} was sent from several hosts "
            f"({', '.join(sorted(o['host'] for o in matches))}): choose one."
        )
    offer = matches[0]
    if not offer.get("importable"):
        raise ExchangeError(f"The copy {generation} is still incomplete: try again later.")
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


def refresh(
    transport: Any, kept: dict[str, Any], index: str, user: str, own: str | None = None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """For a build with ``importindex``: replace the stacks imported from ``index`` with
    their newest complete copy sent by the same host. Returns the catalog of imported
    stacks and a report per stack for the build report."""
    check_index(index)
    targets = [
        i for i in kept.get("instances", []) if (i.get("imported") or {}).get("index") == index
    ]

    def report(status: str, message: str) -> dict[str, Any]:
        r = {"connector": "exchange.refresh", "status": status, "message": message}
        return {**r, "instance": own} if own else r

    if not targets:
        return kept, [
            report(
                "skipped",
                f"no stack is imported from index {index} yet: import them once from the "
                "Build page (Export and import, From an index)",
            )
        ]
    found = offers(transport, index)
    reports = []
    done: set[str] = set()
    for inst in targets:
        if inst["id"] in done:
            continue
        name = inst.get("name") or inst["id"]
        mark = inst.get("imported") or {}
        mine = [o for o in found if inst["id"] in {x["id"] for x in o["instances"]}]
        same = [o for o in mine if o["host"] == mark.get("host")]
        other = [o for o in mine if o["host"] != mark.get("host")]
        if other and (not same or str(other[0].get("sentAt")) > str(same[0].get("sentAt"))):
            reports.append(
                report(
                    "skipped",
                    f"{name}: a newer copy came from {other[0]['host'] or 'an unknown host'}, "
                    f"not from {mark.get('host') or 'the host it was imported from'}: not taken "
                    "(import it from the Build page if that host is right)",
                )
            )
        if not same:
            if not other:
                reports.append(report("skipped", f"{name}: no copy in index {index}"))
            continue
        offer = same[0]
        if not offer.get("importable"):
            reports.append(
                report("skipped", f"{name}: the newest copy is still incomplete; kept the last one")
            )
            continue
        if offer["generation"] == mark.get("generation"):
            reports.append(report("ok", f"{name}: up to date (copy sent {offer.get('sentAt')})"))
            continue
        try:
            fresh = fetch(transport, index, offer)
        except ExchangeError as exc:
            reports.append(report("failed", f"{name}: {exc}"))
            continue
        fresh = mark_imported(
            fresh, f"index {index}, sent by {offer['host']}", user, _marker(index, offer)
        )
        kept, _ = combine(kept, fresh)
        done |= {x["id"] for x in offer["instances"]}
        reports.append(
            report(
                "ok",
                f"{name}: refreshed with the copy sent {offer.get('sentAt')} "
                f"({offer.get('objects')} objects)",
            )
        )
    return kept, reports
