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
(damaged, redacted, from a newer version, too large, with objects not of its instance or
of this stack) is reported, and the last one kept; it is checked on its own, before the
merge, so that it cannot fail the whole build. A copy is never replaced by an older one,
and a stack a person removed or ignored is not added again (transfer.read_declined).

A main stack can also check the index between builds (``| delvecatimport``, the app's
scheduled import): the same refresh, imported into the published catalog without
building this stack, and published only when a copy was taken.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import math
import re
import time
import zlib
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
    read_declined,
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
# Whatever can forward into the index can write a manifest, so what one says is bounded
# before anything is read on its word: a few MB sent there must not become many GB in the
# search process of a scheduled build or import.
MAX_PARTS = 8192  # 512 MB of parts as sent (64 KB each): far above any catalog built yet
MAX_EXPANDED = 1_500_000_000  # bytes of catalog once uncompressed, as a file import allows
MAX_INSTANCES = 200  # stacks in one copy
MAX_NAME = 200  # characters of an instance's id or name in a manifest


class ExchangeError(TransferError):
    pass


class Incomplete(ExchangeError):
    """A copy with parts missing when it is read: it may still arrive (not refused)."""


class Limits:
    """How large a copy may be to be read: ``parts`` sent (as the manifest says), and
    ``expanded`` bytes of catalog once uncompressed. The commands take them as options,
    for a stack whose catalog is larger than the defaults allow."""

    def __init__(self, parts: int = MAX_PARTS, expanded: int = MAX_EXPANDED) -> None:
        if not isinstance(parts, int) or not isinstance(expanded, int) or parts < 1 or expanded < 1:
            raise ExchangeError("The size limits must be whole numbers from 1.")
        self.parts = parts
        self.expanded = expanded

    @property
    def packed(self) -> int:
        """The compressed bytes that ``parts`` of the size this app sends hold at most."""
        return self.parts * PART_CHARS * 3 // 4


DEFAULT_LIMITS = Limits()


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
    if not m["instances"] or len(m["instances"]) > MAX_INSTANCES:
        return None
    if not all(
        isinstance(i, dict)
        and isinstance(i.get("id"), str)
        and 0 < len(i["id"]) <= MAX_NAME
        and isinstance(i.get("name") or "", str)
        for i in m["instances"]
    ):
        return None
    if not isinstance(m.get("parts"), int) or m["parts"] < 1 or m.get("encoding") != ENCODING:
        return None
    if isinstance(m.get("bytes"), bool) or not isinstance(m.get("bytes"), int) or m["bytes"] < 0:
        return None
    # Names are shown on the Build page and in reports: long ones are cut, not refused.
    m["instances"] = [{**i, "name": (i.get("name") or "")[:MAX_NAME]} for i in m["instances"]]
    # When the main stack indexed it: set by _manifests from the event, never by the sender.
    m["indexedAt"] = _iso(row.get("delvecat_indexed"))
    return m


def _iso(epoch: Any) -> str | None:
    """An index time (seconds since 1970) as sentAt is written, or None."""
    try:
        n = float(str(epoch).strip())
        return datetime.fromtimestamp(n, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None


def _when(o: dict[str, Any]) -> str:
    """When a copy was sent, for ordering copies: as its sender says, but never later than
    it was indexed here, so a copy dated in the future (a forged date, or a clock that is
    wrong) does not stay "the newest" for the whole look-back."""
    sent = str(o.get("sentAt") or "")
    indexed = o.get("indexedAt")
    return min(sent, indexed) if indexed and sent else sent


def _stamp_time(value: Any) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _held_sent(mark: dict[str, Any]) -> str | None:
    """When the copy held was sent, as refreshes compare it: never later than it was
    imported here (``at``). A marker written before sentAt was clamped to the index time
    may carry a date in the future, and would make every later copy look older."""
    sent, at = _stamp_time(mark.get("sentAt")), _stamp_time(mark.get("at"))
    if sent is None:
        return None
    if at is not None and at < sent:
        sent = at
    return sent.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _too_large(m: dict[str, Any], limits: Limits) -> bool:
    return m["parts"] > limits.parts or m["bytes"] > limits.packed


def _offer(
    m: dict[str, Any], host: str, counted: int, top: int, limits: Limits = DEFAULT_LIMITS
) -> dict[str, Any]:
    """What the page and the build know of one copy: its manifest, and its parts here."""
    complete = counted == m["parts"] and top == m["parts"]
    extra = {"tooLarge": True} if _too_large(m, limits) else {}
    return {
        "generation": m["generation"],
        "host": host,
        "instances": [{"id": i["id"], "name": i.get("name") or i["id"]} for i in m["instances"]],
        "generatedAt": m.get("generatedAt"),
        "sentAt": m.get("sentAt"),
        "indexedAt": m.get("indexedAt"),
        **extra,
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
    host, as (manifest, host): of each stack, the newest few copies each host sent (newest
    by when they were indexed here), as many as offers() ever counts the parts of."""
    only = f' {GEN}="{generation}"' if generation else ""
    # Reduced in the search, not here: slaves send every day or more often, and the
    # manifests of 30 days would otherwise all come back on every check (and, past the
    # job's event limit, not all of them would). A copy sent twice is one copy. Grouped
    # by the instance field the sender wrote (the manifest itself cannot be read in SPL):
    # here copies are grouped by what their manifest holds, so a field that says
    # otherwise only changes which of that host's copies come back.
    rows = _search(
        transport,
        "exchange manifests",
        f'search index="{index}" {KIND}=manifest{only} '
        f"| dedup {GEN} host | sort 0 - _indextime "
        f"| streamstats count as delvecat_rank by host {INSTANCE} "
        f"| where delvecat_rank<={KEEP_COPIES} | eval delvecat_indexed=_indextime "
        f"| fields host {GEN} {MANIFEST} delvecat_indexed | fields - _raw",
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


def _takes(m: dict[str, Any], counts: tuple[int, int] | None, limits: Limits) -> bool:
    """Whether a copy can be taken: complete, readable here, and not too large. Older
    copies are counted only until one can."""
    return (
        _complete(m, counts)
        and supported_version(m.get("schemaVersion"))
        and not _too_large(m, limits)
    )


ROUNDS = 3  # parts searches, newest copies first, before the rest are counted at once
# Copies of each stack per host that the manifests search returns: the newest, and those
# before it that the parts searches reach.
KEEP_COPIES = ROUNDS + 1


def offers(
    transport: Any,
    index: str = DEFAULT_INDEX,
    earliest: str = LOOK_BACK,
    limits: Limits = DEFAULT_LIMITS,
) -> list[dict[str, Any]]:
    """The newest complete copy of each stack sent to ``index`` by each host that this
    version can read, newest first, with what is known about a newer copy still incomplete
    or from a newer version. Per host: a copy of a stack from somewhere else neither hides
    nor replaces the one from the host it came from. A copy larger than ``limits`` is
    listed (tooLarge) but never importable."""
    check_index(index)
    # Copies are told apart by host too: the same copy sent again from another host is
    # listed as that host's, and neither hides the first nor mixes its parts in.
    by_stack: dict[tuple[tuple[str, ...], str], list[tuple[dict[str, Any], str]]] = {}
    for m, host in _manifests(transport, index, earliest):
        key = (tuple(sorted(i["id"] for i in m["instances"])), host)
        by_stack.setdefault(key, []).append((m, host))
    for copies in by_stack.values():
        copies.sort(key=lambda c: _when(c[0]), reverse=True)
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
                or any(_takes(m, have.get((m["generation"], h)), limits) for m, h in seen)
            ):
                done.add(key)
        depth += 1
    out = []
    for copies in by_stack.values():
        listed = [
            _offer(m, h, *have.get((m["generation"], h), (0, 0)), limits)
            for n, (m, h) in enumerate(copies)
            if n == 0 or (m["generation"], h) in have
        ]
        complete = [o for o in listed if o["complete"] and not o.get("tooLarge")]
        # A slave upgraded before the main stack: its older copy, which this version can
        # read, is taken meanwhile (the newer one is named, so the page can say why).
        best = next((o for o in complete if o["readable"]), None)
        newest = listed[0]
        if best is None:
            # Only a copy this version cannot read: listed as before (readable false).
            unread = complete[0] if complete else None
            if unread is not None:
                out.append({**unread, "importable": True})
            else:
                out.append({**newest, "importable": False})
            continue
        entry = {**best, "importable": True}
        if newest is not best and not newest["complete"]:
            entry["newerIncomplete"] = {
                k: newest[k] for k in ("generation", "host", "sentAt", "parts", "received")
            }
        newer = complete[: complete.index(best)]
        if unread := [o for o in newer if not o["readable"]]:
            entry["newerUnreadable"] = {
                k: unread[0][k] for k in ("generation", "host", "sentAt", "schemaVersion")
            }
        if large := [o for o in listed[: listed.index(best)] if o.get("tooLarge")]:
            entry["newerTooLarge"] = {
                k: large[0][k] for k in ("generation", "host", "sentAt", "parts", "bytes")
            }
        out.append(entry)
    return sorted(out, key=_when, reverse=True)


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
    limits: Limits = DEFAULT_LIMITS,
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
    offer = _offer(m, h, *have.get((generation, h), (0, 0)), limits)
    return {**offer, "importable": offer["complete"] and not offer.get("tooLarge")}


def _too_large_error(generation: str, limits: Limits) -> ExchangeError:
    return ExchangeError(
        f"The copy {generation} is too large to read here (more than {limits.parts:,} parts, "
        f"or {limits.expanded // 1_000_000:,} MB uncompressed): not taken (Size limits for "
        "copies, in the schedule on the Build page, or the commands' maxparts and maxsize "
        "options, raise the limits)."
    )


def _unpack(packed: bytes, generation: str, limits: Limits) -> Any:
    """The JSON of a copy, decompressed no further than ``limits`` allow: a small copy
    can say it holds many GB."""
    d = zlib.decompressobj(wbits=31)  # gzip
    try:
        text = d.decompress(packed, limits.expanded + 1)
    except zlib.error:
        raise ExchangeError(f"The copy {generation} is damaged (not a gzipped catalog).") from None
    if len(text) > limits.expanded or d.unconsumed_tail:
        raise _too_large_error(generation, limits)
    if not d.eof or d.unused_data:
        raise ExchangeError(f"The copy {generation} is damaged (not a gzipped catalog).")
    try:
        return json.loads(text)
    except ValueError:
        raise ExchangeError(f"The copy {generation} is damaged (not a gzipped catalog).") from None


def _check_ids(bundle: dict[str, Any], generation: str, own_ids: Any = ()) -> None:
    """Every object of a copy is of the instance it says, by its id too (ids start with
    their instance), and none is of this stack: a copy that passes here cannot clash with
    the catalog it joins, and fail the build that takes it only at the merge, after every
    copy was taken (and again at each build, until it ages out of the index)."""
    own = {str(i) for i in own_ids}
    if own & {str(i.get("id")) for i in bundle["instances"]}:
        raise ExchangeError(f"The copy {generation} holds this stack's own instance.")
    objects = list(bundle["entities"])
    for record in bundle.get("folded") or []:  # an index's stubs, unfolded by a merge
        objects.extend(s for s in (record or {}).get("stubs") or [] if isinstance(s, dict))
    for e in objects:
        eid, inst = str(e.get("id") or ""), str(e.get("instance") or "")
        if not eid.startswith(f"{inst}:") or any(eid.startswith(f"{o}:") for o in own):
            raise ExchangeError(
                f"The copy {generation} is damaged: object {eid[:120]} is not of its "
                f"instance {inst[:60]}."
            )


def fetch(
    transport: Any,
    index: str,
    offer: dict[str, Any],
    earliest: str = LOOK_BACK,
    limits: Limits = DEFAULT_LIMITS,
    own_ids: Any = (),
) -> dict[str, Any]:
    """The catalog of one complete copy, checked (every part, the sha256, its size, each
    object's instance; none of ``own_ids``, this stack's instances). Its parts are taken
    from the host that sent its manifest only (compared here, not in the search: a host
    name is whatever the sender says, so it is kept out of the SPL)."""
    check_index(index)
    generation = str(offer.get("generation") or "")
    if not GENERATION.match(generation):
        raise ExchangeError(f"Not a copy sent by Licoryx Delvecat: {generation!r}.")
    count = int(offer["parts"])
    size = offer.get("bytes")
    if count > limits.parts or (isinstance(size, int) and size > limits.packed):
        raise _too_large_error(generation, limits)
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
    if missing := [n for n in range(1, count + 1) if n not in pieces]:
        raise Incomplete(
            f"The copy {generation} is incomplete: {len(missing)} of {count} parts are not in "
            f"index {index} (still arriving, or lost on the way)."
        )
    # Base64 of the size the manifest says, and no more: a part can be any size.
    chars = sum(len(pieces[n]) for n in range(1, count + 1))
    if isinstance(size, int) and chars > -(-size * 4 // 3) + 3:
        raise ExchangeError(f"The copy {generation} is damaged: larger than its manifest says.")
    try:
        text = _padded("".join(pieces[n] for n in range(1, count + 1)))
        packed = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise ExchangeError(f"The copy {generation} is damaged (not base64).") from None
    if isinstance(size, int) and len(packed) != size:
        raise ExchangeError(f"The copy {generation} is damaged: not the size its manifest says.")
    if hashlib.sha256(packed).hexdigest() != offer.get("sha256"):
        raise ExchangeError(f"The copy {generation} is damaged: its checksum does not match.")
    bundle = _unpack(packed, generation, limits)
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
    _check_ids(bundle, generation, own_ids)
    return bundle


def _marker(index: str, offer: dict[str, Any]) -> dict[str, Any]:
    # When it was sent as refreshes compare it (never later than it was indexed here): a
    # copy dated in the future would otherwise make every later copy look older.
    sent = _when(offer)
    return {
        "index": index,
        "host": offer["host"],
        "generation": offer["generation"],
        **({"sentAt": sent} if sent else {}),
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
    if offer.get("tooLarge"):
        raise _too_large_error(generation, DEFAULT_LIMITS)
    if not offer["importable"]:
        raise ExchangeError(
            f"The copy {generation} is still incomplete ({offer['received']} of "
            f"{offer['parts']} parts here): try again later."
        )
    current = read_published(local, app, collection)
    own = own_instances(current or {})
    if clash := {i["id"] for i in offer["instances"]} & own:
        raise ExchangeError(
            f"{', '.join(sorted(clash))} is this stack's own catalog (it was sent from here): "
            "there is nothing to import."
        )
    bundle = fetch(local, index, offer, own_ids=own)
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
    own_ids: Any = (),
    limits: Limits = DEFAULT_LIMITS,
) -> dict[str, Any]:
    """``kept`` with the stacks ``ids`` replaced by their copy in ``offer``. Any other stack
    the copy holds is left out: it was not imported from that host, or not at all."""
    # This stack's own instance is looked for only in what is taken (below): a host that
    # relays may also send the copy of this stack it imported from here, and that part is
    # left out anyway.
    fresh = fetch(transport, index, offer, limits=limits)
    # Checked here, for this copy alone: the merge with this stack's part, after every copy
    # was taken, refuses it too, and would fail the whole build.
    if fresh.get("redaction"):
        raise ExchangeError(
            f"The copy {offer['generation']} is redacted (names are pseudonymised), so it "
            "cannot be combined: send it from a stack that builds without redaction."
        )
    if others := {i["id"] for i in fresh["instances"]} - ids:
        fresh = without_instances(fresh, others)
    _check_ids(fresh, offer["generation"], own_ids)
    fresh = mark_imported(
        fresh, f"index {index}, sent by {offer['host']}", user, _marker(index, offer)
    )
    # Nothing kept yet (the first stack added): the copy alone.
    return combine(kept if kept.get("instances") else None, fresh)[0]


# How many copies a check remembers it could not take (see refused()).
MAX_REFUSED = 50


def refused(doc: Any, limits: Limits = DEFAULT_LIMITS) -> list[dict[str, Any]]:
    """The copies the last check could not take, and why, from its document (in a
    collection others can write: what is not well formed is not used). A check does not
    read them again: each would fail the same way, and the check would read the whole copy
    every time. One refused with lower size limits than ``limits`` is read again."""
    out: list[dict[str, Any]] = []
    items = doc.get("refused") if isinstance(doc, dict) else None
    for r in items[-MAX_REFUSED:] if isinstance(items, list) else []:
        if not isinstance(r, dict) or not GENERATION.match(str(r.get("generation") or "")):
            continue
        host, reason, expanded = r.get("host"), r.get("reason"), r.get("expanded")
        if not isinstance(host, str) or len(host) > 253 or not isinstance(reason, str):
            continue
        if isinstance(expanded, int) and limits.expanded > expanded:
            continue
        out.append(
            {
                "generation": r["generation"],
                "host": host,
                "reason": reason[:300],
                **({"expanded": expanded} if isinstance(expanded, int) else {}),
            }
        )
    return out


def _take(
    transport: Any,
    kept: dict[str, Any],
    index: str,
    user: str,
    offer: dict[str, Any],
    ids: list[str],
    own_ids: Any,
    limits: Limits,
    skip: dict[tuple[str, str], str],
    refusals: list[dict[str, Any]] | None,
) -> tuple[dict[str, Any], str | None]:
    """``kept`` with ``offer`` taken for ``ids``, or as it was and why not. A copy refused
    before (``skip``) is not read again; one refused now is noted in ``refusals``, unless
    it may still arrive whole or the index could not be searched (that may pass)."""
    copy = (offer["generation"], offer["host"])
    if copy in skip:
        return kept, f"{skip[copy]} (not read again until {offer['host']} sends another copy)"
    try:
        return _refreshed(transport, kept, index, user, offer, set(ids), own_ids, limits), None
    except Exception as exc:  # noqa: BLE001 - one bad copy must not fail the whole build
        # Not a copy still arriving, nor a search that failed: those may pass.
        known = isinstance(exc, TransferError) and not isinstance(exc, Incomplete)
        if refusals is not None and known:
            note = {"generation": copy[0], "host": copy[1], "reason": _why(exc)[:300]}
            refusals.append({**note, "expanded": limits.expanded})
        return kept, _why(exc)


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
    limits: Limits = DEFAULT_LIMITS,
    declined: dict[str, dict[str, Any]] | None = None,
    skip: dict[tuple[str, str], str] | None = None,
    refusals: list[dict[str, Any]] | None = None,
    waiting: list[tuple[dict[str, Any], list[str]]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """For a build with ``importindex``: replace the stacks imported from ``index`` with
    their newest complete copy sent by the same host. Of a copy that holds other stacks
    too, only those imported from that host are taken. A copy that cannot be read or
    combined is reported and the last one kept; so are all of them when the index cannot
    be searched. A copy older than the one held (the newer one lost parts since) is not
    taken. Returns the catalog of imported stacks and the reports for the build report,
    one per copy. ``why_not``: why the build keeps no imported stack to refresh.

    ``import_new`` (``importnew``, chosen by a person): also import the stacks not in the
    catalog yet, from their newest complete copy; from any host, or, given ``new_hosts``
    (``importhosts``, which imply it), only from these (named exactly, in any case). Never
    this stack's own (``own_ids``), nor one in the catalog already, so a host cannot
    replace a stack imported from another, nor one a person removed or ignored
    (``declined``, see transfer.read_declined). A new stack sent by more than one of those
    hosts is left for a person to import from the Build page.

    ``found``: the copies offers() listed already (the index is not searched again).
    Without ``take``, nothing is fetched: what would be taken is reported "pending" and the
    rest as it would be, so that a check can tell whether anything is new before reading the
    whole catalog. ``skip``: copies (generation, host) not to read again, and why (see
    refused()); ``refusals``: where to note the copies that could not be taken, for that.
    ``waiting``: where to note the reports of new stacks left for a person (sent by several
    hosts, or from a newer version), with their names, for a check to say so."""
    check_index(index)
    hosts = {h.casefold() for h in new_hosts if h}
    # None: from any host.
    allowed: set[str] | None = hosts or None
    adding = import_new or bool(hosts)
    skip = skip or {}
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
        found = offers(transport, index, limits=limits) if found is None else found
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
        if other and (not same or _when(other[0]) > _when(same[0])):
            key = ("elsewhere", other[0]["generation"], other[0]["host"], str(host))
            step = plan.setdefault(key, {"ids": [], "offer": other[0], "host": host})
            step["ids"].append(inst["id"])
        # The newest complete copy from that host this version can read: a newer one still
        # arriving (of this stack alone, or with others) waits for the next build.
        offer = next((o for o in same if o.get("importable") and o.get("readable")), None)
        if offer is not None:
            key = ("take", offer["generation"], offer["host"])
            plan.setdefault(key, {"ids": [], "offer": offer})["ids"].append(inst["id"])
        elif any(o.get("importable") for o in same):
            plan.setdefault(("unreadable",), {"ids": []})["ids"].append(inst["id"])
        elif any(o.get("tooLarge") for o in same):
            plan.setdefault(("too large",), {"ids": []})["ids"].append(inst["id"])
        elif same:
            plan.setdefault(("incomplete",), {"ids": []})["ids"].append(inst["id"])
        elif not other:
            plan.setdefault(("none",), {"ids": []})["ids"].append(inst["id"])

    reports: list[dict[str, Any]] = []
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
        if key[0] == "unreadable":
            message = (
                f"{names(ids)}: the newest copy is from a newer Licoryx Delvecat: upgrade the "
                "app here; kept the last one"
            )
            reports.append(_report("skipped", message, own))
            continue
        if key[0] == "too large":
            message = (
                f"{names(ids)}: the newest copy is too large to read here (more than "
                f"{limits.parts:,} parts): kept the last one (Size limits for copies, in the "
                "schedule on the Build page, or the maxparts option raises the limit)"
            )
            reports.append(_report("failed", message, own))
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
        # A copy older than the one held: the newer one lost parts here since (a peer
        # down, or parts aged out). Taking it would go back, and the next run forward
        # again, each time publishing changes that are not.
        held_at = {i: _held_sent(mark[i]) for i in ids}
        older = [i for i in ids if i not in current and held_at[i] and _when(offer) < held_at[i]]
        stale = [i for i in ids if i not in current and i not in older]
        if current:
            message = f"{names(current)}: up to date (copy sent {offer.get('sentAt')})"
            reports.append(_report("ok", message, own))
        if older:
            held = sorted({str(held_at[i]) for i in older})
            message = (
                f"{names(older)}: skipped: the newest copy is not complete here; kept the "
                f"copy sent {', '.join(held)}"
            )
            reports.append(_report("skipped", message, own))
        if unread := offer.get("newerUnreadable"):
            message = (
                f"{names(ids)}: a newer copy, sent {unread.get('sentAt')}, is from a newer "
                "Licoryx Delvecat: upgrade the app here to take it"
            )
            reports.append(_report("skipped", message, own))
        if not stale:
            continue
        if not take and (offer["generation"], offer["host"]) not in skip:
            message = f"{names(stale)}: a newer copy, sent {offer.get('sentAt')}, to take"
            reports.append(_report("pending", message, own))
            continue
        kept, failed = _take(
            transport, kept, index, user, offer, stale, own_ids, limits, skip, refusals
        )
        if failed:
            reports.append(_report("failed", f"{names(stale)}: {failed}; kept the last copy", own))
            continue
        message = (
            f"{names(stale)}: refreshed with the copy sent {offer.get('sentAt')} "
            f"({offer.get('objects')} objects)"
        )
        reports.append(_report("ok", message, own))
    if adding:
        present = {i["id"] for i in kept.get("instances", [])} | set(own_ids)
        kept, added = _add_new(
            transport, kept, index, user, found, allowed, present, own, take=take,
            own_ids=own_ids, limits=limits, declined=declined or {}, skip=skip,
            refusals=refusals, waiting=waiting,
        )  # fmt: skip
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
    own_ids: Any = (),
    limits: Limits = DEFAULT_LIMITS,
    declined: dict[str, dict[str, Any]] | None = None,
    skip: dict[tuple[str, str], str] | None = None,
    refusals: list[dict[str, Any]] | None = None,
    waiting: list[tuple[dict[str, Any], list[str]]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """``kept`` with the stacks not in it yet that an allowed host (any, with ``allowed``
    None) sent (see refresh)."""
    reports: list[dict[str, Any]] = []
    declined = declined or {}
    skip = skip or {}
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
        if sid in declined:
            # A person removed it here (or chose Ignore): it stays out until imported again.
            d = declined[sid]
            key = ("declined", str(d.get("by") or "someone"), str(d.get("at") or "")[:10])
            plan.setdefault(key, {"ids": []})["ids"].append(sid)
            continue
        if len({h.casefold() for h in hosts}) > 1:
            plan.setdefault(("several", *hosts), {"ids": []})["ids"].append(sid)
            continue
        offer = next((o for o in copies if o.get("importable") and o.get("readable")), None)
        if offer is None:
            newer = any(o.get("importable") and not o.get("readable") for o in copies)
            large = any(o.get("tooLarge") for o in copies)
            why = "newer" if newer else "too large" if large else "incomplete"
            plan.setdefault((why, hosts[0]), {"ids": []})["ids"].append(sid)
            continue
        key = ("take", offer["generation"], offer["host"])
        plan.setdefault(key, {"ids": [], "offer": offer})["ids"].append(sid)

    def names(ids: list[str]) -> str:
        return ", ".join(label[i] for i in ids)

    for key, step in plan.items():
        ids = step["ids"]
        if key[0] == "declined":
            on = f" on {key[2]}" if key[2] else ""
            message = (
                f"{names(ids)}: new, declined by {key[1]}{on}: not added (import it from the "
                "Build page to undo)"
            )
            reports.append(_report("skipped", message, own))
            continue
        if key[0] == "several":
            message = (
                f"{names(ids)}: new, sent by several {which} ({', '.join(key[1:])}): "
                "not added (import it from the Build page from the right host)"
            )
            reports.append(_report("skipped", message, own))
            if waiting is not None:  # no later check will take it: a person must choose
                waiting.append((reports[-1], [label[i] for i in ids]))
            continue
        if key[0] == "newer":
            message = (
                f"{names(ids)}: new, sent by {key[1]} from a newer Licoryx Delvecat: not "
                "added (upgrade the app here)"
            )
            reports.append(_report("skipped", message, own))
            if waiting is not None:  # nor this one, until someone upgrades the app here
                waiting.append((reports[-1], [label[i] for i in ids]))
            continue
        if key[0] == "too large":
            message = (
                f"{names(ids)}: new, sent by {key[1]}, too large to read here (more than "
                f"{limits.parts:,} parts): not added (Size limits for copies, in the "
                "schedule on the Build page, or the maxparts option raises the limit)"
            )
            reports.append(_report("failed", message, own))
            continue
        if key[0] == "incomplete":
            message = f"{names(ids)}: new, sent by {key[1]}, still incomplete: next build"
            reports.append(_report("skipped", message, own))
            continue
        offer = step["offer"]
        if not take and (offer["generation"], offer["host"]) not in skip:
            message = f"{names(ids)}: new, sent by {offer['host']}, to add"
            reports.append(_report("pending", message, own))
            continue
        kept, failed = _take(
            transport, kept, index, user, offer, ids, own_ids, limits, skip, refusals
        )
        if failed:
            message = f"{names(ids)}: new, sent by {offer['host']}: {failed}; not added"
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
# Lines of a build report that a check writes again: the refresh, and the imported stacks'
# apps compared with Splunkbase. A build's "imports.kept" lines (a stack it left out) stay,
# but for a stack the check brings back: they say why it is not in the catalog.
CHECK_REPORTS = ("exchange.refresh", "splunkbase.imported")
LEFT_OUT = "imports.kept"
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
    """The last check's document, or None when there is none. Read twice before giving up:
    a check that cannot read it must not write over it (see import_updates)."""
    for attempt in (1, 2):
        try:
            return transport.get(f"{data_path(app, collection)}/{CHECK}")
        except EndpointNotFound:
            return None
        except Exception:
            if attempt == 2:
                raise
    return None  # not reached


def _stamp() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _imported_marks(bundle: dict[str, Any]) -> dict[str, tuple[Any, Any]]:
    """Each imported stack, and the copy it holds (generation, host)."""
    marks = {i["id"]: i.get("imported") or {} for i in bundle.get("instances", [])}
    return {i: (m.get("generation"), m.get("host")) for i, m in marks.items()}


def _offers_or_none(local: Any, index: str, limits: Limits) -> list[dict[str, Any]] | None:
    try:
        return offers(local, index, limits=limits)
    except Exception:  # noqa: BLE001 - refresh() searches again, and says why it could not
        return None


# What the check's document keeps from one check to the next, for the Build page: the last
# import, how many checks in a row failed or were skipped, the last runs, and the senders.
# The document is in a collection others can write: each field is checked when read back.
MAX_RUNS = 20  # the last checks listed, newest first
MAX_SENDERS = 200  # (stack, host) pairs listed under Senders
CHECK_STATES = ("imported", "nothing", "skipped", "failed")
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?$")
_COPY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")  # a generation, as published or sent


def _stamp_of(value: Any) -> str | None:
    return value if isinstance(value, str) and _STAMP.match(value) else None


def _count_of(value: Any) -> int:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1_000_000
    return value if ok else 0


def _copy_of(value: Any) -> str | None:
    return value if isinstance(value, str) and _COPY.match(value) else None


def _names_of(value: Any, most: int = 50) -> list[str]:
    items = value[:most] if isinstance(value, list) else []
    return [v[:MAX_NAME] for v in items if isinstance(v, str)]


def _run_of(r: Any) -> dict[str, Any] | None:
    if not isinstance(r, dict) or r.get("state") not in CHECK_STATES:
        return None
    run: dict[str, Any] = {"state": r["state"]}
    for key in ("startedAt", "finishedAt"):
        if at := _stamp_of(r.get(key)):
            run[key] = at
    for key in ("added", "refreshed", "decide"):
        run[key] = _count_of(r.get(key))
    if isinstance(r.get("problem"), str):
        run["problem"] = r["problem"][:300]
    return run


def track_record(doc: Any) -> dict[str, Any]:
    """From the last check's document: when it last imported and what, when a check last
    worked, the failed and skipped checks in a row (and since when), and the last runs.
    What is not well formed is dropped, field by field."""
    doc = doc if isinstance(doc, dict) else {}
    out: dict[str, Any] = {
        "failuresInRow": _count_of(doc.get("failuresInRow")),
        "skippedInRow": _count_of(doc.get("skippedInRow")),
    }
    for key in ("lastOkAt", "failingSince", "skippingSince"):
        if at := _stamp_of(doc.get(key)):
            out[key] = at
    last = doc.get("lastImported")
    if isinstance(last, dict) and (at := _stamp_of(last.get("at"))):
        out["lastImported"] = {
            "at": at,
            "added": _names_of(last.get("added")),
            "refreshed": _names_of(last.get("refreshed")),
        }
        if generation := _copy_of(last.get("generation")):
            out["lastImported"]["generation"] = generation
    runs = doc.get("runs") if isinstance(doc.get("runs"), list) else []
    out["runs"] = [r for r in map(_run_of, runs[:MAX_RUNS]) if r]
    return out


def _next_record(prior: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """``prior`` (see track_record) with this check added. A skipped check says nothing of
    whether checks work: it neither ends nor adds to a run of failures."""
    state, start = result["state"], result.get("startedAt")
    rec = dict(prior)
    if state == "failed":
        if not prior.get("failuresInRow"):
            rec["failingSince"] = start
        rec["failuresInRow"] = prior.get("failuresInRow", 0) + 1
    elif state != "skipped":
        rec["failuresInRow"] = 0
        rec.pop("failingSince", None)
        rec["lastOkAt"] = result.get("finishedAt")
    if state == "skipped":
        if not prior.get("skippedInRow"):
            rec["skippingSince"] = start
        rec["skippedInRow"] = prior.get("skippedInRow", 0) + 1
    else:
        rec["skippedInRow"] = 0
        rec.pop("skippingSince", None)
    if state == "imported":
        rec["lastImported"] = {
            "at": result.get("finishedAt"),
            "added": list(result.get("added") or []),
            "refreshed": list(result.get("refreshed") or []),
            **({"generation": result["generation"]} if result.get("generation") else {}),
        }
    failed = [r["message"] for r in result.get("reports") or [] if r["status"] == "failed"]
    problem = result["message"] if state == "failed" else failed[0] if failed else None
    run = {
        "state": state,
        "startedAt": start,
        "finishedAt": result.get("finishedAt"),
        "added": len(result.get("added") or []),
        "refreshed": len(result.get("refreshed") or []),
        "decide": len(result.get("needsDecision") or []),
        **({"problem": problem[:300]} if problem else {}),
    }
    rec["runs"] = [run, *prior.get("runs", [])][:MAX_RUNS]
    return rec


def _incomplete_of(n: Any) -> dict[str, Any] | None:
    if not isinstance(n, dict) or not (generation := _copy_of(n.get("generation"))):
        return None
    out: dict[str, Any] = {"generation": generation}
    for key in ("parts", "received"):
        out[key] = _count_of(n.get(key))
    for key in ("sentAt", "firstSeenAt"):
        if at := _stamp_of(n.get(key)):
            out[key] = at
    return out


def senders_of(doc: Any) -> list[dict[str, Any]]:
    """The senders the last check listed (see _senders), each field checked."""
    items = doc.get("senders") if isinstance(doc, dict) else None
    out = []
    for s in items[:MAX_SENDERS] if isinstance(items, list) else []:
        if not isinstance(s, dict) or not isinstance(s.get("host"), str) or len(s["host"]) > 253:
            continue
        ids = _names_of(s.get("ids"), MAX_INSTANCES)
        if not ids:
            continue
        entry: dict[str, Any] = {
            "stack": str(s.get("stack") or ", ".join(ids))[:1000],
            "ids": ids,
            "host": s["host"],
        }
        for key in ("generation", "heldGeneration"):
            if generation := _copy_of(s.get(key)):
                entry[key] = generation
        for key in ("sentAt", "newestSentAt", "heldSentAt"):
            if at := _stamp_of(s.get(key)):
                entry[key] = at
        if incomplete := _incomplete_of(s.get("newerIncomplete")):
            entry["newerIncomplete"] = incomplete
        for key in ("missing", "newerUnreadable", "tooLarge"):
            if s.get(key) is True:
                entry[key] = True
        out.append(entry)
    return out


def _senders(
    found: list[dict[str, Any]],
    seen: dict[str, Any],
    index: str,
    earlier: list[dict[str, Any]],
    now: str,
) -> list[dict[str, Any]]:
    """Of each stack and host sending to ``index`` (not this stack's own): the newest copy it
    sent, the copy taken here, and a newer copy not complete yet, with when a check first
    saw it, so the page can tell a copy still arriving from one that never will. And the
    stacks imported from ``index`` with no copy there any more (the sender stopped, or its
    copies aged out), so that they do not look like "nothing new"."""
    own = set(seen.get("own") or [])
    marks = {
        i["id"]: m
        for i in seen.get("instances") or []
        if isinstance(m := i.get("imported") or {}, dict) and m.get("index") == index
    }
    names = {i["id"]: str(i.get("name") or i["id"]) for i in seen.get("instances") or []}
    first = {
        (s["host"], tuple(s["ids"]), s["newerIncomplete"]["generation"]): at
        for s in earlier
        if "newerIncomplete" in s and (at := s["newerIncomplete"].get("firstSeenAt"))
    }
    out: list[dict[str, Any]] = []
    covered: set[tuple[str, str]] = set()
    for o in found:
        ids = sorted(i["id"] for i in o["instances"])
        if own & set(ids):
            continue
        host = str(o.get("host") or "")
        covered.update((i, host) for i in ids)
        entry: dict[str, Any] = {
            "stack": ", ".join(i.get("name") or i["id"] for i in o["instances"])[:1000],
            "ids": ids,
            "host": host,
        }
        if o.get("complete") and o.get("readable") and not o.get("tooLarge"):
            entry.update(generation=o["generation"], sentAt=o.get("sentAt"))
        # The copy itself still arriving (no complete one yet), or a newer one than it.
        newer = o.get("newerIncomplete") or (None if o.get("complete") else o)
        if newer is not None:
            key = (host, tuple(ids), newer["generation"])
            entry["newerIncomplete"] = {
                "generation": newer["generation"],
                "parts": newer.get("parts"),
                "received": newer.get("received"),
                "sentAt": newer.get("sentAt"),
                "firstSeenAt": first.get(key, now),
            }
        if o.get("newerUnreadable") or (o.get("complete") and not o.get("readable")):
            entry["newerUnreadable"] = True
        if o.get("tooLarge") or o.get("newerTooLarge"):
            entry["tooLarge"] = True
        sent = [
            str(c.get("sentAt"))
            for c in (o, o.get("newerIncomplete"), o.get("newerUnreadable"), o.get("newerTooLarge"))
            if isinstance(c, dict) and c.get("sentAt")
        ]
        if sent:
            entry["newestSentAt"] = max(sent)
        if held := next((marks[i] for i in ids if marks.get(i, {}).get("host") == host), None):
            entry.update(heldGeneration=held.get("generation"), heldSentAt=held.get("sentAt"))
        out.append(entry)
    for sid, mark in marks.items():
        host = str(mark.get("host") or "")
        if sid in own or (sid, host) in covered:
            continue
        out.append(
            {
                "stack": names.get(sid, sid),
                "ids": [sid],
                "host": host,
                "heldGeneration": mark.get("generation"),
                "heldSentAt": mark.get("sentAt"),
                "missing": True,
            }
        )
    out.sort(key=lambda s: (s["stack"].casefold(), s["host"].casefold()))
    # Through the same checks as when it is read back, so only well-formed fields are kept.
    return senders_of({"senders": out[:MAX_SENDERS]})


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
    limits: Limits = DEFAULT_LIMITS,
) -> dict[str, Any]:
    """Look in ``index`` for newer copies of the stacks imported from it (from the same host
    only), and with ``import_new`` (or ``new_hosts``, which imply it) for new stacks, as a
    build with ``importindex`` does, and import them into the published catalog without
    building this stack: its own instances stay as they are. Publishes only when something
    was taken; otherwise writes nothing but the result.

    The index is read and the new catalog made before the catalog is held, so a build or an
    import is held up only while it is written; it is published only if nobody published
    meanwhile. Not run (skipped) while a build or an import holds the catalog. Returns what
    happened, as saved in the app's ``indexImport`` document for the Build page.

    A copy it could not take is noted there (``refused``) and not read again while it is
    that host's newest: the next check would only fail the same way, reading it whole
    every time. Stacks a person removed or ignored are not added (transfer.read_declined).

    The document also keeps, from one check to the next, the last import, the failed and
    skipped checks in a row, the last runs (track_record), the new stacks left for a person
    (``needsDecision``) and what each host last sent (``senders``)."""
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

    # The copies refused before (kept while still the newest of their host), and now.
    earlier: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []
    found: list[dict[str, Any]] | None = None
    # The last check's record and senders, carried on (see track_record), and the reports of
    # new stacks that wait for a person this time.
    prior: dict[str, Any] = {}
    sent_before: list[dict[str, Any]] = []
    waiting: list[tuple[dict[str, Any], list[str]]] = []
    read_last = False

    def done(state: str, message: str, reports: Any = (), **more: Any) -> dict[str, Any]:
        result.update(state=state, message=message, finishedAt=_stamp(), **more)
        # Saved as "decide", not "skipped": no later check takes these, a person must.
        decide = {id(r) for r, _ in waiting}
        result["reports"] = [
            {"status": "decide" if id(r) in decide else r["status"], "message": r["message"]}
            for r in reports
        ][:50]
        if names := list(dict.fromkeys(n for _, ns in waiting for n in ns))[:50]:
            result["needsDecision"] = names
        listed = None if found is None else {(o["generation"], o["host"]) for o in found}
        still = [r for r in earlier if listed is None or (r["generation"], r["host"]) in listed]
        if still or refusals:
            result["refused"] = [*still, *refusals][-MAX_REFUSED:]
        seen = result.get("seen")
        seen = _seen(result, seen.get("generation")) if isinstance(seen, dict) else None
        if found is not None and seen is not None:
            result["senders"] = _senders(found, seen, index, sent_before, result["finishedAt"])
        elif sent_before:  # the index was not read this time: what the last check saw
            result["senders"] = sent_before
        result.update(_next_record(prior, result))
        # Not saved when the last check's document could not be read: saving would replace
        # its record (last import, streaks, runs, senders) with this check alone.
        if read_last:
            save_doc(local, result, app, collection)
        return result

    def nothing(reports: list[dict[str, Any]]) -> dict[str, Any]:
        # A copy that could not be taken, or an index that could not be searched, is not
        # "nothing new": say why. Nor is a new stack that waits for a person.
        if failed := [r for r in reports if r["status"] == "failed"]:
            return done("failed", f"nothing imported: {failed[0]['message']}", reports)
        message = f"nothing new in index {index}"
        if names := list(dict.fromkeys(n for _, ns in waiting for n in ns)):
            many = len(names) != 1
            message += (
                f"; {len(names)} new stack{'s' if many else ''} wait{'' if many else 's'} for "
                f"you (Build page, Imports): {', '.join(names[:5])}"
                + (" and more" if len(names) > 5 else "")
            )
        return done("nothing", message, reports)

    try:
        # What the last check knew of the catalog it saw, kept for the next one while that
        # catalog is the one published (it is checked against it before it is used).
        last = _last_check(local, app, collection)
        read_last = True
        if isinstance(last, dict) and isinstance(last.get("seen"), dict):
            result["seen"] = last["seen"]
        prior, sent_before = track_record(last), senders_of(last)
        earlier = refused(last, limits)
        skip = {(r["generation"], r["host"]): r["reason"] for r in earlier}
        if who := holder(local, read_status(local, app, collection)):
            return done("skipped", f"not checked: {who}")
        declined = read_declined(local, app, collection) if adding else {}
        # Read before the catalog, so that a catalog published since is noticed.
        generation = published_generation(local, app, collection)
        # Most checks find nothing new: then the catalog (it can be large) is not read.
        seen = _seen(last, generation)
        if seen is not None:
            found = _offers_or_none(local, index, limits)
        if seen is not None and found is not None:
            stub = {"instances": seen["instances"], "entities": [], "edges": []}
            _, reports = refresh(
                local, stub, index, user, seen["own"][0], new_hosts=hosts,
                own_ids=seen["own"], import_new=adding, found=found, take=False,
                limits=limits, declined=declined, skip=skip, waiting=waiting,
            )  # fmt: skip
            if not any(r["status"] == "pending" for r in reports):
                # A copy refused before is not "nothing new": say so, as the full check does.
                return nothing(reports)
            waiting.clear()  # the full check below notes them again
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
        if found is None:
            found = _offers_or_none(local, index, limits)
        fresh, reports = refresh(
            local, kept, index, user, first, new_hosts=hosts, own_ids=own,
            import_new=adding, found=found, limits=limits, declined=declined, skip=skip,
            refusals=refusals, waiting=waiting,
        )  # fmt: skip
        before, after = _imported_marks(kept), _imported_marks(fresh)
        added = sorted(set(after) - set(before))
        renewed = sorted(i for i in before if after.get(i) != before[i])
        if not added and not renewed:
            return nothing(reports)
        reports.append(versions_report(check_versions(local, fresh), first))
        # This stack's part as published, less the lines this check writes again.
        mine = without_instances(current, imported) if imported else current
        back = tuple(f"{i.get('name') or i['id']}: " for i in fresh["instances"])
        mine = {
            **mine,
            "ingestionReport": [
                r
                for r in mine.get("ingestionReport", [])
                if r.get("connector") not in CHECK_REPORTS
                and not (
                    r.get("connector") == LEFT_OUT and str(r.get("message", "")).startswith(back)
                )
            ],
        }
        # Compared with the whole catalog published: this stack's objects keep their versions
        # and first-seen dates, and the history of changes goes on, as after a build.
        bundle, left_out = rebuild(current, mine, set(), lambda _none: (fresh, []), now=now)
        reports.extend(left_out)  # a stack that could not be combined with this stack's part
        bundle["ingestionReport"] = [*bundle.get("ingestionReport", []), *reports]
        if current.get("build"):
            bundle["build"] = current["build"]  # the last build's time: this was no build
        name = {i["id"]: i.get("name") or i["id"] for i in fresh["instances"]}
        # Not those left out of the catalog after all (see rebuild).
        published = {i["id"] for i in bundle["instances"]}
        added = [i for i in added if i in published]
        renewed = [i for i in renewed if i in published]
        if not added and not renewed:
            why = left_out[0]["message"] if left_out else "nothing could be combined"
            return done("failed", f"nothing imported: {why}", reports)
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
        # The streak with this failure, for the command to return in its row all the same:
        # the scheduled report alerts on it, and has no row to alert on otherwise.
        streak = result.get("failuresInRow") if result.get("state") == "failed" else None
        if not isinstance(streak, int):
            streak = _count_of(prior.get("failuresInRow")) + 1
        with contextlib.suppress(Exception):
            exc.failures_in_row = streak  # type: ignore[attr-defined]
        raise
