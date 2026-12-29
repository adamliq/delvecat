"""Publish a catalog to the Licoryx Delvecat Splunk app.

The app keeps the catalog in its own KV store collection: gzip-compressed JSON,
base64-encoded and split into parts (a KV store document is limited in size),
plus a pointer document ``current``. A new catalog is written as a new
generation first; the pointer then switches to it in one write, and only then
are older generations deleted: the one it replaced, and any other started over an
hour ago (an interrupted publish), never one that another publish may still be
writing. A page loading meanwhile sees either the old or the new catalog, never a
mix (the sha256 in the pointer checks this).

Builds, imports and publishes take turns: each holds the app's status document
``build`` while it writes, and refuses while another one does (``holder``); a
holder that died is taken over.

This is the only write Licoryx Delvecat makes to Splunk, and only to that collection
(see ``transport.publish_allowlist``).
"""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .bulk import bulk
from .bundle import compact_bundle, expand_bundle, load_bundle, write_json
from .compat import UTC
from .transport import EndpointForbidden, EndpointNotFound

ENCODING = "gzip+base64"
DEFAULT_PART_CHARS = 4 * 1024 * 1024  # well under the KV store's 16 MB document limit
STATUS = "build"  # the status document: who builds, imports or publishes now (or built last)
# A status not updated for this long belongs to a build or import that died, unless the
# build's search is reported running (that is never taken over).
STALE_SECONDS = 15 * 60
# What a build taken for ended says when the status is given back to it.
ENDED_MESSAGE = "The build's search ended before it finished (cancelled?)."
# A generation started this recently may still be being written by another publish.
GRACE_SECONDS = 60 * 60
READ_ATTEMPTS = 3  # a catalog replaced while it is read is read again, the new one
# States of a status held by an import or a publish from outside the app (a build's
# is "running"), and how a refusal names them.
CLAIMS = {"importing": "an import", "publishing": "a publish from outside the app"}


class PublishError(RuntimeError):
    pass


class Unreadable(PublishError):
    """A catalog is published, but it cannot be read whole (being replaced, or damaged)."""

    def __init__(self, reason: str):
        super().__init__(f"the published catalog cannot be read whole: {reason}")
        self.reason = reason


class Busy(PublishError):
    """A build, an import or a publish from outside holds the catalog now."""


def encode(
    bundle: dict[str, Any], part_chars: int = DEFAULT_PART_CHARS
) -> tuple[list[str], str, int]:
    """(base64 parts, sha256 of the compressed bytes, compressed size)."""
    # Streamed: the JSON is produced and compressed a piece at a time, so the whole text
    # (hundreds of MB on large catalogs) is never held in memory at once.
    buf = io.BytesIO()
    with gzip.GzipFile(
        fileobj=buf, mode="wb", compresslevel=6, mtime=0
    ) as gz:  # 9: 3x slower, 3% smaller
        write_json(compact_bundle(bundle), gz)
    packed = buf.getvalue()
    text = base64.b64encode(packed).decode("ascii")
    parts = [text[i : i + part_chars] for i in range(0, len(text), part_chars)] or [""]
    return parts, hashlib.sha256(packed).hexdigest(), len(packed)


def data_path(app: str = "delvecat", collection: str = "delvecat_catalog") -> str:
    return f"/servicesNS/nobody/{app}/storage/collections/data/{collection}"


def _current(transport: Any, data: str, app: str, collection: str) -> dict[str, Any] | None:
    # Reading the data (not the collection's config, which needs more than the
    # publisher role) also checks access: Splunk answers 404 when it is not allowed.
    try:
        docs = transport.get(data, {"query": json.dumps({"_key": "current"})})
    except (EndpointNotFound, EndpointForbidden):
        raise PublishError(
            f"cannot reach the {collection} collection of the {app} app: install the app, "
            "and give this account the delvecat_publisher role"
        ) from None
    return docs[0] if docs else None


def _read_generation(
    transport: Any,
    data: str,
    pointer: dict[str, Any],
    progress: Callable[[int, int], None] | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """The catalog a pointer names, or None and why it cannot be read. ``progress`` is told
    each part read (parts read, of how many)."""
    if pointer.get("encoding") != ENCODING:
        return None, f"it is stored as {pointer.get('encoding')!r}, which this version cannot read"
    try:
        count, generation = int(pointer["parts"]), str(pointer["generation"])
    except (KeyError, TypeError, ValueError):
        return None, "its pointer is damaged"
    pieces = []
    for n in range(count):
        try:
            pieces.append(str(transport.get(f"{data}/{generation}-{n}")["data"]))
            if progress is not None:
                progress(n + 1, count)
        except EndpointNotFound:
            return None, f"part {n + 1} of {count} of {generation} is missing"
        except (KeyError, TypeError):
            return None, f"part {n + 1} of {count} of {generation} is damaged"
    try:
        packed = base64.b64decode("".join(pieces))
    except ValueError:
        return None, f"{generation} is damaged (not base64)"
    if hashlib.sha256(packed).hexdigest() != pointer.get("sha256"):
        return None, f"the checksum of {generation} does not match"
    try:
        bundle = json.loads(gzip.decompress(packed))
    except (OSError, EOFError, ValueError):
        return None, f"{generation} is damaged (not a gzipped catalog)"
    if not isinstance(bundle, dict):
        return None, f"{generation} is not a catalog"
    return expand_bundle(bundle), ""


def read_published(
    transport: Any,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    *,
    strict: bool = False,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any] | None:
    """The catalog currently published to the app, or None when there is none (e.g. to use
    as --previous). A catalog replaced while it is read is read again (the new one); one
    that still cannot be read whole is None too, or with ``strict`` raises Unreadable, so
    that "could not read it" is not taken for "nothing is published"."""
    data = data_path(app, collection)
    pointer = _current(transport, data, app, collection)
    why = ""
    for _ in range(READ_ATTEMPTS):
        if not pointer:
            return None
        bundle, why = _read_generation(transport, data, pointer, progress)
        if bundle is not None:
            return bundle
        again = _current(transport, data, app, collection)
        if again and again.get("generation") == pointer.get("generation"):
            break  # not replaced meanwhile: it is damaged
        pointer = again
    if strict:
        raise Unreadable(why)
    return None


def published_generation(
    transport: Any, app: str = "delvecat", collection: str = "delvecat_catalog"
) -> str | None:
    """The generation the pointer names now (None: nothing is published). Whoever read the
    catalog compares it again before publishing over it: a catalog published meanwhile
    would be lost under theirs."""
    pointer = _current(transport, data_path(app, collection), app, collection)
    return str(pointer["generation"]) if pointer and pointer.get("generation") else None


def save_doc(
    transport: Any,
    doc: dict[str, Any],
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
) -> None:
    """Upsert one document of the collection (the app's build status)."""
    _post(transport, f"{data_path(app, collection)}/batch_save", [doc], doc.get("_key", "doc"))


# --- taking turns: the status document ----------------------------------------------------


def _stamp() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def read_status(
    transport: Any, app: str = "delvecat", collection: str = "delvecat_catalog"
) -> dict[str, Any] | None:
    """The app's status document: the build running or done last, or an import holding it."""
    try:
        doc = transport.get(f"{data_path(app, collection)}/{STATUS}")
    except EndpointNotFound:
        return None
    return doc if isinstance(doc, dict) else None


def job_state(transport: Any, sid: Any) -> str:
    """Whether a build's search job still runs: "running", "ended" (done, failed or
    cancelled), "gone" (no such job here) or "unknown" (it could not be told)."""
    if not sid:
        return "ended"
    try:
        job = transport.get(f"/services/search/jobs/{quote(str(sid), safe='')}")
        content = job["entry"][0]["content"]
    except EndpointNotFound:
        return "gone"
    except Exception:  # noqa: BLE001 - cannot tell
        return "unknown"
    if content.get("dispatchState") in ("DONE", "FAILED", "FINALIZING") or content.get("isFailed"):
        return "ended"
    return "running"


def status_age(status: dict[str, Any], now: datetime | None = None) -> float:
    """Seconds since the status was last updated (infinite when it does not say)."""
    try:
        then = datetime.fromisoformat(str(status["updatedAt"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return float("inf")
    if then.tzinfo is None:
        then = then.replace(tzinfo=UTC)
    return ((now or datetime.now(UTC)) - then).total_seconds()


def holder(
    transport: Any, status: dict[str, Any] | None, now: datetime | None = None
) -> str | None:
    """Who holds the catalog by the app's status document, in words for a refusal (with what
    to do), or None when nobody does. A build holds it while its search runs: a search
    reported running is never taken over, however long since its status was updated; one
    that cannot be checked counts for 15 minutes after its last update. An
    import, or a publish from outside, holds it until 15 minutes after its last update (it
    died then)."""
    if not status:
        return None
    state, user = status.get("state"), status.get("user") or "someone"
    if state == "running":
        alive = job_state(transport, status.get("sid"))
        # A search Splunk does not have is gone (it answers 403, not 404, for another
        # account's search): right after a cancel too. Should it run on elsewhere, it
        # stops before publishing, as its status is no longer its own (Superseded).
        if alive == "running" or (alive == "unknown" and status_age(status, now) < STALE_SECONDS):
            return (
                f"a build started by {user} is still running (search {status.get('sid')}); "
                "wait for it or cancel that search"
            )
        return None
    if state in CLAIMS and status_age(status, now) < STALE_SECONDS:
        since = f" (since {status['startedAt']})" if status.get("startedAt") else ""
        return f"{CLAIMS[state]} by {user} is in progress{since}; try again when it has finished"
    return None


class Claim:
    """An import, a removal or a publish from outside holding the app's status document
    while it writes the catalog (a build holds it with its own status). ``take`` refuses
    (Busy) while another build or import holds it; ``release`` puts back the status it
    replaced (the Build page shows the last build), if it still holds it. As a context
    manager, it is taken on entering and released on leaving."""

    KEEP_ALIVE = 60  # seconds between updates while it writes
    PROGRESS_EVERY = 1.0  # seconds between progress updates, at most

    def __init__(
        self,
        transport: Any,
        user: str,
        step: str,
        state: str = "importing",
        app: str = "delvecat",
        collection: str = "delvecat_catalog",
    ):
        self._transport, self._app, self._collection = transport, app, collection
        self.doc: dict[str, Any] = {
            "_key": STATUS,
            "state": state,
            "sid": f"{state}-{uuid.uuid4().hex[:12]}",
            "user": user,
            "step": step,
        }
        self.held = False
        self._saved = 0.0
        # The share of the work (0-100) a step of advance() spans, set by the caller.
        self._span = (0.0, 100.0)

    def take(self) -> None:
        """Hold it (once): refused while a build or another import or publish does."""
        if self.held:
            return
        current = read_status(self._transport, self._app, self._collection)
        if who := holder(self._transport, current):
            raise Busy(who)
        # The status to put back: the last build's (an import that died kept it too).
        last = (current or {}).get("last") if (current or {}).get("state") in CLAIMS else current
        if last:
            last = {k: v for k, v in last.items() if k == "_key" or k[:1] != "_"}
            if last.get("state") == "running":
                # A build taken for ended: given back as failed, never as running, which
                # would let it go on (and publish over this) if it were still alive.
                last.update(state="failed", reason="error", message=ENDED_MESSAGE)
            self.doc["last"] = last
        self.doc["startedAt"] = _stamp()
        self._save()
        self.held = True

    def _save(self) -> None:
        self.doc["updatedAt"] = _stamp()
        save_doc(self._transport, self.doc, self._app, self._collection)
        self._saved = time.monotonic()

    def confirm(self) -> None:
        """Check that it is still held, before the catalog is switched: a build or an
        import that took this one for dead may have taken over (raises Busy then)."""
        current = read_status(self._transport, self._app, self._collection)
        if (current or {}).get("sid") != self.doc["sid"]:
            self.held = False
            raise Busy(
                "another build or import took over meanwhile; nothing was published, try again"
            )
        if time.monotonic() - self._saved >= self.KEEP_ALIVE:
            self._save()

    def progress(self, percent: float, stage: str, *, now: bool = False) -> None:
        """Say how far it is (``percent`` of the whole, and the step it is on) in the status
        document, for the page that waits on it: saved at most once a second (``now``: at
        once). Only while it holds the document."""
        if not self.held:
            return
        self.doc["progress"] = {"percent": max(0, min(100, int(percent))), "stage": stage}
        if now or time.monotonic() - self._saved >= self.PROGRESS_EVERY:
            self._save()

    def span(self, start: float, end: float) -> None:
        """The share of the whole the next advance() calls go through (from ``start`` to
        ``end`` percent)."""
        self._span = (start, end)

    def advance(self, done: int, of: int, stage: str) -> None:
        """``done`` of ``of`` of the current step (span()), as progress."""
        start, end = self._span
        self.progress(start + (end - start) * done / max(1, of), stage)

    def keep_alive(self) -> None:
        """Say it is alive now and then while writing (at most once a minute)."""
        if time.monotonic() - self._saved >= self.KEEP_ALIVE:
            self.confirm()

    def release(self) -> None:
        """Put back the status it replaced, if it still holds it."""
        if not self.held:
            return
        self.held = False
        with contextlib.suppress(Exception):  # report the original error, if any, not this one
            current = read_status(self._transport, self._app, self._collection)
            if (current or {}).get("sid") != self.doc["sid"]:
                return  # someone else holds it now: theirs to keep
            if self.doc.get("last"):
                save_doc(self._transport, self.doc["last"], self._app, self._collection)
            else:
                query = json.dumps({"_key": STATUS})
                data = data_path(self._app, self._collection)
                self._transport.request("DELETE", data, params={"query": query})

    def __enter__(self) -> Claim:
        self.take()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.release()


# --- publishing ------------------------------------------------------------------------------


def publish(
    path: Path,
    transport: Any,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    part_chars: int = DEFAULT_PART_CHARS,
    now: datetime | None = None,
    dry_run: bool = False,
    force: bool = False,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Write the bundle at ``path`` to the app's collection; returns the new pointer. Not
    while a build or an import holds the catalog in the app (Busy): it would publish over
    it, or be lost under it."""
    data = data_path(app, collection)
    _current(transport, data, app, collection)  # access check before reading a big bundle
    bundle = load_bundle(path)
    options = {"app": app, "collection": collection, "part_chars": part_chars, "now": now}
    if dry_run:
        return publish_bundle(bundle, transport, dry_run=True, force=force, log=log, **options)
    step = "publishing a catalog built outside the app (delvecat-ingest publish)"
    claim = Claim(transport, "delvecat-ingest publish", step, "publishing", app, collection)
    try:  # taken when there is something to write (not for an unchanged catalog)
        return publish_bundle(bundle, transport, force=force, log=log, hold=claim, **options)
    finally:
        claim.release()


@bulk
def publish_bundle(
    bundle: dict[str, Any],
    transport: Any,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
    part_chars: int = DEFAULT_PART_CHARS,
    now: datetime | None = None,
    dry_run: bool = False,
    force: bool = False,
    extra: dict[str, Any] | None = None,
    log: Callable[[str], None] = print,
    hold: Claim | None = None,
) -> dict[str, Any]:
    """Write ``bundle`` to the app's collection; returns the new pointer. ``hold``: the
    claim of the import or publish writing it (taken here if it is not yet), kept alive
    meanwhile and checked before the switch."""
    data = data_path(app, collection)
    current = _current(transport, data, app, collection)
    parts, sha, size = encode(bundle, part_chars)
    now = now or datetime.now(UTC)
    # Unique even for the same catalog published twice in a second: a generation's
    # parts are never overwritten while a pointer may still name them.
    generation = f"g{now.strftime('%Y%m%dT%H%M%SZ')}-{sha[:8]}-{uuid.uuid4().hex[:6]}"
    pointer = {
        "_key": "current",
        "generation": generation,
        "parts": len(parts),
        "sha256": sha,
        "bytes": size,
        "encoding": ENCODING,
        "publishedAt": now.isoformat(timespec="seconds"),
        "schemaVersion": bundle.get("schemaVersion"),
        "generatedAt": bundle.get("generatedAt"),
        "entities": len(bundle.get("entities", [])),
        "edges": len(bundle.get("edges", [])),
        "instances": [i.get("id") for i in bundle.get("instances", [])],
        **(extra or {}),
    }
    log(
        f"{pointer['entities']:,} objects, {pointer['edges']:,} relationships: "
        f"{size / 1e6:.1f} MB compressed in {len(parts)} part(s), generation {generation}"
    )
    if dry_run:
        return pointer
    if current and current.get("sha256") == sha and not force:
        log("unchanged since the last publish; nothing written (use --force to rewrite)")
        return current

    if hold is not None:
        hold.take()
    for first, last in _batches([len(p) for p in parts]):
        docs = [
            {"_key": f"{generation}-{n}", "generation": generation, "part": n, "data": parts[n]}
            for n in range(first, last)
        ]
        label = (
            f"part {last} of {len(parts)}"
            if last - first == 1
            else (f"parts {first + 1}-{last} of {len(parts)}")
        )
        _post(transport, f"{data}/batch_save", docs, label)
        if hold is not None:
            hold.keep_alive()
            # An import's claim says how far it is (a build's hold has its own status).
            if advance := getattr(hold, "advance", None):
                advance(last, len(parts), f"writing the catalog (part {last} of {len(parts)})")
    if hold is not None:
        hold.confirm()
    # The switch: one write, after every part is stored.
    _post(transport, f"{data}/batch_save", [pointer], "pointer")
    _delete_older(transport, app, collection, generation, current, now, log)
    log(f"published to {app}/{collection}")
    return pointer


# Parts written by one batch_save: several, to make fewer requests of a large catalog,
# well within what the KV store takes in one (by default 50 MB and 1,000 documents).
BATCH_CHARS = 16 * 1024 * 1024
BATCH_DOCS = 100


def _batches(sizes: list[int]) -> list[tuple[int, int]]:
    """(first, end) of the parts each batch_save writes: up to BATCH_DOCS parts and
    BATCH_CHARS characters, at least one part."""
    out, first, chars = [], 0, 0
    for n, size in enumerate(sizes):
        if n > first and (n - first >= BATCH_DOCS or chars + size > BATCH_CHARS):
            out.append((first, n))
            first, chars = n, 0
        chars += size
    if sizes:
        out.append((first, len(sizes)))
    return out


def _delete_older(
    transport: Any,
    app: str,
    collection: str,
    generation: str,
    replaced: dict[str, Any] | None,
    now: datetime,
    log: Callable[[str], None],
) -> None:
    """Delete the parts of the generation just replaced, and of any other started over an
    hour ago (an interrupted publish): never this one, never the one the pointer names now
    (another publish may have switched it since), and never one started within the hour,
    which another publish may still be writing (deleting it would leave that publish's
    pointer naming a catalog with parts missing). The pointer and the build status have no
    part number: never deleted."""
    data = data_path(app, collection)
    keep = {generation}
    with contextlib.suppress(PublishError):
        latest = _current(transport, data, app, collection)
        if latest and latest.get("generation"):
            keep.add(str(latest["generation"]))
    cutoff = f"g{(now - timedelta(seconds=GRACE_SECONDS)).strftime('%Y%m%dT%H%M%SZ')}"
    older: list[dict[str, Any]] = [{"generation": {"$lt": cutoff}}]
    if replaced and replaced.get("generation") and str(replaced["generation"]) not in keep:
        older.append({"generation": str(replaced["generation"])})
    stale = {
        "$and": [
            {"part": {"$gte": 0}},
            *({"generation": {"$ne": g}} for g in sorted(keep)),
            {"$or": older},
        ]
    }
    resp = transport.request("DELETE", data, params={"query": json.dumps(stale)})
    if resp.status_code >= 400:
        log(f"warning: could not delete older catalogs (HTTP {resp.status_code})")


def _post(transport: Any, path: str, docs: list[dict[str, Any]], label: str) -> None:
    resp = transport.request(
        "POST",
        path,
        content=json.dumps(docs),
        headers={"Content-Type": "application/json"},
        params={"output_mode": "json"},
    )
    if resp.status_code in (401, 403):
        raise PublishError(
            f"not allowed to write {label} (HTTP {resp.status_code}): "
            "the account needs the delvecat_publisher role"
        )
    if resp.status_code >= 400:
        raise PublishError(f"writing {label} failed: HTTP {resp.status_code} {resp.text[:300]}")
