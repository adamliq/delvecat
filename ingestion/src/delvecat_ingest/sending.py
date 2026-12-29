"""The sending side of the exchange through an index (see exchange): what a stack notes of
the copies it sends, so that it sends only when its catalog changed, can show what it sent
last, and can check that the copy reached the index and the main stack.

A build sends after every run; most runs change nothing but the time they ran, and each
copy sent makes the main stack read it, rebuild and publish its whole catalog. So each copy
carries ``contentSha``, the sha256 of the catalog without what changes on every run (when
it was built, how long it and each part took), and a build that would send the same
content to the same index again sends nothing, unless the last copy is older than its
keep-alive: the main stack must still see the stack is alive, and copies age out of the
index.

Nothing here holds a credential: the last send is noted in the app's own collection on
the sending stack, and a check with the main stack reads it with a token that is used for
that request only.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .compat import UTC, parse_iso

# Who made a copy: the app, by the version in its app.conf. Not the ingestion package's own
# version, which does not change with the app's releases.
GENERATOR = "Licoryx Delvecat"
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,39}$")
# Releases between two versions (in the second number: 0.150 and 0.180 are 30 apart) from
# which the main stack says so in its report: formats change a little at most releases, and
# what an older sender leaves out the main stack shows as missing.
VERSION_GAP = 10
# The document of the app's collection where a stack notes the last copy it sent.
LAST_SENT = "lastSent"
# Days after which a build sends its catalog again even when it did not change. Shorter
# than the main stack's stale warning (7 days, see health.IMPORT_STALE_DAYS) with a day to
# spare, so that a stack whose catalog does not change is never called stale for it, and
# far inside the 30 days the main stack looks back over.
KEEP_ALIVE_DAYS = 3
MAX_KEEP_ALIVE = 29
# What changes on every build without anything in the catalog changing.
VOLATILE = ("generatedAt", "build", "generator")
REPORT_TIMES = ("durationSecs",)
# The relays a copy passed through, as one text: kept short.
MAX_VIA = 200
_COLLECT = re.compile(r"\|\s*collect\b[^|]*?\bindex\s*=\s*\"?([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\"?")
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_GENERATION = re.compile(r"^x\d{8}T\d{6}Z-[0-9a-f]{12}$")
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,200}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")

_version_override: str | None = None  # (tests set it)


def app_version() -> str | None:
    """This app's version, from its app.conf (local first, as Splunk reads it), or None when
    it is not known (the package run outside the app)."""
    if _version_override is not None:
        return _version_override or None
    # In the app: bin/lib/delvecat_ingest/sending.py, so the app is three folders up.
    app = Path(__file__).resolve().parents[3]
    for layer in ("local", "default"):
        try:
            text = (app / layer / "app.conf").read_text(encoding="utf-8")
        except OSError:
            continue
        section = ""
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line.strip("[]").strip()
                continue
            key, _, value = line.partition("=")
            if section in ("launcher", "id") and key.strip() == "version" and value.strip():
                value = value.strip()
                return value if VERSION.match(value) else None
    return None


def generator() -> dict[str, str] | None:
    """What a copy says made it: ``{"name", "version"}``, or None when the version is not
    known (then a copy says nothing rather than something wrong)."""
    version = app_version()
    return {"name": GENERATOR, "version": version} if version else None


def _release(version: Any) -> tuple[int, int] | None:
    m = re.match(r"^(\d+)\.(\d+)", str(version or ""))
    return (int(m[1]), int(m[2])) if m else None


def version_gap(theirs: Any, ours: Any) -> int | None:
    """How many releases apart two versions are (second number; a different first number
    counts as far apart), or None when either cannot be read."""
    a, b = _release(theirs), _release(ours)
    if a is None or b is None:
        return None
    if a[0] != b[0]:
        return 1000
    return abs(a[1] - b[1])


def version_words(theirs: Any, ours: Any) -> str | None:
    """``sent by Licoryx Delvecat X (this is Y)`` when the two differ, else None."""
    if not theirs or not ours or theirs == ours:
        return None
    return f"sent by {GENERATOR} {theirs} (this is {ours})"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()


def content_sha(part: dict[str, Any]) -> str:
    """The sha256 of a catalog as sent, without what changes on every build (VOLATILE, and
    how long each part took): two builds that saw the same Splunk give the same one. Keys
    are taken in order (a build that starts from an earlier catalog adds them in another
    order), and large lists an item at a time, so a large catalog is never one string."""
    stable = {k: v for k, v in part.items() if k not in VOLATILE}
    if isinstance(part.get("ingestionReport"), list):
        lines = []
        for r in part["ingestionReport"]:
            if not isinstance(r, dict):
                lines.append(r)
                continue
            r = {k: v for k, v in r.items() if k not in REPORT_TIMES}
            # The health line says "as of <the build's time>".
            if r.get("connector") == "health":
                r.pop("message", None)
            lines.append(r)
        stable["ingestionReport"] = lines
    h = hashlib.sha256()
    for key in sorted(stable):
        h.update(_canonical(key) + b":")
        value = stable[key]
        if isinstance(value, list):
            h.update(b"[")
            for item in value:
                h.update(_canonical(item) + b",")
            h.update(b"]")
        else:
            h.update(_canonical(value))
        h.update(b";")
    return h.hexdigest()


def _instant(stamp: str) -> datetime:
    """A time as _STAMP reads it, for comparing: a time with no zone is UTC."""
    t = parse_iso(stamp)
    return t if t.tzinfo is not None else t.replace(tzinfo=UTC)


def provenance(bundle: dict[str, Any], chosen: set[str], via: str) -> list[dict[str, Any]]:
    """For a relay (instances imported here, sent on): of each, the stack it passed through
    (``via``, this one after any before it), and the host and time its own stack sent it,
    so that the main stack judges its age by when it was made, not by when it was relayed."""
    out = []
    for i in bundle.get("instances", []):
        mark = i.get("imported")
        if i.get("id") not in chosen or not isinstance(mark, dict):
            continue
        origin = mark.get("origin") if isinstance(mark.get("origin"), dict) else {}
        before = str(origin.get("via") or "")
        entry: dict[str, Any] = {
            "id": i["id"],
            "via": (f"{before}, {via}" if before else via)[:MAX_VIA],
        }
        host = origin.get("host") if origin else mark.get("host")
        # The last time its own stack sent it, changed or not: a stack whose catalog stays
        # the same is only confirmed here (confirmedAt), not fetched again, yet still alive.
        times = [origin.get("sentAt")] if origin else [mark.get("sentAt"), mark.get("confirmedAt")]
        stamps = [t for t in times if isinstance(t, str) and _STAMP.match(t)]
        sent = max(stamps, key=_instant) if stamps else None if origin else mark.get("at")
        if isinstance(host, str) and _HOST.match(host):
            entry["originHost"] = host
        if isinstance(sent, str) and _STAMP.match(sent):
            entry["originSentAt"] = sent
        out.append(entry)
    return out


def provenance_of(value: Any, ids: set[str]) -> list[dict[str, Any]]:
    """A manifest's provenance, each field checked (whatever can forward into the index can
    write one): entries for the copy's own instances only."""
    out = []
    for p in value[:200] if isinstance(value, list) else []:
        if not isinstance(p, dict) or p.get("id") not in ids or not isinstance(p.get("via"), str):
            continue
        entry: dict[str, Any] = {"id": p["id"], "via": p["via"][:MAX_VIA]}
        if isinstance(p.get("originHost"), str) and _HOST.match(p["originHost"]):
            entry["originHost"] = p["originHost"]
        if isinstance(p.get("originSentAt"), str) and _STAMP.match(p["originSentAt"]):
            entry["originSentAt"] = p["originSentAt"]
        out.append(entry)
    return out


def generator_of(value: Any) -> dict[str, str] | None:
    """A manifest's generator, checked: a short name and a version, or None."""
    if not isinstance(value, dict):
        return None
    name, version = value.get("name"), value.get("version")
    if not isinstance(name, str) or not name or len(name) > 80:
        return None
    if not isinstance(version, str) or not VERSION.match(version):
        return None
    return {"name": name, "version": version}


def sha_of(value: Any) -> str | None:
    return value if isinstance(value, str) and _SHA.match(value) else None


def collect_index(search: Any) -> str | None:
    """The index a search sends its rows to (``| collect index=X``), from the search text
    the command was run in; None when it does not say (the rows are only returned)."""
    found = _COLLECT.findall(str(search or ""))
    return found[-1] if found else None


# --- the last copy sent ------------------------------------------------------------------


def sent_record(
    manifest: dict[str, Any],
    index: str | None,
    by: str,
    *,
    relay: list[str] | None = None,
    how: str = "build",
) -> dict[str, Any]:
    """What a stack notes of a copy it sent (to the app's ``lastSent`` document)."""
    return {
        "_key": LAST_SENT,
        "generation": manifest["generation"],
        "contentSha": manifest.get("contentSha"),
        "instances": [i["id"] for i in manifest.get("instances", [])][:200],
        "parts": manifest.get("parts"),
        "bytes": manifest.get("bytes"),
        "objects": manifest.get("objects"),
        "index": index,
        "sentAt": manifest.get("sentAt"),
        "by": str(by)[:200],
        "how": how if how in ("build", "export") else "build",
        **({"relay": sorted(relay)[:200]} if relay else {}),
    }


def _count(value: Any) -> int | None:
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**12
    return value if ok else None


def last_sent_of(doc: Any) -> dict[str, Any] | None:
    """The ``lastSent`` document, each field checked (publishers can write the collection),
    or None when there is none or it is not one."""
    if not isinstance(doc, dict) or not _GENERATION.match(str(doc.get("generation") or "")):
        return None
    if not isinstance(doc.get("sentAt"), str) or not _STAMP.match(doc["sentAt"]):
        return None
    out: dict[str, Any] = {"generation": doc["generation"], "sentAt": doc["sentAt"]}
    if sha := sha_of(doc.get("contentSha")):
        out["contentSha"] = sha
    index = doc.get("index")
    if isinstance(index, str) and re.match(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$", index):
        out["index"] = index
    ids = doc.get("instances")
    out["instances"] = (
        [i for i in ids[:200] if isinstance(i, str) and _ID.match(i)]
        if (isinstance(ids, list))
        else []
    )
    relay = doc.get("relay")
    if isinstance(relay, list) and (r := [i for i in relay[:200] if isinstance(i, str)]):
        out["relay"] = [i for i in r if _ID.match(i)]
    for key in ("parts", "bytes", "objects", "unchangedRuns"):
        if (n := _count(doc.get(key))) is not None:
            out[key] = n
    for key in ("by", "how"):
        if isinstance(doc.get(key), str):
            out[key] = doc[key][:200]
    for key in ("unchangedAt",):
        if isinstance(doc.get(key), str) and _STAMP.match(doc[key]):
            out[key] = doc[key]
    return out


def read_last_sent(
    transport: Any, app: str = "delvecat", collection: str = "delvecat_catalog"
) -> dict[str, Any] | None:
    from .publish import data_path
    from .transport import EndpointNotFound

    try:
        return last_sent_of(transport.get(f"{data_path(app, collection)}/{LAST_SENT}"))
    except EndpointNotFound:
        return None


def save_last_sent(
    transport: Any,
    record: dict[str, Any],
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
) -> None:
    from .publish import save_doc

    save_doc(transport, {**record, "_key": LAST_SENT}, app, collection)


def unchanged_since(
    last: dict[str, Any] | None,
    manifest: dict[str, Any],
    index: str | None,
    now: datetime | None = None,
    keep_alive_days: int = KEEP_ALIVE_DAYS,
) -> str | None:
    """When the copy that ``manifest`` would send was last sent, if sending it again can be
    left out: the same content, of the same instances, to the same index, less than
    ``keep_alive_days`` ago. None: send it."""
    if not last or not index or last.get("index") != index:
        return None
    sha = manifest.get("contentSha")
    if not sha or last.get("contentSha") != sha:
        return None
    ids = sorted(i["id"] for i in manifest.get("instances", []))
    if sorted(last.get("instances") or []) != ids:
        return None
    try:
        sent = parse_iso(last["sentAt"])
    except (KeyError, ValueError):
        return None
    sent = sent if sent.tzinfo else sent.replace(tzinfo=UTC)
    age = (now or datetime.now(UTC)) - sent
    if age < timedelta(0) or age >= timedelta(days=keep_alive_days):
        return None
    return str(last["sentAt"])


# --- checking that a copy arrived ----------------------------------------------------------


def verify_sent(transport: Any, record: dict[str, Any] | None, earliest: str = "-30d") -> dict:
    """Whether the copy noted in ``record`` (see last_sent_of) is in its index, whole: its
    manifest and how many of its parts there are, by host. Read-only, with the session of
    whoever asks; the index may be one they cannot search (then nothing is found)."""
    from .exchange import ExchangeError, _manifests, _part_counts, check_index

    if not record or not record.get("index"):
        raise ExchangeError("No copy sent to an index is noted here yet.")
    index = check_index(record["index"])
    generation = str(record["generation"])
    found = _manifests(transport, index, earliest, generation)
    counts = _part_counts(transport, index, {generation}, earliest) if found else {}
    hosts = []
    for m, host in found:
        counted, top = counts.get((generation, host), (0, 0))
        hosts.append(
            {
                "host": host,
                "parts": m["parts"],
                "received": min(counted, m["parts"]),
                "complete": (counted, top) == (m["parts"], m["parts"]),
                **({"indexedAt": m["indexedAt"]} if m.get("indexedAt") else {}),
            }
        )
    return {
        "index": index,
        "generation": generation,
        "found": bool(hosts),
        "complete": any(h["complete"] for h in hosts),
        "hosts": hosts,
    }


def sent_arrived(
    transport: Any, last: dict[str, Any] | None, earliest: str = "-30d"
) -> bool | None:
    """Whether the copy noted in ``last`` reached its index, as far as this stack can see:
    True when it is there whole; False when it is not, though an earlier copy of the same
    stacks is (the index is searchable here, so this one was lost: the collect after the
    build failed, was cancelled, or wrote elsewhere); None when nothing of these stacks can
    be seen there (an index only forwarded to the main stack's indexers): not known. Only
    read, with the build's own session; any error is "not known"."""
    from .exchange import _manifests, check_index

    try:
        got = verify_sent(transport, last)
        if got["complete"]:
            return True
        if got["found"]:
            return False
        ids = set((last or {}).get("instances") or [])
        index = check_index(str((last or {}).get("index") or ""))
        for m, _host in _manifests(transport, index, earliest):
            if ids & {str(i.get("id")) for i in m.get("instances", []) if isinstance(i, dict)}:
                return False
    except Exception:  # noqa: BLE001 - the send is then trusted, as before
        return None
    return None


def master_view(
    remote: Any,
    own_ids: Any,
    app: str = "delvecat",
    collection: str = "delvecat_catalog",
) -> dict[str, Any]:
    """What the main stack's scheduled import last said of this stack's copies: read from
    its ``indexImport`` document only (a few KB, not its catalog), over ``remote``, a
    read-only transport with a token used for this request alone."""
    from .exchange import CHECK, senders_of
    from .publish import data_path
    from .transport import EndpointNotFound

    try:
        doc = remote.get(f"{data_path(app, collection)}/{CHECK}")
    except EndpointNotFound:
        return {"checked": False}
    doc = doc if isinstance(doc, dict) else {}
    own = {str(i) for i in own_ids}
    mine = [s for s in senders_of(doc) if own & set(s["ids"])]
    out: dict[str, Any] = {"checked": True, "senders": mine}
    for key in ("state", "finishedAt", "index"):
        if isinstance(doc.get(key), str):
            out[key] = doc[key][:300]
    return out
