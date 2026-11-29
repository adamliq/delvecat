"""Publishing to the Licoryx Delvecat Splunk app: the one write Licoryx Delvecat makes."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from delvecat_ingest.bundle import expand_bundle
from delvecat_ingest.compat import UTC
from delvecat_ingest.publish import (
    Busy,
    Claim,
    PublishError,
    Unreadable,
    encode,
    holder,
    publish,
    publish_bundle,
    read_published,
    save_doc,
)
from delvecat_ingest.transport import (
    HttpTransport,
    WriteAttemptError,
    check_read_only,
    publish_allowlist,
)

DATA = "/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog"
BUNDLE = {
    "schemaVersion": "0.1.0",
    "generatedAt": "2026-01-01T00:00:00Z",
    "instances": [{"id": "prod"}],
    "entities": [{"id": f"splunk:index:prod:i{n}", "name": f"i{n}"} for n in range(500)],
    "edges": [],
}


def matches(doc: dict, q: dict) -> bool:
    """The few KV store query operators publish uses (strings compare as text)."""
    for key, cond in q.items():
        if key == "$and":
            if not all(matches(doc, c) for c in cond):
                return False
        elif key == "$or":
            if not any(matches(doc, c) for c in cond):
                return False
        elif isinstance(cond, dict):
            if "$ne" in cond and doc.get(key) == cond["$ne"]:
                return False
            if "$gte" in cond and not (key in doc and doc[key] >= cond["$gte"]):
                return False
            if "$lt" in cond and not (key in doc and doc[key] < cond["$lt"]):
                return False
        elif doc.get(key) != cond:
            return False
    return True


JOBS = "/services/search/jobs/"


class FakeKV:
    """The KV store collection behind Splunk's REST API, as an httpx transport; and the
    search jobs (``jobs``: sid to its dispatchState), for whether a build still runs."""

    def __init__(self, status: int | None = None):
        self.docs: dict[str, dict] = {}
        self.status = status
        self.requests: list[tuple[str, str]] = []
        self.writes: list[tuple[str, str]] = []  # (method, key written, or the delete query)
        self.jobs: dict[str, str] = {}
        self.on_write = None  # called with each document key written, before it is stored

    def __call__(self, req: httpx.Request) -> httpx.Response:
        url = urlparse(str(req.url))
        self.requests.append((req.method, url.path))
        if self.status:
            return httpx.Response(self.status)
        if req.method == "GET" and url.path.startswith(JOBS):
            state = self.jobs.get(url.path[len(JOBS) :])
            if state is None:
                return httpx.Response(404)
            if state == "error":
                return httpx.Response(500)
            return httpx.Response(200, json={"entry": [{"content": {"dispatchState": state}}]})
        if not url.path.startswith(DATA):
            return httpx.Response(404)
        query = parse_qs(url.query)
        if req.method == "GET":
            docs = list(self.docs.values())
            key = url.path[len(DATA) + 1 :]
            if key:
                return (
                    httpx.Response(200, json=self.docs[key])
                    if key in self.docs
                    else (httpx.Response(404))
                )
            if "query" in query:
                docs = [d for d in docs if matches(d, json.loads(query["query"][0]))]
            return httpx.Response(200, json=docs)
        if req.method == "POST" and url.path.endswith("/batch_save"):
            for d in json.loads(req.content):
                if self.on_write:
                    self.on_write(d["_key"])
                self.writes.append(("POST", d["_key"]))
                self.docs[d["_key"]] = d
            return httpx.Response(200, json=[])
        if req.method == "DELETE":
            q = json.loads(query["query"][0])
            self.writes.append(("DELETE", query["query"][0]))
            self.docs = {k: d for k, d in self.docs.items() if not matches(d, q)}
            return httpx.Response(200)
        return httpx.Response(400)


def transport(kv: FakeKV, writes: bool = True) -> HttpTransport:
    return HttpTransport(
        "https://sh:8089",
        "tok",
        backoff=0,
        http_transport=httpx.MockTransport(kv),
        allowed_writes=publish_allowlist("delvecat", "delvecat_catalog") if writes else (),
    )


@pytest.fixture
def bundle_file(tmp_path):
    p = tmp_path / "catalog.json"
    p.write_text(json.dumps(BUNDLE))
    return p


def read_back(kv: FakeKV) -> dict:
    ptr = kv.docs["current"]
    text = "".join(kv.docs[f"{ptr['generation']}-{n}"]["data"] for n in range(ptr["parts"]))
    packed = base64.b64decode(text)
    assert hashlib.sha256(packed).hexdigest() == ptr["sha256"]
    return expand_bundle(json.loads(gzip.decompress(packed)))


def test_allowlist_is_only_the_catalog_collection():
    allowed = publish_allowlist("delvecat", "delvecat_catalog")
    check_read_only("POST", f"{DATA}/batch_save", allowed)
    check_read_only("DELETE", DATA, allowed)
    for method, path in [
        ("POST", "/servicesNS/nobody/delvecat/storage/collections/data/other/batch_save"),
        ("POST", "/servicesNS/nobody/search/storage/collections/data/delvecat_catalog"),
        ("POST", "/servicesNS/nobody/delvecat/storage/collections/config/delvecat_catalog"),
        ("DELETE", "/servicesNS/nobody/delvecat/storage/collections/config/delvecat_catalog"),
        ("POST", "/services/saved/searches"),
        ("PUT", f"{DATA}/batch_save"),
    ]:
        with pytest.raises(WriteAttemptError):
            check_read_only(method, path, allowed)
    # Without the allowlist (every other command) nothing may be written.
    with pytest.raises(WriteAttemptError):
        check_read_only("POST", f"{DATA}/batch_save")
    with pytest.raises(ValueError):
        publish_allowlist("delvecat/../search", "x")


def test_publish_round_trip_in_parts(bundle_file):
    kv = FakeKV()
    ptr = publish(bundle_file, transport(kv), part_chars=1000, log=lambda _: None)
    assert ptr["parts"] > 1 and ptr["entities"] == 500 and ptr["instances"] == ["prod"]
    assert read_back(kv) == BUNDLE
    # The pointer is written after every part, then older generations are deleted (the
    # status document is held meanwhile, and given back).
    writes = [(m, k) for m, k in kv.writes if k != "build" and "build" not in k]
    parts = [("POST", f"{ptr['generation']}-{n}") for n in range(ptr["parts"])]
    assert writes[:-1] == [*parts, ("POST", "current")] and writes[-1][0] == "DELETE"
    assert [k for _, k in kv.writes].count("build") == 1 and "build" not in kv.docs


def test_republish_replaces_the_previous_generation(bundle_file, tmp_path):
    kv = FakeKV()
    publish(bundle_file, transport(kv), part_chars=1000, log=lambda _: None)
    changed = dict(BUNDLE, generatedAt="2026-02-01T00:00:00Z")
    other = tmp_path / "other.json"
    other.write_text(json.dumps(changed))
    publish(other, transport(kv), part_chars=5000, log=lambda _: None)
    assert read_back(kv) == changed
    gen = kv.docs["current"]["generation"]
    assert all(d["generation"] == gen for d in kv.docs.values())


def test_unchanged_catalog_is_not_rewritten(bundle_file):
    kv = FakeKV()
    first = publish(bundle_file, transport(kv), log=lambda _: None)
    kv.requests.clear()
    again = publish(bundle_file, transport(kv), log=lambda _: None)
    assert again["generation"] == first["generation"]
    assert not [m for m, _ in kv.requests if m != "GET"]
    forced = publish(bundle_file, transport(kv), force=True, log=lambda _: None)
    assert forced["generation"] != first["generation"]


def test_generations_are_unique_within_a_second(bundle_file):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    kv = FakeKV()
    a = publish(bundle_file, transport(kv), now=now, force=True, log=lambda _: None)
    b = publish(bundle_file, transport(kv), now=now, force=True, log=lambda _: None)
    assert a["generation"] != b["generation"]


def test_dry_run_writes_nothing(bundle_file):
    kv = FakeKV()
    publish(bundle_file, transport(kv, writes=False), dry_run=True, log=lambda _: None)
    assert not [m for m, _ in kv.requests if m != "GET"] and not kv.docs


@pytest.mark.parametrize("status", [403, 404])
def test_missing_app_or_role_is_explained(bundle_file, status):
    with pytest.raises(PublishError, match="delvecat_publisher"):
        publish(bundle_file, transport(FakeKV(status)), log=lambda _: None)


def test_encode_is_deterministic():
    assert encode(BUNDLE) == encode(BUNDLE)


def test_status_doc_survives_and_catalog_reads_back(bundle_file):
    kv = FakeKV()
    t = transport(kv)
    save_doc(t, {"_key": "build", "state": "running"})
    publish(bundle_file, t, part_chars=1000, log=lambda _: None)
    publish_bundle(dict(BUNDLE, generatedAt="x"), t, part_chars=700, log=lambda _: None)
    # Kept, as failed: a build with no search to check was taken for ended.
    assert kv.docs["build"]["state"] == "failed"
    assert read_published(t)["generatedAt"] == "x"
    assert read_published(transport(FakeKV())) is None


def _bundle(n: int, at: str) -> dict:
    return {
        **BUNDLE,
        "generatedAt": at,
        "entities": [{"id": f"splunk:index:prod:x{n}-{i}", "name": f"x{i}"} for i in range(300)],
    }


def test_overlapping_publishes_never_delete_each_others_parts():
    """A publish finishing while another is still writing leaves the other's parts alone:
    its pointer then names a whole catalog, not one with parts missing."""
    kv = FakeKV()
    t = transport(kv)
    publish_bundle(_bundle(0, "2026-01-01T00:00:00Z"), t, part_chars=500, log=lambda _: None)
    first = kv.docs["current"]["generation"]
    quick = _bundle(1, "2026-01-02T00:00:00Z")
    done = []

    def meanwhile(key):  # a second publish, start to finish, while the first writes part 2
        if key.endswith("-1"):
            kv.on_write = None
            done.append(publish_bundle(quick, t, part_chars=500, log=lambda _: None))

    kv.on_write = meanwhile
    slow = _bundle(2, "2026-01-03T00:00:00Z")
    ptr = publish_bundle(slow, t, part_chars=500, log=lambda _: None)
    kv.on_write = None
    assert done and kv.docs["current"]["generation"] == ptr["generation"]
    assert read_published(t, strict=True) == slow  # every part still there
    # The generation both replaced is gone; the quick one's is left (deleted when old).
    assert not [k for k in kv.docs if k.startswith(first)]
    assert [k for k in kv.docs if k.startswith(done[0]["generation"])]


def test_only_replaced_and_old_generations_are_deleted():
    now = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
    kv = FakeKV()
    t = transport(kv)
    publish_bundle(BUNDLE, t, now=now - timedelta(minutes=5), log=lambda _: None)
    replaced = kv.docs["current"]["generation"]

    def part(stamp: datetime, tag: str) -> None:
        gen = f"g{stamp:%Y%m%dT%H%M%SZ}-{tag}"
        kv.docs[f"{gen}-0"] = {"_key": f"{gen}-0", "generation": gen, "part": 0, "data": ""}

    part(now - timedelta(hours=2), "abandoned")  # an interrupted publish, long ago
    part(now - timedelta(minutes=10), "writing")  # another publish, still writing
    save_doc(t, {"_key": "build", "state": "done"})
    ptr = publish_bundle({**BUNDLE, "generatedAt": "y"}, t, now=now, log=lambda _: None)
    gens = {d.get("generation") for d in kv.docs.values()}
    assert ptr["generation"] in gens and replaced not in gens
    assert not any("abandoned" in str(g) for g in gens)
    assert any("writing" in str(g) for g in gens)
    assert kv.docs["build"]["state"] == "done" and kv.docs["current"]["sha256"] == ptr["sha256"]


class Swapping:
    """A transport whose catalog is replaced by another publish while it is being read."""

    def __init__(self, kv, replace):
        self._t, self._kv, self._replace = transport(kv), kv, replace

    def __getattr__(self, name):
        return getattr(self._t, name)

    def get(self, path, params=None):
        if self._replace and path.startswith(f"{DATA}/g"):
            replace, self._replace = self._replace, None
            replace()
        return self._t.get(path, params)


def test_a_catalog_replaced_while_it_is_read_is_read_again():
    kv = FakeKV()
    publish_bundle(BUNDLE, transport(kv), part_chars=1000, log=lambda _: None)
    newer = {**BUNDLE, "generatedAt": "2026-05-01T00:00:00Z"}

    def replace():
        publish_bundle(newer, transport(kv), part_chars=1000, log=lambda _: None)

    assert read_published(Swapping(kv, replace), strict=True) == newer


def test_unreadable_is_not_taken_for_nothing_published():
    kv = FakeKV()
    t = transport(kv)
    assert read_published(t, strict=True) is None  # nothing published: not an error
    publish_bundle(BUNDLE, t, part_chars=1000, log=lambda _: None)
    gen = kv.docs["current"]["generation"]
    del kv.docs[f"{gen}-2"]  # lost: the pointer stays on it
    assert read_published(t) is None
    with pytest.raises(Unreadable, match=f"part 3 of .* of {gen} is missing") as caught:
        read_published(t, strict=True)
    assert caught.value.reason.startswith("part 3")
    kv.docs["current"]["encoding"] = "zstd"  # from a newer version
    with pytest.raises(Unreadable, match="'zstd', which this version cannot read"):
        read_published(t, strict=True)


def _status(state: str, sid: str, minutes: float, **kw) -> dict:
    at = datetime.now(UTC) - timedelta(minutes=minutes)
    return {
        "_key": "build",
        "state": state,
        "sid": sid,
        "user": "alice",
        "startedAt": at.isoformat(timespec="seconds"),
        "updatedAt": at.isoformat(timespec="seconds"),
        **kw,
    }


def test_who_holds_the_catalog():
    kv = FakeKV()
    t = transport(kv)
    kv.jobs = {"live": "RUNNING", "done": "DONE", "unsure": "error"}
    assert holder(t, None) is None and holder(t, _status("done", "done", 1)) is None
    # A build whose search runs holds it however long since it wrote its status (a part
    # can run for hours), never taken for dead.
    assert "still running (search live)" in holder(t, _status("running", "live", 120))
    # A build whose search ended (cancelled, killed) or is gone holds nothing.
    assert holder(t, _status("running", "done", 1)) is None
    assert holder(t, _status("running", "gone", 3)) is None
    # Not found while it wrote its status a moment ago: it may run where it is not seen.
    assert holder(t, _status("running", "gone", 1)) is not None
    # One that cannot be checked: for 15 minutes after its last word.
    assert holder(t, _status("running", "unsure", 5)) is not None
    assert holder(t, _status("running", "unsure", 20)) is None
    # An import, or a publish from outside: until 15 minutes after its last word.
    assert "an import by alice is in progress" in holder(t, _status("importing", "i-1", 5))
    assert holder(t, _status("importing", "i-1", 20)) is None
    assert "a publish from outside" in holder(t, _status("publishing", "p-1", 1))


def test_a_publish_from_outside_takes_its_turn(bundle_file):
    kv = FakeKV()
    t = transport(kv)
    kv.jobs = {"live": "RUNNING"}
    last_build = _status("running", "live", 3, step="splunk.fields")
    save_doc(t, last_build)
    with pytest.raises(Busy, match="a build started by alice is still running"):
        publish(bundle_file, t, log=lambda _: None)
    assert "current" not in kv.docs  # nothing written
    kv.jobs = {}  # the build was cancelled: its status holds nothing
    seen = []
    kv.on_write = lambda key: seen.append(dict(kv.docs.get("build") or {}))
    publish(bundle_file, t, log=lambda _: None)
    kv.on_write = None
    assert read_back(kv) == BUNDLE
    assert any(s.get("state") == "publishing" for s in seen)  # held while it wrote
    # The last build's status given back, as failed: taken for ended, it cannot go on.
    assert (kv.docs["build"]["sid"], kv.docs["build"]["state"]) == ("live", "failed")


def test_a_claim_taken_over_publishes_nothing():
    kv = FakeKV()
    t = transport(kv)
    publish_bundle(BUNDLE, t, log=lambda _: None)
    before = dict(kv.docs["current"])

    def build_takes_over(key):
        if key.endswith("-0"):
            kv.docs["build"] = _status("running", "newer", 0)

    kv.on_write = build_takes_over
    held = Claim(t, "bob", "importing")
    with pytest.raises(Busy, match="took over meanwhile; nothing was published"):
        publish_bundle({**BUNDLE, "generatedAt": "z"}, t, log=lambda _: None, hold=held)
    held.release()
    kv.on_write = None
    assert kv.docs["current"] == before and kv.docs["build"]["sid"] == "newer"


def test_claims_refuse_each_other_and_give_back_the_status():
    kv = FakeKV()
    t = transport(kv)
    save_doc(t, _status("done", "b1", 60, entities=5))
    with Claim(t, "bob", "importing a file"):
        assert kv.docs["build"]["state"] == "importing"
        with pytest.raises(Busy, match="an import by bob is in progress"):
            Claim(t, "carol", "x").take()
    assert kv.docs["build"]["sid"] == "b1" and kv.docs["build"]["entities"] == 5
    # One that died (not updated for 15 minutes) is taken over, and what it kept to give
    # back is given back.
    kv.docs["build"] = {**_status("importing", "i-dead", 30), "last": _status("done", "b1", 90)}
    with Claim(t, "carol", "removing"):
        pass
    assert kv.docs["build"]["sid"] == "b1"
