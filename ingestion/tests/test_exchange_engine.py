"""The import engine of the exchange: what a copy may bring (its own report lines, data
product assets and references only; instance names and kinds as its manifest says), copies
read several per search and within a time budget, a catalog made again when it was
published meanwhile, the quick "nothing new" check by index time, how old a kept copy is,
and a build waiting for a check that is still writing."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest import exchange
from delvecat_ingest.exchange import (
    CHECK,
    ExchangeError,
    Fetcher,
    fetch,
    import_offer,
    import_updates,
    offers,
    refresh,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle, save_doc
from delvecat_ingest.transfer import mark_imported
from delvecat_ingest.transport import FixtureTransport

from .exchange_copies import export_rows
from .test_exchange import FakeIndex, Local
from .test_publish import FakeKV, read_back, transport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
INDEX = "delvecat_exchange"
T1 = datetime(2026, 11, 20, 3, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 11, 21, 3, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 11, 22, 3, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def hub():
    return build_here(FixtureTransport(FIXTURE), "hub", "Main search head")


@pytest.fixture(scope="module")
def es():
    return build_here(FixtureTransport(FIXTURE), "es", "ES search head")


@pytest.fixture(scope="module")
def soc():
    return build_here(FixtureTransport(FIXTURE), "soc", "SOC search head")


def marks(catalog):
    return {i["id"]: i.get("imported") or {} for i in catalog["instances"]}


def published_with(hub, *imported):
    """This stack's catalog published, with the copies given imported from the index."""
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    for rows, host in imported:
        index.send(rows, host)
        generation = rows[0][exchange.GEN]
        import_offer(Local(kv, index), INDEX, generation, "alice", host=host)
    return kv, index


# --- what a copy may bring ---------------------------------------------------------------


def overreaching(es, hub):
    """es's catalog, with lines, data product assets and references of the main stack."""
    own = es["entities"][0]["id"]
    theirs = hub["entities"][0]["id"]
    return {
        **es,
        "ingestionReport": [
            *es.get("ingestionReport", []),
            {"connector": "x", "status": "ok", "instance": "hub", "message": "hub says so"},
            {"connector": "x", "status": "ok", "message": "untagged: es's own"},
        ],
        "dataProducts": [{"name": "Shared", "assets": [own, theirs]}],
        "references": [
            *es.get("references", []),
            {"known": theirs, "kind": "index", "name": "nowhere"},
        ],
    }


def test_a_copy_brings_only_its_own_report_lines_assets_and_references(es, hub):
    index = FakeIndex()
    index.send(export_rows(overreaching(es, hub), now=T1), "es-sh")
    notes: list[str] = []
    copy = fetch(index, INDEX, offers(index)[0], notes=notes)
    lines = copy["ingestionReport"]
    assert all(r["instance"] == "es" for r in lines)
    assert "hub says so" not in [r.get("message") for r in lines]
    # A line naming no instance is the copy's own, and says so now.
    assert any(r.get("message") == "untagged: es's own" for r in lines)
    assert copy["dataProducts"] == [{"name": "Shared", "assets": [es["entities"][0]["id"]]}]
    assert all(not str(r.get("known")).startswith("hub:") for r in copy.get("references", []))
    assert notes == [
        "left out 1 report line, 1 data product asset and 1 open reference not of its own instances"
    ]
    # Said in the check's report too.
    kv, index2 = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index2.send(export_rows(overreaching(es, hub), now=T1), "es-sh")
    result = import_updates(Local(kv, index2), INDEX, "a", import_new=True)
    assert result["state"] == "imported"
    added = next(r for r in result["reports"] if "added" in r["message"])
    assert "left out 1 report line" in added["message"]
    after = read_back(kv)
    assert "hub says so" not in [r.get("message") for r in after["ingestionReport"]]


def tampered(rows, **change):
    """The rows with their manifest's first instance changed (as a sender could)."""
    import base64
    import json

    manifest = rows[0][exchange.MANIFEST]
    m = json.loads(base64.b64decode(manifest + "=" * (-len(manifest) % 4)))
    m["instances"][0].update(change)
    packed = base64.b64encode(json.dumps(m).encode()).decode().rstrip("=")
    return [{**rows[0], exchange.MANIFEST: packed}, *rows[1:]]


@pytest.mark.parametrize(
    "change", [{"name": "Main search head"}, {"kind": "splunkCloud"}], ids=["name", "kind"]
)
def test_a_copy_must_name_its_instances_as_its_manifest_does(es, change):
    index = FakeIndex()
    index.send(tampered(export_rows(es, now=T1), **change), "es-sh")
    offer = offers(index)[0]
    with pytest.raises(ExchangeError, match="names its instances otherwise"):
        fetch(index, INDEX, offer)


def test_manifest_kinds_are_capped_and_must_be_text(es):
    index = FakeIndex()
    index.send(tampered(export_rows(es, now=T1), kind="k" * 5000), "es-sh")
    assert len(offers(index)[0]["instances"][0]["kind"]) == exchange.MAX_NAME
    index = FakeIndex()
    index.send(tampered(export_rows(es, now=T1), kind=["not", "text"]), "es-sh")
    assert offers(index) == []


def test_what_a_check_saves_is_capped(hub, es, monkeypatch):
    # Names are the copy's own: of any length (a manifest's are cut, a catalog's are not).
    named = {**es, "instances": [{**es["instances"][0], "name": "n" * 5000}]}
    kv, index = published_with(hub, (export_rows(named, now=T1), "es-sh"))
    index.send(export_rows(named, now=T2), "es-sh")
    real = exchange.refresh

    def long_names(*args, **kwargs):
        fresh, reports = real(*args, **kwargs)
        return fresh, [*reports, {"status": "ok", "message": "m" * 9000}]

    monkeypatch.setattr(exchange, "refresh", long_names)
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "imported"
    saved = kv.docs[CHECK]
    assert all(len(r["message"]) <= exchange.MAX_REPORT for r in saved["reports"])
    assert len(saved["message"]) <= exchange.MAX_MESSAGE
    assert saved["refreshed"] == ["n" * exchange.MAX_NAME]
    assert any(len(r["message"]) == exchange.MAX_REPORT for r in saved["reports"])


# --- reading copies: several per search, and a time budget --------------------------------


def test_new_stacks_are_read_by_one_search(hub, es, soc):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(soc, now=T1), "soc-sh")
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert sorted(result["added"]) == ["ES search head", "SOC search head"]
    assert index.searches.count("exchange fetch") == 1


def test_no_search_reads_more_parts_than_the_cap(hub, es, soc, monkeypatch):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    es_rows, soc_rows = export_rows(es, now=T1), export_rows(soc, now=T1)
    index.send(es_rows, "es-sh")
    index.send(soc_rows, "soc-sh")
    monkeypatch.setattr(exchange, "FETCH_PARTS", len(es_rows) - 1)  # one copy at a time
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert len(result["added"]) == 2
    assert index.searches.count("exchange fetch") == 2


def test_the_same_generation_from_another_host_is_not_mixed_in(es):
    rows = export_rows(es, now=T1, part_chars=8192)
    index = FakeIndex()
    index.send(rows, "es-sh")
    index.send([*rows[:2], {**rows[2], exchange.DATA: "A" * 8192}, *rows[3:]], "rogue-hf")
    found = {o["host"]: o for o in offers(index)}
    fetched = Fetcher(index, INDEX)
    fetched.expect([found["es-sh"], found["rogue-hf"]])
    assert fetch(index, INDEX, found["es-sh"], fetched=fetched)["instances"][0]["id"] == "es"
    with pytest.raises(ExchangeError, match="checksum"):
        fetch(index, INDEX, found["rogue-hf"], fetched=fetched)
    assert fetched.searches == 1


def test_a_spent_budget_leaves_the_rest_for_the_next_check(hub, es, soc, monkeypatch):
    clock = iter(range(0, 10_000, 100))
    monkeypatch.setattr(exchange, "_clock", lambda: float(next(clock)))
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(soc, now=T1), "soc-sh")
    generation = kv.docs["current"]["generation"]
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True, budget=50)
    assert result["state"] == "nothing" and result["message"].startswith("nothing imported yet")
    assert "pending: next check" in result["message"] and "time budget" in result["message"]
    assert {r["status"] for r in result["reports"]} == {"pending"}
    assert kv.docs["current"]["generation"] == generation
    assert "exchange fetch" not in index.searches
    # The next check takes them (a check with pending copies never takes the quick path).
    monkeypatch.undo()
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert len(result["added"]) == 2


def test_what_was_read_within_the_budget_is_imported(hub, es, soc, monkeypatch):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(soc, now=T1), "soc-sh")
    monkeypatch.setattr(exchange, "FETCH_PARTS", 1)  # one copy per search
    clock = iter(range(0, 10_000, 100))
    monkeypatch.setattr(exchange, "_clock", lambda: float(next(clock)))
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True, budget=150)
    assert result["state"] == "imported" and len(result["added"]) == 1
    assert [r["status"] for r in result["reports"]].count("pending") == 1
    assert len(read_back(kv)["instances"]) == 2


def test_copies_one_slow_search_read_are_all_taken(hub, es, soc, monkeypatch):
    # One batched search reads both copies but outlasts the budget: both are in memory, so
    # both are taken, and the next check does not search for the second again.
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(soc, now=T1), "soc-sh")
    now = [0.0]
    monkeypatch.setattr(exchange, "_clock", lambda: now[0])
    real = exchange._search

    def slow(t, name, spl, earliest, *a, **k):
        if name == "exchange fetch":
            now[0] += 100
        return real(t, name, spl, earliest, *a, **k)

    monkeypatch.setattr(exchange, "_search", slow)
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True, budget=50)
    assert index.searches.count("exchange fetch") == 1
    assert result["state"] == "imported" and len(result["added"]) == 2
    assert "pending" not in [r["status"] for r in result["reports"]]


# --- the quick "nothing new" check --------------------------------------------------------

PAST = datetime(2026, 11, 25, tzinfo=timezone.utc)  # indexed before "now", in these tests


def test_nothing_indexed_since_the_last_full_look_is_nothing_new(hub, es):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh", indexed=PAST)
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    first = import_updates(Local(kv, index), INDEX, "a")
    assert first["state"] == "nothing" and first["watermark"]["indexed"] == int(PAST.timestamp())
    index.searches.clear()
    again = import_updates(Local(kv, index), INDEX, "a")
    assert again["state"] == "nothing" and again["quick"] is True
    assert index.searches == ["exchange probe"]
    assert again["reports"] == first["reports"] and again["senders"] == first["senders"]
    # A copy indexed since: looked at whole, and taken.
    index.send(
        export_rows(es, now=T2), "es-sh", indexed=datetime(2026, 11, 26, tzinfo=timezone.utc)
    )
    index.searches.clear()
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "imported" and index.searches[0] == "exchange probe"
    assert "exchange manifests" in index.searches


def test_the_quick_check_is_not_used_when_asked_otherwise_or_when_something_waits(
    hub, es, monkeypatch
):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh", indexed=PAST)
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    import_updates(Local(kv, index), INDEX, "a")
    index.searches.clear()
    # Other options: new stacks asked for now.
    import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert "exchange probe" not in index.searches
    # Too long since the last full look.
    import_updates(Local(kv, index), INDEX, "a")
    doc = kv.docs[CHECK]
    save_doc(
        transport(kv), {**doc, "watermark": {**doc["watermark"], "at": "2026-01-01T00:00:00+00:00"}}
    )
    index.searches.clear()
    import_updates(Local(kv, index), INDEX, "a")
    assert index.searches[0] == "exchange manifests"
    # A copy still arriving last time: looked at whole until it is complete.
    parts = export_rows(es, now=T3)
    index.send(parts[:-1], "es-sh", indexed=datetime(2026, 11, 27, tzinfo=timezone.utc))
    result = import_updates(Local(kv, index), INDEX, "a")
    assert any("newerIncomplete" in s for s in result["senders"])
    index.searches.clear()
    import_updates(Local(kv, index), INDEX, "a")
    assert "exchange probe" not in index.searches


def test_a_probe_that_fails_looks_at_the_index_whole(hub, es):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh", indexed=PAST)
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    import_updates(Local(kv, index), INDEX, "a")

    class NoProbe(FakeIndex):
        def search(self, name, *a, **k):
            if name == "exchange probe":
                raise RuntimeError("no")
            return super().search(name, *a, **k)

    other = NoProbe()
    other.events, other.searches = index.events, []
    result = import_updates(Local(kv, other), INDEX, "a")
    assert result["state"] == "nothing" and "quick" not in result
    assert "exchange manifests" in other.searches


def test_the_watermark_stays_behind_the_check_s_start(hub, es):
    """Events indexed later than the check started (an indexer's clock ahead) never let the
    next check skip them: the watermark is put before the check's start."""
    import time

    kv, index = FakeKV(), FakeIndex()  # FakeIndex indexes in 2027 by default
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    first = import_updates(Local(kv, index), INDEX, "a")
    assert first["watermark"]["indexed"] <= time.time() - exchange.INDEX_MARGIN
    index.searches.clear()
    import_updates(Local(kv, index), INDEX, "a")
    assert index.searches[:2] == ["exchange probe", "exchange manifests"]


# --- how old a kept copy is, and how often a host sends -----------------------------------


def test_a_kept_copy_says_how_old_it_is(es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    offer = offers(index)[0]
    kept = mark_imported(
        fetch(index, INDEX, offer),
        f"index {INDEX}, sent by es-sh",
        "alice",
        {
            "index": INDEX,
            "host": "es-sh",
            "generation": offer["generation"],
            "sentAt": offer["sentAt"],
        },
    )
    now = datetime(2026, 11, 29, 3, 0, tzinfo=timezone.utc)
    _, reports = refresh(FakeIndex(), kept, INDEX, "a", "hub", found=[], now=now)
    assert reports[0]["message"] == (
        f"ES search head: no copy in index {INDEX}; kept the copy sent 2026-11-20T03:00:00Z "
        "(9 days ago)"
    )
    short = FakeIndex()
    short.send(export_rows(es, now=T2)[:-1], "es-sh")  # only a newer copy, a part short
    _, reports = refresh(short, kept, INDEX, "a", "hub", now=now)
    assert any(
        "kept the copy sent 2026-11-20T03:00:00Z (9 days ago)" in r["message"] for r in reports
    )


def test_offers_and_senders_say_how_often_a_host_sends(hub, es):
    kv, index = published_with(hub, (export_rows(es, now=T1), "es-sh"))
    index.send(export_rows(es, now=T2), "es-sh")
    assert offers(index)[0]["sendGap"] == 86400
    result = import_updates(Local(kv, index), INDEX, "a")
    sender = next(s for s in result["senders"] if s["host"] == "es-sh")
    assert sender["sendGap"] == 86400
    assert exchange.senders_of({"senders": [{**sender, "sendGap": True}]})[0].get("sendGap") is None


# --- a build waiting for a check ----------------------------------------------------------


def test_a_build_waits_while_the_check_goes_on_and_not_forever(monkeypatch):
    kv = FakeKV()
    held = {
        "_key": "build",
        "state": "importing",
        "sid": "importing-1",
        "user": "scheduled import",
        "step": f"{exchange.CHECK_STEP} {INDEX}",
        "updatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save_doc(transport(kv), held)
    clock = [0.0]
    monkeypatch.setattr(exchange, "_clock", lambda: clock[0])
    looks = [0]

    def sleep(seconds):
        clock[0] += 100
        looks[0] += 1
        # The check writes on: its progress changes at each look, for 15 looks (1,500 s).
        if looks[0] <= 15:
            save_doc(transport(kv), {**held, "progress": {"percent": looks[0], "stage": "w"}})

    status = exchange.wait_for_check(transport(kv), held, wait=300, most=3600, sleep=sleep)
    # Past "wait" while it moved; given up 300 s after it stopped moving.
    assert looks[0] == 18 and status["progress"]["percent"] == 15
    # And never past "most", however it moves.
    clock[0], looks[0] = 0.0, -1000
    exchange.wait_for_check(transport(kv), held, wait=300, most=1000, sleep=sleep)
    assert clock[0] == 1000


def test_a_large_catalog_is_written_several_parts_per_request(hub):
    from delvecat_ingest import publish as pub

    kv = FakeKV()
    pointer = publish_bundle(hub, transport(kv), part_chars=100, log=lambda _m: None)
    posts = [p for m, p in kv.requests if m == "POST" and p.endswith("/batch_save")]
    assert pointer["parts"] > pub.BATCH_DOCS  # more than one request's worth
    # The parts in ceil(parts / BATCH_DOCS) requests, then the pointer.
    assert len(posts) == -(-pointer["parts"] // pub.BATCH_DOCS) + 1
    assert read_back(kv)["instances"][0]["id"] == "hub"
    assert pub._batches([5, 5, 5]) == [(0, 3)]
    assert pub._batches([pub.BATCH_CHARS, 1, 1]) == [(0, 1), (1, 3)]
    assert pub._batches([pub.BATCH_CHARS + 5]) == [(0, 1)]  # one part, however large


def test_a_copy_from_a_newer_version_is_looked_for_whole_once_the_app_is_upgraded(
    hub, es, monkeypatch
):
    from .test_exchange import _with_manifest

    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh", indexed=PAST)
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    index.send(
        _with_manifest(export_rows(es, now=T2), schemaVersion="9.0.0"), "es-sh", indexed=PAST
    )
    first = import_updates(Local(kv, index), INDEX, "a")
    assert "upgrade the app here" in first["message"] + str(first["reports"])
    # Nothing is indexed since, but the copy waits on this app: no quick check.
    again = import_updates(Local(kv, index), INDEX, "a")
    assert not again.get("quick")
    # The app is upgraded: the next check takes it at once.
    monkeypatch.setattr(exchange, "supported_version", lambda _v: True)
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "imported"
    assert marks(read_back(kv))["es"]["sentAt"] == "2026-11-21T03:00:00Z"


def test_ignoring_a_stack_ends_the_quick_check(hub, es, soc):
    from delvecat_ingest.transfer import decline

    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh", indexed=PAST)
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    index.send(export_rows(soc, now=T1), "soc-sh", indexed=PAST)
    decline(transport(kv), "soc", "alice", "soc-sh", how="ignored")
    import_updates(Local(kv, index), INDEX, "a", import_new=True)
    index.searches.clear()
    assert import_updates(Local(kv, index), INDEX, "a", import_new=True)["quick"] is True
    # No longer ignored: the next check looks at the index whole, and adds it.
    from delvecat_ingest.transfer import undecline

    undecline(transport(kv), ["soc"])
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "imported" and result["added"] == ["SOC search head"]
