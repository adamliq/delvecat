"""Catalogs between stacks through an index: what a stack sends (its own part, in parts),
what the main stack finds there (the newest complete copy of each stack), the checks on
the way (every part, the checksum), importing (the host is recorded) and refreshing
(from the same host only)."""

from __future__ import annotations

import base64
import gzip
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest import exchange
from delvecat_ingest.exchange import (
    DATA,
    GEN,
    KIND,
    MANIFEST,
    PART,
    ExchangeError,
    export_rows,
    fetch,
    import_offer,
    offers,
    refresh,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle
from delvecat_ingest.transfer import combine, mark_imported
from delvecat_ingest.transport import FixtureTransport, SearchError

from .test_publish import FakeKV, read_back, transport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
T1 = datetime(2026, 11, 20, 3, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 11, 21, 3, 0, tzinfo=timezone.utc)
T3 = datetime(2026, 11, 22, 3, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def hub():
    return build_here(FixtureTransport(FIXTURE), "hub", "Main search head")


@pytest.fixture(scope="module")
def es():
    return build_here(FixtureTransport(FIXTURE), "es", "ES search head")


class FakeIndex:
    """Events in an index, and the three searches the exchange runs over them."""

    def __init__(self):
        self.events: list[dict] = []
        self.searches: list[str] = []

    def send(self, rows, host):
        # As Splunk keeps them: empty fields left out, and field extraction drops the
        # trailing "=" of a value (base64 padding).
        for r in rows:
            fields = {k: str(v).rstrip("=") for k, v in r.items() if v is not None}
            self.events.append({"host": host, **fields})

    def search(self, name, spl, earliest="-24h", latest="now"):
        assert re.search(r'index="delvecat_exchange"', spl)
        self.searches.append(name)
        only = re.search(r'delvecat_generation="([^"]+)"', spl)
        named = re.search(r"delvecat_generation IN \(([^)]*)\)", spl)
        gens = {only[1]} if only else set(re.findall(r'"([^"]+)"', named[1])) if named else None
        if name == "exchange manifests":
            return [
                {"host": e["host"], GEN: e[GEN], MANIFEST: e[MANIFEST]}
                for e in self.events
                if e.get(KIND) == "manifest" and (gens is None or e[GEN] in gens)
            ]
        if name == "exchange parts":  # whole part numbers from 1: dc and max by generation host
            assert gens, "parts are counted only for the copies named"
            assert "p=tonumber(delvecat_part)" in spl and "where p>=1 AND p=floor(p)" in spl
            assert "stats dc(p) as parts max(p) as top by delvecat_generation host" in spl
            seen: dict[tuple, set] = {}
            for e in self.events:
                if e.get(KIND) == "part" and e[GEN] in gens:
                    try:
                        p = float(e.get(PART))
                    except (TypeError, ValueError):
                        continue  # tonumber() gives null: the where drops it
                    if p >= 1 and p == int(p):
                        seen.setdefault((e[GEN], e["host"]), set()).add(int(p))
            return [
                {GEN: g, "host": h, "parts": str(len(p)), "top": str(max(p))}
                for (g, h), p in seen.items()
            ]
        if name == "exchange fetch":  # newest first, | dedup part host
            assert "host=" not in spl  # the sender's host name stays out of the SPL
            gen = re.search(r'delvecat_generation="([^"]+)"', spl)[1]
            out, seen_parts = [], set()
            for e in reversed(self.events):
                key = (str(e.get(PART)), e["host"])
                if e.get(KIND) == "part" and e[GEN] == gen and key not in seen_parts:
                    seen_parts.add(key)
                    out.append({"host": e["host"], PART: e[PART], DATA: e[DATA]})
            return out
        raise AssertionError(name)


class Local:
    """This stack: its app's KV store (the published catalog) and its search."""

    def __init__(self, kv, index):
        self._t = transport(kv)
        self._index = index

    def __getattr__(self, name):
        return getattr(self._t, name)

    def search(self, *args, **kwargs):
        return self._index.search(*args, **kwargs)


def unpack(rows):
    manifest = json.loads(base64.b64decode(rows[0][MANIFEST] + "=" * (-len(rows[0][MANIFEST]) % 4)))
    text = "".join(r[DATA] for r in sorted(rows[1:], key=lambda r: r[PART]))
    return manifest, json.loads(gzip.decompress(base64.b64decode(text)))


def test_sends_only_this_stacks_own_part_in_small_parts(hub, es):
    imported = mark_imported(es, "file es.json.gz", "alice")
    catalog, _ = combine(hub, imported)
    # This stack's own history stays here (the main stack works out its own).
    catalog = {
        **catalog,
        "changes": {"previousGeneratedAt": "2026-11-19T03:00:00Z", "added": ["a"] * 500},
        "healthHistory": [{"at": "2026-11-19T03:00:00Z"}],
        "resolvedFindings": [{"id": "x"}],
    }
    rows = export_rows(catalog, now=T1, part_chars=4096)
    assert rows[0][KIND] == "manifest" and all(r[KIND] == "part" for r in rows[1:])
    # The same columns in every row, small ones first (search commands keep the first
    # row's columns; collect writes them in this order).
    assert all(list(r) == [KIND, GEN, exchange.INSTANCE, PART, MANIFEST, DATA] for r in rows)
    assert [r[PART] for r in rows[1:]] == list(range(1, len(rows)))
    assert all(len(r[DATA]) <= 4096 for r in rows[1:]) and len(rows) > 3
    manifest, sent = unpack(rows)
    assert manifest["generation"] == rows[0][GEN] and re.match(r"^x20261120T030000Z-", rows[0][GEN])
    assert [i["id"] for i in manifest["instances"]] == ["hub"]
    assert manifest["parts"] == len(rows) - 1 and manifest["sentAt"] == "2026-11-20T03:00:00Z"
    assert [i["id"] for i in sent["instances"]] == ["hub"]
    assert all(e["instance"] == "hub" for e in sent["entities"])
    assert manifest["objects"] == len(sent["entities"])
    assert not {"changes", "healthHistory", "resolvedFindings"} & set(sent)


def test_names_instances_to_relay_imported_ones(hub, es):
    imported = mark_imported(es, "file es.json.gz", "alice")
    catalog, _ = combine(hub, imported)
    manifest, sent = unpack(export_rows(catalog, {"es"}, now=T1))
    assert [i["id"] for i in manifest["instances"]] == ["es"]
    assert "imported" not in sent["instances"][0]  # this stack's own notes stay here
    with pytest.raises(ExchangeError, match="No instance nope"):
        export_rows(catalog, {"nope"})
    with pytest.raises(ExchangeError, match="no instance of its own"):
        export_rows(imported)


def test_finds_the_newest_complete_copy_of_each_stack(hub, es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(es, now=T1), "es-sh")  # the same copy sent twice
    newer = export_rows(es, now=T2)
    index.send(newer[:-1], "es-sh")  # its last part still on the way
    index.send(export_rows(hub, now=T1), "hub-sh")
    found = {o["instances"][0]["id"]: o for o in offers(index)}
    assert set(found) == {"es", "hub"}
    assert found["es"]["importable"] and found["es"]["sentAt"] == "2026-11-20T03:00:00Z"
    assert found["es"]["host"] == "es-sh" and found["es"]["complete"]
    assert found["es"]["newerIncomplete"]["generation"] == newer[0][GEN]
    assert found["es"]["newerIncomplete"]["received"] == len(newer) - 2
    index.send(newer[-1:], "es-sh")
    assert offers(index)[0]["generation"] == newer[0][GEN]  # complete now: the newest


def test_ignores_what_is_not_a_copy_and_refuses_bad_names(es):
    index = FakeIndex()
    index.events.append({"host": "x", KIND: "manifest", GEN: "x1", MANIFEST: "not base64!"})
    index.send(export_rows(es, now=T1)[1:], "es-sh")  # parts without a manifest
    assert offers(index) == []
    with pytest.raises(ExchangeError, match="Not an index name"):
        offers(index, 'x" OR index=*')
    with pytest.raises(ExchangeError, match="Not a copy"):
        fetch(index, "delvecat_exchange", {"generation": 'x" | delete', "parts": 1})


def test_checks_every_part_and_the_checksum(es):
    rows = export_rows(es, now=T1, part_chars=8192)
    index = FakeIndex()
    index.send(rows, "es-sh")
    offer = offers(index)[0]
    assert fetch(index, "delvecat_exchange", offer)["instances"][0]["id"] == "es"
    gone = FakeIndex()
    gone.send(rows[:2] + rows[3:], "es-sh")
    with pytest.raises(ExchangeError, match="incomplete: 1 of"):
        fetch(gone, "delvecat_exchange", offer)
    bad = FakeIndex()
    bad.send([*rows[:2], {**rows[2], DATA: "A" * len(rows[2][DATA])}, *rows[3:]], "es-sh")
    with pytest.raises(ExchangeError, match="checksum"):
        fetch(bad, "delvecat_exchange", offer)


def test_the_same_copy_sent_again_from_another_host_neither_hides_nor_spoils_it(hub, es):
    rows = export_rows(es, now=T1, part_chars=8192)
    index = FakeIndex()
    index.send(rows, "es-sh")
    # Sent again later from elsewhere, with the same manifest and one part changed.
    index.send([*rows[:2], {**rows[2], DATA: "A" * len(rows[2][DATA])}, *rows[3:]], "rogue-hf")
    found = {o["host"]: o for o in offers(index)}
    assert set(found) == {"es-sh", "rogue-hf"} and all(o["importable"] for o in found.values())
    assert fetch(index, "delvecat_exchange", found["es-sh"])["instances"][0]["id"] == "es"
    with pytest.raises(ExchangeError, match="checksum"):
        fetch(index, "delvecat_exchange", found["rogue-hf"])
    kv = FakeKV()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    gen = rows[0][GEN]
    with pytest.raises(ExchangeError, match=r"several hosts \(es-sh, rogue-hf\): choose one"):
        import_offer(Local(kv, index), "delvecat_exchange", gen, "alice")
    summary = import_offer(Local(kv, index), "delvecat_exchange", gen, "alice", host="es-sh")
    assert summary["host"] == "es-sh"
    with pytest.raises(ExchangeError, match="No copy"):
        import_offer(Local(kv, index), "delvecat_exchange", gen, "alice", host="nowhere")


def test_imports_a_copy_and_records_where_it_came_from(hub, es):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    gen = offers(index)[0]["generation"]
    summary = import_offer(Local(kv, index), "delvecat_exchange", gen, "alice")
    back = read_back(kv)
    assert {i["id"] for i in back["instances"]} == {"hub", "es"}
    mark = next(i for i in back["instances"] if i["id"] == "es")["imported"]
    assert mark["index"] == "delvecat_exchange" and mark["host"] == "es-sh"
    assert mark["generation"] == gen and mark["sentAt"] == "2026-11-20T03:00:00Z"
    assert mark["by"] == "alice" and mark["from"] == "index delvecat_exchange, sent by es-sh"
    assert summary["host"] == "es-sh" and summary["copy"] == gen
    assert kv.docs["current"]["importedFrom"] == mark["from"]


def test_refuses_this_stacks_own_catalog_and_copies_not_there(hub):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(hub, now=T1), "hub-sh")  # sent from here, and indexed here too
    gen = offers(index)[0]["generation"]
    with pytest.raises(ExchangeError, match="this stack's own catalog"):
        import_offer(Local(kv, index), "delvecat_exchange", gen, "alice")
    with pytest.raises(ExchangeError, match="No copy"):
        import_offer(Local(kv, index), "delvecat_exchange", "x20260101T000000Z-000000000000", "a")


def test_refreshes_from_the_same_host_only(es):
    index = FakeIndex()
    first = export_rows(es, now=T1)
    index.send(first, "es-sh")
    offer = offers(index)[0]
    kept = mark_imported(
        fetch(index, "delvecat_exchange", offer),
        "index delvecat_exchange, sent by es-sh",
        "alice",
        {"index": "delvecat_exchange", "host": "es-sh", "generation": offer["generation"]},
    )
    same, reports = refresh(index, kept, "delvecat_exchange", "scheduled build", "hub")
    assert same is kept and reports[0]["status"] == "ok" and "up to date" in reports[0]["message"]
    assert reports[0]["instance"] == "hub" and reports[0]["connector"] == "exchange.refresh"

    index.send(export_rows(es, now=T2), "es-sh")
    fresh, reports = refresh(index, kept, "delvecat_exchange", "scheduled build", "hub")
    mark = fresh["instances"][0]["imported"]
    assert mark["sentAt"] == "2026-11-21T03:00:00Z" and mark["host"] == "es-sh"
    assert mark["by"] == "scheduled build" and "refreshed" in reports[0]["message"]

    index.send(export_rows(es, now=T3), "rogue-hf")  # newer, from elsewhere: not taken
    after, reports = refresh(index, fresh, "delvecat_exchange", "scheduled build", "hub")
    assert after["instances"][0]["imported"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert reports[0]["status"] == "skipped" and "rogue-hf" in reports[0]["message"]
    assert any("up to date" in r["message"] for r in reports)
    # ... and does not hide the next copy from the host it was imported from.
    index.send(export_rows(es, now=datetime(2026, 11, 23, 3, 0, tzinfo=timezone.utc)), "es-sh")
    again, reports = refresh(index, after, "delvecat_exchange", "scheduled build", "hub")
    assert again["instances"][0]["imported"]["sentAt"] == "2026-11-23T03:00:00Z"
    assert [h for o in offers(index) for h in [o["host"]]] == ["es-sh", "rogue-hf"]


def test_refresh_with_nothing_imported_from_that_index_says_so():
    kept, reports = refresh(FakeIndex(), {"instances": []}, "delvecat_exchange", "a", "hub")
    assert kept == {"instances": []} and reports[0]["status"] == "skipped"
    assert "import them once" in reports[0]["message"]


def test_parts_are_small_enough_for_any_forwarder():
    assert exchange.PART_CHARS == 65536


T4 = datetime(2026, 11, 23, 3, 0, tzinfo=timezone.utc)
INDEX = "delvecat_exchange"


def imported(index, offer):
    """What the main stack holds after importing ``offer`` (from the Build page)."""
    return mark_imported(
        fetch(index, INDEX, offer),
        f"index {INDEX}, sent by {offer['host']}",
        "alice",
        {
            "index": INDEX,
            "host": offer["host"],
            "generation": offer["generation"],
            "sentAt": offer["sentAt"],
        },
    )


def offer_of(index, generation, host):
    return next(o for o in offers(index) if o["generation"] == generation and o["host"] == host)


@pytest.fixture(scope="module")
def relay(hub, es):
    """A stack that imported es, so it can send both (to relay es)."""
    return combine(hub, mark_imported(es, "file es.json.gz", "alice"))[0]


def marks(catalog):
    return {i["id"]: i.get("imported") or {} for i in catalog["instances"]}


def test_one_bad_copy_does_not_fail_the_build(hub, es, monkeypatch):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(hub, now=T1), "hub-sh")
    kept = combine(
        imported(index, offer_of(index, export_rows(es, now=T1)[0][GEN], "es-sh")),
        imported(index, offer_of(index, export_rows(hub, now=T1)[0][GEN], "hub-sh")),
    )[0]
    # es-sh now sends es from a newer Licoryx Delvecat; hub-sh a newer hub.
    with monkeypatch.context() as m:
        m.setattr(exchange, "check_catalog", lambda _b: None)
        index.send(export_rows({**es, "schemaVersion": "0.9.0"}, now=T2), "es-sh")
    index.send(export_rows(hub, now=T2), "hub-sh")
    fresh, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    failed = [r for r in reports if r["status"] == "failed"]
    assert len(failed) == 1 and failed[0]["instance"] == "main"
    assert failed[0]["message"].startswith("ES search head: The copy x20261121")
    assert "schema version 0.9.0" in failed[0]["message"] and "upgrade" in failed[0]["message"]
    assert failed[0]["message"].endswith("kept the last copy")
    assert marks(fresh)["es"]["sentAt"] == "2026-11-20T03:00:00Z"  # the last copy kept
    assert marks(fresh)["hub"]["sentAt"] == "2026-11-21T03:00:00Z"  # the other refreshed
    # A redacted copy cannot be combined: the same.
    index.send(export_rows({**es, "redaction": {"profile": "internal"}}, now=T3), "es-sh")
    fresh, reports = refresh(index, fresh, INDEX, "scheduled build", "main")
    assert any(r["status"] == "failed" and "redacted" in r["message"] for r in reports)
    assert marks(fresh)["es"]["sentAt"] == "2026-11-20T03:00:00Z"


def test_a_failed_search_for_copies_keeps_every_stack(es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    kept = imported(index, offers(index)[0])

    class Down:
        def search(self, *a, **kw):
            raise SearchError("search exchange manifests timed out after 300 s")

    same, reports = refresh(Down(), kept, INDEX, "scheduled build", "main")
    assert same is kept and [r["status"] for r in reports] == ["failed"]
    assert "could not look for newer copies" in reports[0]["message"]
    assert "timed out" in reports[0]["message"]


def test_a_refresh_takes_only_the_stacks_imported_from_that_host(hub, es, relay):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "h")
    kept = imported(index, offers(index)[0])
    # h now sends es together with hub, which nobody imported here.
    index.send(export_rows(relay, {"es", "hub"}, now=T2), "h")
    fresh, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    assert [i["id"] for i in fresh["instances"]] == ["es"]
    assert marks(fresh)["es"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert all(e["instance"] == "es" for e in fresh["entities"])
    assert [r["status"] for r in reports] == ["ok"] and "refreshed" in reports[0]["message"]

    # hub was imported from h2: a copy from h does not replace it.
    index.send(export_rows(hub, now=T1), "h2")
    h2 = offer_of(index, export_rows(hub, now=T1)[0][GEN], "h2")
    both = combine(kept, imported(index, h2))[0]
    index.send(export_rows(relay, {"es", "hub"}, now=T3), "h")
    fresh, reports = refresh(index, both, INDEX, "scheduled build", "main")
    assert (
        marks(fresh)["hub"]["host"] == "h2"
        and marks(fresh)["hub"]["generation"] == h2["generation"]
    )
    assert marks(fresh)["es"]["sentAt"] == "2026-11-22T03:00:00Z"
    hub_lines = [r["message"] for r in reports if r["message"].startswith("Main search head")]
    assert any("newer copy came from h, not from h2: not taken" in m for m in hub_lines)
    assert any("up to date" in m for m in hub_lines)


def test_the_newest_complete_copy_is_taken_while_a_relay_still_arrives(es, relay):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "h")
    kept = imported(index, offers(index)[0])
    index.send(export_rows(es, now=T2), "h")  # es alone, complete
    arriving = export_rows(relay, {"es", "hub"}, now=T3)
    index.send(arriving[:-1], "h")  # es with hub, newer, its last part still on the way
    fresh, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    assert marks(fresh)["es"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert [r["status"] for r in reports] == ["ok"] and "refreshed" in reports[0]["message"]


def test_stray_part_numbers_never_make_a_copy_complete(es):
    index = FakeIndex()
    older = export_rows(es, now=T1, part_chars=8192)
    index.send(older, "h")
    newer = export_rows(es, now=T2, part_chars=8192)
    count = len(newer) - 1
    # Part 2 lost; a part numbered past the last, and junk numbers, arrived instead.
    junk = [{**newer[3], PART: p} for p in (count + 5, "0", "-1", "2.5", "x")]
    index.send([*newer[:2], *newer[3:], *junk], "h")
    found = offers(index)[0]
    assert found["generation"] == older[0][GEN] and found["importable"]
    assert found["newerIncomplete"]["generation"] == newer[0][GEN]
    assert found["newerIncomplete"]["received"] == count - 1
    assert fetch(index, INDEX, found)["instances"][0]["id"] == "es"
    # Even with the lost part back, a number past the last says the copy is not as sent.
    index.send(newer[2:3], "h")
    assert offers(index)[0]["generation"] == older[0][GEN]


def test_a_part_with_several_numbers_is_not_a_part(es):
    rows = export_rows(es, now=T1, part_chars=8192)
    index = FakeIndex()
    index.send(rows, "h")
    offer = offers(index)[0]
    index.events = [{**e, PART: [e[PART], "9"]} if e.get(PART) == "2" else e for e in index.events]
    with pytest.raises(ExchangeError, match="incomplete: 1 of"):
        fetch(index, INDEX, offer)


def test_a_copy_of_several_stacks_is_reported_once(relay):
    index = FakeIndex()
    rows = export_rows(relay, {"es", "hub"}, now=T1, part_chars=8192)
    index.send(rows, "h")
    kept = imported(index, offers(index)[0])
    _, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    assert [r["message"] for r in reports] == [
        "Main search head, ES search head: up to date (copy sent 2026-11-20T03:00:00Z)"
    ]
    # A newer copy of both from elsewhere: one warning.
    index.send(export_rows(relay, {"es", "hub"}, now=T2), "rogue")
    _, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    assert [r["status"] for r in reports] == ["skipped", "ok"]
    assert "rogue" in reports[0]["message"] and reports[0]["message"].count("search head") == 2
    # A newer copy of both from h that fails: one failure.
    bad = export_rows(relay, {"es", "hub"}, now=T3, part_chars=8192)
    index.send([*bad[:2], {**bad[2], DATA: "A" * len(bad[2][DATA])}, *bad[3:]], "h")
    same, reports = refresh(index, kept, INDEX, "scheduled build", "main")
    failed = [r for r in reports if r["status"] == "failed"]
    assert len(failed) == 1 and "checksum" in failed[0]["message"] and same is kept


def test_says_why_nothing_is_refreshed_when_imports_are_not_kept():
    why = "keepimported=false builds this stack alone"
    _, reports = refresh(FakeIndex(), {"instances": []}, INDEX, "a", "hub", why_not=why)
    assert reports == [
        {
            "connector": "exchange.refresh",
            "status": "skipped",
            "message": f"not refreshed: {why}",
            "instance": "hub",
        }
    ]


def test_the_build_command_checks_the_index_name_as_the_exchange_does():
    source = Path(__file__).parents[2] / "splunk-app" / "delvecat" / "bin" / "delvecatbuild.py"
    assert 'Match("importindex", INDEX_NAME.pattern)' in source.read_text(encoding="utf-8")
    assert exchange.INDEX_NAME.match("x" * 80) and not exchange.INDEX_NAME.match("x" * 90)


def test_the_sending_stacks_whole_history_stays_there(hub):
    rows = export_rows({**hub, "changeHistory": [{"previousGeneratedAt": "x"}]}, now=T1)
    assert "changeHistory" not in unpack(rows)[1]


def _parts_asked(index):
    return [n for n in index.searches if n == "exchange parts"]


def test_parts_are_counted_newest_copy_first(es):
    index = FakeIndex()
    for t in (T1, T2, T3):
        index.send(export_rows(es, now=t), "es-sh")
    index.searches.clear()
    [offer] = offers(index)
    assert offer["sentAt"] == "2026-11-22T03:00:00Z" and offer["importable"]
    assert len(_parts_asked(index)) == 1  # the older copies' parts were never read
    # The newest still arriving: the one before is counted next, and taken.
    gen = offer["generation"]
    index.events = [e for e in index.events if not (e[GEN] == gen and e.get(PART) == "1")]
    index.searches.clear()
    [offer] = offers(index)
    assert offer["sentAt"] == "2026-11-21T03:00:00Z" and offer["importable"]
    assert offer["newerIncomplete"]["generation"] == gen
    assert len(_parts_asked(index)) == 2


def test_after_some_rounds_the_rest_are_counted_at_once(es):
    index = FakeIndex()
    times = [datetime(2026, 11, d, 3, 0, tzinfo=timezone.utc) for d in range(1, 7)]
    for t in times:
        index.send(export_rows(es, now=t), "es-sh")
    oldest = export_rows(es, now=times[0])[0][GEN]
    index.events = [e for e in index.events if e[GEN] == oldest or e.get(KIND) == "manifest"]
    index.searches.clear()
    [offer] = offers(index)
    assert offer["generation"] == oldest and offer["importable"]
    assert len(_parts_asked(index)) == exchange.ROUNDS


def test_a_copy_from_a_newer_version_is_listed_but_not_imported(hub, es):
    index = FakeIndex()
    rows = export_rows(es, now=T1)
    m = json.loads(base64.b64decode(rows[0][MANIFEST] + "=" * (-len(rows[0][MANIFEST]) % 4)))
    m["schemaVersion"] = "9.0.0"
    rows[0][MANIFEST] = base64.b64encode(json.dumps(m).encode()).decode().rstrip("=")
    index.send(rows, "es-sh")
    [offer] = offers(index)
    assert offer["readable"] is False and offer["importable"]
    kv = FakeKV()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    with pytest.raises(ExchangeError, match="cannot read: upgrade"):
        import_offer(Local(kv, index), INDEX, offer["generation"], "alice", host="es-sh")


def test_importing_looks_up_that_copy_alone(hub, es):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    for t in (T1, T2):
        index.send(export_rows(es, now=t), "es-sh")
    gen = offers(index)[0]["generation"]
    index.searches.clear()
    import_offer(Local(kv, index), INDEX, gen, "alice", host="es-sh")
    assert index.searches == ["exchange manifests", "exchange parts", "exchange fetch"]


def test_how_many_events_an_index_holds():
    class Counts:
        def __init__(self, rows):
            self.rows = rows

        def search(self, name, spl, earliest="-24h", latest="now"):
            assert name == "exchange index" and 'eventcount summarize=false index="x"' in spl
            return self.rows

    assert exchange.index_events(Counts([]), "x") is None  # not there, or not yours
    assert exchange.index_events(Counts([{"index": "x", "count": "0"}]), "x") == 0
    assert exchange.index_events(Counts([{"index": "x", "count": "12"}]), "x") == 12


# --- new stacks from allowed hosts (importhosts) -----------------------------------------


def test_allowed_hosts_add_new_stacks_and_nothing_else(hub, es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(hub, now=T1), "rogue-hf")  # not allowed
    empty = {"instances": [], "entities": [], "edges": []}
    added, reports = refresh(
        index, empty, INDEX, "scheduled build", "main", new_hosts=["ES-SH"], own_ids={"main"}
    )
    assert [i["id"] for i in added["instances"]] == ["es"]
    mark = marks(added)["es"]
    assert mark["host"] == "es-sh" and mark["index"] == INDEX and mark["by"] == "scheduled build"
    assert mark["from"] == f"index {INDEX}, sent by es-sh"
    assert [r["status"] for r in reports] == ["ok"]
    assert reports[0]["message"].startswith("ES search head: added, sent by es-sh")
    # The next build refreshes it like any other, and adds nothing twice.
    index.send(export_rows(es, now=T2), "es-sh")
    fresh, reports = refresh(
        index, added, INDEX, "scheduled build", "main", new_hosts=["es-sh"], own_ids={"main"}
    )
    assert [i["id"] for i in fresh["instances"]] == ["es"]
    assert marks(fresh)["es"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert [r["status"] for r in reports] == ["ok"] and "refreshed" in reports[0]["message"]


def test_allowed_hosts_never_add_this_stack_nor_replace_one_imported_elsewhere(hub, es, relay):
    index = FakeIndex()
    index.send(export_rows(hub, now=T1), "h2")
    kept = imported(index, offers(index)[0])  # hub, imported from h2
    index.send(export_rows(relay, {"es", "hub"}, now=T2), "h")  # h sends es with hub
    index.send(export_rows(es, now=T2), "here")  # this stack's own catalog, sent back
    fresh, reports = refresh(
        index, kept, INDEX, "scheduled build", "main", new_hosts=["h", "here"], own_ids={"es"}
    )
    # es is this stack's own: not added from anywhere; hub stays as imported from h2.
    assert [i["id"] for i in fresh["instances"]] == ["hub"]
    assert marks(fresh)["hub"]["host"] == "h2"
    assert any("newer copy came from h, not from h2" in r["message"] for r in reports)
    assert not any("added" in r["message"] for r in reports)

    # Without es being this stack's: only es is taken from h's copy, hub left out of it.
    fresh, reports = refresh(
        index, kept, INDEX, "scheduled build", "main", new_hosts=["h"], own_ids={"main"}
    )
    assert sorted(i["id"] for i in fresh["instances"]) == ["es", "hub"]
    assert marks(fresh)["es"]["host"] == "h" and marks(fresh)["hub"]["host"] == "h2"
    assert any(r["message"].startswith("ES search head: added, sent by h") for r in reports)


def test_a_new_stack_from_several_allowed_hosts_or_still_arriving_waits(es, hub):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "a")
    index.send(export_rows(es, now=T2), "b")
    arriving = export_rows(hub, now=T1)
    index.send(arriving[:-1], "a")  # its last part still on the way
    empty = {"instances": []}
    kept, reports = refresh(index, empty, INDEX, "s", "main", new_hosts=["a", "b"])
    assert kept is empty and [r["status"] for r in reports] == ["skipped", "skipped"]
    text = " | ".join(r["message"] for r in reports)
    assert "ES search head: new, sent by several allowed hosts (a, b): not added" in text
    assert "Main search head: new, sent by a, still incomplete: next build" in text


def test_allowed_hosts_add_nothing_when_the_build_takes_no_stack_from_others(es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    empty = {"instances": []}
    kept, reports = refresh(
        index,
        empty,
        INDEX,
        "s",
        "main",
        "a redacted catalog keeps no stacks imported from others",
        new_hosts=["es-sh"],
    )
    assert kept is empty and index.searches == []
    assert reports[0]["message"].startswith("not refreshed or added: a redacted catalog")


def test_parse_hosts():
    assert exchange.parse_hosts(None) == [] and exchange.parse_hosts(" , ") == []
    assert exchange.parse_hosts("es-sh, idx.example.com,es-sh") == ["es-sh", "idx.example.com"]
    with pytest.raises(ExchangeError, match="Not a host name: bad host"):
        exchange.parse_hosts("ok,bad host")


def test_new_stacks_from_any_host_without_a_host_list(hub, es):
    index = FakeIndex()
    index.send(export_rows(es, now=T1), "es-sh")
    index.send(export_rows(hub, now=T1), "hub-sh")
    index.send(export_rows(hub, now=T2), "here")  # this stack's own, sent back: never added
    empty = {"instances": [], "entities": [], "edges": []}
    added, reports = refresh(
        index, empty, INDEX, "scheduled build", "main", own_ids={"hub"}, import_new=True
    )
    assert [i["id"] for i in added["instances"]] == ["es"]
    assert marks(added)["es"]["host"] == "es-sh"
    assert [r["message"].split(",")[0] for r in reports] == ["ES search head: added"]
    assert "allowed host" not in reports[0]["message"]
    # Sent by two hosts: left for a person, whichever is right.
    index.send(export_rows(hub, now=T3), "rogue-hf")
    kept, reports = refresh(index, empty, INDEX, "s", "main", own_ids={"x"}, import_new=True)
    assert "Main search head: new, sent by several hosts" in " | ".join(
        r["message"] for r in reports
    )
    assert "hub" not in {i["id"] for i in kept["instances"]}
    # Without import_new or hosts, nothing new is taken.
    kept, reports = refresh(index, empty, INDEX, "s", "main")
    assert kept is empty and "import them once" in reports[0]["message"]
