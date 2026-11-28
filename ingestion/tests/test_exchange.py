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
from delvecat_ingest.transport import FixtureTransport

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

    def send(self, rows, host):
        # As Splunk keeps them: empty fields left out, and field extraction drops the
        # trailing "=" of a value (base64 padding).
        for r in rows:
            fields = {k: str(v).rstrip("=") for k, v in r.items() if v is not None}
            self.events.append({"host": host, **fields})

    def search(self, name, spl, earliest="-24h", latest="now"):
        assert re.search(r'index="delvecat_exchange"', spl)
        if name == "exchange manifests":
            return [
                {"host": e["host"], GEN: e[GEN], MANIFEST: e[MANIFEST]}
                for e in self.events
                if e.get(KIND) == "manifest"
            ]
        if name == "exchange parts":  # stats dc(part) by generation host
            seen: dict[tuple, set] = {}
            for e in self.events:
                if e.get(KIND) == "part":
                    seen.setdefault((e[GEN], e["host"]), set()).add(e[PART])
            return [{GEN: g, "host": h, "parts": str(len(p))} for (g, h), p in seen.items()]
        if name == "exchange fetch":  # newest first, | dedup part host
            assert "host=" not in spl  # the sender's host name stays out of the SPL
            gen = re.search(r'delvecat_generation="([^"]+)"', spl)[1]
            out, seen_parts = [], set()
            for e in reversed(self.events):
                key = (e.get(PART), e["host"])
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
    with pytest.raises(ExchangeError, match="No complete copy"):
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
    with pytest.raises(ExchangeError, match="No complete copy"):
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
