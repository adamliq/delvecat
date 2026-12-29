"""Checking the exchange index between builds (| delvecatimport, the app's scheduled
import): newer copies of the stacks imported from it are imported into the published
catalog without building this stack, and new stacks only when asked; nothing is
published when nothing is new, and nothing at all is done while a build or an import
holds the catalog."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest import exchange
from delvecat_ingest.exchange import CHECK, import_offer, import_updates, offers
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle, read_published, save_doc
from delvecat_ingest.transport import FixtureTransport, SearchError

from .exchange_copies import export_rows
from .test_app_commands import ago, app  # noqa: F401 - the fixture loads the app's scripts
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


def with_es_imported(hub, es):
    """This stack's catalog published, and es imported from the index (Build page)."""
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    return kv, index


def marks(catalog):
    return {i["id"]: i.get("imported") or {} for i in catalog["instances"]}


def own_part(catalog):
    """This stack's objects, and their versions."""
    return sorted(
        (e["id"], e.get("version")) for e in catalog["entities"] if e.get("instance") == "hub"
    )


def test_a_newer_copy_is_imported_and_this_stack_left_as_it_is(hub, es):
    kv, index = with_es_imported(hub, es)
    before = read_back(kv)
    build_status = {"_key": "build", "state": "done", "sid": "s1", "user": "carol"}
    save_doc(transport(kv), build_status)
    index.send(export_rows(es, now=T2), "es-sh")
    result = import_updates(Local(kv, index), INDEX, "scheduled import", sid="scheduler_1")
    assert result["state"] == "imported" and result["refreshed"] == ["ES search head"]
    assert result["added"] == [] and result["message"].startswith("refreshed ES search head")
    after = read_back(kv)
    assert marks(after)["es"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert marks(after)["es"]["by"] == "scheduled import"
    assert {i["id"] for i in after["instances"]} == {"hub", "es"}
    assert own_part(after) == own_part(before)  # this stack's objects, unchanged
    assert kv.docs["current"]["generation"] == result["generation"]
    assert kv.docs["current"]["publishedBy"] == "scheduled import"
    # The history of changes goes on, as after an import from the page.
    assert after["changeHistory"][0]["generatedAt"] == before["generatedAt"]
    # The build report says what was refreshed, once.
    lines = [r for r in after["ingestionReport"] if r["connector"] == "exchange.refresh"]
    assert len(lines) == 1 and "refreshed with the copy sent" in lines[0]["message"]
    # The last build stays the Build page's last build; the check has its own document.
    assert kv.docs["build"] == build_status
    assert kv.docs[CHECK]["state"] == "imported" and kv.docs[CHECK]["sid"] == "scheduler_1"


def test_a_build_s_left_out_lines_stay_but_for_a_stack_the_check_brings_back(hub, es):
    """A build that left a stack out says why in its report; a check that takes another
    copy publishes again and must not lose that line, unless it takes that stack."""
    kv, index = with_es_imported(hub, es)
    published = read_back(kv)
    left_out = [
        {"connector": "imports.kept", "status": "failed", "instance": "hub", "message": m}
        for m in ("SOC search head: left out of this build", "ES search head: left out")
    ]
    published["ingestionReport"] = [*published["ingestionReport"], *left_out]
    publish_bundle(published, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T2), "es-sh")
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "imported"
    lines = [r for r in read_back(kv)["ingestionReport"] if r["connector"] == "imports.kept"]
    assert [r["message"] for r in lines] == ["SOC search head: left out of this build"]


def test_nothing_new_publishes_nothing(hub, es):
    kv, index = with_es_imported(hub, es)
    generation = kv.docs["current"]["generation"]
    written = len(kv.writes)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "nothing" and result["message"] == f"nothing new in index {INDEX}"
    assert kv.docs["current"]["generation"] == generation
    # Only the check's own document (when it last looked, and what it found).
    assert kv.writes[written:] == [("POST", CHECK)]
    assert [r["status"] for r in result["reports"]] == ["ok"]
    assert "up to date" in result["reports"][0]["message"]


def test_new_stacks_only_when_asked_and_only_from_the_hosts_named(hub, es, soc):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(soc, now=T2), "soc-sh")
    index.send(export_rows(hub, now=T2), "hub-sh")  # this stack's own: never imported
    generation = kv.docs["current"]["generation"]
    assert import_updates(Local(kv, index), INDEX, "a")["state"] == "nothing"
    result = import_updates(Local(kv, index), INDEX, "a", new_hosts=["other-sh"])
    assert result["state"] == "nothing" and kv.docs["current"]["generation"] == generation
    result = import_updates(Local(kv, index), INDEX, "a", new_hosts=["SOC-SH"])
    assert result["state"] == "imported" and result["added"] == ["SOC search head"]
    assert result["importNew"] is True and result["importHosts"] == ["SOC-SH"]
    after = read_back(kv)
    assert {i["id"] for i in after["instances"]} == {"hub", "es", "soc"}
    assert marks(after)["soc"]["host"] == "soc-sh" and not marks(after)["hub"]


def test_new_stacks_from_any_host_into_a_catalog_with_none_imported(hub, soc):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(soc, now=T1), "anywhere")
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "nothing" and "import them once" in result["reports"][0]["message"]
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "imported" and result["added"] == ["SOC search head"]
    assert {i["id"] for i in read_back(kv)["instances"]} == {"hub", "soc"}


def test_nothing_is_read_while_a_build_runs(hub, es):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    running = {"_key": "build", "state": "running", "sid": "s-live", "user": "carol"}
    save_doc(transport(kv), {**running, "updatedAt": ago(1)})
    kv.jobs["s-live"] = "RUNNING"
    generation, searched = kv.docs["current"]["generation"], len(index.searches)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "skipped"
    assert result["message"].startswith("not checked: a build started by carol is still running")
    assert len(index.searches) == searched and kv.docs["current"]["generation"] == generation
    assert kv.docs["build"]["state"] == "running"  # the build's own, untouched


def test_a_build_starting_meanwhile_keeps_its_turn(hub, es, monkeypatch):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    generation = kv.docs["current"]["generation"]
    real = exchange.rebuild

    def build_starts(*args, **kwargs):
        save_doc(
            transport(kv),
            {"_key": "build", "state": "running", "sid": "s2", "user": "dave", "updatedAt": ago(0)},
        )
        kv.jobs["s2"] = "RUNNING"
        return real(*args, **kwargs)

    monkeypatch.setattr(exchange, "rebuild", build_starts)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "skipped" and "updates found but not imported" in result["message"]
    assert result["refreshed"] == ["ES search head"]
    assert kv.docs["current"]["generation"] == generation
    assert kv.docs["build"]["sid"] == "s2" and kv.docs["build"]["state"] == "running"


def test_a_catalog_published_meanwhile_is_not_lost_under_this_one(hub, es, monkeypatch):
    """Published again while the check made its catalog: made again from the one published
    now, with the copy read already (the index is not read again), and published."""
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    real = exchange.rebuild
    calls = []
    # Published again as it was (es still imported), with this stack's name changed.
    published = read_back(kv)
    renamed = [
        {**i, "name": "Main, again"} if i["id"] == "hub" else i for i in published["instances"]
    ]
    republished = {**published, "instances": renamed}

    def published_meanwhile(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            publish_bundle(republished, transport(kv), log=lambda _m: None, force=True)
        return real(*args, **kwargs)

    monkeypatch.setattr(exchange, "rebuild", published_meanwhile)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "imported" and result["refreshed"] == ["ES search head"]
    # One fetch by the import from the Build page, one by the check.
    assert len(calls) == 2 and index.searches.count("exchange fetch") == 2
    after = read_back(kv)
    # The catalog published meanwhile is the one imported into (hub's new name stays).
    assert {i["id"]: i["name"] for i in after["instances"]}["hub"] == "Main, again"
    assert marks(after)["es"]["sentAt"] == "2026-11-21T03:00:00Z"
    assert "build" not in kv.docs  # the claim was given back (there was no build status)


def test_a_catalog_published_meanwhile_twice_waits_for_the_next_check(hub, es, monkeypatch):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    real = exchange.rebuild

    published = read_back(kv)

    def published_meanwhile(*args, **kwargs):
        publish_bundle(published, transport(kv), log=lambda _m: None, force=True)
        return real(*args, **kwargs)

    monkeypatch.setattr(exchange, "rebuild", published_meanwhile)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "skipped" and "published again meanwhile, twice" in result["message"]
    # The catalog published meanwhile stays: es as it was imported before.
    assert marks(read_back(kv))["es"]["sentAt"] == "2026-11-20T03:00:00Z"
    assert index.searches.count("exchange fetch") == 2  # the Build page's, and the check's
    assert "build" not in kv.docs


def test_an_index_that_cannot_be_searched_is_a_failure_not_nothing_new(hub, es):
    kv, index = with_es_imported(hub, es)

    class Broken(FakeIndex):
        def search(self, *a, **k):
            raise SearchError("index delvecat_exchange: no permission")

    generation = kv.docs["current"]["generation"]
    result = import_updates(Local(kv, Broken()), INDEX, "a")
    assert result["state"] == "failed" and result["message"].startswith("nothing imported:")
    assert "could not look for newer copies" in result["message"]
    assert kv.docs["current"]["generation"] == generation


def test_nothing_to_import_into(hub, es):
    kv, index = FakeKV(), FakeIndex()
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "skipped" and "no catalog is published here" in result["message"]
    publish_bundle({**es, "instances": [{**es["instances"][0], "imported": {"by": "x"}}]},
                   transport(kv), log=lambda _m: None)  # fmt: skip
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "skipped" and "no instance built here" in result["message"]
    assert index.searches == []
    with pytest.raises(exchange.ExchangeError, match="Not an index name"):
        import_updates(Local(kv, index), 'x" OR index=*', "a")


def test_the_command_imports_and_says_what_it_did(app, monkeypatch, hub, es):  # noqa: F811
    from types import SimpleNamespace

    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T3), "es-sh")
    mod = app("delvecatimport")
    monkeypatch.setattr(mod, "HttpTransport", lambda *_a, **_k: Local(kv, index))
    with pytest.raises(ValueError, match="Expected importhosts"):
        mod.DelveCatImport().importhosts = "es sh"
    with pytest.raises(ValueError, match="Expected index"):
        mod.DelveCatImport().index = 'a" OR index=*'

    def run(sid, **options):
        cmd = mod.DelveCatImport()
        for name, value in options.items():
            setattr(cmd, name, value)
        cmd._metadata = SimpleNamespace(
            searchinfo=SimpleNamespace(
                sid=sid, username="alice", splunkd_uri="https://127.0.0.1:8089", session_key="k"
            )
        )
        return list(cmd.generate())

    with pytest.raises(ValueError, match="Name the index"):
        run("1")
    rows = run("scheduler__nobody_ZGVsdmVjYXQ__RMD5_at_1", index=INDEX)
    assert len(rows) == 1 and rows[0]["status"] == "imported" and rows[0]["refreshed"] == 1
    assert rows[0]["generation"] == kv.docs["current"]["generation"]
    assert marks(read_published(transport(kv)))["es"]["by"] == "scheduled import"
    rows = run("2", index=INDEX, importnew="true")
    assert rows[0]["status"] == "nothing" and kv.docs[CHECK]["user"] == "alice"
    assert kv.docs[CHECK]["importNew"] is True


def part_reads(kv, generation):
    return [p for m, p in kv.requests if m == "GET" and p.endswith(f"/{generation}-0")]


def test_a_check_that_finds_nothing_new_does_not_read_the_catalog_again(hub, es, soc):
    kv, index = with_es_imported(hub, es)
    generation = kv.docs["current"]["generation"]
    first = import_updates(Local(kv, index), INDEX, "a")
    assert first["state"] == "nothing" and first["seen"]["generation"] == generation
    reads = len(part_reads(kv, generation))
    # The next checks look in the index only: the catalog is the one they saw.
    again = import_updates(Local(kv, index), INDEX, "a")
    assert again["state"] == "nothing" and again["reports"] == first["reports"]
    index.send(export_rows(soc, now=T2), "soc-sh")  # new: not asked for
    assert import_updates(Local(kv, index), INDEX, "a")["state"] == "nothing"
    assert len(part_reads(kv, generation)) == reads
    # A newer copy: then the catalog is read, and the copy taken.
    index.send(export_rows(es, now=T2), "es-sh")
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "imported" and result["refreshed"] == ["ES search head"]
    assert len(part_reads(kv, generation)) > reads
    assert result["seen"]["generation"] == kv.docs["current"]["generation"]
    # And the new stack, once asked for, from what the check saw of its own catalog.
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "imported" and result["added"] == ["SOC search head"]
    assert import_updates(Local(kv, index), INDEX, "a", import_new=True)["state"] == "nothing"


def test_what_a_check_saw_is_not_used_for_another_catalog_nor_when_damaged(hub, es):
    kv, index = with_es_imported(hub, es)
    import_updates(Local(kv, index), INDEX, "a")
    # Imported again from the page (a new generation): the catalog is read again.
    index.send(export_rows(es, now=T2), "es-sh")
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    generation = kv.docs["current"]["generation"]
    assert import_updates(Local(kv, index), INDEX, "a")["state"] == "nothing"
    assert part_reads(kv, generation)
    # One that says nothing is imported here (someone wrote it) is not believed.
    index.send(export_rows(es, now=T3), "es-sh")
    kv.docs[CHECK]["seen"] = {"generation": generation, "own": "hub", "instances": []}
    assert import_updates(Local(kv, index), INDEX, "a")["state"] == "imported"


def test_a_build_taking_the_catalog_before_the_switch_is_a_skip_not_a_failure(hub, es, monkeypatch):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    generation = kv.docs["current"]["generation"]
    real = exchange.Claim.take

    def then_a_build(self):
        real(self)
        running = {"_key": "build", "state": "running", "sid": "s3", "user": "erin"}
        save_doc(transport(kv), {**running, "updatedAt": ago(0)})
        kv.jobs["s3"] = "RUNNING"

    monkeypatch.setattr(exchange.Claim, "take", then_a_build)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "skipped" and "another build or import took over" in result["message"]
    assert kv.docs["current"]["generation"] == generation
    assert kv.docs["build"]["sid"] == "s3" and kv.docs[CHECK]["state"] == "skipped"


def test_a_build_waits_for_a_check_that_is_writing(monkeypatch):
    kv = FakeKV()
    held = {
        "_key": "build",
        "state": "importing",
        "sid": "importing-7",
        "user": "scheduled import",
        "step": f"{exchange.CHECK_STEP} {INDEX}",
        "startedAt": ago(0),
        "updatedAt": ago(0),
    }
    done = {"_key": "build", "state": "done", "sid": "s1", "user": "carol"}
    save_doc(transport(kv), held)
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 3:
            save_doc(transport(kv), done)  # the check gave the catalog back

    monkeypatch.setattr(exchange, "_sleep", sleep)
    assert exchange.wait_for_check(transport(kv), held) == done and len(slept) == 3
    # Not for long: then the build is refused as before.
    save_doc(transport(kv), held)
    assert exchange.wait_for_check(transport(kv), held, wait=0) == held
    # Nor for any other import (a person's, from the page), which may take a while.
    other = {**held, "step": "importing es from index delvecat_exchange"}
    slept.clear()
    assert exchange.wait_for_check(transport(kv), other) == other and slept == []


def test_a_copy_that_cannot_be_taken_is_read_once_not_at_every_check(hub, es):
    kv, index = with_es_imported(hub, es)
    import_updates(Local(kv, index), INDEX, "a")  # what it saw, for the quick checks
    bad = export_rows(es, now=T2, part_chars=8192)
    index.send([*bad[:2], {**bad[2], "delvecat_data": "A" * len(bad[2]["delvecat_data"])},
                *bad[3:]], "es-sh")  # fmt: skip
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "failed" and "checksum" in result["message"]
    assert [(r["generation"], r["host"]) for r in kv.docs[CHECK]["refused"]] == [
        (bad[0]["delvecat_generation"], "es-sh")
    ]
    index.searches.clear()
    again = import_updates(Local(kv, index), INDEX, "a")
    assert again["state"] == "failed" and "not read again until es-sh" in again["message"]
    assert "exchange fetch" not in index.searches
    assert kv.docs[CHECK]["refused"]  # kept while it is that host's newest copy
    # The next copy from that host is taken, and the note goes.
    index.send(export_rows(es, now=T3), "es-sh")
    result = import_updates(Local(kv, index), INDEX, "a")
    assert result["state"] == "imported" and "refused" not in kv.docs[CHECK]


def test_a_stack_removed_here_does_not_come_back_until_imported_again(hub, es):
    from delvecat_ingest.transfer import DECLINED, read_declined, remove_instance

    kv, index = with_es_imported(hub, es)
    removed = remove_instance(transport(kv), "es", "bob")
    assert removed["declined"] is True
    entry = read_declined(transport(kv))["es"]
    assert entry["by"] == "bob" and entry["host"] == "es-sh" and entry["how"] == "removed"
    index.send(export_rows(es, now=T2), "es-sh")
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert result["state"] == "nothing"
    assert "declined by bob" in result["reports"][0]["message"]
    assert {i["id"] for i in read_back(kv)["instances"]} == {"hub"}
    # Imported by a person again: kept out no longer.
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    assert read_declined(transport(kv)) == {} and kv.docs[DECLINED]["stacks"] == []
    # What is not well formed in the list (anyone with write access can write it) is skipped.
    save_doc(transport(kv), {"_key": DECLINED, "stacks": [{"id": 3}, "x", {"id": "ok"}]})
    assert list(read_declined(transport(kv))) == ["ok"]


def test_the_document_keeps_the_last_import_the_streaks_and_the_last_runs(hub, es):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    first = import_updates(Local(kv, index), INDEX, "a")
    assert first["state"] == "imported"
    # A check that finds nothing new does not hide the import before it.
    again = import_updates(Local(kv, index), INDEX, "a")
    assert again["state"] == "nothing"
    doc = kv.docs[CHECK]
    assert doc["lastImported"] == {
        "at": first["finishedAt"],
        "added": [],
        "refreshed": ["ES search head"],
        "generation": first["generation"],
    }
    assert doc["lastOkAt"] == again["finishedAt"] and doc["failuresInRow"] == 0
    assert [r["state"] for r in doc["runs"]] == ["nothing", "imported"]
    assert doc["runs"][1]["refreshed"] == 1 and "problem" not in doc["runs"][1]

    class Broken(FakeIndex):
        def search(self, *a, **k):
            raise SearchError("index delvecat_exchange: no permission")

    # Failures that come and go are counted, from the first of them.
    one = import_updates(Local(kv, Broken()), INDEX, "a")
    two = import_updates(Local(kv, Broken()), INDEX, "a")
    doc = kv.docs[CHECK]
    assert two["state"] == "failed" and doc["failuresInRow"] == 2
    assert doc["failingSince"] == one["startedAt"]
    assert "could not look for newer copies" in doc["runs"][0]["problem"]
    # A skipped check (a build running) neither ends the run of failures nor adds to it.
    save_doc(transport(kv), {"_key": "build", "state": "running", "sid": "s9", "user": "carol",
                             "updatedAt": ago(0)})  # fmt: skip
    kv.jobs["s9"] = "RUNNING"
    import_updates(Local(kv, index), INDEX, "a")
    doc = kv.docs[CHECK]
    assert doc["state"] == "skipped" and doc["failuresInRow"] == 2 and doc["skippedInRow"] == 1
    kv.jobs["s9"] = "DONE"
    save_doc(transport(kv), {"_key": "build", "state": "done", "sid": "s9", "user": "carol"})
    import_updates(Local(kv, index), INDEX, "a")
    doc = kv.docs[CHECK]
    assert doc["failuresInRow"] == 0 and doc["skippedInRow"] == 0
    assert "failingSince" not in doc and "skippingSince" not in doc
    assert doc["lastImported"]["at"] == first["finishedAt"]  # still the last import
    assert len(doc["runs"]) == 6
    for _ in range(exchange.MAX_RUNS):
        import_updates(Local(kv, index), INDEX, "a")
    assert len(kv.docs[CHECK]["runs"]) == exchange.MAX_RUNS


def test_a_record_that_cannot_be_read_is_not_written_over(hub, es):
    """The KV store failing to give back the last check's document (a 5xx, a timeout) must
    not reset the record: its streaks, runs, last import and senders."""
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    first = import_updates(Local(kv, index), INDEX, "a")
    assert first["state"] == "imported"

    class Flaky(Local):
        def __init__(self, kv, index, failures):
            super().__init__(kv, index)
            self.failures = failures

        def get(self, path, *a, **k):
            if path.endswith(f"/{CHECK}") and self.failures:
                self.failures -= 1
                raise RuntimeError("HTTP 503")
            return self._t.get(path, *a, **k)

    # Once: read again, and the record goes on.
    import_updates(Flaky(kv, index, 1), INDEX, "a")
    doc = kv.docs[CHECK]
    assert doc["lastImported"]["generation"] == first["generation"]
    assert len(doc["runs"]) == 2
    # Every time: the check fails, and the record is left as it was.
    with pytest.raises(RuntimeError, match="503"):
        import_updates(Flaky(kv, index, 9), INDEX, "a")
    assert kv.docs[CHECK] == doc


def test_what_others_wrote_into_the_record_is_dropped_field_by_field():
    doc = {
        "failuresInRow": "9",
        "skippedInRow": True,
        "lastOkAt": "<script>",
        "failingSince": "2026-12-29T10:07:00+00:00",
        "lastImported": {"at": "2026-12-29T10:07:00+00:00", "added": ["A", 3], "generation": "a b"},
        "runs": [{"state": "imported", "added": -1, "problem": "x" * 999}, {"state": "odd"}, "x"],
    }
    rec = exchange.track_record(doc)
    assert rec == {
        "failuresInRow": 0,
        "skippedInRow": 0,
        "failingSince": "2026-12-29T10:07:00+00:00",
        "lastImported": {"at": "2026-12-29T10:07:00+00:00", "added": ["A"], "refreshed": []},
        "runs": [
            {"state": "imported", "added": 0, "refreshed": 0, "decide": 0, "problem": "x" * 300}
        ],
    }
    assert exchange.track_record(None)["runs"] == []
    odd = {"heldGeneration": "a\nb", "missing": "yes", "newerIncomplete": {"generation": "x;y"}}
    bad = [{"host": 3, "ids": ["a"]}, {"host": "h", "ids": []}, {"host": "h", "ids": ["a"], **odd}]
    assert exchange.senders_of({"senders": bad}) == [{"stack": "a", "ids": ["a"], "host": "h"}]


def test_a_new_stack_two_hosts_send_waits_for_a_decision_not_nothing_new(hub, es, soc):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(soc, now=T2), "soc-sh")
    index.send(export_rows(soc, now=T2), "soc-backup")
    for _ in range(2):  # the full check, then the quick one: both say so
        result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
        assert result["state"] == "nothing"
        assert result["needsDecision"] == ["SOC search head"]
        assert "1 new stack waits for you" in result["message"]
        decide = [r for r in result["reports"] if r["status"] == "decide"]
        assert len(decide) == 1 and "sent by several hosts" in decide[0]["message"]
        assert kv.docs[CHECK]["runs"][0]["decide"] == 1
    assert {i["id"] for i in read_back(kv)["instances"]} == {"hub", "es"}
    # A build's report keeps "skipped": its report has no such status.
    _, reports = exchange.refresh(Local(kv, index), {"instances": []}, INDEX, "a", "hub",
                                  own_ids={"hub"}, import_new=True)  # fmt: skip
    assert [r["status"] for r in reports if "several" in r["message"]] == ["skipped"]
    # Imported by a person from one host: nothing waits any more.
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice",
                 host=offers(index)[0]["host"])  # fmt: skip
    result = import_updates(Local(kv, index), INDEX, "a", import_new=True)
    assert "needsDecision" not in result and "wait" not in result["message"]


def test_the_senders_say_what_each_host_last_sent_and_what_never_finished(hub, es, monkeypatch):
    kv, index = with_es_imported(hub, es)
    held = marks(read_back(kv))["es"]
    import_updates(Local(kv, index), INDEX, "a")
    [sender] = kv.docs[CHECK]["senders"]
    assert sender["stack"] == "ES search head" and sender["host"] == "es-sh"
    assert sender["heldGeneration"] == held["generation"] == sender["generation"]
    assert sender["newestSentAt"] == sender["sentAt"] and "newerIncomplete" not in sender
    # A newer copy that lost a part on the way: noted with when a check first saw it, and
    # that time kept by the checks after it, so the page can tell it never finished.
    rows = export_rows(es, now=T2, part_chars=8192)
    index.send(rows[:-1], "es-sh")
    monkeypatch.setattr(exchange, "_stamp", lambda: "2026-12-29T10:00:00+00:00")
    import_updates(Local(kv, index), INDEX, "a")
    monkeypatch.setattr(exchange, "_stamp", lambda: "2026-12-29T12:00:00+00:00")
    import_updates(Local(kv, index), INDEX, "a")
    [sender] = kv.docs[CHECK]["senders"]
    incomplete = sender["newerIncomplete"]
    assert incomplete["firstSeenAt"] == "2026-12-29T10:00:00+00:00"
    assert incomplete["received"] < incomplete["parts"]
    assert sender["newestSentAt"] == "2026-11-21T03:00:00Z"
    assert sender["heldGeneration"] == held["generation"]
    # The sender's copies gone from the index (aged out): the stack is listed as missing.
    import_updates(Local(kv, FakeIndex()), INDEX, "a")
    [sender] = kv.docs[CHECK]["senders"]
    assert sender["missing"] is True and sender["heldSentAt"] == held["sentAt"]
    # The index not read (a build running): the last senders are kept.
    save_doc(transport(kv), {"_key": "build", "state": "running", "sid": "s9", "user": "carol",
                             "updatedAt": ago(0)})  # fmt: skip
    kv.jobs["s9"] = "RUNNING"
    import_updates(Local(kv, index), INDEX, "a")
    assert kv.docs[CHECK]["senders"] == [sender]


def test_the_command_row_carries_the_streak_the_report_alerts_on(app, monkeypatch, hub, es):  # noqa: F811
    import configparser
    from types import SimpleNamespace

    kv, index = with_es_imported(hub, es)
    mod = app("delvecatimport")

    class Broken(FakeIndex):
        def search(self, *a, **k):
            raise SearchError("no permission")

    monkeypatch.setattr(mod, "HttpTransport", lambda *_a, **_k: Local(kv, Broken()))
    cmd = mod.DelveCatImport()
    cmd.index = INDEX
    cmd._metadata = SimpleNamespace(
        searchinfo=SimpleNamespace(
            sid="1", username="alice", splunkd_uri="https://127.0.0.1:8089", session_key="k"
        )
    )
    rows = [list(cmd.generate())[0] for _ in range(3)]
    assert [r["failures_in_row"] for r in rows] == [1, 2, 3]
    assert rows[-1]["skipped_in_row"] == 0 and rows[-1]["decide"] == 0
    # A check that raises (here the publish fails each time, after a newer copy was found)
    # still returns its row, with the streak, so the alert can fire on it.
    index.send(export_rows(es, now=T2), "es-sh")

    def refuse(*_a, **_k):
        raise RuntimeError("KV store: batch save limit")

    monkeypatch.setattr(exchange, "publish_bundle", refuse)
    monkeypatch.setattr(mod, "HttpTransport", lambda *_a, **_k: Local(kv, index))
    [row] = list(cmd.generate())
    assert row["status"] == "failed" and "batch save limit" in row["message"]
    assert row["failures_in_row"] == 4 and kv.docs[CHECK]["failuresInRow"] == 4
    conf = configparser.ConfigParser(interpolation=None, strict=False)
    conf.optionxform = str
    conf.read(Path(mod.__file__).parent.parent / "default" / "savedsearches.conf")
    report = conf["Licoryx Delvecat - scheduled import"]
    # An alert on the streak, not on each failure, that sends nothing by itself.
    assert report["alert_condition"] == (
        'search failures_in_row>=3 OR kvstore="disabled" OR kvstore="failed"'
    )
    assert report["alert.track"] == "1" and report["actions"] == "" and report["disabled"] == "1"
