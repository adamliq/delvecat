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
from delvecat_ingest.exchange import CHECK, export_rows, import_offer, import_updates, offers
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle, read_published, save_doc
from delvecat_ingest.transport import FixtureTransport, SearchError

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
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(es, now=T2), "es-sh")
    real = exchange.rebuild

    def published_meanwhile(*args, **kwargs):
        publish_bundle(hub, transport(kv), log=lambda _m: None, force=True)
        return real(*args, **kwargs)

    monkeypatch.setattr(exchange, "rebuild", published_meanwhile)
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "skipped" and "published again meanwhile" in result["message"]
    assert {i["id"] for i in read_back(kv)["instances"]} == {"hub"}  # the other one stays
    assert "build" not in kv.docs  # the claim was given back (there was no build status)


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
