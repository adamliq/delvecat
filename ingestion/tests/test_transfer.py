"""Moving a catalog between stacks: read a file or another stack, combine or replace,
publish to this stack's app."""

from __future__ import annotations

import base64
import copy
import gzip
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest.connectors.splunk import EXTRACTORS
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import Busy, publish_bundle, save_doc
from delvecat_ingest.transfer import (
    TransferError,
    combine,
    decode_upload,
    fetch_remote,
    import_catalog,
    imports_kept,
    mark_imported,
    parse_catalog,
    rebuild,
    remove_instance,
    without_instances,
)
from delvecat_ingest.transport import FixtureTransport, WriteAttemptError

from .test_publish import FakeKV, read_back, transport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


@pytest.fixture(scope="module")
def adhoc():
    return build_here(FixtureTransport(FIXTURE), "adhoc", "Ad hoc search head")


@pytest.fixture(scope="module")
def es():
    return build_here(FixtureTransport(FIXTURE), "es", "ES search head")


def test_reads_json_and_gzip_and_refuses_the_rest(adhoc):
    raw = json.dumps(adhoc).encode()
    assert parse_catalog(raw)["instances"][0]["id"] == "adhoc"
    assert parse_catalog(gzip.compress(raw))["instances"][0]["id"] == "adhoc"
    assert parse_catalog(decode_upload(base64.b64encode(gzip.compress(raw)).decode()))
    sharded = json.dumps({**adhoc, "shards": [{}]}).encode()
    cases = [(b"not json", "not JSON"), (b'{"a": 1}', "schemaVersion")]
    cases += [(b"\x1f\x8bnope", "gzip"), (sharded, "shard")]
    for bad, why in cases:
        with pytest.raises(TransferError, match=why):
            parse_catalog(bad)
    with pytest.raises(TransferError, match="base64"):
        decode_upload("%%%")


def test_combine_keeps_both_stacks(adhoc, es):
    result, summary = combine(adhoc, es)
    assert {i["id"] for i in result["instances"]} == {"adhoc", "es"}
    assert len(result["entities"]) == len(adhoc["entities"]) + len(es["entities"])
    assert summary["keptInstances"] == ["adhoc"] and summary["replacedInstances"] == []
    assert summary["before"] == len(adhoc["entities"]) and summary["after"] == len(
        result["entities"]
    )


def test_importing_the_same_stack_again_replaces_it(adhoc, es):
    both, _ = combine(adhoc, es)
    newer = json.loads(json.dumps(es))
    newer["entities"] = newer["entities"][:10]
    newer_ids = {e["id"] for e in newer["entities"]}
    newer["edges"] = [x for x in newer["edges"] if x["from"] in newer_ids and x["to"] in newer_ids]
    result, summary = combine(both, newer)
    assert summary["replacedInstances"] == ["es"]
    es_now = [e for e in result["entities"] if e["instance"] == "es"]
    assert {e["id"] for e in es_now} == newer_ids
    assert len([e for e in result["entities"] if e["instance"] == "adhoc"]) == len(
        adhoc["entities"]
    )
    # No relationship points at an object that is gone.
    ids = {e["id"] for e in result["entities"]}
    assert all(x["from"] in ids and x["to"] in ids for x in result["edges"])


def test_replace_and_first_import(adhoc, es):
    result, summary = combine(adhoc, es, "replace")
    assert [i["id"] for i in result["instances"]] == ["es"] and summary["mode"] == "replace"
    result, _ = combine(None, es)
    assert result is es
    with pytest.raises(TransferError, match="redacted"):
        combine(adhoc, {**es, "redaction": {"profile": "public"}})


def test_without_instances_drops_their_edges_and_reports(adhoc, es):
    both, _ = combine(adhoc, es)
    left = without_instances(both, {"es"})
    assert {i["id"] for i in left["instances"]} == {"adhoc"}
    assert all(e["instance"] == "adhoc" for e in left["entities"])
    assert all(r.get("instance") != "es" for r in left["ingestionReport"])


def test_import_publishes_to_this_stack(adhoc, es):
    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), log=lambda _m: None)
    summary = import_catalog(transport(kv), es, "combine", "alice", "stack es:8089")
    back = read_back(kv)
    assert {i["id"] for i in back["instances"]} == {"adhoc", "es"}
    assert kv.docs["current"]["publishedBy"] == "alice"
    assert kv.docs["current"]["importedFrom"] == "stack es:8089"
    assert summary["after"] == len(back["entities"])


def test_reading_another_stack_only_reads(es):
    remote_kv = FakeKV()
    publish_bundle(es, transport(remote_kv), log=lambda _m: None)
    before = len(remote_kv.requests)
    got = fetch_remote(transport(remote_kv, writes=False))
    assert got["instances"][0]["id"] == "es"
    assert all(m == "GET" for m, _ in remote_kv.requests[before:])
    # The remote transport cannot write, even by mistake.
    with pytest.raises(WriteAttemptError):
        publish_bundle(
            {**es, "generatedAt": "2027-01-01T00:00:00Z"},
            transport(remote_kv, writes=False),
            log=lambda _m: None,
        )


def test_other_stack_without_catalog_or_access():
    with pytest.raises(TransferError, match="no published catalog"):
        fetch_remote(transport(FakeKV(), writes=False))
    with pytest.raises(TransferError, match="delvecat_user"):
        fetch_remote(transport(FakeKV(status=403), writes=False))


def test_imports_are_marked_so_builds_keep_only_them(adhoc, es):
    from delvecat_ingest.transfer import imported_instances

    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), log=lambda _m: None)
    import_catalog(transport(kv), es, "combine", "alice", "file es.json.gz")
    back = read_back(kv)
    marks = {i["id"]: i.get("imported") for i in back["instances"]}
    assert marks["adhoc"] is None
    assert marks["es"]["from"] == "file es.json.gz" and marks["es"]["by"] == "alice"
    # A build on this stack (new instance id or not) keeps es, never its own old copy.
    assert imported_instances(back, {"adhoc-renamed"}) == {"es"}
    assert imported_instances(back, {"es"}) == set()


def test_remove_an_imported_stack(adhoc, es):
    from delvecat_ingest.transfer import remove_instance

    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), log=lambda _m: None)
    import_catalog(transport(kv), es, "combine", "alice", "file es.json.gz")
    out = remove_instance(transport(kv), "es", "bob")
    assert out["removed"] == "es" and [i["id"] for i in out["instances"]] == ["adhoc"]
    assert {i["id"] for i in read_back(kv)["instances"]} == {"adhoc"}
    assert kv.docs["current"]["removedInstance"] == "es"
    # Only imported stacks can be removed, and never the last one.
    with pytest.raises(TransferError, match="built here"):
        remove_instance(transport(kv), "adhoc", "bob")
    with pytest.raises(TransferError, match="No instance"):
        remove_instance(transport(kv), "nope", "bob")


# --- a build on a stack with imported stacks: what carries over ---------------------------

T0, T1, T2, T3 = (datetime(2026, 11, d, 3, 0, tzinfo=timezone.utc) for d in (1, 2, 3, 4))
NO_INDEXES = {p for p in EXTRACTORS if p not in ("indexes", "fields")}  # a search head alone


def stamp(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def build(previous, instance="hub", at=T0, parts=None):
    """This stack built in Splunk (| delvecatbuild), imported stacks kept."""
    bundle = build_here(
        FixtureTransport(FIXTURE),
        instance,
        instance,
        previous=previous,
        parts=parts,
        generated_at=at,
    )
    imported, _ = imports_kept(previous, bundle)
    return rebuild(previous, bundle, imported, now=at)[0]


def own(catalog, instance="hub"):
    return {e["id"]: e for e in catalog["entities"] if e["instance"] == instance}


def test_a_build_keeps_this_stacks_history_when_imported_stacks_are_kept(es):
    hub = build(None)
    catalog, _ = combine(hub, mark_imported(es, "file es.json.gz", "alice"), now=T1)
    assert stamp(T1) == catalog["generatedAt"]
    again = build(catalog, at=T2)
    changes = again["changes"]
    # Unchanged: nothing added, removed or modified, though imported stacks are kept.
    assert (changes["added"], changes["removed"], changes["modified"]) == ([], [], [])
    assert changes["previousGeneratedAt"] == stamp(T1)
    before, now = own(hub), own(again)
    assert set(now) == set(before)
    assert all(e["version"] == before[i]["version"] for i, e in now.items())
    assert {e["firstSeenAt"] for e in now.values()} == {stamp(T0)}
    since = {c["since"] for e in now.values() for c in (e.get("health") or {}).get("checks", [])}
    assert since == {stamp(T0)}  # findings seen since the first build
    # The history goes on: the import's changes come before this build's.
    assert [h["generatedAt"] for h in again["changeHistory"]] == [stamp(T1)]
    assert {i.split(":", 1)[0] for i in again["changeHistory"][0]["added"]} == {"es"}
    assert [h["at"] for h in again["healthHistory"]][-3:] == [stamp(T0), stamp(T1), stamp(T2)]
    assert all(e["version"] == 1 for e in again["entities"] if e["instance"] == "es")

    # A finding the previous catalog had and this build has not: fixed.
    noted = copy.deepcopy(again)
    target = next(e for e in noted["entities"] if e["instance"] == "hub" and e.get("health"))
    target["health"]["checks"].append(
        {"check": "testCheck", "status": "warning", "message": "x", "since": stamp(T0)}
    )
    third = build(noted, at=T3)
    fixed = [r for r in third.get("resolvedFindings", []) if r["check"] == "testCheck"]
    assert [(r["id"], r["how"], r["since"]) for r in fixed] == [(target["id"], "fixed", stamp(T0))]
    assert [h["generatedAt"] for h in third["changeHistory"]] == [stamp(T2), stamp(T1)]


def test_an_import_keeps_the_history(adhoc, es):
    first = {
        **copy.deepcopy(adhoc),
        "changes": {
            "previousGeneratedAt": "2026-10-01T00:00:00Z",
            "added": [],
            "removed": [],
            "modified": [],
        },
        "changeHistory": [{"x": 1}],
    }
    result, _ = combine(first, mark_imported(es, "file es.json.gz", "alice"))
    assert result["changeHistory"][0]["generatedAt"] == adhoc["generatedAt"]
    assert result["changeHistory"][1] == {"x": 1}


def test_a_build_drops_the_references_of_the_build_it_replaces(es):
    catalog, _ = combine(build(None), mark_imported(es, "file es.json.gz", "alice"), now=T1)
    # An earlier build of this stack granted acme_soc the web index: not any more.
    stale = {
        "known": "hub:role:acme_soc",
        "edgeType": "grantsAccess",
        "target": {"type": "index", "name": "web", "pattern": True},
        "knownIsFrom": True,
        "origin": "config",
    }
    catalog["references"] = [*catalog["references"], stale]
    second = build(catalog, at=T2)
    third = build(second, at=T3)
    for c in (second, third):
        grants = {x["to"] for x in c["edges"] if x["from"] == "hub:role:acme_soc"}
        assert not grants & {"hub:index:web", "es:index:web"}
        assert stale not in c["references"]
    # Each build's references once: as many as the two stacks' own, build after build.
    assert len(second["references"]) == len(third["references"])
    assert len(third["references"]) == len(build(None)["references"]) + len(es["references"])


def test_without_instances_drops_their_open_references(adhoc, es):
    both, _ = combine(adhoc, mark_imported(es, "file es.json.gz", "alice"))
    left = without_instances(both, {"es"})
    assert left["references"] and all(r["known"].startswith("adhoc:") for r in left["references"])


def test_folding_a_stub_of_this_stack_is_undone_before_a_build_folds_again():
    """This search head sees the indexes in data only; the imported stack configures them."""
    hub = build(None, parts=NO_INDEXES)
    idx = build_here(FixtureTransport(FIXTURE), "idx", "Indexers", parts={"indexes"})
    catalog, _ = combine(hub, mark_imported(idx, "file idx.json.gz", "alice"), now=T1)
    audit = {e["id"]: e for e in catalog["entities"]}["idx:index:_audit"]
    assert "hub:index:_audit" not in {e["id"] for e in catalog["entities"]}  # folded
    for n, at in enumerate((T2, T3)):
        catalog = build(catalog, at=at, parts=NO_INDEXES)
        now = {e["id"]: e for e in catalog["entities"]}["idx:index:_audit"]
        assert now["usage"] == audit["usage"], n  # not added up build after build
        assert catalog["changes"]["added"] == [] and catalog["changes"]["removed"] == []
    # Observations come from the latest build, not the first one folded.
    fresh = build_here(
        FixtureTransport(FIXTURE), "hub", "hub", previous=catalog, parts=NO_INDEXES, generated_at=T3
    )
    stub = next(e for e in fresh["entities"] if e["id"] == "hub:index:_audit")
    stub["properties"]["observed"]["dailyEvents"]["counts"][-1] = 7
    newer, _ = rebuild(catalog, fresh, {"idx"}, now=T3)
    now = {e["id"]: e for e in newer["entities"]}["idx:index:_audit"]
    assert now["properties"]["observed"]["dailyEvents"]["counts"][-1] == 7
    # This stack's own part, taken out, has its stubs back as it built them; folded or
    # not, a build compares them with what it had: first seen at the first build.
    mine = without_instances(newer, {"idx"})
    assert {e["id"]: e for e in mine["entities"]}["hub:index:_audit"] == stub
    assert stub["firstSeenAt"] == stamp(T0) and stub["version"] == 1


def test_folding_an_imported_stub_survives_a_build_of_the_index_it_went_into():
    """The imported search head sees the indexes in data only; this stack configures them."""
    sh2 = build_here(FixtureTransport(FIXTURE), "sh2", "Search head 2", parts=NO_INDEXES)
    catalog, _ = combine(build(None), mark_imported(sh2, "file sh2.json.gz", "alice"), now=T1)

    def links(c):
        by = {e["id"]: e for e in c["entities"]}
        return {
            (x["from"], x["type"], x["to"])
            for x in c["edges"]
            if x["from"].startswith("sh2:") and by[x["to"]]["type"] == "index"
        }

    first = links(catalog)
    assert len(first) > 100 and all(t.startswith("hub:index:") for _, _, t in first)
    for at in (T2, T3):
        catalog = build(catalog, at=at)
        assert links(catalog) == first
    # Taking this stack out gives the imported one back as it was built: its stubs, and
    # their relationships.
    alone = without_instances(catalog, {"hub"})
    assert {e["id"] for e in alone["entities"]} == {e["id"] for e in sh2["entities"]}
    assert {(x["from"], x["type"], x["to"]) for x in alone["edges"]} == {
        (x["from"], x["type"], x["to"]) for x in sh2["edges"]
    }
    assert "folded" not in alone


def test_removing_an_imported_stack_unfolds_what_went_into_it():
    hub = build(None, parts=NO_INDEXES)
    idx = build_here(FixtureTransport(FIXTURE), "idx", "Indexers", parts={"indexes"})
    kv = FakeKV()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    import_catalog(transport(kv), idx, "combine", "alice", "file idx.json.gz")
    assert "hub:index:_audit" not in {e["id"] for e in read_back(kv)["entities"]}
    remove_instance(transport(kv), "idx", "bob")
    back = read_back(kv)
    assert {e["id"] for e in back["entities"]} == {e["id"] for e in hub["entities"]}
    assert {(x["from"], x["type"], x["to"]) for x in back["edges"]} == {
        (x["from"], x["type"], x["to"]) for x in hub["edges"]
    }


def test_what_a_build_keeps(adhoc, es):
    both, _ = combine(adhoc, mark_imported(es, "file es.json.gz", "alice"))
    assert imports_kept(both, adhoc) == ({"es"}, None)
    assert imports_kept(both, adhoc, keep=False) == (
        set(),
        "keepimported=false builds this stack alone",
    )
    assert "redacted" in imports_kept(both, {**adhoc, "redaction": {"profile": "internal"}})[1]
    assert imports_kept(adhoc, adhoc) == (set(), None)  # nothing imported
    assert imports_kept(None, adhoc) == (set(), None)


# --- imports and removals take their turn -------------------------------------------------


def running_build(kv, sid="live", job="RUNNING"):
    save_doc(
        transport(kv),
        {
            "_key": "build",
            "state": "running",
            "sid": sid,
            "user": "carol",
            "startedAt": "2026-11-29T00:00:00+00:00",
            "updatedAt": "2026-11-29T00:00:00+00:00",
        },
    )
    kv.jobs.pop(sid, None)
    if job:
        kv.jobs[sid] = job


def test_imports_and_removals_wait_for_a_build(adhoc, es):
    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), log=lambda _m: None)
    import_catalog(transport(kv), es, "combine", "alice", "file es.json.gz")
    running_build(kv)
    pointer = dict(kv.docs["current"])
    with pytest.raises(Busy, match="a build started by carol is still running"):
        import_catalog(transport(kv), es, "combine", "alice", "file es.json.gz")
    with pytest.raises(Busy, match="still running"):
        remove_instance(transport(kv), "es", "bob")
    assert kv.docs["current"] == pointer
    # A build whose search was cancelled or died holds nothing: no waiting for the next one.
    running_build(kv, job=None)
    seen = []
    kv.on_write = lambda key: seen.append((kv.docs.get("build") or {}).get("state"))
    remove_instance(transport(kv), "es", "bob")
    kv.on_write = None
    assert "importing" in seen  # held while it wrote
    assert kv.docs["build"]["sid"] == "live"  # the status it found, given back
    assert {i["id"] for i in read_back(kv)["instances"]} == {"adhoc"}


def test_an_import_refuses_a_catalog_here_it_cannot_read(adhoc, es):
    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), part_chars=20_000, log=lambda _m: None)
    gen = kv.docs["current"]["generation"]
    del kv.docs[f"{gen}-1"]  # left so by overlapping publishes
    with pytest.raises(TransferError, match="cannot be read whole .*part 2 of .* missing.*Replace"):
        import_catalog(transport(kv), es, "combine", "alice", "file es.json.gz")
    assert kv.docs["current"]["generation"] == gen  # not the imported stack alone
    with pytest.raises(TransferError, match="cannot be read whole"):
        remove_instance(transport(kv), "es", "bob")
    import_catalog(transport(kv), es, "replace", "alice", "file es.json.gz")
    assert [i["id"] for i in read_back(kv)["instances"]] == ["es"]
