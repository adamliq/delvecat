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
from delvecat_ingest.governance import apply_governance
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
    both, _ = combine(adhoc, mark_imported(es, "file es.json.gz", "alice"))
    newer = mark_imported(json.loads(json.dumps(es)), "file es.json.gz", "alice")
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


def test_an_import_never_replaces_this_stacks_own_instances(adhoc, es):
    """A catalog whose instance is one this stack builds itself would replace its objects."""
    both, _ = combine(adhoc, mark_imported(es, "file es.json.gz", "alice"))
    same_name = mark_imported(json.loads(json.dumps(adhoc)), "file other.json.gz", "bob")
    same_name["entities"] = same_name["entities"][:1]
    same_name["edges"] = []
    with pytest.raises(TransferError, match="adhoc, which this stack builds itself"):
        combine(both, same_name)
    # Replacing the whole catalog is still a choice.
    result, _ = combine(both, same_name, mode="replace")
    assert len(result["entities"]) == 1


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


def test_removing_a_stack_takes_out_what_came_with_it(adhoc, es):
    hub = classified(adhoc)
    other = copy.deepcopy(es)
    other["glossary"] = [{"term": "Storefront"}, {"term": "Shared"}]
    other["domains"] = [
        {"name": "Security"},
        {"name": "Parent"},
        {"name": "Child", "parent": "Parent"},
    ]
    es_ids = [e["id"] for e in other["entities"][:3]]
    hub_ids = [e["id"] for e in hub["entities"][:2]]
    other["dataProducts"] = [
        {"name": "ES alerts", "assets": es_ids},
        {"name": "Both", "assets": [*es_ids, *hub_ids]},
    ]
    # An object of this stack uses the domain Child (its parent goes with it), and a term.
    hub["entities"][0].setdefault("annotations", {}).update(
        domain="Child", glossaryTerms=["shared"]
    )
    kv = FakeKV()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    import_catalog(transport(kv), other, "combine", "alice", "file es.json.gz")
    both = read_back(kv)
    assert both["instances"][1]["imported"]["defines"]["glossary"] == ["Shared", "Storefront"]
    assert any(r.startswith("es:") for r in roles_with_access(both))
    remove_instance(transport(kv), "es", "bob", now=T2)
    back = read_back(kv)
    ids = {e["id"] for e in back["entities"]}
    # Governance no longer lists the stack's roles or users.
    for e in back["entities"]:
        access = (e.get("governance") or {}).get("access") or {}
        assert set(access.get("roles", []) + access.get("users", [])) <= ids, e["id"]
    # The removal is a change like any other, and the import's changes go to the history.
    changes = back["changes"]
    assert changes["added"] == [] and changes["modified"] == []
    assert {r["id"] for r in changes["removed"]} == {
        e["id"] for e in other["entities"] if e["type"] != "adhocSearch"
    }
    assert back["generatedAt"] == stamp(T2)
    assert back["changeHistory"][0]["generatedAt"] == both["generatedAt"]
    assert all(e["version"] == 1 for e in back["entities"])
    # What only that stack defined goes, unless an object left uses it.
    assert [t["term"] for t in back["glossary"]] == ["Shared"]
    assert sorted(d["name"] for d in back["domains"]) == ["Child", "Parent"]
    assert back["dataProducts"] == [{"name": "Both", "assets": sorted(hub_ids)}]
    # A build after keeps none of it.
    again = build(json.loads(json.dumps(back)), instance="adhoc", at=T3)
    assert "glossary" not in again and "dataProducts" not in again


def test_importing_a_stack_again_takes_its_new_definitions(adhoc, es):
    older = {**es, "glossary": [{"term": "Old"}], "domains": [{"name": "Gone"}]}
    both, _ = combine(adhoc, mark_imported(older, "file es.json.gz", "alice"))
    newer = {**es, "glossary": [{"term": "New"}]}
    again, _ = combine(both, mark_imported(newer, "file es.json.gz", "alice"))
    assert [t["term"] for t in again["glossary"]] == ["New"] and "domains" not in again


# --- a build on a stack with imported stacks: what carries over ---------------------------

T0, T1, T2, T3 = (datetime(2026, 11, d, 3, 0, tzinfo=timezone.utc) for d in (1, 2, 3, 4))
# A search head alone (not rsyslog: it reads the machine's files).
NO_INDEXES = {p for p in EXTRACTORS if p not in ("indexes", "fields", "rsyslog")}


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


def classified(bundle):
    """A stack built with annotations classifying its indexes (as a CLI build does)."""
    out = copy.deepcopy(bundle)
    for e in out["entities"]:
        if e["type"] == "index":
            e["annotations"] = {"classifications": ["PII"]}
    out["classifications"] = [{"name": "PII", "sensitive": True}]
    apply_governance(out)
    return json.loads(json.dumps(out))


def roles_with_access(catalog, ids=None):
    return {
        r
        for e in catalog["entities"]
        if ids is None or e["id"] in ids
        for r in ((e.get("governance") or {}).get("access") or {}).get("roles", [])
    }


def test_a_classified_imported_stack_is_not_modified_by_builds_here(es):
    hub = json.loads(json.dumps(build(None)))
    catalog, _ = combine(hub, mark_imported(classified(es), "file es.json.gz", "alice"), now=T1)
    catalog = json.loads(json.dumps(catalog))
    governed = {
        e["id"] for e in catalog["entities"] if e["instance"] == "es" and e.get("governance")
    }
    # Its access now includes this stack's roles too (worked out by the merge).
    assert "hub:role:admin" in roles_with_access(catalog, governed)
    for at in (T2, T3):
        catalog = json.loads(json.dumps(build(catalog, at=at)))
        changes = catalog["changes"]
        assert (changes["added"], changes["removed"], changes["modified"]) == ([], [], [])
        assert all(e["version"] == 1 for e in catalog["entities"])
    assert governed <= {e["id"] for e in catalog["entities"] if e.get("governance")}


def test_daily_refreshes_of_imported_stacks_leave_a_classified_one_unchanged(es):
    from delvecat_ingest.exchange import export_rows, fetch, offers
    from delvecat_ingest.exchange import refresh as refresh_from

    from .test_exchange import FakeIndex

    days = [datetime(2026, 11, d, 3, 0, tzinfo=timezone.utc) for d in range(1, 8)]
    idx = build_here(FixtureTransport(FIXTURE), "idx", "Indexers", generated_at=days[0])
    index = FakeIndex()
    index.send(export_rows(idx, now=days[0]), "idx-host")
    hub = json.loads(json.dumps(build(None)))
    catalog, _ = combine(hub, mark_imported(classified(es), "file es.json.gz", "alice"), now=T1)
    offer = offers(index)[0]
    marker = {"index": "delvecat_exchange", "host": "idx-host"}
    marker.update(generation=offer["generation"], sentAt=offer["sentAt"])
    copy_ = fetch(index, "delvecat_exchange", offer)
    catalog, _ = combine(catalog, mark_imported(copy_, "index", "alice", marker), now=days[2])
    catalog = json.loads(json.dumps(catalog))
    versions = {e["id"]: e["version"] for e in catalog["entities"]}
    for day in days[3:]:
        index.send(export_rows(idx, now=day), "idx-host")  # the same stack, a new copy daily
        bundle = build_here(
            FixtureTransport(FIXTURE), "hub", "hub", previous=catalog, generated_at=day
        )
        kept, _ = imports_kept(catalog, bundle)

        def refresh(k):
            return refresh_from(index, k, "delvecat_exchange", "sched", "hub")

        catalog, reports = rebuild(catalog, bundle, kept, refresh, now=day)
        assert any(r.get("status") == "ok" for r in reports)
        catalog = json.loads(json.dumps(catalog))
        modified = catalog["changes"]["modified"]
        assert modified == [], modified
    assert {e["id"]: e["version"] for e in catalog["entities"]} == versions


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
    # The status it found, given back as failed: the build taken for ended cannot go on.
    assert (kv.docs["build"]["sid"], kv.docs["build"]["state"]) == ("live", "failed")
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


def test_an_import_says_how_far_it_is_in_the_status_document(adhoc, es, monkeypatch):
    import httpx

    from delvecat_ingest.publish import Claim
    from delvecat_ingest.transport import HttpTransport, publish_allowlist

    monkeypatch.setattr(Claim, "PROGRESS_EVERY", 0.0)  # every step saved, to see them all
    kv = FakeKV()
    publish_bundle(adhoc, transport(kv), log=lambda _m: None, part_chars=50_000)
    seen: list[tuple[int, str]] = []

    def watched(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path.endswith("/batch_save"):
            for d in json.loads(req.content):
                if d.get("_key") == "build" and d.get("progress"):
                    seen.append((d["progress"]["percent"], d["progress"]["stage"]))
        return kv(req)

    t = HttpTransport(
        "https://sh:8089",
        "tok",
        backoff=0,
        http_transport=httpx.MockTransport(watched),
        allowed_writes=publish_allowlist("delvecat", "delvecat_catalog"),
    )
    import_catalog(t, es, "combine", "alice", "stack es:8089")
    percents = [p for p, _ in seen]
    assert percents == sorted(percents) and percents[0] <= 2 and percents[-1] >= 95
    stages = " | ".join(s for _, s in seen)
    for step in ("reading this stack's catalog (part 1 of", "combining", "writing the catalog"):
        assert step in stages
    # Once done, the status is the last build's again: no progress left behind.
    assert "progress" not in (kv.docs.get("build") or {})


def test_a_build_with_nothing_imported_publishes_what_the_allowed_hosts_add(es):
    hub = build(None)
    bundle = build_here(FixtureTransport(FIXTURE), "hub", "hub", previous=hub, generated_at=T1)
    imported, _ = imports_kept(hub, bundle)
    assert imported == set()
    # Nothing added: this stack's catalog as built.
    same, reports = rebuild(hub, bundle, imported, lambda k: (k, [{"status": "skipped"}]), now=T1)
    assert same is bundle and reports == [{"status": "skipped"}]
    added = mark_imported(es, "index x, sent by es-sh", "scheduled build")
    catalog, reports = rebuild(hub, bundle, imported, lambda k: (added, []), now=T1)
    assert sorted(i["id"] for i in catalog["instances"]) == ["es", "hub"]
    assert own(catalog) and own(catalog, "es")
