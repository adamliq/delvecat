import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest.bundle import load_bundle, validate
from delvecat_ingest.cli import main
from delvecat_ingest.connectors import splunk
from delvecat_ingest.merge import MergeError, merge_bundles

HERE = Path(__file__).parent
RECORDED = HERE / "fixtures" / "splunk-9.4-dev"
APPS = HERE.parents[1] / "deploy" / "deployment-apps"
BRUTE = "acme:correlationSearch:DA-ESS-ContentUpdate/ESCU - Brute Force Access Behavior Detected"
HOURLY = "acme:savedSearch:acme_web/Web - Hourly Status Summary"


def build(out: Path, *args: str) -> Path:
    assert main(["build", "--out", str(out), *args]) == 0
    return out


@pytest.fixture(scope="module")
def parts(tmp_path_factory):
    d = tmp_path_factory.mktemp("parts")
    # Not rsyslog: it reads this machine's files.
    no_indexes = ",".join(n for n in splunk.EXTRACTORS if n not in ("indexes", "fields", "rsyslog"))
    return {
        # a search head without the indexes: they are configured on the indexers
        "sh": build(
            d / "sh.json",
            "--fixtures",
            str(RECORDED),
            "--instance",
            "acme",
            "--only",
            no_indexes,
            "--products",
            "dbConnect,stream,enterpriseSecurity",
        ),
        "idx": build(
            d / "idx",
            "--fixtures",
            str(RECORDED),
            "--instance",
            "acme-idx",
            "--only",
            "serverInfo,indexes",
            "--products",
            "none",
            "--shard",
        ),
        "ds": build(
            d / "ds.json",
            "--fixtures",
            str(RECORDED),
            "--instance",
            "acme-ds",
            "--only",
            "serverInfo",
            "--products",
            "deploymentServer",
            "--deployment-apps-dir",
            str(APPS),
        ),
        "soar": build(
            d / "soar.json",
            "--instance",
            "soar",
            "--soar-fixtures",
            str(HERE / "fixtures" / "soar-sample"),
        ),
    }


@pytest.fixture(scope="module")
def merged(parts, tmp_path_factory):
    d = tmp_path_factory.mktemp("m")
    ann = d / "annotations"
    ann.mkdir()
    # annotation ids include the instance: the web index now lives on the indexers
    (ann / "pii.yaml").write_text(
        "annotations:\n  - id: acme-idx:index:web\n    classifications: [PII.IPAddress]\n"
    )
    out = d / "merged.json"
    assert (
        main(
            [
                "merge",
                *(str(p) for p in parts.values()),
                "--annotations",
                str(ann),
                "--strict",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    return load_bundle(out)


def edges(b, frm=None, to=None):
    return {
        (e["from"], e["type"], e["to"])
        for e in b["edges"]
        if (frm is None or e["from"] == frm) and (to is None or e["to"] == to)
    }


def test_parts_alone(parts):
    sh = {e["id"]: e for e in load_bundle(parts["sh"])["entities"]}
    stub = sh["acme:index:web"]  # seen by the search head's tstats and license searches
    assert set(stub["properties"]) == {"observed"}
    ds = load_bundle(parts["ds"])
    assert {r["target"]["name"] for r in ds["references"]} >= {"os", "web"}


def test_merged_bundle_is_valid_and_reports(merged):
    assert validate(merged) == []
    assert [i["id"] for i in merged["instances"]] == ["acme", "acme-idx", "acme-ds", "soar"]
    assert [m["source"] for m in merged["mergedFrom"]] == ["sh.json", "idx", "ds.json", "soar.json"]
    report = next(r for r in merged["ingestionReport"] if r["connector"] == "merge")
    assert report["counts"]["crossInstanceEdges"] > 10
    assert report["counts"]["foldedIndexes"] >= 5
    assert {
        r.get("instance") for r in merged["ingestionReport"] if r["connector"].startswith("splunk.")
    } == {"acme", "acme-idx", "acme-ds"}


def test_search_head_stubs_fold_into_indexer_indexes(merged):
    by = {e["id"]: e for e in merged["entities"]}
    assert "acme:index:web" not in by
    web = by["acme-idx:index:web"]
    assert web["properties"]["datatype"] == "event"  # configuration from the indexer
    assert web["properties"]["observed"]["dailyEvents"]  # observation from the search head
    assert (HOURLY, "reads", "acme-idx:index:web") in edges(merged, frm=HOURLY)
    assert (HOURLY, "writes", "acme-idx:index:summary_web") in edges(merged, frm=HOURLY)
    legacy = by["acme:savedSearch:search/Legacy - Proxy Categories"]
    assert "index:legacy_proxy" in legacy["lineage"]["unresolved"]  # still truly missing


def test_role_patterns_cover_remote_indexes_and_governance(merged):
    granted = {
        t
        for _, _, t in edges(merged, frm="acme:role:acme_web_analyst")
        if t.startswith("acme-idx:index:")
    }
    assert {"acme-idx:index:web", "acme-idx:index:summary_web"} <= granted
    web = next(e for e in merged["entities"] if e["id"] == "acme-idx:index:web")
    assert "acme:user:mpatel" in web["governance"]["access"]["users"]


def test_deployment_and_soar_links(merged):
    client = "acme-ds:deploymentClient:CD93342B-03EB-4531-8E8B-E9D3D89DD71F"  # uf-linux-01
    assert (client, "feeds", "acme:host:uf-linux-01") in edges(merged, frm=client)
    feeding_os = {f for f, _, _ in edges(merged, to="acme-idx:index:os")}
    assert any(f.startswith("acme-ds:input:acme_linux_inputs") for f in feeding_os)
    assert (BRUTE, "triggers", "soar:soarLabel:brute_force") in edges(merged, frm=BRUTE)


def test_same_machine_across_the_parts_of_a_deployment(parts, merged):
    """A deployment server built on its own, merged or imported, is the same deployment as
    the search head: its client is linked to the host and forwarder of that name."""
    client = "acme-ds:deploymentClient:CD93342B-03EB-4531-8E8B-E9D3D89DD71F"
    same = {(f, t) for f, ty, t in edges(merged) if ty == "sameMachine"}
    assert (client, "acme:host:uf-linux-01") in same
    assert ("acme:forwarder:uf-linux-01", client) in same
    ds = load_bundle(parts["ds"])
    ds["instances"] = [{**i, "imported": {"from": "ds.json"}} for i in ds["instances"]]
    again = merge_bundles([("sh", load_bundle(parts["sh"])), ("ds", ds)])
    assert (client, "sameMachine", "acme:host:uf-linux-01") in edges(again)
    assert (client, "feeds", "acme:host:uf-linux-01") in edges(again)


def test_merge_then_redact(parts, tmp_path, monkeypatch):
    monkeypatch.setenv("DELVECAT_REDACT_SALT", "t")
    out = tmp_path / "pub.json"
    assert (
        main(
            [
                "merge",
                *(str(p) for p in parts.values()),
                "--redact-profile",
                "public",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    text = out.read_text()
    assert "uf-linux-01" not in text and "mpatel" not in text
    assert "references" not in json.loads(text)
    # a redacted bundle cannot be merged again
    assert main(["merge", str(out), str(parts["soar"]), "--out", str(tmp_path / "x.json")]) == 2


def unit(instance, entities, edges=(), refs=()):
    return {
        "schemaVersion": "0.1.2",
        "generatedAt": "2026-01-01T00:00:00Z",
        "generator": {"name": "t", "version": "0"},
        "instances": [{"id": instance, "name": instance, "kind": "splunkEnterprise"}],
        "entities": entities,
        "edges": list(edges),
        "references": list(refs),
        "ingestionReport": [],
    }


def ent(eid, **kw):
    _, type_, name = eid.split(":", 2)
    return {
        "id": eid,
        "type": type_,
        "name": name,
        "product": "splunk",
        "instance": eid.split(":")[0],
        **kw,
    }


def ref(known, type_, name):
    return {
        "known": known,
        "edgeType": "reads",
        "target": {"type": type_, "name": name},
        "knownIsFrom": True,
        "origin": "spl",
    }


def test_broken_reference_fixed_by_another_instance():
    idx = unit("idx", [ent("idx:index:web", properties={"datatype": "event"})])
    sh = unit(
        "sh",
        [ent("sh:savedSearch:a/s", app="a", lineage={"unresolved": ["index:web", "lookup:gone"]})],
        refs=[ref("sh:savedSearch:a/s", "index", "web")],
    )
    m = merge_bundles([("idx", idx), ("sh", sh)])
    s = next(e for e in m["entities"] if e["id"] == "sh:savedSearch:a/s")
    assert s["lineage"] == {"unresolved": ["lookup:gone"]}
    assert ("sh:savedSearch:a/s", "reads", "idx:index:web") in edges(m)
    report = next(r for r in m["ingestionReport"] if r["connector"] == "merge")
    assert report["counts"]["openReferences"] == 0  # resolved, and not a pattern
    # Kept all the same, so that the link comes back when idx is built again.
    assert m["references"] == [ref("sh:savedSearch:a/s", "index", "web")]
    from delvecat_ingest.transfer import without_instances

    rebuilt = unit("idx", [ent("idx:index:web", properties={"datatype": "event"})])
    again = merge_bundles([("sh", without_instances(m, {"idx"})), ("idx", rebuilt)])
    assert ("sh:savedSearch:a/s", "reads", "idx:index:web") in edges(again)


def test_unused_cleared_when_another_instance_uses_it():
    idx = unit(
        "idx",
        [
            ent(
                "idx:index:web",
                properties={"datatype": "event"},
                usage={"unused": True, "reason": "x"},
            )
        ],
    )
    sh = unit(
        "sh", [ent("sh:savedSearch:a/s", app="a")], refs=[ref("sh:savedSearch:a/s", "index", "web")]
    )
    m = merge_bundles([("idx", idx), ("sh", sh)])
    web = next(e for e in m["entities"] if e["id"] == "idx:index:web")
    assert "unused" not in web["usage"]
    counts = next(r for r in m["ingestionReport"] if r["connector"] == "merge")["counts"]
    assert counts["noLongerUnused"] == 1


def test_ambiguous_stubs_are_left_alone():
    a = unit("a", [ent("a:index:web", properties={"datatype": "event"})])
    b = unit("b", [ent("b:index:web", properties={"datatype": "event"})])
    sh = unit("sh", [ent("sh:index:web", properties={"observed": {"eventCount": 1}})])
    m = merge_bundles([("a", a), ("b", b), ("sh", sh)])
    assert {e["id"] for e in m["entities"]} == {"a:index:web", "b:index:web", "sh:index:web"}


def test_merge_errors_and_versions():
    a = unit("a", [ent("a:index:x")])
    with pytest.raises(MergeError, match="at least two"):
        merge_bundles([("a", a)])
    with pytest.raises(MergeError, match="appears in both"):
        merge_bundles([("a", a), ("a2", copy.deepcopy(a))])
    red = unit("b", [ent("b:index:y")])
    red["redaction"] = {"profile": "public"}
    with pytest.raises(MergeError, match="redacted"):
        merge_bundles([("a", a), ("b", red)])
    b = unit("b", [ent("b:index:y")])
    first = merge_bundles([("a", copy.deepcopy(a)), ("b", copy.deepcopy(b))])
    b2 = unit("b", [ent("b:index:y", properties={"datatype": "metric"}), ent("b:index:z")])
    second = merge_bundles([("a", copy.deepcopy(a)), ("b", b2)], previous=first)
    assert second["changes"]["added"] == ["b:index:z"]
    assert second["changes"]["modified"] == ["b:index:y"]


def test_merge_with_previous_carries_the_history_on():
    a = unit("a", [ent("a:index:x")])
    b = unit("b", [ent("b:index:y")])
    first = merge_bundles([("a", copy.deepcopy(a)), ("b", copy.deepcopy(b))])
    b2 = unit("b", [ent("b:index:y"), ent("b:index:z")])
    second = merge_bundles(
        [("a", copy.deepcopy(a)), ("b", copy.deepcopy(b2))],
        generated_at=datetime(2026, 2, 1, tzinfo=timezone.utc),
        previous=first,
    )
    assert "changeHistory" not in second  # the first had no changes to keep
    third = merge_bundles(
        [("a", copy.deepcopy(a)), ("b", copy.deepcopy(b2))],
        generated_at=datetime(2026, 3, 1, tzinfo=timezone.utc),
        previous=second,
    )
    assert third["changes"]["added"] == []
    assert [h["generatedAt"] for h in third["changeHistory"]] == ["2026-02-01T00:00:00Z"]
    assert third["changeHistory"][0]["added"] == ["b:index:z"]


def stub_and_index():
    idx = unit(
        "idx",
        [
            ent(
                "idx:index:web",
                properties={"datatype": "event"},
                usage={"searches": 2},
                health={"status": "ok", "checks": []},
            )
        ],
    )
    sh = unit(
        "sh",
        [
            ent(
                "sh:index:web",
                properties={"observed": {"eventCount": 5}},
                usage={"searches": 3},
                health={
                    "status": "warning",
                    "checks": [{"check": "noData", "status": "warning", "message": "quiet"}],
                },
            ),
            ent("sh:savedSearch:a/s", app="a"),
        ],
        edges=[{"from": "sh:savedSearch:a/s", "to": "sh:index:web", "type": "reads"}],
    )
    return idx, sh


def test_folding_is_kept_to_be_undone():
    from delvecat_ingest.merge import unfold

    idx, sh = stub_and_index()
    m = merge_bundles([("idx", copy.deepcopy(idx)), ("sh", copy.deepcopy(sh))])
    web = next(e for e in m["entities"] if e["id"] == "idx:index:web")
    assert web["usage"]["searches"] == 5 and web["health"]["status"] == "warning"
    assert ("sh:savedSearch:a/s", "reads", "idx:index:web") in edges(m)
    assert [f["into"] for f in m["folded"]] == ["idx:index:web"]
    assert validate(m) == []
    back = unfold(m)
    by = {e["id"]: e for e in back["entities"]}
    assert by["sh:index:web"] == sh["entities"][0]
    assert by["idx:index:web"]["usage"] == {"searches": 2}
    assert by["idx:index:web"]["health"] == {"status": "ok", "checks": []}
    assert "observed" not in by["idx:index:web"]["properties"]
    assert ("sh:savedSearch:a/s", "reads", "sh:index:web") in edges(back)
    assert ("sh:savedSearch:a/s", "reads", "idx:index:web") not in edges(back)
    # Merged again (an import, a build): the same, not folded twice.
    again = merge_bundles([("m", m), ("other", unit("o", [ent("o:index:q")]))])
    web = next(e for e in again["entities"] if e["id"] == "idx:index:web")
    assert web["usage"]["searches"] == 5 and len(again["folded"][0]["stubs"]) == 1
    # The merged inputs are left as they were.
    assert idx == stub_and_index()[0] and "folded" not in idx


def test_redacted_catalogs_are_written_without_what_undoes_folds(tmp_path):
    from delvecat_ingest.bundle import compact_bundle, write_bundle

    idx, sh = stub_and_index()
    m = merge_bundles([("idx", idx), ("sh", sh)])
    assert "folded" in compact_bundle(m)
    red = {**m, "redaction": {"profile": "internal"}}
    assert "folded" not in compact_bundle(red)
    out = write_bundle(red, tmp_path / "c", shard=True)[0]
    assert "folded" not in json.loads(out.read_text())
    # Redacting drops it too: it holds the objects as they were, raw names and all.
    from delvecat_ingest.redaction import load_profile, redact_bundle

    copy = json.loads(json.dumps(m))
    redact_bundle(copy, load_profile("internal"))
    assert "folded" not in copy


def test_cli_merge_with_previous_keeps_the_history(parts, tmp_path):
    inputs = [str(p) for p in parts.values()]
    outs = [tmp_path / f"m{n}.json" for n in range(3)]
    for n, out in enumerate(outs):
        previous = ["--previous", str(outs[n - 1])] if n else []
        stamp = ["--generated-at", f"2026-0{n + 1}-01T00:00:00+00:00"]
        assert main(["merge", *inputs, *previous, *stamp, "--out", str(out)]) == 0
    last = load_bundle(outs[-1])
    assert last["folded"] and validate(last) == []  # what undoes the folds, as the schema says
    assert last["changes"]["added"] == [] and last["changes"]["removed"] == []
    assert [h["generatedAt"] for h in last["changeHistory"]] == ["2026-02-01T00:00:00Z"]


def test_relationships_to_missing_objects_are_dropped_and_counted():
    part = unit("a", [ent("a:index:web"), ent("a:role:r")])
    part["edges"] = [
        {"from": "a:role:r", "to": "a:index:web", "type": "grantsAccess"},
        {"from": "a:role:r", "to": "a:index:gone", "type": "grantsAccess"},
    ]
    m = merge_bundles([("a", part), ("b", unit("b", [ent("b:index:q")]))])
    assert edges(m) == {("a:role:r", "grantsAccess", "a:index:web")}
    counts = next(r for r in m["ingestionReport"] if r["connector"] == "merge")["counts"]
    assert counts["danglingDropped"] == 1


def test_machine_links_an_older_build_made_are_matched_again():
    """A part built before the same-machine rules linked web01.site3 to web01.site2; a merge
    matches machines to hosts again, and marks the links it makes as inferred."""
    part = unit(
        "a",
        [
            ent("a:host:web01.site2.example"),
            ent("a:forwarder:web01.site3.example"),
            ent("a:host:db01"),
        ],
    )
    part["entities"].append({**ent("a:forwarder:db01")})
    part["edges"] = [
        {
            "from": "a:forwarder:web01.site3.example",
            "to": "a:host:web01.site2.example",
            "type": "feeds",
            "origin": "connector",
        },
    ]
    m = merge_bundles([("a", part), ("b", unit("b", [ent("b:index:q")]))])
    feeds = {(e["from"], e["to"], e["origin"]) for e in m["edges"] if e["type"] == "feeds"}
    assert feeds == {("a:forwarder:db01", "a:host:db01", "inferred")}


def test_resolver_counts_recounted_after_merge():
    """R-32: a stack's missing-reference count drops when another stack has the target."""
    idx = unit("idx", [ent("idx:index:os", properties={"datatype": "event"})])
    ds = unit(
        "ds",
        [ent("ds:savedSearch:a/s", app="a", lineage={"unresolved": ["index:os", "index:gone"]})],
        refs=[ref("ds:savedSearch:a/s", "index", "os"), ref("ds:savedSearch:a/s", "index", "gone")],
    )
    ds["ingestionReport"] = [
        {"connector": "resolver", "status": "ok", "counts": {"references": 4, "unresolved": 2}},
        {
            "connector": "lineage",
            "status": "ok",
            "counts": {"brokenReferences": 2, "objectsWithIssues": 1},
        },
    ]
    original = copy.deepcopy(ds)
    m = merge_bundles([("idx", idx), ("ds", ds)])
    by = {r["connector"]: r for r in m["ingestionReport"] if r.get("instance") == "ds"}
    assert by["resolver"]["counts"] == {
        "references": 4,
        "unresolved": 1,
        "resolvedOnOtherStacks": 1,
    }
    assert by["lineage"]["counts"]["brokenReferences"] == 1
    assert ds == original  # the input bundle is not changed
    validate(m)
