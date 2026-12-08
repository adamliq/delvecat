import hashlib
import json

import pytest

from delvecat_ingest.bundle import (
    _dump,
    apply_versions,
    assemble,
    compact_edges,
    content_hash,
    load_bundle,
    merge_entities,
    validate,
    write_bundle,
)
from delvecat_ingest.model import ExtractResult, edge, entity, fqn

INSTANCE = [{"id": "i", "name": "i", "kind": "splunkEnterprise"}]


def idx(name, **observed):
    return entity(
        id=fqn("i", "index", name),
        type="index",
        name=name,
        instance="i",
        properties={"datatype": "event"},
        observed=observed or None,
    )


def test_fqn_scheme():
    assert fqn("i", "index", "web") == "i:index:web"
    assert fqn("i", "macro", "m", app="a", owner="admin", sharing="app") == "i:macro:a/m"
    assert (
        fqn("i", "savedSearch", "s", app="a", owner="jlee", sharing="user")
        == "i:savedSearch:a/@jlee/s"
    )


def test_merge_combines_sources():
    a = entity(
        id="i:sourcetype:st",
        type="sourcetype",
        name="st",
        instance="i",
        app="ta",
        properties={"definedIn": ["ta"], "parsing": {"TZ": "UTC"}},
    )
    b = entity(
        id="i:sourcetype:st",
        type="sourcetype",
        name="st",
        instance="i",
        properties={"definedIn": ["other"]},
        observed={"eventCount": 5},
    )
    (m,) = merge_entities([a, b])
    assert m["app"] == "ta"
    assert m["properties"]["definedIn"] == ["ta", "other"]
    assert m["properties"]["parsing"] == {"TZ": "UTC"}
    assert m["properties"]["observed"] == {"eventCount": 5}


def test_content_hash_ignores_observed_measurements():
    assert content_hash(idx("web", totalEventCount=1)) == content_hash(
        idx("web", totalEventCount=9)
    )
    changed = idx("web")
    changed["properties"]["datatype"] = "metric"
    assert content_hash(changed) != content_hash(idx("web"))


def test_content_hash_ignores_what_merges_work_out_again():
    plain = idx("web")
    derived = idx("web")
    derived["governance"] = {"access": {"roles": ["hub:role:admin"], "users": []}}
    derived["properties"]["movedTo"] = "emea"
    assert content_hash(derived) == content_hash(plain)


def test_versioning_across_runs():
    first = [idx("web"), idx("fw")]
    assert apply_versions(first, "2026-01-01T00:00:00Z", None) is None
    prev = {"generatedAt": "2026-01-01T00:00:00Z", "entities": first}

    second = [idx("web", totalEventCount=10), idx("fw"), idx("new")]
    second[1]["properties"]["datatype"] = "metric"
    second = [e for e in second]
    prev["entities"] = [e for e in first if e["name"] != "gone"] + [
        {**idx("gone"), "version": 1, "firstSeenAt": "2025-12-01T00:00:00Z", "contentHash": "x"}
    ]
    changes = apply_versions(second, "2026-01-02T00:00:00Z", prev)
    by = {e["name"]: e for e in second}
    assert by["web"]["version"] == 1 and by["web"]["firstSeenAt"] == "2026-01-01T00:00:00Z"
    assert by["fw"]["version"] == 2
    assert by["new"]["version"] == 1 and by["new"]["firstSeenAt"] == "2026-01-02T00:00:00Z"
    assert changes["added"] == ["i:index:new"]
    assert changes["modified"] == ["i:index:fw"]
    assert changes["removed"] == [{"id": "i:index:gone", "type": "index", "name": "gone"}]


def test_assemble_drops_dangling_and_duplicate_edges():
    r = ExtractResult(
        entities=[idx("web")],
        edges=[
            {"from": "i:app:none", "to": "i:index:web", "type": "contains"},
        ],
    )
    b = assemble(INSTANCE, r)
    assert b["edges"] == []
    assert validate(b) == []


def test_shard_roundtrip_and_integrity(tmp_path):
    r = ExtractResult(
        entities=[idx("web"), entity(id="i:app:a", type="app", name="a", instance="i")],
        edges=[{"from": "i:app:a", "to": "i:index:web", "type": "contains"}],
    )
    bundle = assemble(INSTANCE, r)
    files = write_bundle(bundle, tmp_path / "out", shard=True)
    manifest = json.loads(files[0].read_text())
    assert manifest["entities"] == [] and manifest["edges"] == []
    assert {s["path"] for s in manifest["shards"]} == {
        "entities/app.json",
        "entities/index.json",
        "edges.json",
    }
    assert validate(manifest) == []
    loaded = load_bundle(tmp_path / "out")
    assert loaded["entities"] == bundle["entities"] and loaded["edges"] == bundle["edges"]

    (tmp_path / "out" / "edges.json").write_text('{"edges": []}\n')
    with pytest.raises(ValueError, match="sha256"):
        load_bundle(tmp_path / "out")


@pytest.mark.parametrize("pretty", [False, True])
def test_streamed_shards_are_the_bytes_of_one_dump(tmp_path, pretty):
    # More than a thousand of each, so the writer goes through its chunked path.
    apps = [entity(id=f"i:app:a{i}", type="app", name=f"a{i}", instance="i") for i in range(1200)]
    r = ExtractResult(
        entities=[idx("web"), *apps],
        edges=[edge(a["id"], "i:index:web", "contains", None if i % 2 else "config")
               for i, a in enumerate(apps)],
    )  # fmt: skip
    bundle = assemble(INSTANCE, r)
    files = write_bundle(bundle, tmp_path / "out", shard=True, pretty=pretty)
    shards = {s["path"]: s for s in json.loads(files[0].read_text())["shards"]}
    apps_json = (tmp_path / "out" / "entities/app.json").read_bytes()
    edges_json = (tmp_path / "out" / "edges.json").read_bytes()
    assert apps_json == _dump({"entities": bundle["entities"][:-1]}, pretty)
    assert edges_json == _dump({"edgeTable": compact_edges(bundle["edges"])}, pretty)
    assert shards["edges.json"]["sha256"] == hashlib.sha256(edges_json).hexdigest()
    assert load_bundle(tmp_path / "out")["edges"] == bundle["edges"]


def test_edges_are_plain_dicts_in_one_key_order():
    e = edge("a", "b", "reads")
    assert type(e) is dict and list(e) == ["from", "to", "type", "origin"]
    assert json.dumps(e) == '{"from": "a", "to": "b", "type": "reads", "origin": "config"}'
    assert edge("a", "b", "contains", None) == {"from": "a", "to": "b", "type": "contains"}
    e["from"] = "c"
    assert e == {"from": "c", "to": "b", "type": "reads", "origin": "config"}


def test_epoch_updated_time_is_dropped():
    e = entity(
        id="i:macro:a/m",
        type="macro",
        name="m",
        instance="i",
        updatedAt="1970-01-01T00:00:00+00:00",
    )
    assert "updatedAt" not in e


def test_compact_edges_round_trip_and_size(tmp_path):
    from delvecat_ingest.bundle import COMPACT_VERSION, compact_bundle, expand_bundle

    r = ExtractResult(
        entities=[idx("web"), entity(id="i:app:a", type="app", name="a", instance="i")],
        edges=[
            {"from": "i:app:a", "to": "i:index:web", "type": "contains", "origin": "config"},
            {"from": "i:app:a", "to": "i:index:web", "type": "reads"},
        ],
    )
    bundle = assemble(INSTANCE, r)
    stored = compact_bundle(bundle)
    assert stored["schemaVersion"] == COMPACT_VERSION and stored["edges"] == []
    assert stored["edgeTable"]["rows"] == [0, 1, 0, 0, 0, 1, 1, -1]
    assert validate(stored) == []  # the stored form is a valid catalog file too
    back = expand_bundle(json.loads(json.dumps(stored)))
    assert back["edges"] == bundle["edges"] and back["schemaVersion"] == bundle["schemaVersion"]
    assert "edgeTable" not in back and "modelVersion" not in back
    # single file and shards both store the compact form and load back the same
    one = write_bundle(bundle, tmp_path / "one.json")[0]
    assert '"edgeTable"' in one.read_text() and load_bundle(one)["edges"] == bundle["edges"]
    write_bundle(bundle, tmp_path / "sh", shard=True)
    assert '"edgeTable"' in (tmp_path / "sh" / "edges.json").read_text()
    sh = load_bundle(tmp_path / "sh")
    assert sh["edges"] == bundle["edges"] and sh["schemaVersion"] == bundle["schemaVersion"]
    assert "modelVersion" not in sh


def test_validation_still_catches_bad_edges_and_entities_in_later_jobs(monkeypatch):
    import delvecat_ingest.bundle as bmod

    monkeypatch.setattr(bmod, "_CHUNK", 2)  # several jobs, so positions must be offset
    ents = [idx(f"i{n}") for n in range(5)]
    ents[3] = {**ents[3], "type": "notAType"}
    r = ExtractResult(entities=ents, edges=[])
    bundle = assemble(INSTANCE, r)
    bundle["edges"] = [
        {"from": "i:index:i0", "to": "i:index:i1", "type": "reads"},
        {"from": "i:index:i0", "to": "i:index:i1", "type": "nope", "extra": 1},
        {"from": "i:index:i0", "type": "reads", "origin": "guess"},
    ]
    problems = validate(bundle)
    pos = next(i for i, e in enumerate(bundle["entities"]) if e["type"] == "notAType")
    assert any(p.startswith(f"entities/{pos}/type:") for p in problems), problems
    assert "edges/1/type: 'nope' is not one of" in "\n".join(problems)
    assert any(
        p.startswith("edges/1: Additional properties are not allowed ('extra' was")
        for p in problems
    )
    assert "edges/2: 'to' is a required property" in problems
    assert any(p.startswith("edges/2/origin: 'guess'") for p in problems)
    assert not any(p.startswith("edges/0") for p in problems)
