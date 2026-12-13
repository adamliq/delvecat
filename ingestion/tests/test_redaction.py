import json
import re
import shutil
from pathlib import Path

import pytest

from delvecat_ingest.bundle import load_bundle, validate, write_bundle
from delvecat_ingest.cli import main
from delvecat_ingest.redaction import load_profile, redact_bundle

HERE = Path(__file__).parent
RECORDED = HERE / "fixtures" / "splunk-9.4-dev"
ANNOTATIONS = HERE.parents[1] / "annotations"
APPS = HERE.parents[1] / "deploy" / "deployment-apps"


@pytest.fixture(scope="module")
def plain(tmp_path_factory):
    out = tmp_path_factory.mktemp("b") / "plain.json"
    assert (
        main(
            [
                "build",
                "--fixtures",
                str(RECORDED),
                "--instance",
                "acme",
                "--fields",
                "--max-field-sourcetypes",
                "10",
                "--deployment-apps-dir",
                str(APPS),
                "--annotations",
                str(ANNOTATIONS),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    return out


SECRETS = [
    "jlee",
    "mpatel",
    "Jordan Lee",
    "Mira Patel",
    "uf-linux-01",
    "fw-edge-1",
    "dc01",
    "streamfwd-dmz-01",
    "acme-idx02",
    "acme.example",
    "dbx-hf-01",
    "mysql.internal.example",
    "intel.example.com",
    "10.0.0.",
    "172.18.",
]


def test_public_profile_leaves_no_personal_or_host_data(plain):
    b = load_bundle(plain)
    assert any(s in json.dumps(b) for s in SECRETS)  # they are there before redaction
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    assert [s for s in SECRETS if s in text] == []
    assert validate(b) == []
    ids = {e["id"] for e in b["entities"]}
    assert all(e["from"] in ids and e["to"] in ids for e in b["edges"])
    users = [e for e in b["entities"] if e["type"] == "user"]
    assert all(u["name"].startswith("user-") and "displayName" not in u for u in users)
    private = [e for e in b["entities"] if "/@" in e["id"]]
    assert private and all("/@user-" in e["id"] for e in private)
    web = next(e for e in b["entities"] if e["id"] == "acme:index:web")
    assert all(u.startswith("acme:user:user-") for u in web["governance"]["access"]["users"])
    assert b["redaction"] == {
        "profile": "public",
        "stablePseudonyms": True,
        "counts": b["redaction"]["counts"],
    }


def test_pseudonyms_are_stable_with_a_salt(plain):
    a, b, c = load_bundle(plain), load_bundle(plain), load_bundle(plain)
    for x, salt in ((a, "same"), (b, "same"), (c, "other")):
        redact_bundle(x, load_profile("public"), salt=salt)
    names = [sorted(e["name"] for e in x["entities"] if e["type"] == "user") for x in (a, b, c)]
    assert names[0] == names[1] != names[2]


def test_random_salt_is_reported(plain, monkeypatch):
    monkeypatch.delenv("DELVECAT_REDACT_SALT", raising=False)
    b = load_bundle(plain)
    redact_bundle(b, load_profile("public"))
    assert b["redaction"]["stablePseudonyms"] is False


def test_internal_profile_drops_only_real_names(plain):
    b = load_bundle(plain)
    redact_bundle(b, load_profile("internal"))
    text = json.dumps(b)
    assert "Jordan Lee" not in text and "jlee" in text and "uf-linux-01" in text


def test_profile_file_and_cli(plain, tmp_path, monkeypatch):
    monkeypatch.setenv("DELVECAT_REDACT_SALT", "x")
    prof = tmp_path / "hosts-only.yaml"
    prof.write_text("extends: internal\nhosts: pseudonymize\n")
    out = tmp_path / "r.json"
    assert main(["redact", str(plain), "--redact-profile-file", str(prof), "--out", str(out)]) == 0
    text = out.read_text()
    assert "uf-linux-01" not in text and "jlee" in text
    assert json.loads(text)["redaction"]["profile"] == "hosts-only"
    (tmp_path / "bad.yaml").write_text("ips: scramble\n")
    assert (
        main(
            [
                "redact",
                str(plain),
                "--redact-profile-file",
                str(tmp_path / "bad.yaml"),
                "--out",
                str(out),
            ]
        )
        == 2
    )
    assert main(["redact", str(plain), "--out", str(out)]) == 2


def _small_bundle(gone: bool) -> dict:
    """A catalog with a user, a host, a source and a private object; ``gone``: those of
    another build (bob, 10.9.8.7, an old source, carol's search) are no longer in it, and
    only its changes, findings, data products and report name them."""

    def ent(id_, type_, name, **extra):
        return {"id": id_, "type": type_, "name": name, "instance": "acme", **extra}

    def private(owner, name):
        id_ = f"acme:savedSearch:search/@{owner}/{name}"
        return ent(id_, "savedSearch", name, app="search", owner=owner)

    others = [
        ent("acme:user:bob", "user", "bob"),
        ent("acme:host:10.9.8.7", "host", "10.9.8.7"),
        ent("acme:source:/var/log/old.log", "source", "/var/log/old.log"),
        private("carol", "Old"),
    ]
    entities = [
        ent("acme:user:alice", "user", "alice"),
        ent("acme:host:web01", "host", "web01"),
        ent("acme:source:/var/log/app.log", "source", "/var/log/app.log"),
        private("alice", "Mine"),
        ent("acme:index:main", "index", "main"),
        *([] if gone else others),
    ]
    bundle = {
        "generatedAt": "2026-11-02T00:00:00Z",
        "instances": [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        "entities": entities,
        "edges": [{"from": "acme:user:alice", "to": "acme:index:main", "type": "reads"}],
        "ingestionReport": [
            {
                "connector": "splunk.usage",
                "status": "failed",
                "message": "search for bob on web01 (10.1.2.3) failed: acme:user:bob, "
                "acme:savedSearch:search/@carol/Old, /var/log/old.log",
            }
        ],
    }
    if gone:
        removed = [{"id": e["id"], "type": e["type"], "name": e["name"]} for e in others]
        finding = {"check": "x", "status": "warning", "message": "from 10.1.2.3", "how": "removed"}
        bundle["changes"] = {
            "previousGeneratedAt": "2026-11-01T00:00:00Z",
            "added": ["acme:user:alice"],
            "removed": removed,
            "modified": ["acme:savedSearch:search/@alice/Mine", "acme:host:web01"],
        }
        bundle["resolvedFindings"] = [{**r, **finding} for r in removed]
        bundle["dataProducts"] = [
            {"name": "People", "assets": [e["id"] for e in [*entities, *others]]}
        ]
        target = {"type": "host", "name": "web01"}
        bundle["references"] = [{"known": "acme:user:alice", "edgeType": "reads", "target": target}]
    return bundle


def test_ids_are_pseudonymised_the_same_way_wherever_they_appear():
    raw = ["alice", "bob", "carol", "web01", "10.9.8.7", "10.1.2.3", "app.log", "old.log"]
    b = _small_bundle(gone=True)
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    assert [s for s in raw if s in text] == []
    # The objects that are gone get the ids they had when they were there.
    then = _small_bundle(gone=False)
    redact_bundle(then, load_profile("public"), salt="s")
    ids = {e["id"] for e in then["entities"]}
    names = {e["id"]: e["name"] for e in then["entities"]}
    assert {r["id"] for r in b["changes"]["removed"]} <= ids
    assert all(r["name"] == names[r["id"]] for r in b["changes"]["removed"])
    assert {r["id"] for r in b["resolvedFindings"]} <= ids
    assert set(b["dataProducts"][0]["assets"]) == ids
    current = {e["id"] for e in b["entities"]}
    assert {*b["changes"]["added"], *b["changes"]["modified"]} <= current
    assert "acme:index:main" in current and "references" not in b
    message = b["ingestionReport"][0]["message"]
    assert "<ip>" in message and "acme:savedSearch:search/@user-" in message


# A name in the text, not part of the hex digits of a pseudonym.
HEXLESS = r"(?<![0-9a-f]){}(?![0-9a-f])"


def _build(out, *extra, fixtures=RECORDED, instance="acme"):
    args = ["build", "--fixtures", str(fixtures), "--instance", instance, "--out", str(out)]
    return main([*args, *extra])


def test_a_public_catalog_compared_with_an_earlier_one_names_nobody(tmp_path, monkeypatch):
    monkeypatch.setenv("DELVECAT_REDACT_SALT", "pepper")
    products = tmp_path / "annotations"
    products.mkdir()
    (products / "products.yaml").write_text(
        "dataProducts:\n"
        "  - name: Hosts and people\n"
        "    assets:\n"
        "      - id: acme:host:127.0.0.1\n"
        "      - id: acme:host:dc01\n"
        "      - id: acme:user:jlee\n"
        "      - id: acme:savedSearch:acme_secops/@jlee/Windows - Failed Logons by User\n"
    )
    first = tmp_path / "first.json"
    assert _build(first, "--generated-at", "2026-11-01T00:00:00+00:00") == 0
    earlier = load_bundle(first)
    finding = {"check": "x", "status": "warning", "message": "seen from 10.1.2.3"}
    for id_, type_, name, extra in [
        ("acme:user:gone_user", "user", "gone_user", {}),
        ("acme:host:gone-host-01", "host", "gone-host-01", {}),
        ("acme:host:10.9.8.7", "host", "10.9.8.7", {}),
        ("acme:source:/var/log/gone_source.log", "source", "/var/log/gone_source.log", {}),
        ("acme:savedSearch:search/@gone_owner/Old", "savedSearch", "Old", {"app": "search"}),
    ]:
        health = {"status": "warning", "checks": [dict(finding)]}
        earlier["entities"].append(
            {"id": id_, "type": type_, "name": name, "instance": "acme", **extra, "health": health}
        )
    write_bundle(earlier, first)

    out = tmp_path / "public.json"
    public = ["--redact-profile", "public", "--annotations", str(products)]
    assert _build(out, "--previous", str(first), *public) == 0
    text = out.read_text()
    raw = ["gone_user", "gone-host", "gone_source", "gone_owner", "jlee", "dc01"]
    raw += ["10.9.8.7", "127.0.0.1", "10.1.2.3"]
    # (not inside a pseudonym's hex digits: "dc01" can be part of one)
    assert [s for s in raw if re.search(HEXLESS.format(re.escape(s)), text)] == []
    b = load_bundle(out)
    ids = {e["id"] for e in b["entities"]}
    assert len(b["dataProducts"][0]["assets"]) == 4 and set(b["dataProducts"][0]["assets"]) <= ids
    assert len(b["changes"]["removed"]) == 5 and len(b["resolvedFindings"]) == 5
    assert {r["id"] for r in b["resolvedFindings"]} == {r["id"] for r in b["changes"]["removed"]}


NO_CHANGES = {"added": [], "removed": [], "modified": []}


def test_versions_carry_over_from_one_public_build_to_the_next(tmp_path, monkeypatch):
    monkeypatch.setenv("DELVECAT_REDACT_SALT", "pepper")
    public = ["--redact-profile", "public"]
    first, second = tmp_path / "first", tmp_path / "second.json"
    assert _build(first, *public, "--shard", "--generated-at", "2026-11-01T00:00:00+00:00") == 0
    assert _build(second, *public, "--previous", str(first), "--generated-at", "2026-11-02") == 0
    b1, b2 = load_bundle(first), load_bundle(second)
    assert b2["changes"] == {"previousGeneratedAt": "2026-11-01T00:00:00Z", **NO_CHANGES}
    versions = {e["id"]: (e["version"], e["firstSeenAt"]) for e in b1["entities"]}
    assert {e["id"]: (e["version"], e["firstSeenAt"]) for e in b2["entities"]} == versions
    assert b2["healthHistory"][0]["at"] == "2026-11-01T00:00:00Z"

    # A user who left is listed as removed under the pseudonym the catalog knew.
    fixtures = tmp_path / "fixtures"
    shutil.copytree(RECORDED, fixtures)
    users = fixtures / "services" / "authentication" / "users.json"
    listed = json.loads(users.read_text())
    listed["entry"] = [u for u in listed["entry"] if u["name"] != "mpatel"]
    users.write_text(json.dumps(listed))
    third = tmp_path / "third.json"
    assert _build(third, *public, "--previous", str(second), fixtures=fixtures) == 0
    b3 = load_bundle(third)
    gone = sorted({e["id"] for e in b2["entities"]} - {e["id"] for e in b3["entities"]})
    assert len(gone) == 1 and gone[0].startswith("acme:user:user-")
    assert [r["id"] for r in b3["changes"]["removed"]] == gone
    assert b3["changes"]["added"] == []
    known = {e["id"] for e in b3["entities"]} | set(gone)
    assert {r["id"] for r in b3.get("resolvedFindings", [])} <= known


def test_versions_carry_over_from_one_public_merge_to_the_next(tmp_path, monkeypatch):
    monkeypatch.setenv("DELVECAT_REDACT_SALT", "pepper")
    parts = []
    for instance in ("sh", "idx"):
        parts.append(str(tmp_path / f"{instance}.json"))
        assert _build(parts[-1], instance=instance) == 0
    first, second, third = (tmp_path / f"{n}.json" for n in ("first", "second", "third"))
    merge = ["merge", *parts, "--redact-profile", "public"]
    assert main([*merge, "--out", str(first), "--generated-at", "2026-11-01"]) == 0
    after_first = ["--previous", str(first), "--generated-at", "2026-11-02"]
    assert main([*merge, *after_first, "--out", str(second)]) == 0
    assert main([*merge, "--previous", str(second), "--out", str(third)]) == 0
    b1, b2, b3 = load_bundle(first), load_bundle(second), load_bundle(third)
    # (A merge with a previous catalog works content hashes out again, a first one does
    # not: redacted or not, an object or two count as modified once.)
    assert b2["changes"]["added"] == b2["changes"]["removed"] == []
    assert b3["changes"] == {"previousGeneratedAt": "2026-11-02T00:00:00Z", **NO_CHANGES}
    first_seen = {e["id"]: e["firstSeenAt"] for e in b1["entities"]}
    assert {e["id"]: e["firstSeenAt"] for e in b3["entities"]} == first_seen
    versions = {e["id"]: e["version"] for e in b2["entities"]}
    assert {e["id"]: e["version"] for e in b3["entities"]} == versions


def test_pseudonyms_never_collide_and_stay_short_when_they_can(monkeypatch):
    from delvecat_ingest.redaction import _Pseudonyms

    monkeypatch.setattr(_Pseudonyms, "SHORT", 1)  # one hex character: collisions guaranteed
    p = _Pseudonyms(b"salt")
    hosts = [f"host-{i}" for i in range(40)]
    p.prepare("host", hosts)
    names = [p("host", h) for h in hosts]
    assert len(set(names)) == len(hosts)
    assert p("host", "host-3") == names[3]  # stable within a run
    late = p("host", "not-prepared")  # a value met only later still gets a unique name
    assert late not in names
    # same salt, other order: same names (decided from the full list, not the order)
    q = _Pseudonyms(b"salt")
    q.prepare("host", reversed(hosts))
    assert [q("host", h) for h in reversed(hosts)] == names[::-1]
    # without collisions names keep their usual short form
    monkeypatch.setattr(_Pseudonyms, "SHORT", 8)
    r = _Pseudonyms(b"salt")
    r.prepare("host", ["a", "b"])
    assert len(r("host", "a")) == len("host-") + 8


def test_soar_asset_hosts_urls_and_accounts_are_redacted():
    asset = {
        "id": "soar:soarAsset:vt",
        "type": "soarAsset",
        "name": "vt",
        "instance": "soar",
        "properties": {"host": "10.1.2.3", "url": "https://vt.corp/v3", "account": "svc_vt"},
    }
    b = {
        "entities": [dict(asset, properties=dict(asset["properties"]))],
        "edges": [],
        "instances": [],
    }
    redact_bundle(b, load_profile("public"), salt="s")
    props = b["entities"][0]["properties"]
    assert "host" not in props and "url" not in props  # where it connects identifies the customer
    assert props["account"] != "svc_vt"


def test_next_steps_links_are_dropped_in_public():
    steps = "1. [[action|ping]] 2. Follow https://wiki.corp/runbooks/brute-force (owner team)"
    b = {
        "entities": [
            {
                "id": "i:correlationSearch:es/r",
                "type": "correlationSearch",
                "name": "r",
                "instance": "i",
                "properties": {"nextSteps": steps},
            }
        ],
        "edges": [],
        "instances": [],
    }
    redact_bundle(b, load_profile("public"), salt="s")
    assert b["entities"][0]["properties"]["nextSteps"] == (
        "1. [[action|ping]] 2. Follow <url> (owner team)"
    )


def test_relationship_changes_are_redacted_like_relationships(monkeypatch):
    """A public catalog's list of relationships gained and lost names no real host or user."""
    from delvecat_ingest.redaction import load_profile, redact_bundle

    monkeypatch.setenv("DELVECAT_REDACT_SALT", "pepper")
    b = {
        "schemaVersion": "0.2.0",
        "generatedAt": "2026-12-01T00:00:00Z",
        "generator": {"name": "t", "version": "0"},
        "instances": [{"id": "i", "name": "i", "kind": "splunkEnterprise"}],
        "entities": [
            {
                "id": "i:host:web01.corp.example",
                "type": "host",
                "name": "web01.corp.example",
                "instance": "i",
            },
            {"id": "i:index:web", "type": "index", "name": "web", "instance": "i"},
        ],
        "edges": [{"from": "i:host:web01.corp.example", "to": "i:index:web", "type": "feeds"}],
        "changes": {
            "previousGeneratedAt": "2026-11-30T00:00:00Z",
            "added": [],
            "modified": [],
            "removed": [],
            "relationships": {
                "counts": {"feeds": {"added": 1, "removed": 0}},
                "added": [
                    {"from": "i:host:web01.corp.example", "type": "feeds", "to": "i:index:web"}
                ],
                "removed": [],
            },
        },
    }
    redact_bundle(b, load_profile("public"))
    assert "web01" not in json.dumps(b["changes"])
    host = next(e["id"] for e in b["entities"] if e["type"] == "host")
    assert b["changes"]["relationships"]["added"][0]["from"] == host


def test_public_profile_drops_dataset_locations_and_the_cloud_tenant():
    from pathlib import Path

    from delvecat_ingest.inapp import build_here
    from delvecat_ingest.transport import FixtureTransport

    b = build_here(FixtureTransport(Path(__file__).parent / "fixtures" / "splunk-9.4-dev"), "acme")
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    leaked = [
        x for x in ("acme-logs", "acme.api.scs.splunk.com", 'splunkCloudTenant:acme"') if x in text
    ]
    assert leaked == []
    tenant = next(e for e in b["entities"] if e["type"] == "splunkCloudTenant")
    assert tenant["name"] != "acme" and tenant["properties"] == {
        "ecRegion": "region-syd10",
        "build": "b07ce3b48d58",
        "version": "10.6.2.5",
    }
    asset = next(
        e for e in b["entities"] if e["type"] == "soarAsset" and e["properties"].get("runsAs")
    )
    assert asset["properties"]["runsAs"] != "automation"  # a pseudonym


def test_public_profile_drops_splunk_cloud_self_storage_bucket():
    """ACS reports an index's Self Storage (DDSS) bucket: it names the customer's cloud
    account, so a public catalog keeps the index without it."""
    from delvecat_ingest.bundle import assemble
    from delvecat_ingest.connectors import splunk_cloud_acs
    from delvecat_ingest.transport import FixtureTransport

    r = splunk_cloud_acs.extract(FixtureTransport(HERE / "fixtures" / "acs-sample"), "c")
    b = assemble([{"id": "c", "name": "c", "kind": "splunkCloud"}], r)
    idx = next(e for e in b["entities"] if e["id"] == "c:index:cloud_fw_archive")
    assert idx["properties"]["selfStorageBucketPath"] == "s3://acme-ddss-example/fw-archive"
    redact_bundle(b, load_profile("public"), salt="s")
    idx = next(e for e in b["entities"] if e["id"] == "c:index:cloud_fw_archive")
    assert "selfStorageBucketPath" not in idx["properties"]
    assert idx["properties"]["searchableDays"] == 30
    assert "acme-ddss-example" not in json.dumps(b)
