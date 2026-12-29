"""Removed objects keep what Changes' Platform and Schemas views group them by."""

from delvecat_ingest.bundle import apply_versions, removed_record


def _e(id_: str, type_: str, **props: object) -> dict:
    return {
        "id": id_,
        "type": type_,
        "name": id_.split(":", 2)[2],
        "instance": "a",
        "properties": props,
    }


def test_removed_server_keeps_its_roles() -> None:
    r = removed_record(_e("a:splunkServer:idx9", "splunkServer", roles=["search_peer", "indexer"]))
    assert r == {
        "id": "a:splunkServer:idx9",
        "type": "splunkServer",
        "name": "idx9",
        "roles": ["indexer", "search_peer"],
    }


def test_removed_client_keeps_its_server_classes() -> None:
    r = removed_record(
        _e("a:deploymentClient:G1", "deploymentClient", serverClasses=["web", "all"])
    )
    assert r["serverClasses"] == ["all", "web"]


def test_removed_field_says_whether_it_was_sampled() -> None:
    assert (
        removed_record(_e("a:field:st/x", "field", sourcetype="st", field="x"))["sampled"] is True
    )
    conf = _e("a:field:st/y", "field", sourcetype="st", field="y", definedIn="configuration")
    assert removed_record(conf)["sampled"] is False


def test_other_types_stay_id_type_and_name() -> None:
    assert removed_record(_e("a:macro:m", "macro", definition="x")) == {
        "id": "a:macro:m",
        "type": "macro",
        "name": "m",
    }


def test_apply_versions_lists_removed_with_their_groups() -> None:
    prev = {
        "generatedAt": "2026-01-01T00:00:00Z",
        "entities": [
            _e("a:splunkServer:idx9", "splunkServer", roles=["indexer"]),
            _e("a:field:st/x", "field", sourcetype="st", field="x"),
        ],
    }
    ch = apply_versions([], "2026-01-02T00:00:00Z", prev)
    assert ch is not None
    by_id = {r["id"]: r for r in ch["removed"]}
    assert by_id["a:splunkServer:idx9"]["roles"] == ["indexer"]
    assert by_id["a:field:st/x"]["sampled"] is True


def test_removed_index_keeps_its_domain_and_data_products() -> None:
    old = _e("a:index:web", "index")
    old["annotations"] = {"domain": "Web", "dataProducts": ["Web analytics", "Audit"]}
    r = removed_record(old)
    assert r["domain"] == "Web"
    assert r["dataProducts"] == ["Audit", "Web analytics"]
    assert "domain" not in removed_record(_e("a:index:plain", "index"))


def test_removed_field_says_whether_it_was_sensitive() -> None:
    f = _e("a:field:st/user", "field", sourcetype="st", field="user")
    f["governance"] = {"classifications": [{"name": "PII", "sensitive": True}]}
    assert removed_record(f)["sensitive"] is True
    assert "sensitive" not in removed_record(_e("a:field:st/x", "field", sourcetype="st"))


def test_removed_client_keeps_its_host_name() -> None:
    c = _e("a:deploymentClient:G1", "deploymentClient", serverClasses=["web"])
    c["displayName"] = "web-01"
    assert removed_record(c)["displayName"] == "web-01"


def _redacted_removed(profile: str) -> dict[str, dict]:
    from delvecat_ingest.redaction import load_profile, redact_bundle

    removed = [
        {
            "id": "acme:splunkServer:idx9",
            "type": "splunkServer",
            "name": "idx9",
            "roles": ["indexer", "search_peer"],
        },
        {
            "id": "acme:deploymentClient:G1",
            "type": "deploymentClient",
            "name": "G1",
            "displayName": "web-01",
            "serverClasses": ["all", "web"],
        },
        {
            "id": "acme:field:st/user",
            "type": "field",
            "name": "st/user",
            "sampled": True,
            "sensitive": True,
        },
        {
            "id": "acme:index:web",
            "type": "index",
            "name": "web",
            "domain": "Web",
            "dataProducts": ["Web analytics"],
        },
    ]
    bundle = {
        "generatedAt": "2026-11-02T00:00:00Z",
        "instances": [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        "entities": [],
        "edges": [],
        "changes": {
            "previousGeneratedAt": "2026-11-01T00:00:00Z",
            "added": [],
            "modified": [],
            "removed": removed,
        },
    }
    redact_bundle(bundle, load_profile(profile), salt="s")
    return {r["type"]: r for r in bundle["changes"]["removed"]}


def test_public_profile_keeps_removed_groups_and_drops_a_client_host_name() -> None:
    by_type = _redacted_removed("public")
    # Roles, server classes, sampled and sensitive, domains and products stay as they are,
    # as live objects keep them.
    assert by_type["splunkServer"]["roles"] == ["indexer", "search_peer"]
    assert by_type["deploymentClient"]["serverClasses"] == ["all", "web"]
    assert by_type["field"]["sampled"] is True and by_type["field"]["sensitive"] is True
    assert by_type["index"]["domain"] == "Web"
    assert by_type["index"]["dataProducts"] == ["Web analytics"]
    # A host name is pseudonymised in the name and dropped as a display name.
    assert "displayName" not in by_type["deploymentClient"]
    assert by_type["splunkServer"]["name"] != "idx9"


def test_internal_profile_keeps_a_removed_client_host_name() -> None:
    assert _redacted_removed("internal")["deploymentClient"]["displayName"] == "web-01"
