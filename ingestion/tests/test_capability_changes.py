"""Changes to a role's capabilities: which were granted and which taken away, by name."""

from delvecat_ingest.bundle import apply_versions, property_diff


def role(caps, imported_caps=(), imported=()):
    return {
        "id": "s:role:analyst",
        "type": "role",
        "name": "analyst",
        "product": "splunk",
        "properties": {
            "capabilities": list(caps),
            "importedCapabilities": list(imported_caps),
            "importedRoles": list(imported),
        },
    }


def test_list_change_names_items_added_and_removed():
    many = [f"cap_{i:03d}" for i in range(80)]  # long: the whole list is cut short
    old = role(many)
    new = role([c for c in many if c != "cap_010"] + ["edit_roles"])
    rows = {r["key"]: r for r in property_diff(old, new)}
    caps = rows["properties.capabilities"]
    assert caps["added"] == ["edit_roles"]
    assert caps["removed"] == ["cap_010"]
    assert isinstance(caps["before"], str) and caps["before"].endswith("…")


def test_inherited_capabilities_and_scalars():
    rows = {
        r["key"]: r
        for r in property_diff(
            role(["search"], imported=["user"]),
            role(["search"], imported_caps=["delete_by_keyword"], imported=["user", "power"]),
        )
    }
    assert rows["properties.importedCapabilities"]["added"] == ["delete_by_keyword"]
    assert rows["properties.importedRoles"] == {
        "key": "properties.importedRoles",
        "before": '["user"]',
        "after": '["user", "power"]',
        "added": ["power"],
        "removed": [],
    }
    # Not a list: before and after only.
    a = {"id": "x", "type": "macro", "name": "m", "properties": {"definition": "a"}}
    b = {"id": "x", "type": "macro", "name": "m", "properties": {"definition": "b"}}
    assert property_diff(a, b) == [{"key": "properties.definition", "before": "a", "after": "b"}]


def test_capability_objects_added_and_removed_between_builds():
    def cap(n):
        return {"id": f"s:capability:{n}", "type": "capability", "name": n, "properties": {}}

    prev = {
        "generatedAt": "2026-11-29T00:00:00Z",
        "entities": [cap("old_custom"), cap("search"), role(["search"])],
    }
    now = [cap("search"), cap("new_custom"), role(["search", "new_custom"])]
    c = apply_versions(now, "2026-11-30T00:00:00Z", prev)
    assert c["added"] == ["s:capability:new_custom"]
    assert [r["id"] for r in c["removed"]] == ["s:capability:old_custom"]
    assert c["modified"] == ["s:role:analyst"]
    assert c["details"]["s:role:analyst"][0]["added"] == ["new_custom"]
