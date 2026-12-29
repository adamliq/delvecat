"""Public redaction of an imported instance's mark (who imported it, from where)."""

import json
from pathlib import Path

from delvecat_ingest.redaction import load_profile, redact_bundle

SCHEMA = Path(__file__).parents[2] / "schemas" / "catalog.schema.json"


def _bundle(imported: dict) -> dict:
    return {
        "generatedAt": "2026-11-02T00:00:00Z",
        "instances": [
            {
                "id": "sh2",
                "name": "sh2",
                "kind": "splunkEnterprise",
                "properties": {"host": "sh2.corp"},
                "imported": imported,
            }
        ],
        "entities": [],
        "edges": [],
    }


def test_public_profile_renames_who_and_where_an_instance_was_imported_from():
    b = _bundle(
        {
            "from": "stack sh2.corp:8089",
            "at": "2026-11-01T00:00:00+00:00",
            "by": "alice",
            "host": "sh2.corp",
            "origin": {"via": "relay.corp, edge.corp", "host": "far.corp"},
        }
    )
    redact_bundle(b, load_profile("public"), salt="x")
    note = b["instances"][0]["imported"]
    text = json.dumps(b)
    for leaked in ("alice", "sh2.corp", "relay.corp", "edge.corp", "far.corp"):
        assert leaked not in text
    assert note["from"] == "stack"
    assert note["by"].startswith("user-")
    # The same host has the same pseudonym in the mark as in the instance's properties.
    assert note["host"] == b["instances"][0]["properties"]["host"]
    relays = note["origin"]["via"].split(", ")
    assert [v.split("-")[0] for v in relays] == ["host", "host"] and relays[0] != relays[1]
    assert note["at"] == "2026-11-01T00:00:00+00:00"


def test_a_profile_that_keeps_urls_still_renames_the_host_in_from():
    p = load_profile("public")
    from dataclasses import replace

    keep_urls = replace(p, urls="keep")
    b = _bundle({"from": "index delvecat_exchange, sent by sh2.corp", "host": "sh2.corp"})
    redact_bundle(b, keep_urls, salt="x")
    note = b["instances"][0]["imported"]
    assert note["from"].startswith("index delvecat_exchange, sent by host-")
    assert note["from"].endswith(note["host"])
    b = _bundle({"from": "stack sh2.corp:8089"})
    redact_bundle(b, keep_urls, salt="x")
    assert b["instances"][0]["imported"]["from"].startswith("stack host-")
    b = _bundle({"from": "file alice-export.json.gz"})
    redact_bundle(b, keep_urls, salt="x")
    assert b["instances"][0]["imported"]["from"].startswith("file source-")


def test_internal_profile_keeps_the_mark():
    mark = {"from": "stack sh2.corp:8089", "by": "alice", "host": "sh2.corp"}
    b = _bundle(dict(mark))
    redact_bundle(b, load_profile("internal"), salt="x")
    assert b["instances"][0]["imported"] == mark


def _strings(schema: dict, prefix: str = "") -> list[str]:
    out = []
    for k, v in (schema.get("properties") or {}).items():
        if v.get("type") == "string":
            out.append(prefix + k)
        elif v.get("type") == "object":
            out += _strings(v, prefix + k + ".")
    return out


# Mark fields that name no person, server or file: kept as they are.
_NAMING_NOTHING = {"at", "sentAt", "confirmedAt", "index", "generation", "contentSha"}


def test_no_string_of_an_imported_mark_survives_the_public_profile_unless_it_names_nothing():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    imported = schema["$defs"]["Instance"]["properties"]["imported"]
    fields = [f for f in _strings(imported) if f.split(".")[-1] not in _NAMING_NOTHING]
    fields = [f for f in fields if not f.startswith("generator.")]  # Delvecat's own name
    assert {"from", "by", "host", "origin.via", "origin.host"} <= set(fields)
    mark: dict = {}
    for f in fields:
        *path, last = f.split(".")
        holder = mark
        for p in path:
            holder = holder.setdefault(p, {})
        holder[last] = f"canary{f.replace('.', '')} x"
    mark["from"] = "stack canaryfrom.corp:8089"
    b = _bundle(mark)
    redact_bundle(b, load_profile("public"), salt="x")
    assert "canary" not in json.dumps(b["instances"])


def test_relay_chain_as_sending_writes_it_gets_one_pseudonym_per_relay():
    from delvecat_ingest import sending

    relayed = {"instances": [{"id": "sh2", "imported": {"origin": {"via": "sh2.corp"}}}]}
    [p] = sending.provenance(relayed, {"sh2"}, "edge.corp")
    assert p["via"] == "sh2.corp, edge.corp"
    b = _bundle({"from": "stack", "host": "sh2.corp", "origin": {"via": p["via"]}})
    redact_bundle(b, load_profile("public"), salt="x")
    first, second = b["instances"][0]["imported"]["origin"]["via"].split(", ")
    # The first relay is this instance's own host: the same pseudonym as in its properties.
    assert first == b["instances"][0]["properties"]["host"] and second.startswith("host-")
    assert second != first
