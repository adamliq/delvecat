"""Imports are checked before they are combined (integrity.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from delvecat_ingest.integrity import integrity_problems
from delvecat_ingest.schema_types import EDGE_TYPES, ENTITY_TYPES
from delvecat_ingest.transfer import TransferError, check_catalog

SCHEMA = Path(__file__).parents[2] / "schemas" / "catalog.schema.json"


def test_type_lists_match_the_schema():
    defs = json.loads(SCHEMA.read_text())["$defs"]
    assert set(defs["EntityType"]["enum"]) == ENTITY_TYPES
    assert set(defs["EdgeType"]["enum"]) == EDGE_TYPES


def catalog(**changes):
    base = {
        "schemaVersion": "0.2.0",
        "instances": [{"id": "x", "name": "x", "kind": "splunkEnterprise"}],
        "entities": [
            {"id": "x:index:web", "type": "index", "name": "web", "instance": "x"},
            {"id": "x:role:user", "type": "role", "name": "user", "instance": "x"},
        ],
        "edges": [{"from": "x:role:user", "to": "x:index:web", "type": "grantsAccess"}],
    }
    return {**base, **changes}


def test_a_sound_catalog_passes():
    assert integrity_problems(catalog()) == []
    check_catalog(catalog())


def test_broken_catalogs_are_refused_with_what_is_wrong():
    bad = catalog(
        entities=[
            {"id": "x:index:web", "type": "index", "name": "web", "instance": "x"},
            {"id": "x:index:web", "type": "index", "name": "web", "instance": "x"},
            {"id": "x:bogusType:a", "type": "bogusType", "name": "a", "instance": "x"},
            {"id": "x:role:noname", "type": "role", "name": "", "instance": "x"},
            {"id": "y:role:r", "type": "role", "name": "r", "instance": "y"},
        ],
        edges=[
            {"from": "x:role:noname", "to": "x:index:gone", "type": "grantsAccess"},
            {"from": "x:role:noname", "to": "x:index:web", "type": "notAType"},
        ],
    )
    problems = " | ".join(integrity_problems(bad))
    for kind in (
        "object id used twice",
        "unknown type",
        "without a name",
        "instance the catalog does not list",
        "relationship to an object the catalog does not have",
        "relationship of an unknown type",
    ):
        assert kind in problems
    with pytest.raises(TransferError, match="does not hold together"):
        check_catalog(bad)


def test_reserved_types_are_produced_by_nothing():
    """R-33: a reserved type that a connector starts producing comes off the list (here and
    in web/src/lib/labels.ts), so the web app shows it in its type areas."""
    from delvecat_ingest.schema_types import RESERVED_TYPES

    src = Path(__file__).parents[1] / "src" / "delvecat_ingest"
    text = "\n".join(p.read_text() for p in src.rglob("*.py") if p.name not in ("schema_types.py",))
    assert RESERVED_TYPES <= ENTITY_TYPES
    assert not [t for t in RESERVED_TYPES if f'"{t}"' in text]
    labels = (Path(__file__).parents[2] / "web" / "src" / "lib" / "labels.ts").read_text()
    reserved_ts = labels.split("RESERVED_TYPES", 1)[1].split("]);", 1)[0]
    assert {t for t in RESERVED_TYPES if f'"{t}"' in reserved_ts} == RESERVED_TYPES
