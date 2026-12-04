"""The Test library's list of what each build part reads and makes is current."""

import json

from delvecat_ingest import parts_manifest
from delvecat_ingest.inapp import PARTS


def test_every_part_has_steps_and_the_file_is_current():
    m = parts_manifest.manifest()
    assert list(m["parts"]) == PARTS
    assert all(p["steps"] for p in m["parts"].values())
    on_disk = json.loads(parts_manifest.OUT.read_text("utf-8"))
    assert on_disk == json.loads(json.dumps(m)), (
        "run: uv run python -m delvecat_ingest.parts_manifest"
    )


def test_endpoint_names_leave_out_owners_apps_and_objects():
    name = parts_manifest.endpoint_name
    assert name("/servicesNS/first.last@x.com/search/saved/searches") == (
        "/services/{owner}/{app}/saved/searches"
    )
    assert name("/services/v1/data/edge-processors/ep-789xyz") == (
        "/services/v1/data/edge-processors/{name}"
    )
    assert name("/services/orchestrator/v1/datasets/federated.aws.vpc_flow") == (
        "/services/orchestrator/v1/datasets/{name}"
    )
    assert name("/services/data/indexes") == "/services/data/indexes"
