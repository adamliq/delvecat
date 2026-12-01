"""synth --topology: machines, a deployment server and an imported part (R-52)."""

from __future__ import annotations

from collections import Counter

from delvecat_ingest.bundle import validate
from delvecat_ingest.synth import build


def test_topology_exercises_machines_deployment_and_imports():
    b = build(scale=0.02, log=lambda *_: None, topology=True)
    types = Counter(e["type"] for e in b["entities"])
    edges = Counter(e["type"] for e in b["edges"])
    for t in ("forwarder", "deploymentClient", "serverClass", "deploymentApp"):
        assert types[t] > 0, t
    assert edges["sameMachine"] > 0 and edges["memberOf"] > 0 and edges["deploys"] > 0
    assert any(i.get("imported") for i in b["instances"])
    assert any((e.get("properties") or {}).get("ambiguousMachineName") for e in b["entities"])
    assert validate(b) == []
