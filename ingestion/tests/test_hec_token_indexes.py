"""HTTP Event Collector tokens feed their default index and the indexes senders may name."""

from __future__ import annotations

from typing import Any

from delvecat_ingest.connectors import deployment_server as ds
from delvecat_ingest.transport import EndpointNotFound


def _rest():
    class T:
        def get(self, path, params=None):
            raise EndpointNotFound(path)

    return T()


def _write(root, app, text):
    d = root / app / "local"
    d.mkdir(parents=True, exist_ok=True)
    (d / "inputs.conf").write_text(text)


def _index_refs(out: Any) -> dict[str, list[str]]:
    got: dict[str, list[str]] = {}
    for r in out.refs:
        if r.target.type == "index":
            got.setdefault(r.known, []).append(r.target.name)
    return {k: sorted(v) for k, v in got.items()}


def test_deployment_app_hec_tokens_feed_default_and_allowed_indexes(tmp_path):
    _write(
        tmp_path,
        "org_hec",
        "[http://store]\nindex = web\nindexes = web, summary_web\n\n"
        "[http://plain]\n\n[http://dflt]\nindex = default\n\n"
        "[http://off]\nindex = web\nindexes = audit\ndisabled = 1\n",
    )
    out = ds.extract(_rest(), "ds", tmp_path)
    refs = _index_refs(out)
    ids = {e["name"]: e["id"] for e in out.entities if e["type"] == "input"}
    assert refs[ids["org_hec:http://store"]] == ["summary_web", "web"]
    assert refs[ids["org_hec:http://plain"]] == ["main"]
    assert refs[ids["org_hec:http://dflt"]] == ["main"]
    assert ids["org_hec:http://off"] not in refs  # a disabled token feeds nothing
    props = {e["name"]: e["properties"] for e in out.entities if e["type"] == "input"}
    assert props["org_hec:http://store"]["allowedIndexes"] == ["web", "summary_web"]
    assert "allowedIndexes" not in props["org_hec:http://plain"]
