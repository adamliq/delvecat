"""Changes and findings for scripts: the REST endpoint's ?builds, ?changes and ?findings,
and the offline CLI commands ``changes`` and ``findings``."""

from __future__ import annotations

import csv
import gzip
import io
import json
from datetime import datetime

import pytest

from delvecat_ingest import report
from delvecat_ingest.cli import main
from delvecat_ingest.compat import UTC
from delvecat_ingest.query import CatalogIndex, QueryError

from .test_app_commands import app  # noqa: F401 - a fixture

T0, T1, T2, T3 = (
    "2026-12-01T00:00:00Z",
    "2026-12-08T00:00:00Z",
    "2026-12-15T00:00:00Z",
    "2026-12-22T00:00:00Z",
)
NOW = datetime(2026, 12, 29, tzinfo=UTC)


def _e(i, t, **kw):
    return {"id": i, "type": t, "name": i.split(":")[-1], "instance": "s1", **kw}


def _check(check, status, since=T2, message="m"):
    return {"check": check, "status": status, "message": message, "since": since}


BUNDLE = {
    "generatedAt": T3,
    "entities": [
        _e(
            "s1:index:net",
            "index",
            app="search",
            health={"status": "critical", "checks": [_check("indexFull", "critical", T1)]},
        ),
        _e(
            "s1:savedSearch:Busy",
            "savedSearch",
            app="secops",
            owner="ann",
            annotations={"owners": ["SOC"]},
            health={
                "status": "warning",
                "checks": [_check("costlySpl", "warning"), _check("runtime", "ok")],
            },
        ),
        _e("s1:macro:m", "macro", app="search"),
        _e("s1:lookup:l", "lookup", app="search"),
    ],  # fmt: skip
    "edges": [],
    # Newest first: T2 -> T3 now; earlier T1 -> T2 and T0 -> T1.
    "changes": {
        "previousGeneratedAt": T2,
        "added": ["s1:lookup:l"],
        "modified": ["s1:macro:m"],
        "removed": [{"id": "s1:index:tmp", "type": "index", "name": "tmp"}],
        "details": {"s1:macro:m": [{"key": "properties.definition", "before": "b", "after": "c"}]},
        "relationships": {
            "counts": {"reads": {"added": 1}},
            "added": [{"from": "s1:savedSearch:Busy", "type": "reads", "to": "s1:index:net"}],
            "removed": [],
        },
    },
    "changeHistory": [
        {
            "generatedAt": T2,
            "previousGeneratedAt": T1,
            "added": ["s1:index:tmp"],
            "modified": ["s1:macro:m", "s1:savedSearch:Busy"],
            "removed": [],
            "details": {
                "s1:macro:m": [{"key": "properties.definition", "before": "a", "after": "b"}],
                "s1:savedSearch:Busy": [{"key": "roles", "added": ["x"], "removed": []}],
            },
        },
        {
            "generatedAt": T1,
            "previousGeneratedAt": T0,
            "added": [],
            "modified": ["s1:savedSearch:Busy"],
            "removed": [],
            "details": {"s1:savedSearch:Busy": [{"key": "roles", "added": [], "removed": ["x"]}]},
        },
    ],
    "resolvedFindings": [
        {
            "id": "s1:index:old",
            "type": "index",
            "name": "old",
            "app": "search",
            "check": "indexFull",
            "status": "critical",
            "message": "m",
            "how": "removed",
        },
    ],  # fmt: skip
}


def test_builds_lists_the_points_newest_first():
    r = CatalogIndex(BUNDLE).query({"builds": "1"})["builds"]
    assert [b["generatedAt"] for b in r] == [T3, T2, T1, T0]
    assert r[0] == {"n": 0, "generatedAt": T3, "previousGeneratedAt": T2,
                    "added": 1, "modified": 1, "removed": 1}  # fmt: skip


def test_changes_of_the_latest_build_by_default():
    r = CatalogIndex(BUNDLE).query({"changes": "1"})
    assert (r["from"], r["to"], r["builds"]) == (T2, T3, 1)
    by = {x["id"]: x for x in r["results"]}
    assert by["s1:lookup:l"]["change"] == "added" and by["s1:lookup:l"]["type"] == "lookup"
    assert by["s1:index:tmp"]["change"] == "removed"
    assert by["s1:macro:m"]["settings"] == [
        {"key": "properties.definition", "before": "b", "after": "c"}
    ]
    assert r["relationships"] == {"reads": {"added": 1, "removed": 0}}


def test_changes_combined_over_builds():
    idx = CatalogIndex(BUNDLE)
    r = idx.query({"changes": "1", "from": "2"})
    by = {x["id"]: x for x in r["results"]}
    # Added in T2 and removed in T3: nothing.
    assert "s1:index:tmp" not in by
    # Changed twice: the first before and the last after.
    assert by["s1:macro:m"]["settings"] == [
        {"key": "properties.definition", "before": "a", "after": "c"}
    ]
    # By generatedAt, all three builds: a role removed then added again is no change.
    r3 = idx.query({"changes": "1", "from": T0})
    assert r3["builds"] == 3
    assert "s1:savedSearch:Busy" not in {x["id"] for x in r3["results"]}
    # Filters and pages.
    only = idx.query({"changes": "1", "from": "2", "change": "added", "limit": "1"})
    assert only["total"] == 1 and only["results"][0]["id"] == "s1:lookup:l"
    for bad in ({"from": "9"}, {"from": "0"}, {"from": "2026-01-01"}, {"limit": "5000"}):
        with pytest.raises(QueryError):
            idx.query({"changes": "1", **bad})


def test_changes_need_a_previous_build():
    with pytest.raises(QueryError, match="without --previous"):
        CatalogIndex({"entities": [], "edges": []}).query({"changes": "1"})


def test_findings_with_filters_acks_and_resolved():
    acks = [
        {"entity": "s1:savedSearch:Busy", "check": "costlySpl", "state": "snoozed",
         "until": "2027-01-05T00:00:00Z", "status": "warning"},
        {"entity": "s1:index:net", "check": "indexFull", "state": "accepted", "status": "warning"},
    ]  # fmt: skip
    f = report.finding_rows(BUNDLE, {}, acks, NOW)
    rows = f["rows"]
    # OK checks are not findings; critical first.
    assert [(r["check"], r["severity"]) for r in rows] == [
        ("indexFull", "critical"),
        ("costlySpl", "warning"),
    ]
    assert rows[0]["ack"] == "worse since acknowledged" and not rows[0]["handled"]
    assert rows[1]["ack"] == "snoozed" and rows[1]["handled"] and rows[1]["advice"] == "costlySpl"
    assert report.open_at_least(rows, "warning") == 1
    assert f["resolved"][0]["severity"] == "critical"
    q = lambda **p: report.finding_rows(BUNDLE, p, None, NOW)["rows"]  # noqa: E731
    assert [r["check"] for r in q(severity="critical")] == ["indexFull"]
    assert [r["check"] for r in q(owner="SOC")] == ["costlySpl"]
    assert [r["check"] for r in q(owner="ann")] == ["costlySpl"]
    assert [r["check"] for r in q(app="search")] == ["indexFull"]
    assert [r["check"] for r in q(since="2026-12-10")] == ["costlySpl"]
    assert [r["check"] for r in q(check="costlySpl,x")] == ["costlySpl"]
    with pytest.raises(report.ReportError):
        q(severity="bad")
    r = CatalogIndex(BUNDLE).query({"findings": "1", "limit": "1"}, acks)
    assert r["total"] == 2 and len(r["results"]) == 1 and r["acknowledgements"] is True
    assert r["resolvedTotal"] == 1


def _bundle_file(tmp_path, gz=True):
    data = json.dumps({**BUNDLE, "schemaVersion": "0.2.0"}).encode()
    p = tmp_path / ("catalog.json.gz" if gz else "catalog.json")
    p.write_bytes(gzip.compress(data) if gz else data)
    return p


def test_cli_changes_in_each_format(tmp_path, capsys):
    p = _bundle_file(tmp_path)
    assert main(["changes", str(p), "--from", "2"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["builds"] == 2 and out["counts"]["added"] == 1
    assert main(["changes", str(p), "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert {r["change"] for r in rows} == {"added", "modified", "removed"}
    assert next(r for r in rows if r["change"] == "modified")["settings"] == (
        "properties.definition: b -> c"
    )
    out_file = tmp_path / "c.md"
    assert main(["changes", str(p), "--format", "md", "--out", str(out_file)]) == 0
    md = out_file.read_text()
    assert md.startswith("# Changes from ") and "| added | lookup | l |" in md
    assert main(["changes", str(p), "--from", "7"]) == 2


def test_cli_findings_fail_on_gates_ci(tmp_path, capsys):
    p = _bundle_file(tmp_path, gz=False)
    assert main(["findings", str(p), "--severity", "critical", "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert [r["check"] for r in rows] == ["indexFull"]
    assert main(["findings", str(p), "--fail-on", "critical", "--format", "md"]) == 1
    assert "1 open finding at critical or worse" in capsys.readouterr().err
    acks = tmp_path / "acks.json"
    acks.write_text(json.dumps([{"entity": "s1:index:net", "check": "indexFull",
                                 "state": "accepted", "status": "critical"}]))  # fmt: skip
    assert main(["findings", str(p), "--acks", str(acks), "--fail-on", "critical"]) == 0
    assert main(["findings", str(p), "--acks", str(acks), "--fail-on", "warning"]) == 1


def test_csv_and_markdown_keep_cells_safe():
    rows = [{"severity": "warning", "check": "c", "name": "=cmd()", "message": "a|b\nc"}]
    text = report.to_csv(rows, report.FINDING_COLUMNS)
    assert "'=cmd()" in text
    md = report.to_markdown(rows, report.FINDING_COLUMNS, "t")
    assert "a\\|b c" in md


def test_the_handler_reads_acks_only_for_findings(app, monkeypatch):  # noqa: F811
    app("delvecat_connectivity")
    mod = app("delvecat_catalog")
    mod._cache.update(key=None, index=None)
    asked = []

    class Local:
        def __init__(self, *a, **k):
            pass

        def get(self, path, params=None):
            asked.append(path)
            if path.endswith("/current"):
                return {"generation": 1, "sha256": "x", "generatedAt": T3}
            if path.endswith("/delvecat_acks"):
                return [{"entity": "s1:index:net", "check": "indexFull", "state": "accepted",
                         "status": "critical", "note": "private", "by": "ann"}]  # fmt: skip
            raise AssertionError(path)

    monkeypatch.setattr(mod, "HttpTransport", Local)
    monkeypatch.setattr(mod, "read_published", lambda *a, **k: BUNDLE)

    def get(query):
        req = {"method": "GET", "query": query, "session": {"authtoken": "k"}}
        reply = mod.CatalogHandler(None, None).handle(json.dumps(req))
        return reply["status"], json.loads(reply["payload"])

    status, body = get([["changes", "1"], ["from", "2"]])
    assert status == 200 and body["builds"] == 2
    assert not any(p.endswith("delvecat_acks") for p in asked)
    status, body = get([["findings", "1"], ["severity", "critical"]])
    assert status == 200 and body["results"][0]["ack"] == "accepted"
    # Only the state is passed on: not who acknowledged it, nor their note.
    assert "by" not in json.dumps(body) and "private" not in json.dumps(body)
    status, body = get([["changes", "1"], ["from", "x"]])
    assert status == 400


def test_resolved_findings_follow_the_instance_and_owner_filters():
    b = {
        **BUNDLE,
        "resolvedFindings": [
            *BUNDLE["resolvedFindings"],
            # Still in the build: its owner and owner team come from the object now.
            {"id": "s1:savedSearch:Busy", "type": "savedSearch", "name": "Busy",
             "app": "secops", "check": "runtime", "status": "warning", "message": "m",
             "how": "fixed"},
        ],
    }  # fmt: skip
    res = lambda **p: [r["id"] for r in report.finding_rows(b, p, None, NOW)["resolved"]]  # noqa: E731
    assert res(instance="s1") == ["s1:index:old", "s1:savedSearch:Busy"]
    assert res(instance="s2") == []
    assert res(owner="ann") == ["s1:savedSearch:Busy"]
    assert res(owner="SOC") == ["s1:savedSearch:Busy"]


def test_an_ack_without_a_status_is_not_taken_as_worse():
    # As the web page's isHandled: no recorded status, so not "got worse since".
    ack = {"entity": "s1:index:net", "check": "indexFull", "state": "accepted"}
    rows = report.finding_rows(BUNDLE, {}, [ack], NOW)["rows"]
    net = next(r for r in rows if r["id"] == "s1:index:net")
    assert net["handled"] and net["ack"] == "accepted"
    assert report.open_at_least(rows, "critical") == 0


def test_acknowledged_0_leaves_out_handled_findings(tmp_path, capsys):
    ack = {"entity": "s1:index:net", "check": "indexFull", "state": "accepted",
           "status": "critical"}  # fmt: skip
    rows = report.finding_rows(BUNDLE, {"acknowledged": "0"}, [ack], NOW)["rows"]
    assert [r["check"] for r in rows] == ["costlySpl"]
    p = _bundle_file(tmp_path)
    acks = tmp_path / "acks.json"
    acks.write_text(json.dumps([ack]))
    assert main(["findings", str(p), "--acks", str(acks), "--hide-handled"]) == 0
    assert [r["check"] for r in json.loads(capsys.readouterr().out)["rows"]] == ["costlySpl"]


def test_cli_a_missing_or_bad_file_exits_2(tmp_path, capsys):
    p = _bundle_file(tmp_path)
    assert main(["findings", str(tmp_path / "none.json"), "--fail-on", "warning"]) == 2
    assert main(["changes", str(tmp_path / "none.json")]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["findings", str(bad)]) == 2
    assert main(["findings", str(p), "--acks", str(bad)]) == 2
    odd = tmp_path / "odd.json"
    odd.write_text('"x"')
    assert main(["findings", str(p), "--acks", str(odd)]) == 2
    assert "error:" in capsys.readouterr().err


def test_csv_quotes_cells_starting_with_a_tab_or_carriage_return():
    tab, cr = chr(9), chr(13)
    rows = [{"severity": "warning", "check": "c", "name": tab + "=x", "message": cr + "y"}]
    out = list(csv.reader(io.StringIO(report.to_csv(rows, report.FINDING_COLUMNS))))[1]
    assert out[report.FINDING_COLUMNS.index("name")] == "'" + tab + "=x"
    assert out[report.FINDING_COLUMNS.index("message")] == "'" + cr + "y"
