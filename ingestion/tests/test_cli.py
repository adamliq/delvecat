import json
from pathlib import Path

from delvecat_ingest.cli import main

RECORDED = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def build(out, *extra):
    return main(
        ["build", "--fixtures", str(RECORDED), "--instance", "acme", "--out", str(out), *extra]
    )


def test_build_validate_and_versioning(tmp_path, capsys):
    first = tmp_path / "v1.json"
    assert build(first, "--generated-at", "2026-11-01T00:00:00+00:00") == 0
    b1 = json.loads(first.read_text())
    assert b1["generatedAt"] == "2026-11-01T00:00:00Z"
    assert b1["instances"][0]["version"] == "9.4.17"
    assert all(e["version"] == 1 for e in b1["entities"])
    assert main(["validate", str(first)]) == 0

    second = tmp_path / "v2"
    assert (
        build(
            second,
            "--previous",
            str(first),
            "--shard",
            "--generated-at",
            "2026-11-02T00:00:00+00:00",
        )
        == 0
    )
    manifest = json.loads((second / "catalog.json").read_text())
    assert manifest["changes"] == {
        "previousGeneratedAt": "2026-11-01T00:00:00Z",
        "added": [],
        "removed": [],
        "modified": [],
    }
    assert manifest["shards"] and manifest["entities"] == []
    assert main(["validate", str(second)]) == 0
    out = capsys.readouterr().out
    assert "changes since 2026-11-01T00:00:00Z: +0 -0 ~0" in out


def test_only_and_unknown_extractor(tmp_path, capsys):
    out = tmp_path / "o.json"
    assert build(out, "--only", "indexes,roles") == 0
    types = {e["type"] for e in json.loads(out.read_text())["entities"]}
    assert types == {"index", "role"}
    assert build(out, "--only", "nope") == 2


def test_live_mode_requires_token(tmp_path, monkeypatch):
    monkeypatch.delenv("DELVECAT_SPLUNK_TOKEN", raising=False)
    assert (
        main(
            [
                "build",
                "--url",
                "https://x:8089",
                "--instance",
                "x",
                "--out",
                str(tmp_path / "x.json"),
            ]
        )
        == 2
    )


SECRET = "eyJraWQiOiJzcGx1bmsuc2VjcmV0In0.c2VjcmV0LXBheWxvYWQ.AbCdEf0123456789"


def test_a_token_from_a_file_with_windows_line_endings_works_and_is_never_shown(
    tmp_path, monkeypatch, capsys, http_server
):
    def answer(method, path, body):
        if path.startswith("/services/server/info"):
            return 200, {"entry": [{"content": {"serverName": "sh1", "version": "9.4.1"}}]}
        return 404, {"messages": [{"type": "ERROR", "text": "Not Found"}]}

    url, seen = http_server(answer)
    monkeypatch.setenv("DELVECAT_SPLUNK_TOKEN", SECRET + "\r\n")
    out = tmp_path / "c.json"
    args = ["--url", url, "--instance", "x", "--only", "serverInfo,indexes", "--out", str(out)]
    assert main(["build", *args]) == 0
    assert {r["headers"]["Authorization"] for r in seen} == {f"Bearer {SECRET}"}
    status = {r["connector"]: r["status"] for r in json.loads(out.read_text())["ingestionReport"]}
    assert status["splunk.serverInfo"] == "ok" and status["splunk.indexes"] == "skipped"
    printed = capsys.readouterr()
    assert SECRET not in out.read_text() + printed.out + printed.err


def test_a_token_with_a_character_no_token_has_is_refused_without_showing_it(
    tmp_path, monkeypatch, capsys
):
    url = "https://127.0.0.1:9"  # never asked: the token is refused first
    out = str(tmp_path / "x.json")
    cases = {
        "DELVECAT_SPLUNK_TOKEN": ["build", "--url", url, "--instance", "x", "--out", out],
        "DELVECAT_PUBLISH_TOKEN": ["publish", str(tmp_path / "c.json"), "--url", url],
    }
    for env, args in cases.items():
        monkeypatch.setenv(env, SECRET[:24] + "\n" + SECRET[24:])
        assert main(args) == 2
        err = capsys.readouterr().err
        assert env in err and "token" in err
        assert SECRET[:24] not in err and SECRET[24:] not in err


def test_build_and_merge_record_time_taken(tmp_path):
    one, two = tmp_path / "a.json", tmp_path / "b.json"
    assert build(one) == 0
    assert (
        main(["build", "--fixtures", str(RECORDED), "--instance", "acme-2", "--out", str(two)]) == 0
    )
    b1 = json.loads(one.read_text())
    b2 = json.loads(two.read_text())
    assert b1["build"]["durationSecs"] >= 0 and "builds" not in b1["build"]
    merged = tmp_path / "m.json"
    assert main(["merge", str(one), str(two), "--out", str(merged)]) == 0
    m = json.loads(merged.read_text())
    # both builds and the merge, added up
    assert m["build"]["builds"] == 2
    assert m["build"]["durationSecs"] >= b1["build"]["durationSecs"] + b2["build"]["durationSecs"]
    assert main(["validate", str(merged)]) == 0
