"""Package-only preview of REST definitions and Web exposure: only APP/default and APP/local
restmap.conf and web.conf, read in memory, layers kept apart, local laid over default."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

from delvecat_ingest.cli import main
from delvecat_ingest.rest_exposure_package import overlay, package_report, read_package

DEFAULT_RESTMAP = """
[admin:catalogue]
match = /example
members = assets

[admin_external:assets]
handlerfile = assets.py
handleractions = list, edit
"""
DEFAULT_WEB = """
[settings]
sslPassword = never-kept

[expose:asset_collection]
pattern = example/assets

[expose:asset_detail]
pattern = example/assets/*
methods = GET,POST
"""
LOCAL_WEB = """
[expose:asset_collection]
methods = GET,DELETE
"""


def make_package(tmp: Path, extra: dict[str, bytes] | None = None, links: bool = False) -> Path:
    path = tmp / "catalogue_app.spl"
    members = {
        "catalogue_app/default/restmap.conf": DEFAULT_RESTMAP.encode(),
        "catalogue_app/default/web.conf": DEFAULT_WEB.encode(),
        "catalogue_app/local/web.conf": LOCAL_WEB.encode(),
        "catalogue_app/bin/assets.py": b"raise SystemExit('never run')\n",
        "catalogue_app/default/app.conf": b"[launcher]\nversion = 1.0\n",
        **(extra or {}),
    }
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if links:
            info = tarfile.TarInfo("other_app/local/restmap.conf")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
    return path


def test_reads_only_the_two_files_with_layers_apart(tmp_path):
    raw = read_package(make_package(tmp_path, links=True))
    assert sorted(f["path"] for f in raw["files"]) == [
        "catalogue_app/default/restmap.conf",
        "catalogue_app/default/web.conf",
        "catalogue_app/local/web.conf",
    ]
    assert raw["warnings"] == ["skipped other_app/local/restmap.conf: not a regular file"]
    web = [(w["stanza"], w["layer"], w.get("methods")) for w in raw["web"]]
    assert web == [
        ("expose:asset_collection", "default", None),
        ("expose:asset_detail", "default", "GET,POST"),
        ("expose:asset_collection", "local", "GET,DELETE"),
    ]
    assert "never-kept" not in json.dumps(raw) and "settings" not in {
        w["stanza"] for w in raw["web"]
    }


def test_one_local_override_is_laid_over_default(tmp_path):
    raw = read_package(make_package(tmp_path))
    merged = {w["stanza"]: w for w in overlay(raw["web"], web=True)}
    c = merged["expose:asset_collection"]
    assert c["pattern"] == "example/assets" and c["methods"] == "GET,DELETE"
    assert c["layers"] == ["default", "local"]
    assert c["sourcePaths"] == ["catalogue_app/default/web.conf", "catalogue_app/local/web.conf"]
    assert merged["expose:asset_detail"]["layers"] == ["default"]


def test_report_is_package_only_and_evaluated_on_the_preview(tmp_path):
    report = package_report(make_package(tmp_path))
    assert report["sourceKind"] == "package" and report["label"] == "package-only"
    assert "cannot establish the deployed configuration" in report["note"]
    rows = [
        (r.get("path"), r.get("webStanza"), r["status"], r.get("methods"))
        for r in report["preview"]["rows"]
    ]
    assert rows == [
        ("example/assets", "expose:asset_collection", "exact", ["GET", "DELETE"]),
        (None, "expose:asset_detail", "noRestDefinition", ["GET", "POST"]),
    ]


def test_nothing_is_extracted_and_unsafe_paths_are_skipped(tmp_path, monkeypatch):
    pkg = make_package(tmp_path, extra={"../evil/default/web.conf": b"[expose:x]\npattern=x\n"})
    monkeypatch.chdir(tmp_path)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    raw = read_package(pkg)
    assert sorted(p.name for p in tmp_path.rglob("*")) == before
    assert "skipped '../evil/default/web.conf': not a plain path" in raw["warnings"]


def test_cli_writes_json_and_csv(tmp_path):
    pkg = make_package(tmp_path)
    out, csv = tmp_path / "out.json", tmp_path / "rows.csv"
    assert main(["rest-exposure-package", str(pkg), "--out", str(out), "--csv", str(csv)]) == 0
    assert json.loads(out.read_text())["label"] == "package-only"
    lines = csv.read_text().splitlines()
    assert lines[0].startswith("sourceKind,status,restApp")
    assert lines[1].startswith(
        "package,exact,catalogue_app,admin:catalogue,example/assets,admin_external:assets"
    )
