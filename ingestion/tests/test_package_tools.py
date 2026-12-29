"""The checks ``make splunk-app`` runs on each package: no demo or test data and no Python
cache folders (tools/check_package.py), and every bin/*.py importing against only the
Python packages the package ships (tools/smoke_package.py)."""

from __future__ import annotations

import importlib.util
import io
import shutil
import sys
import tarfile
from pathlib import Path

import pytest

from delvecat_ingest.kvstore import KVStoreNotReady, check_kvstore, kvstore_status
from delvecat_ingest.transport import EndpointForbidden

ROOT = Path(__file__).parents[2]
TOOLS = ROOT / "ingestion" / "tools"


def _tool(name):
    spec = importlib.util.spec_from_file_location(f"delvecat_tool_{name}", TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _package(path: Path, files: dict[str, str], tree: dict[str, Path] | None = None) -> str:
    """A .tgz holding ``files`` (name to text) and ``tree`` (name in the package to a folder
    or file to copy), as make splunk-app writes one."""
    with tarfile.open(path, "w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, source in (tree or {}).items():
            tar.add(
                source,
                arcname=name,
                filter=lambda m: None if "__pycache__" in m.name else m,
            )
    return str(path)


def test_a_package_with_a_python_cache_folder_is_refused(tmp_path):
    check = _tool("check_package")
    bad = _package(
        tmp_path / "a.tgz", {"delvecat/bin/__pycache__/x.txt": "", "delvecat/bin/a.py": ""}
    )
    assert check.problems(bad) == ["delvecat/bin/__pycache__/x.txt: a Python cache folder"]
    good = _package(tmp_path / "b.tgz", {"delvecat/bin/a.py": "import os\n"})
    assert check.problems(good) == []


VERSION = f"{sys.version_info[0]}.{sys.version_info[1]}"
CLI = "import sys\nif __name__ == '__main__':\n    print('usage: delvecat-ingest'); sys.exit(0)\n"


def test_the_smoke_test_imports_every_script_against_the_package_alone(tmp_path):
    smoke = _tool("smoke_package")
    conf = f"[delvecatbuild]\npython.required = {VERSION}\n"
    files = {
        "delvecat/default/commands.conf": conf,
        "delvecat/bin/lib/delvecat_ingest/__init__.py": "",
        "delvecat/bin/lib/delvecat_ingest/cli.py": CLI,
        "delvecat/bin/handler.py": (
            "from splunk.persistconn.application import PersistentServerConnectionApplication\n"
            "import delvecat_ingest.cli\nimport helper\n"
        ),
        "delvecat/bin/helper.py": "VALUE = 1\n",
    }
    assert smoke.problems(_package(tmp_path / "ok.tgz", files)) == []
    # A module the vendoring left out, even one this environment has (httpx): only bin and
    # bin/lib are searched.
    broken = {**files, "delvecat/bin/needs.py": "import httpx\n"}
    [problem] = smoke.problems(_package(tmp_path / "bad.tgz", broken))
    assert "bin/needs.py: ModuleNotFoundError" in problem and "httpx" in problem
    # Run on another Python than the package asks for: said, not tried.
    other = {**files, "delvecat/default/commands.conf": "[x]\npython.required = 2.7\n"}
    [problem] = smoke.problems(_package(tmp_path / "old.tgz", other))
    assert "asks for Python 2.7" in problem


SPLUNKLIB = {
    "__init__.py": "",
    "searchcommands/__init__.py": (
        "from . import validators\n"
        "class Option:\n"
        "    def __init__(self, *a, **k):\n        pass\n"
        "class GeneratingCommand:\n    pass\n"
        "def Configuration(**k):\n    return lambda cls: cls\n"
        "def dispatch(*a, **k):\n    pass\n"
    ),
    "searchcommands/validators.py": (
        "class _V:\n    def __init__(self, *a, **k):\n        pass\n"
        "Boolean = Set = Match = Integer = _V\n"
    ),
}


def test_the_apps_own_scripts_import_with_only_what_a_package_ships(tmp_path):
    """The real bin/*.py and delvecat_ingest, with the packages requirements.txt names
    copied from this environment and a stand-in for the Splunk SDK (not installed here):
    a script importing a module that is not shipped (a new bin helper left out, say)
    fails here."""
    smoke = _tool("smoke_package")
    lib = tmp_path / "lib"
    lib.mkdir()
    for name in ("httpx", "httpcore", "h11", "anyio", "idna", "certifi", "defusedxml", "yaml",
                 "typing_extensions", "exceptiongroup", "sniffio"):  # fmt: skip
        spec = importlib.util.find_spec(name)
        if spec is None or not spec.origin:
            continue
        origin = Path(spec.origin)
        if origin.name == "__init__.py":
            shutil.copytree(
                origin.parent, lib / name, ignore=shutil.ignore_patterns("__pycache__", "*.so")
            )
        else:
            shutil.copy(origin, lib / origin.name)
    shutil.copytree(
        ROOT / "ingestion" / "src" / "delvecat_ingest",
        lib / "delvecat_ingest",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    for name, text in SPLUNKLIB.items():
        (lib / "splunklib" / name).parent.mkdir(parents=True, exist_ok=True)
        (lib / "splunklib" / name).write_text(text)
    bin_dir = ROOT / "splunk-app" / "delvecat" / "bin"
    scripts = {f"delvecat/bin/{p.name}": p for p in sorted(bin_dir.glob("*.py"))}
    assert "delvecat/bin/delvecat_log.py" in scripts
    package = _package(tmp_path / "app.tgz", {}, {**scripts, "delvecat/bin/lib": lib})
    assert smoke.problems(package) == []


# -- the KV store's status ---------------------------------------------------------------


class Answers:
    def __init__(self, answer):
        self.answer = answer

    def get(self, path, params=None):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _status(**current):
    return {"entry": [{"content": {"current": current}}]}


def test_the_kv_store_status_stops_only_what_cannot_work():
    check_kvstore(Answers(_status(status="ready", disabled=False)))  # goes on
    # Not known (a person who may not read it, an older Splunk): goes on, to find out.
    check_kvstore(Answers(EndpointForbidden("kvstore/status (HTTP 403)")))
    check_kvstore(Answers({"entry": []}))
    assert kvstore_status(Answers(_status(status="ready", disabled="1"))) == "disabled"
    with pytest.raises(KVStoreNotReady, match="turned off.*Nothing was imported") as off:
        check_kvstore(Answers(_status(status="ready", disabled=True)), "Nothing was imported.")
    assert off.value.status == "disabled"
    with pytest.raises(KVStoreNotReady, match="Splunk reports it as starting") as starting:
        check_kvstore(Answers(_status(status="starting")))
    assert starting.value.status == "starting"
