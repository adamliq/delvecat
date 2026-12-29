"""Import every script a Splunk app package ships, against the Python packages it ships.

The tests run the app's scripts in the development environment, but each package brings its
own copy of them in bin/lib (made by ``make splunk-app``: some files deleted, and a
different Splunk SDK for the main package, on Python 3.13, and the legacy one, on 3.9).
This opens each package, and on the Python running this script, which must be the one the
package asks for (``python.required`` in its commands.conf), imports each bin/*.py with
only bin and bin/lib to find modules in, then runs ``delvecat_ingest.cli --help``. A file
the vendoring left out, or a module that needs a newer Python, fails here rather than in
Splunk.

    uv run --no-project --python 3.13 python -I tools/smoke_package.py dist/delvecat-<v>.tgz
    uv run --no-project --python 3.9 python -I tools/smoke_package.py dist/delvecat-<v>-legacy.tgz

Splunk's own module for REST handlers (splunk.persistconn), which only Splunk has, is
replaced by an empty class; nothing else is.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tarfile
import tempfile

# Run in a fresh interpreter for each package, isolated (-I: no PYTHONPATH, no user site),
# with sys.path set to the package's bin and bin/lib ahead of the standard library only.
CHECK = r"""
import importlib.util, os, sys, types
bin_dir = sys.argv[1]
# The standard library only: no site-packages, nor what a .pth file there adds.
sys.path[:] = [bin_dir, os.path.join(bin_dir, "lib")] + [
    p for p in sys.path
    if p.startswith(sys.base_prefix) and "site-packages" not in p and "dist-packages" not in p
]
class PersistentServerConnectionApplication:
    def __init__(self, *args, **kwargs):
        pass
application = types.ModuleType("splunk.persistconn.application")
application.PersistentServerConnectionApplication = PersistentServerConnectionApplication
for name in ("splunk", "splunk.persistconn"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["splunk.persistconn.application"] = application
failed = 0
for name in sorted(os.listdir(bin_dir)):
    if not name.endswith(".py"):
        continue
    spec = importlib.util.spec_from_file_location(name[:-3], os.path.join(bin_dir, name))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name[:-3]] = module
    try:
        spec.loader.exec_module(module)
    except BaseException as exc:
        failed += 1
        print(f"bin/{name}: {type(exc).__name__}: {exc}")
sys.exit(1 if failed else 0)
"""
HELP = r"""
import os, runpy, sys
lib = os.path.join(sys.argv[1], "lib")
sys.path[:] = [lib] + [
    p for p in sys.path
    if p.startswith(sys.base_prefix) and "site-packages" not in p and "dist-packages" not in p
]
sys.argv = ["delvecat-ingest", "--help"]
runpy.run_module("delvecat_ingest.cli", run_name="__main__")
"""
REQUIRED = re.compile(r"^python\.required\s*=\s*(\S+)", re.M)


def required_python(app_dir: str) -> set[str]:
    """The Python versions the package's commands.conf and restmap.conf ask for."""
    found: set[str] = set()
    for name in ("commands.conf", "restmap.conf"):
        path = os.path.join(app_dir, "default", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                found.update(REQUIRED.findall(f.read()))
    return found


def _extract(tar: tarfile.TarFile, dest: str) -> None:
    # Only plain files and folders inside dest: a package is made here, but is still read
    # as any archive should be.
    root = os.path.realpath(dest)
    for m in tar.getmembers():
        target = os.path.realpath(os.path.join(dest, m.name))
        if not (m.isfile() or m.isdir()) or os.path.commonpath([root, target]) != root:
            raise ValueError(f"{m.name}: not a plain file or folder of the package")
    tar.extractall(dest)  # noqa: S202 - checked above


def problems(package: str, python: str = sys.executable) -> list[str]:
    out: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(package) as tar:
            _extract(tar, tmp)
        apps = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d, "bin"))]
        if len(apps) != 1:
            return [f"{package}: expected one app folder with a bin folder, found {apps}"]
        app_dir = os.path.join(tmp, apps[0])
        bin_dir = os.path.join(app_dir, "bin")
        mine = f"{sys.version_info[0]}.{sys.version_info[1]}"
        wanted = required_python(app_dir)
        if wanted and wanted != {mine}:
            return [f"{package}: asks for Python {', '.join(sorted(wanted))}, run with {mine}"]
        for code, what in ((CHECK, "importing bin/*.py"), (HELP, "delvecat_ingest.cli --help")):
            run = subprocess.run(
                [python, "-I", "-c", code, bin_dir],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=tmp,
            )
            if run.returncode != 0:
                detail = (run.stdout + run.stderr).strip().splitlines()[-20:]
                out.append(f"{package}: {what} failed: " + " | ".join(detail))
    return out


def main() -> int:
    bad = [x for p in sys.argv[1:] for x in problems(p)]
    for line in bad:
        print(line, file=sys.stderr)
    if not bad:
        print(f"Every script imports in {', '.join(sys.argv[1:])}.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
