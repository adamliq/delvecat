"""REST definitions and Web exposure read from an app package (.spl or .tar.gz), for when
the REST reads are not available.

Package-only: it shows what the package's files say, not what a stack runs (the deployed
configuration also depends on other apps, system settings and what was changed after
installing), so it is never mixed with a stack's live observations.

Only regular files at ``<APP>/default/restmap.conf``, ``<APP>/local/restmap.conf``,
``<APP>/default/web.conf`` and ``<APP>/local/web.conf`` are read, in memory: nothing is
extracted to disk, no other member is opened and nothing in the archive is run. Of web.conf
only the ``[expose:*]`` stanzas (pattern, methods, disabled) are kept.
"""

from __future__ import annotations

import hashlib
import tarfile
from pathlib import Path
from typing import Any

from .confparse import parse_conf
from .rest_exposure import WEB_KEYS, evaluate, rest_settings

FILES = ("restmap.conf", "web.conf")
LAYERS = ("default", "local")
MAX_FILE = 5_000_000
LABEL = "package-only"
NOTE = (
    "Package-only preview: what the package's restmap.conf and web.conf say, with local "
    "settings laid over default. It cannot establish the deployed configuration."
)


def read_package(path: str | Path) -> dict[str, Any]:
    """The package's two files, each layer kept apart: ``{"files", "rest", "web",
    "warnings"}``; each record names its app, layer and source path."""
    files: list[dict[str, Any]] = []
    rest: list[dict[str, Any]] = []
    web: list[dict[str, Any]] = []
    warnings: list[str] = []
    with tarfile.open(path, "r:*") as tar:
        for m in tar:
            name = m.name[2:] if m.name.startswith("./") else m.name
            parts = name.split("/")
            if parts[-1] in FILES and (name.startswith("/") or ".." in parts):
                warnings.append(f"skipped {name!r}: not a plain path")
                continue
            if len(parts) != 3 or parts[1] not in LAYERS or parts[2] not in FILES or not parts[0]:
                continue
            if not m.isreg():
                warnings.append(f"skipped {name}: not a regular file")
                continue
            if m.size > MAX_FILE:
                warnings.append(f"skipped {name}: larger than {MAX_FILE:,} bytes")
                continue
            f = tar.extractfile(m)  # read in memory; nothing is written to disk
            if f is None:
                continue
            text = f.read(MAX_FILE + 1).decode("utf-8", errors="replace")
            app, layer, file = parts
            files.append({"path": name, "app": app, "layer": layer, "file": file})
            for stanza, settings in parse_conf(text).items():
                if stanza == "default":
                    continue
                base = {
                    "app": app,
                    "owner": None,
                    "stanza": stanza,
                    "layer": layer,
                    "sourcePath": name,
                }
                if file == "restmap.conf":
                    rest.append({**base, "settings": rest_settings(settings)})
                elif stanza.startswith("expose:"):
                    web.append(
                        {
                            **base,
                            **{
                                k: settings[k]
                                for k in WEB_KEYS
                                if settings.get(k) not in (None, "")
                            },
                        }
                    )
    if not files:
        warnings.append("no APP/default or APP/local restmap.conf or web.conf in the package")
    return {"files": files, "rest": rest, "web": web, "warnings": warnings}


def overlay(records: list[dict[str, Any]], web: bool = False) -> list[dict[str, Any]]:
    """An app-level preview: local settings laid over default, stanza by stanza and key by
    key, with the layers and source paths each merged record came from."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    order = {layer: n for n, layer in enumerate(LAYERS)}
    for r in sorted(records, key=lambda r: order[r["layer"]]):
        key = (r["app"], r["stanza"])
        m = merged.setdefault(
            key,
            {
                "app": r["app"],
                "owner": None,
                "stanza": r["stanza"],
                "layers": [],
                "sourcePaths": [],
            },
        )
        m["layers"].append(r["layer"])
        m["sourcePaths"].append(r["sourcePath"])
        if web:
            m.update({k: r[k] for k in WEB_KEYS if k in r})
        else:
            m["settings"] = {**(m.get("settings") or {}), **r["settings"]}
    return list(merged.values())


def package_report(path: str | Path) -> dict[str, Any]:
    """The package-only view of a package: its files, the raw layered records, and the
    merged preview with its relationships (evaluated within the package alone)."""
    p = Path(path)
    raw = read_package(p)
    rest = overlay(raw["rest"])
    web = overlay(raw["web"], web=True)
    preview = evaluate(rest, web)
    return {
        "sourceKind": "package",
        "label": LABEL,
        "note": NOTE,
        "package": p.name,
        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        "files": raw["files"],
        "warnings": raw["warnings"],
        "raw": {"rest": raw["rest"], "web": raw["web"]},
        "preview": preview,
    }
