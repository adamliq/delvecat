"""The rsyslog build part (off unless asked for): the rsyslog configuration files of the
machine the build runs on, as catalog objects.

One ``rsyslogConfig`` per file read (its listeners, global settings, templates and rules
in evaluation order, with what the checks found) and one ``rsyslogDestination`` per file,
dynamic file template and forward target its rules write to, which the configuration
``contains``. Which Splunk inputs read those files is worked out once the whole catalog is
known (``rsyslog_links``).

Files are read through the transport when it can (a recorded machine: ``__files__``),
otherwise from this machine's file system. In the Splunk app (``rsyslog_restricted``) only
``/etc/rsyslog.conf`` and ``/etc/rsyslog.d/<name>.conf`` are read, also once symbolic links
are followed, and only regular files of at most ``MAX_FILE_BYTES``; ``include()`` and
``$IncludeConfig`` are never followed. Comments and credentials are never kept (see
``rsyslog``).
"""

from __future__ import annotations

import glob
import os
import stat
from collections.abc import Callable
from functools import partial
from typing import Any

from ... import rsyslog
from ...model import ExtractResult, edge, entity, fqn
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx

# The most read of one file named on the command line (the Splunk app reads at most
# rsyslog.MAX_FILE_BYTES); the reader looks at the first MAX_FILE_BYTES only.
MAX_LOCAL_BYTES = 64 * 1024 * 1024
_MB = 1024 * 1024
_ALLOWED = "/etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf"


class _Refused(Exception):
    """A file the rules do not let the build read."""


def _read_local(path: str, restricted: bool) -> bytes:
    """A file on this machine, as bytes. Raises FileNotFoundError, PermissionError or
    _Refused (a link out of the allowed folder, not a regular file, too large)."""
    real = os.path.realpath(path)
    if restricted and not rsyslog.RSYSLOG_PATH.match(real.replace("\\", "/")):
        raise _Refused(f"it leads outside {_ALLOWED}")
    limit = rsyslog.MAX_FILE_BYTES if restricted else MAX_LOCAL_BYTES
    # No following a link swapped in meanwhile, and no waiting on a pipe.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(real, flags | getattr(os, "O_BINARY", 0))
    except IsADirectoryError:
        raise _Refused("it is a folder") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _Refused("it is not a regular file")
        if info.st_size > limit:
            raise _Refused(f"it is larger than {limit // _MB} MB")
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise _Refused(f"it is larger than {limit // _MB} MB")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _expand_local(pattern: str, restricted: bool) -> list[str]:
    """The files a path names on this machine: itself, or for a ``*`` in it every match,
    sorted as rsyslog includes them (allowed names only when restricted)."""
    if "*" not in pattern:
        return [pattern]
    found = sorted(p for p in glob.glob(pattern) if os.path.isfile(p))
    if restricted:
        found = [p for p in found if rsyslog.RSYSLOG_PATH.match(p)]
    return found


class _Problems:
    """Files that could not be read, by why."""

    def __init__(self) -> None:
        self.missing: list[str] = []
        self.denied: list[str] = []
        self.other: list[str] = []

    def __bool__(self) -> bool:
        return bool(self.missing or self.denied or self.other)

    def text(self) -> str:
        out = []
        if self.missing:
            out.append(_not_found(self.missing))
        if self.denied:
            were = "was" if len(self.denied) == 1 else "were"
            who = "the account the build runs as"
            out.append(f"{_listed(self.denied)} {were} not readable by {who}")
        out.extend(self.other)
        return "; ".join(out)


def _listed(items: list[str]) -> str:
    shown = ", ".join(items[:5])
    return shown + (f" and {len(items) - 5} more" if len(items) > 5 else "")


def _not_found(names: list[str]) -> str:
    were = "was" if len(names) == 1 else "were"
    return f"{_listed(names)} {were} not found on this machine"


def _files(ctx: Ctx, problems: _Problems) -> list[tuple[str, Callable[[], bytes], str]]:
    """The files to read, in order and without repeats: (name recorded, how to read it,
    what to call it when it is missing: the local copy read for a name, if any)."""
    opts = ctx.options
    restricted = opts.rsyslog_restricted
    if restricted:
        names = rsyslog.parse_path_list(",".join(opts.rsyslog_paths or ()), True)
    else:  # any file the operator names (a comma is part of a name here)
        given = [p for p in opts.rsyslog_paths or () if p]
        names = tuple(dict.fromkeys(given)) or (rsyslog.DEFAULT_RSYSLOG_PATH,)
    read_file = getattr(ctx.transport, "read_file", None)
    list_files = getattr(ctx.transport, "list_files", None)
    out: list[tuple[str, Callable[[], bytes], str]] = []
    seen: set[str] = set()
    for name in names:
        local = opts.rsyslog_files.get(name)
        if local is not None or read_file is None:
            source = local if local is not None else name
            found = _expand_local(source, restricted and local is None)
            pairs = [(name if local is not None and "*" not in source else f, f) for f in found]
            for shown, f in pairs:
                # the report names only the path recorded, never the local copy's
                label = f"the local copy of {name}" if local not in (None, name) else f
                out.append((shown, partial(_read_local, f, restricted and local is None), label))
        else:
            found = list_files(name) if "*" in name and list_files is not None else [name]
            if "*" in name and list_files is None:
                found = []
            for f in found:
                out.append((f, lambda f=f: read_file(f), f))
        if not found:
            problems.missing.append(
                f"the local copy of {name}" if local not in (None, name) else name
            )
    kept: list[tuple[str, Callable[[], bytes], str]] = []
    for name, read, label in out:
        if name in seen:
            continue
        seen.add(name)
        kept.append((name, read, label))
    if len(kept) > rsyslog.MAX_FILES:
        problems.other.append(f"only the first {rsyslog.MAX_FILES} of {len(kept)} files were read")
        kept = kept[: rsyslog.MAX_FILES]
    return kept


def _properties(parsed: dict[str, Any], items: list[dict], notes: list[dict]) -> dict:
    """What the configuration object keeps: everything read, each rule with its status,
    and the findings and notes that belong to no destination."""
    status: dict[int, str] = {}
    for i in items:
        if i.get("check") == "rsyslogRuleShadowed" and isinstance(i.get("order"), int):
            status[i["order"]] = "partlyShadowed" if i.get("partly") else "shadowed"
    rules = []
    for r in parsed.get("rules") or []:
        if r.get("refused"):
            state = "refused"
        elif r.get("disabled"):
            state = "disabled"
        else:
            state = status.get(r.get("order"), "ok")
        rules.append({**r, "status": state})
    return {
        **{k: v for k, v in parsed.items() if k != "rules"},
        "rules": rules,
        "lint": [i for i in items if not i.get("destination")],
        "notes": [n for n in notes if not n.get("destination")],
    }


def extract_rsyslog(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """rsyslog configuration files (``Options.rsyslog_paths``) and what their rules write."""
    problems = _Problems()
    files = _files(ctx, problems)
    parsed: list[dict[str, Any]] = []
    with rsyslog.same_users():  # an address in a name: one pseudonym in every file
        for name, read, label in files:
            try:
                data = read()
            except (FileNotFoundError, EndpointNotFound):
                problems.missing.append(label)
                continue
            except (PermissionError, EndpointForbidden):
                problems.denied.append(name)
                continue
            except _Refused as exc:
                problems.other.append(f"{name} was not read: {exc}")
                continue
            except (OSError, ValueError) as exc:  # ValueError: a NUL in a name
                why = getattr(exc, "strerror", None) or type(exc).__name__
                problems.other.append(f"{name} could not be read ({why})")
                continue
            parsed.append(rsyslog.parse(data, name, mask=False))

    # A template one file defines may be a path another file writes files with: only the
    # others are message formats, masked once every file is known.
    paths = set().union(*(rsyslog.path_templates(p) for p in parsed))
    for p in parsed:
        rsyslog.mask_formats(p, paths)
    n = 0
    templates = {p["path"]: [t for t in p.get("templates") or [] if not t.get("disabled")]
                 for p in parsed}  # fmt: skip
    for config in parsed:
        path = config["path"]
        others = [t for p, ts in templates.items() if p != path for t in ts]
        other_names = tuple(sorted({t["name"] for t in others}))
        items, notes = rsyslog.lint(config, other_names)
        # A dynamic file's template may be defined in another file read, and a listener
        # there (or a ruleset it calls there) may feed this file's rules.
        own = {t["name"] for t in templates[path]}
        extra = [{**t, "elsewhere": True} for t in others if t["name"] not in own]
        listeners = [x for p in parsed if p["path"] != path for x in p.get("listeners") or []]
        view = {
            **config,
            "templates": [*(config.get("templates") or []), *extra],
            "listeners": [*(config.get("listeners") or []), *listeners],
            "callsElsewhere": rsyslog.calls([p for p in parsed if p["path"] != path]),
        }
        dests = rsyslog.destinations(view, (items, notes))
        cfg_id = fqn(ctx.instance, "rsyslogConfig", path)
        props = _properties(config, items, notes)
        props["destinations"] = len(dests)
        out.entities.append(
            entity(id=cfg_id, type="rsyslogConfig", name=path, instance=ctx.instance,
                   properties=props)
        )  # fmt: skip
        n += 1
        for d in dests:
            dest_id = fqn(ctx.instance, "rsyslogDestination", d["key"])
            out.entities.append(
                entity(
                    id=dest_id,
                    type="rsyslogDestination",
                    name=d.get("name") or d["key"],
                    displayName=d.get("displayName"),
                    instance=ctx.instance,
                    properties={k: v for k, v in d.items() if k not in ("name", "displayName")},
                )
            )
            out.edges.append(edge(cfg_id, dest_id, "contains"))
            n += 1

    if not parsed:
        if problems.missing and not (problems.denied or problems.other):
            raise EndpointNotFound(_not_found(problems.missing))
        if problems.denied and not problems.other:
            raise EndpointForbidden(problems.text())
        return 0, problems.text() or "no rsyslog configuration file was read"
    if problems:
        return n, f"read {_listed([p['path'] for p in parsed])}; " + problems.text()
    return n
