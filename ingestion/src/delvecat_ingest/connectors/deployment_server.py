"""Deployment Server connector: server classes, deployment apps, clients, pushed inputs.

REST (on the Deployment Server): ``deployment/server/{serverclasses,applications,clients}``
and ``configs/conf-serverclass`` for the class → app mapping. The deployment apps folder
is read too (REST does not show what is in the apps): built in Splunk on the Deployment
Server, its own folder (``repositoryLocation``, else ``$SPLUNK_HOME/etc/deployment-apps``);
from the command line, ``--deployment-apps-dir``. Each app's ``inputs.conf`` stanzas
become inputs (every kind; add-on inputs by setting name only, with the add-on account
they name; never a HEC token) and its ``outputs.conf`` groups become output groups that
inputs routed with ``_TCP_ROUTING`` feed. Files are only read.

Two tiers: a deployment server can itself be a deployment client of an upstream one,
receiving apps into its own ``deployment-apps`` folder and passing them on. Each server
records that (``clientConfig``: upstream, repository location, which apps came from
upstream); ``tiers.link_deployment_tiers`` joins the tiers when their builds are merged.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..confparse import read_app_conf
from ..fingerprint import fingerprint
from ..model import ExtractResult, edge, fqn
from ..splunk_rest import as_bool, iter_entries
from ..transport import EndpointForbidden, EndpointNotFound
from .splunk import run_extractors
from .splunk.common import Ctx, add_global, content, epoch_to_iso, ref, split_list, to_int
from .splunk.data import (
    STANDARD_INPUT_KEYS,
    connection_host,
    input_accounts,
    input_ssl,
    input_tuning,
    ssl_input_settings,
    stream_app_location,
)
from .splunk.outputs import _SECRET as OUTPUT_SECRET
from .splunk.outputs import _uses_ssl, group_tuning, index_and_forward, server_checks

PRODUCT = "deploymentServer"
NS_SYSTEM = "/servicesNS/nobody/system"
INPUT_KINDS = (
    "monitor",
    "batch",
    "tcp",
    "udp",
    "splunktcp",
    "script",
    "http",
    "WinEventLog",
    "wineventlog",
    "perfmon",
    "WinHostMon",
    "WinNetMon",
    "WinRegMon",
    "fschange",
    "journald",
    "powershell",
    "admon",
    "splunktcp-ssl",
    "tcp-ssl",
)
# Kinds whose stanzas are written with one colon: [fschange:<path>],
# [splunktcp-ssl:<port>], [tcp-ssl:<port>].
_ONE_COLON_KINDS = ("fschange", "splunktcp-ssl", "tcp-ssl")


def _numbered(c: dict[str, Any], prefix: str) -> list[str]:
    items = [
        (int(k.rsplit(".", 1)[1]), v)
        for k, v in c.items()
        if k.startswith(prefix + ".") and k.rsplit(".", 1)[1].isdigit()
    ]
    return [v for _, v in sorted(items) if v]


def extract_server_classes(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, "/services/deployment/server/serverclasses"):
        c = content(e)
        add_global(
            ctx,
            out,
            "serverClass",
            e["name"],
            product=PRODUCT,
            updatedAt=epoch_to_iso(c.get("loadTime")),
            properties={
                "whitelist": _numbered(c, "whitelist"),
                "blacklist": _numbered(c, "blacklist"),
                "machineTypesFilter": c.get("machineTypesFilter") or None,
                "restartSplunkd": as_bool(c.get("restartSplunkd", False)),
                "stateOnClient": c.get("stateOnClient"),
                "repositoryLocation": c.get("repositoryLocation") or None,
            },
        )
        n += 1
    return n


def extract_class_apps(ctx: Ctx, out: ExtractResult) -> int:
    """``serverClass:<class>:app:<app>`` stanzas are the authoritative class → app mapping.

    Each class also records the settings its apps get (``appSettings``): a setting on the
    class:app stanza wins over the class, which wins over ``[global]``."""
    stanzas = {
        e["name"]: content(e)
        for e in iter_entries(ctx.transport, f"{NS_SYSTEM}/configs/conf-serverclass")
    }
    glob = stanzas.get("global", {})
    settings: dict[str, dict[str, dict[str, Any]]] = {}
    n = 0
    for name, c in stanzas.items():
        parts = name.split(":")
        if len(parts) == 4 and parts[0] == "serverClass" and parts[2] == "app":
            cls, app = parts[1], parts[3]
            levels = (c, stanzas.get(f"serverClass:{cls}", {}), glob)

            def pick(key: str, default: Any, levels: tuple = levels) -> Any:
                for level in levels:
                    if level.get(key) not in (None, ""):
                        return level[key]
                return default

            settings.setdefault(cls, {})[app] = {
                "restartSplunkd": as_bool(pick("restartSplunkd", False)),
                "stateOnClient": str(pick("stateOnClient", "enabled")),
            }
            out.edges.append(
                edge(
                    fqn(ctx.instance, "serverClass", cls),
                    fqn(ctx.instance, "deploymentApp", app),
                    "deploys",
                )
            )
            n += 1
    for cls, apps in settings.items():
        add_global(
            ctx,
            out,
            "serverClass",
            cls,
            product=PRODUCT,
            properties={"appSettings": dict(sorted(apps.items()))},
        )
    return n


def extract_applications(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, "/services/deployment/server/applications"):
        c = content(e)
        ent = add_global(
            ctx,
            out,
            "deploymentApp",
            e["name"],
            product=PRODUCT,
            properties={
                "restartSplunkd": as_bool(c.get("restartSplunkd", False)),
                "stateOnClient": c.get("stateOnClient"),
            },
            observed={
                "checksum": c.get("checksum") if c.get("checksum") not in ("0", 0) else None,
                "sizeBytes": to_int(c.get("size")) if to_int(c.get("size")) != -1 else None,
            },
        )
        out.edges.extend(
            edge(fqn(ctx.instance, "serverClass", s), ent["id"], "deploys")
            for s in split_list(c.get("serverclasses"))
        )
        n += 1
    return n


def _failures(apps: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Why each app failed to install on a client, the classes sending it and their state."""
    out = {}
    for name, v in apps.items():
        v = v or {}
        if not v.get("result") or v.get("result") == "Ok":
            continue
        reason = str(v.get("failedReason") or "").strip().strip("'\"") or None
        classes = v.get("serverclasses")
        out[name] = {
            "reason": reason[:300] if reason else None,
            "serverClasses": sorted(classes) if isinstance(classes, list) else split_list(classes),
            "stateOnClient": v.get("stateOnClient") or None,
        }
    return out


def extract_clients(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, "/services/deployment/server/clients"):
        c = content(e)
        hostname = c.get("hostname") or c.get("instanceName") or e["name"]
        # Keyed by the client's GUID: two machines can report the same hostname (clones,
        # reused names) and must stay two clients. The hostname is what people read.
        guid = c.get("guid") or e["name"]
        apps = c.get("applications") or {}
        classes = c.get("serverClasses") or {}
        ent = add_global(
            ctx,
            out,
            "deploymentClient",
            guid,
            product=PRODUCT,
            displayName=hostname if hostname != guid else None,
            properties={
                "hostname": hostname,
                "guid": guid,
                "dns": c.get("dns") or None,
                "ip": c.get("ip") or None,
                "machineType": c.get("utsname") or None,
                "package": c.get("package") or None,
                "splunkVersion": c.get("splunkVersion") or None,
                "serverClasses": sorted(classes),
            },
            observed={
                "lastPhoneHome": epoch_to_iso(c.get("lastPhoneHomeTime")),
                "phoneHomeIntervalSecs": to_int(c.get("averagePhoneHomeInterval")),
                "apps": {a: (v or {}).get("result") for a, v in apps.items()},
                # The checksum of each app as the client last took it ("0": not known).
                "appChecksums": {
                    a: str(v["checksum"])
                    for a, v in apps.items()
                    if isinstance(v, dict) and v.get("checksum") not in (None, "", "0", 0)
                }
                or None,
                "appFailures": _failures(apps) or None,
            },
        )
        out.edges.extend(
            edge(fqn(ctx.instance, "deploymentApp", a), ent["id"], "deploys") for a in apps
        )
        out.edges.extend(
            edge(ent["id"], fqn(ctx.instance, "serverClass", s), "memberOf") for s in classes
        )
        n += 1
    return n


def _input_kind(stanza: str) -> str | None:
    kind, sep, _ = stanza.partition("://")
    if not sep:
        kind, sep, _ = stanza.partition(":")
        if kind not in _ONE_COLON_KINDS:
            return None
    return kind if sep and kind in INPUT_KINDS else None


# An add-on's input kind: [aws_cloudtrail://name], [sfdc_object://name].
_MODULAR_KIND = re.compile(r"^[A-Za-z0-9_.-]+$")
# Settings of a built-in input that hold a secret (a HEC token's value).
_INPUT_SECRETS = {"token"}


def _stanza_kind(stanza: str) -> tuple[str, bool] | None:
    """(kind, built in) of an inputs.conf stanza; None for one that is not an input
    ([default], [http], [SSL], [splunktcp] global settings)."""
    if kind := _input_kind(stanza):
        return kind, True
    kind, sep, rest = stanza.partition("://")
    if sep and rest and _MODULAR_KIND.match(kind):
        return kind, False
    return None


DEFAULT_REPOSITORY = "$SPLUNK_HOME/etc/deployment-apps"


def repository_location(transport: Any) -> str | None:
    """Where this Deployment Server keeps its deployment apps, as serverclass.conf's
    ``[global] repositoryLocation`` says (None when not set: the default folder)."""
    try:
        for e in iter_entries(transport, f"{NS_SYSTEM}/configs/conf-serverclass"):
            if e["name"] == "global":
                return content(e).get("repositoryLocation") or None
    except (EndpointNotFound, EndpointForbidden):
        pass
    return None


def extract_repository(ctx: Ctx, out: ExtractResult, apps_dir: Path | None = None) -> int:
    """The Deployment Server's repository location (serverclass.conf ``[global]``, else
    Splunk's default) and the folder this build read its deployment apps from, on the
    instance (``deploymentServer``)."""
    if not any(e["type"] in ("serverClass", "deploymentApp") for e in out.entities):
        return 0  # not a Deployment Server
    location = repository_location(ctx.transport) or DEFAULT_REPOSITORY
    out.instance_facts.setdefault("properties", {})["deploymentServer"] = {
        k: v
        for k, v in {
            "repositoryLocation": location,
            # Splunk's own serverclass.conf sets the default: changed only when it differs.
            "repositoryLocationChanged": location.rstrip("/\\") != DEFAULT_REPOSITORY,
            "appsFolderRead": str(apps_dir) if apps_dir is not None else None,
        }.items()
        if v is not None
    }
    return 1


def local_apps_dir(transport: Any) -> Path | None:
    """The deployment apps folder of the Splunk this build runs in: serverclass.conf's
    ``repositoryLocation``, else ``$SPLUNK_HOME/etc/deployment-apps``. None when there is
    no such folder (or no $SPLUNK_HOME: not running in Splunk)."""
    home = os.environ.get("SPLUNK_HOME")
    if not home:
        return None
    repo = repository_location(transport)
    path = Path(str(repo or DEFAULT_REPOSITORY).replace("$SPLUNK_HOME", home))
    return path if path.is_dir() else None


def _app_outputs(
    ctx: Ctx, out: ExtractResult, app_dir: Path, app_id: str
) -> tuple[dict[str, str], list[str]]:
    """The output groups an app's outputs.conf defines, as objects: {group: id}, and the
    app's default groups. Never passwords, keys or certificates."""
    app = app_dir.name
    outputs = read_app_conf(app_dir, "outputs")
    tcpout = outputs.get("tcpout") or {}
    defaults = split_list(tcpout.get("defaultGroup"))
    groups: dict[str, str] = {}
    for stanza, c in outputs.items():
        kind, _, group = stanza.partition(":")
        if kind not in ("tcpout", "syslog") or not group or kind == "tcpout-server":
            continue
        props = {
            "kind": kind,
            "group": group,
            "deploymentApp": app,
            "servers": split_list(c.get("server")) or None,
            "indexerDiscovery": c.get("indexerDiscovery") or None if kind == "tcpout" else None,
            "useAck": as_bool(c["useACK"]) if "useACK" in c else None,
            "compressed": as_bool(c["compressed"]) if "compressed" in c else None,
            # useSSL, else legacy: SSL when a client certificate is set ([tcpout] too).
            "ssl": _uses_ssl(c, tcpout) if kind == "tcpout" else None,
            **(server_checks(c, tcpout) if kind == "tcpout" and _uses_ssl(c, tcpout) else {}),
            **(group_tuning(c, tcpout) if kind == "tcpout" else {}),
            "protocol": c.get("type") or None if kind == "syslog" else None,
            "default": group in defaults if kind == "tcpout" else None,
        }
        ent = add_global(
            ctx,
            out,
            "outputGroup",
            f"{app}:{stanza}",
            product=PRODUCT,
            displayName=stanza,
            disabled=as_bool(c.get("disabled", False)),
            properties={k: v for k, v in props.items() if not OUTPUT_SECRET.search(k)},
        )
        out.edges.append(edge(app_id, ent["id"], "deploys"))
        if kind == "tcpout":
            groups[group] = ent["id"]
    return groups, defaults


def extract_app_inputs(ctx: Ctx, out: ExtractResult, apps_dir: Path) -> int | tuple[int, str]:
    """Inputs and output groups inside each deployment app on disk (only read)."""
    n = 0
    unread: list[str] = []
    apps = sorted(p for p in apps_dir.iterdir() if p.is_dir() and not p.name.startswith("_"))
    routed: list[tuple[str, list[str], str]] = []  # (input id, groups, app)
    groups: dict[str, list[str]] = {}
    for app_dir in apps:
        try:
            n += _one_app(ctx, out, app_dir, routed, groups)
        except OSError as exc:  # a file the account may not read
            unread.append(f"{app_dir.name} ({exc.strerror or exc})")
    for input_id, names, _app in routed:  # routed to groups any deployment app defines
        for g in names:
            for gid in groups.get(g, []):
                out.edges.append(edge(input_id, gid, "feeds"))
    if unread:
        return n, f"{len(unread)} deployment app(s) not readable: " + ", ".join(unread[:5])
    return n


_EMAIL = re.compile(r"<?[^\s<>@,;]+@[^\s<>@,;]+>?")
_LISTED = 50  # names kept of props and transforms stanzas, scripts


def _no_email(text: Any) -> str | None:
    """A name as written, without any email address in it (none are kept)."""
    out = _EMAIL.sub("", str(text or "")).strip(" ,;:()[]")
    return " ".join(out.split()) or None


def _manifest_details(app_dir: Path) -> dict[str, Any]:
    """What an app's app.manifest (packaging toolkit, JSON) says: its id and version, title,
    description, authors (names only), licence, release date, the Splunk versions,
    deployments and workloads it is for, and the apps it needs. Nothing else is kept."""
    file = app_dir / "app.manifest"
    if not file.is_file():
        return {}
    try:
        m = json.loads(file.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        return {"manifestUnreadable": True}
    if not isinstance(m, dict):
        return {"manifestUnreadable": True}
    info = m.get("info") if isinstance(m.get("info"), dict) else {}
    ident = info.get("id") if isinstance(info.get("id"), dict) else {}
    authors = info.get("author") if isinstance(info.get("author"), list) else []
    names = [_no_email(a.get("name")) for a in authors if isinstance(a, dict)]
    lic = info.get("license") if isinstance(info.get("license"), dict) else {}
    platform = (
        m.get("platformRequirements") if isinstance(m.get("platformRequirements"), dict) else {}
    )
    deps = m.get("dependencies") if isinstance(m.get("dependencies"), dict) else {}

    def strings(v: Any) -> list[str] | None:
        return (
            [str(x) for x in v if isinstance(x, (str, int, float))] or None
            if isinstance(v, list)
            else None
        )

    details = {
        "id": ident.get("name") or None,
        "group": ident.get("group") or None,
        "version": ident.get("version") or None,
        "title": info.get("title") or None,
        "description": str(info.get("description") or "")[:500] or None,
        "authors": [n for n in names if n] or None,
        "license": lic.get("name") or None,
        "releaseDate": info.get("releaseDate") or None,
        "splunk": {str(k): str(v) for k, v in (platform.get("splunk") or {}).items()}
        if isinstance(platform.get("splunk"), dict)
        else None,
        "supportedDeployments": strings(m.get("supportedDeployments")),
        "targetWorkloads": strings(m.get("targetWorkloads")),
        "dependencies": {
            str(k): str((v or {}).get("version") or "*") if isinstance(v, dict) else "*"
            for k, v in deps.items()
        }
        or None,
        "schemaVersion": m.get("schemaVersion") or None,
    }
    return {"manifest": {k: v for k, v in details.items() if v is not None}}


def _files(folder: Path, limit: int = _LISTED) -> list[str]:
    """Files under ``folder`` (two levels), as paths relative to it."""
    if not folder.is_dir():
        return []
    found = sorted(
        str(f.relative_to(folder)).replace("\\", "/")
        for f in [*folder.glob("*"), *folder.glob("*/*")]
        if f.is_file() and not f.name.startswith(".") and "__pycache__" not in f.parts
    )
    return found[:limit]


def _app_details(app_dir: Path) -> dict[str, Any]:
    """What a deployment app tells about itself, beyond its inputs and outputs: app.conf
    (version, label, description, author with no email, Splunkbase package id, build,
    whether clients install it enabled, visible, reload triggers), app.manifest, which
    .conf files it has (and which in local/, changed from the app as shipped), its scripts
    and lookup files by name, and from its own configuration: a deployment server it sends
    clients to (deploymentclient.conf), a throughput limit (limits.conf), the sourcetypes it
    parses on the forwarder (props.conf, event breakers) and its transforms. Never values of
    other settings (server.conf and outputs.conf can hold keys and passwords)."""
    conf = read_app_conf(app_dir, "app")
    launcher = conf.get("launcher") or {}
    ui = conf.get("ui") or {}
    install = conf.get("install") or {}
    ident = conf.get("id") or {}
    package = conf.get("package") or {}
    manifest = _manifest_details(app_dir)
    mf = manifest.get("manifest") or {}
    conf_files = sorted(
        {f.stem for layer in ("default", "local") for f in (app_dir / layer).glob("*.conf")}
    )
    local_files = sorted(f.stem for f in (app_dir / "local").glob("*.conf"))
    client = read_app_conf(app_dir, "deploymentclient") if "deploymentclient" in conf_files else {}
    broker = client.get("target-broker:deploymentServer") or {}
    limits = read_app_conf(app_dir, "limits") if "limits" in conf_files else {}
    props = read_app_conf(app_dir, "props") if "props" in conf_files else {}
    transforms = read_app_conf(app_dir, "transforms") if "transforms" in conf_files else {}
    breakers = sorted(
        st
        for st, k in props.items()
        if st != "default" and as_bool(k.get("EVENT_BREAKER_ENABLE", False))
    )
    reload = {
        k.removeprefix("reload."): v
        for k, v in (conf.get("triggers") or {}).items()
        if k.startswith("reload.")
    }
    details = {
        "onDisk": True,
        # What forwarders get: the app's own version (launcher, else id, else manifest).
        "version": launcher.get("version") or ident.get("version") or mf.get("version") or None,
        "label": ui.get("label") or mf.get("title") or None,
        "description": (launcher.get("description") or mf.get("description") or "")[:500] or None,
        "author": _no_email(launcher.get("author"))
        or (", ".join(mf["authors"]) if mf.get("authors") else None),
        # The Splunkbase app id, when the folder is named otherwise.
        "packageId": package.get("id") or ident.get("name") or mf.get("id") or None,
        "build": install.get("build") or None,
        # disabled: clients install it disabled (unless the server class says otherwise).
        "installState": install.get("state") or None,
        "isConfigured": as_bool(install["is_configured"]) if "is_configured" in install else None,
        "visible": as_bool(ui["is_visible"]) if "is_visible" in ui else None,
        "reloadTriggers": reload or None,
        "confFiles": conf_files or None,
        "localConfFiles": local_files or None,
        "scripts": _files(app_dir / "bin") or None,
        "lookupFiles": _files(app_dir / "lookups") or None,
        "hasReadme": any((app_dir / n).is_file() for n in ("README", "README.md", "README.txt"))
        or None,
        "redirectsClientsTo": broker.get("targetUri") or None,
        "phoneHomeIntervalSecs": to_int(
            (client.get("deployment-client") or {}).get("phoneHomeIntervalInSecs")
        ),
        "maxKBps": to_int((limits.get("thruput") or {}).get("maxKBps")),
        # Whether its clients index what they forward (outputs.conf).
        "forwarding": (
            index_and_forward(read_app_conf(app_dir, "outputs")) if "outputs" in conf_files else {}
        )
        or None,
        "parsesSourcetypes": sorted(st for st in props if st != "default")[:_LISTED] or None,
        "eventBreakers": breakers[:_LISTED] or None,
        "transforms": sorted(t for t in transforms if t != "default")[:_LISTED] or None,
        **manifest,
    }
    return {k: v for k, v in details.items() if v is not None}


def _script_missing(app_dir: Path, stanza: str) -> str | None:
    """The script a scripted input of this app runs, when it is not in the app's bin
    folder (relative paths and $SPLUNK_HOME/etc/apps/<app>/bin only)."""
    path = stanza.partition("://")[2].replace("\\", "/").strip()
    for prefix in ("./bin/", "bin/", f"$SPLUNK_HOME/etc/apps/{app_dir.name}/bin/"):
        if path.startswith(prefix):
            rel = path[len(prefix) :]
            return None if (app_dir / "bin" / rel).is_file() else f"bin/{rel}"
    return None


def _one_app(ctx, out, app_dir: Path, routed, groups) -> int:
    app = app_dir.name
    app_id = fqn(ctx.instance, "deploymentApp", app)
    details = _app_details(app_dir)
    add_global(
        ctx,
        out,
        "deploymentApp",
        app,
        product=PRODUCT,
        displayName=details.get("label"),
        description=details.get("description"),
        properties=details,
    )
    own_groups, defaults = _app_outputs(ctx, out, app_dir, app_id)
    for g, gid in own_groups.items():
        groups.setdefault(g, []).append(gid)
    inputs = read_app_conf(app_dir, "inputs")
    defaults_stanza = inputs.get("default", {})
    # HEC tokens take data over SSL unless the app's [http] stanza turns it off.
    hec_ssl = as_bool((inputs.get("http") or {}).get("enableSSL", True))
    # What its SSL listeners ask of senders: [SSL] for TCP, [http] for HEC tokens.
    listener_ssl = {
        "tcp": ssl_input_settings(inputs.get("SSL") or {}),
        "http": ssl_input_settings(inputs.get("http") or {}),
    }
    n = 0
    for stanza, keys in inputs.items():
        found = _stanza_kind(stanza)
        if not found:
            continue
        kind, builtin = found
        merged = {**defaults_stanza, **keys}
        index = merged.get("index") or "main"
        if index == "default":
            index = "main"
        # A HEC token may also write to the indexes its senders name (indexes = a, b).
        allowed = split_list(merged.get("indexes")) if kind == "http" else []
        own = sorted(
            k for k, v in merged.items() if k not in STANDARD_INPUT_KEYS and v not in (None, "")
        )
        named = [] if builtin else input_accounts(merged)
        routing = split_list(merged.get("_TCP_ROUTING")) or None
        if builtin:
            hashed = {k: v for k, v in merged.items() if k not in _INPUT_SECRETS}
            fp = fingerprint("input", hashed)
        else:  # an add-on's settings by name only: values of those the catalog keeps
            kept = {"index", "sourcetype", "source", "interval"} | {
                k for k in merged if k in ("account", "global_account") or k.endswith("_account")
            }
            if kind == "streamfwd":
                kept.add("splunk_stream_app_location")
            fp = fingerprint("input", merged, values=kept)
        ent = add_global(
            ctx,
            out,
            "input",
            f"{app}:{stanza}",
            product=PRODUCT,
            displayName=stanza,
            disabled=as_bool(merged.get("disabled", False)),
            fingerprint=fp,
            properties={
                "kind": kind,
                "deploymentApp": app,
                "stanza": stanza,
                "index": index,
                "allowedIndexes": allowed or None,
                "sourcetype": merged.get("sourcetype") or None,
                "host": merged.get("host") or None,
                # How a network input's host comes from the sender (ip, dns or none).
                "connectionHost": connection_host(kind, merged),
                # Queues, file reading and Windows event log settings, where set.
                **input_tuning(kind, merged),
                # How a file input's host comes from the file's path (rsyslog folders).
                "hostSegment": merged.get("host_segment") or None,
                "hostRegex": merged.get("host_regex") or None,
                # recursive = false: a monitored folder's own files only
                "recursive": False
                if str(merged.get("recursive") or "").strip() and not as_bool(merged["recursive"])
                else None,
                "source": merged.get("source") or None,
                "interval": merged.get("interval") or None,
                "whitelist": merged.get("whitelist") or None,
                "blacklist": merged.get("blacklist") or None,
                "tcpRouting": routing,
                "modular": True if not builtin else None,
                "settingNames": own or None if not builtin else None,
                "account": named[0] if len(named) == 1 else None,
                "accounts": named if len(named) > 1 else None,
                "scriptMissing": _script_missing(app_dir, stanza) if kind == "script" else None,
                # Takes data over SSL: [splunktcp-ssl:], [tcp-ssl:], HEC with enableSSL.
                "ssl": input_ssl(kind, hec_ssl),
                **(
                    listener_ssl["http" if kind == "http" else "tcp"]
                    if input_ssl(kind, hec_ssl)
                    else {}
                ),
                # Splunk Stream's forwarder: the Stream app it takes its configuration from
                # (scheme, host and path; no credentials or query), and that server's name.
                "streamAppLocation": (sal := stream_app_location(kind, merged)),
                "streamServer": urlsplit(sal).hostname if sal else None,
            },
        )
        out.edges.append(edge(app_id, ent["id"], "deploys"))
        if not ent.get("disabled"):
            out.refs.extend(ref(ent["id"], "index", i, "feeds") for i in sorted({index, *allowed}))
            if merged.get("sourcetype"):
                out.refs.append(ref(ent["id"], "sourcetype", merged["sourcetype"], "feeds"))
            targets = routing or [g for g in defaults if g in own_groups]
            if targets:
                routed.append((ent["id"], targets, app))
        n += 1
    servers = sorted(
        {s for k, v in read_app_conf(app_dir, "outputs").items() if k.startswith("tcpout:")
         for s in split_list(v.get("server"))}
    )  # fmt: skip
    if servers:
        add_global(
            ctx, out, "deploymentApp", app, product=PRODUCT, properties={"forwardsTo": servers}
        )
    return n


def extract_client_config(ctx: Ctx, out: ExtractResult) -> int:
    """This server's own deployment client settings: set when it takes apps from an upstream
    deployment server (the second tier). Apps that came from upstream are marked
    ``origin: upstream``, the others ``origin: local``."""
    try:
        entries = list(iter_entries(ctx.transport, "/services/deployment/client"))
    except (EndpointNotFound, EndpointForbidden):
        return 0
    c = content(entries[0]) if entries else {}
    if as_bool(c.get("disabled", True)) or not c.get("targetUri"):
        return 0
    dc: dict[str, Any] = {}
    try:
        for e in iter_entries(ctx.transport, f"{NS_SYSTEM}/configs/conf-deploymentclient"):
            if e["name"] == "deployment-client":
                dc = content(e)
    except (EndpointNotFound, EndpointForbidden):
        pass
    repo = dc.get("repositoryLocation") or None
    relays = bool(repo) and "deployment-apps" in str(repo)
    pairs = c.get("serverClasses") or []
    received = sorted({p.split(":", 1)[1] for p in pairs if isinstance(p, str) and ":" in p})
    out.instance_facts.setdefault("properties", {})["deploymentClient"] = {
        "upstream": c["targetUri"],
        "clientName": c.get("clientName") or dc.get("clientName") or None,
        "repositoryLocation": repo,
        "relaysApps": relays,
        "serverRepositoryLocationPolicy": dc.get("serverRepositoryLocationPolicy") or None,
        "receivedApps": received,
    }
    if relays:
        for e in out.entities:
            if e["type"] == "deploymentApp" and e["instance"] == ctx.instance:
                e.setdefault("properties", {})["origin"] = (
                    "upstream" if e["name"] in received else "local"
                )
    return 1


def extract(
    transport, instance: str, apps_dir: Path | None = None, *, only_on_server: bool = False
) -> ExtractResult:
    """``only_on_server``: read ``apps_dir`` only when this Splunk is a Deployment Server
    (it answers with server classes or apps): every Splunk has a deployment-apps folder."""
    out = ExtractResult()
    ctx = Ctx(transport, instance)
    extractors = {
        "serverClasses": extract_server_classes,
        "classApps": extract_class_apps,
        "applications": extract_applications,
        "clients": extract_clients,
    }
    if apps_dir is not None:

        def app_inputs(c: Ctx, o: ExtractResult) -> int | tuple[int, str]:
            if only_on_server and not any(
                e["type"] in ("serverClass", "deploymentApp") for e in o.entities
            ):
                return 0
            return extract_app_inputs(c, o, apps_dir)

        extractors["appInputs"] = app_inputs
    extractors["repository"] = lambda c, o: extract_repository(c, o, apps_dir)
    extractors["clientConfig"] = extract_client_config  # last: it marks the apps' origin
    run_extractors(ctx, extractors, "deploymentServer", out)
    _mark_use(ctx, out)
    if report := _versions_report(out, apps_dir):
        out.reports.append(report)
    return out


def _versions_report(out: ExtractResult, apps_dir: Path | None) -> dict[str, Any] | None:
    """Whether this build has the deployment apps' versions, and how to get them when not:
    Splunk's REST API does not give them (deployment/server/applications has a checksum
    and a size, no version); only each app's app.conf in the deployment apps folder does."""
    apps = [e for e in out.entities if e["type"] == "deploymentApp"]
    if not apps:
        return None  # not a deployment server
    names = {e["name"] for e in apps}
    versioned = {e["name"] for e in apps if (e.get("properties") or {}).get("version")}
    on_disk = {e["name"] for e in apps if (e.get("properties") or {}).get("onDisk")}
    where = ((out.instance_facts.get("properties") or {}).get("deploymentServer") or {}).get(
        "repositoryLocation"
    ) or DEFAULT_REPOSITORY
    r: dict[str, Any] = {"connector": "deploymentServer.appVersions"}
    if apps_dir is None or not on_disk:
        return {
            **r,
            "status": "skipped",
            "message": f"versions of the {len(names)} deployment apps not read: Splunk's REST "
            "API does not give them, only each app's app.conf in the deployment apps folder "
            f"({where}) does. Build in the Licoryx Delvecat app on the deployment server "
            "(and send its catalog to the main stack), or give the command line "
            "--deployment-apps-dir with that folder (or a copy of it)",
        }
    counts = {"withVersion": len(versioned), "withoutVersion": len(names - versioned)}
    missing = sorted(on_disk - versioned)
    if missing:
        more = f" and {len(missing) - 5} more" if len(missing) > 5 else ""
        shown = ", ".join(missing[:5]) + more
        return {
            **r,
            "status": "partial",
            "counts": counts,
            "message": f"{len(missing)} deployment app(s) set no version in app.conf "
            f"([launcher] or [id] version): {shown}",
        }
    if not_there := sorted(names - on_disk):
        return {
            **r,
            "status": "partial",
            "counts": counts,
            "message": f"{len(not_there)} deployment app(s) the deployment server lists are "
            f"not in {apps_dir}: {', '.join(not_there[:5])}",
        }
    return {**r, "status": "ok", "counts": counts}


def _mark_use(ctx: Ctx, out: ExtractResult) -> None:
    """How many server classes deploy each app and how many clients have it, for the
    check on apps nothing deploys (only when classes or clients were read)."""
    read = {r["connector"] for r in out.reports if r.get("status") in ("ok", "partial")}
    if not {"deploymentServer.classApps", "deploymentServer.clients"} <= read:
        return
    kind = lambda i: i.split(":")[1]  # noqa: E731
    classes: dict[str, set[str]] = {}
    clients: dict[str, set[str]] = {}
    members: dict[str, set[str]] = {}
    for x in out.edges:
        if x["type"] == "memberOf" and kind(x["to"]) == "serverClass":
            members.setdefault(x["to"], set()).add(x["from"])
            continue
        if (
            x["type"] != "deploys"
            or kind(x["from"]) == "deploymentApp"
            and kind(x["to"]) == "input"
        ):
            continue
        if kind(x["from"]) == "serverClass" and kind(x["to"]) == "deploymentApp":
            classes.setdefault(x["to"], set()).add(x["from"])
        elif kind(x["from"]) == "deploymentApp" and kind(x["to"]) == "deploymentClient":
            clients.setdefault(x["from"], set()).add(x["to"])
    for e in out.entities:
        if e["type"] == "deploymentApp" and e["instance"] == ctx.instance:
            p = e.setdefault("properties", {})
            p["serverClassCount"] = len(classes.get(e["id"], ()))
            p["clientCount"] = len(clients.get(e["id"], ()))
        elif e["type"] == "serverClass" and e["instance"] == ctx.instance:
            # The clients it matches (for the check on server classes that match none).
            e.setdefault("properties", {})["clientCount"] = len(members.get(e["id"], ()))
