"""``delvecat-ingest`` command line."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from collections.abc import Collection
from pathlib import Path
from typing import Any

from . import __version__, support
from .annotations import AnnotationError, apply_annotations, load_annotations
from .bundle import assemble, load_bundle, validate, write_bundle
from .compat import parse_iso
from .connectors import (
    db_connect,
    deployment_server,
    enterprise_security,
    exposure_analytics,
    soar,
    splunk,
    splunk_cloud_acs,
    splunkbase,
    stream,
    ueba,
)
from .connectors.splunk import Options, data
from .connectors.splunk.common import parse_addon_settings
from .governance import apply_governance
from .merge import MergeError, merge_bundles
from .model import ExtractResult, merge_facts, set_identity
from .parser_assist import parser_assist
from .redact import clean_token
from .redaction import Profile, load_profile, match_previous, redact_bundle
from .transport import (
    EndpointNotFound,
    FixtureTransport,
    HttpTransport,
    RecordingTransport,
    Transport,
)


def _token(env: str) -> str | None:
    """The token in ``env`` without the whitespace around it; None (after saying why,
    never showing it) when there is none or it cannot be a token."""
    try:
        token = clean_token(os.environ.get(env) or "", f"the token in {env}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None
    if not token:
        print(f"error: set {env} to an auth token", file=sys.stderr)
    return token or None


def _publish(args: argparse.Namespace) -> int:
    from .publish import PublishError, publish
    from .transport import publish_allowlist

    if not (token := _token(args.token_env)):
        return 2
    transport = HttpTransport(
        args.url,
        token,
        verify=_verify(args),
        allowed_writes=() if args.dry_run else publish_allowlist(args.app, args.collection),
    )
    try:
        publish(
            Path(args.bundle),
            transport,
            app=args.app,
            collection=args.collection,
            part_chars=int(args.part_mb * 1024 * 1024),
            dry_run=args.dry_run,
            force=args.force,
        )
    except PublishError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


def _verify(args: argparse.Namespace) -> bool | str:
    if args.insecure:
        return False
    return args.ca_bundle or True


PRODUCTS = {
    "deploymentServer",
    "dbConnect",
    "stream",
    "enterpriseSecurity",
    "soar",
    "exposureAnalytics",
    "splunkbase",
}


def _rsyslog_files(given: list[str]) -> dict[str, str]:
    """``--rsyslog-config`` values (``PATH`` or ``PATH=AS``) as {path recorded: file read}:
    a copy of a syslog server's file is recorded as AS, the path it has there."""
    out: dict[str, str] = {}
    for value in given:
        path, sep, name = value.rpartition("=")
        if not (sep and path and name.startswith("/")):
            path, name = value, value
        if not path.strip() or "\x00" in value:
            raise ValueError(f"--rsyslog-config: no file named in {value!r}")
        if "*" in path and name != path:
            raise ValueError(f"--rsyslog-config: {value!r} names several files: no =AS for it")
        out.setdefault(name, path)
    return out


class _NoSplunk:
    """The transport of a build with only this machine's rsyslog files: no Splunk to ask,
    and no recorded files (the part reads them from this machine's disk)."""

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        raise EndpointNotFound(path)

    def search(
        self, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        raise EndpointNotFound(name)


def _build(args: argparse.Namespace) -> int:
    started = time.monotonic()
    if getattr(args, "support_table", None) or os.environ.get(support.ENV):
        try:
            support.configure(getattr(args, "support_table", None))
            support.table()  # read now: a bad file stops the build before Splunk is read
        except ValueError as err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    # A bundle can come from a Splunk instance, only from SOAR / UBA servers, or only from
    # the rsyslog files of the machine the build runs on (a syslog server).
    splunk_source = bool(args.fixtures or args.url)
    rsyslog_only = not splunk_source and bool(args.rsyslog or args.rsyslog_config)
    if not (splunk_source or rsyslog_only) and not any(
        getattr(args, k) for k in ("soar_url", "soar_fixtures", "ueba_url", "ueba_fixtures")
    ):
        print(
            "error: give --url or --fixtures (or a SOAR / UBA source, or --rsyslog-config)",
            file=sys.stderr,
        )
        return 2
    if args.server_name and not rsyslog_only:
        print("error: --server-name is for a build with only rsyslog files", file=sys.stderr)
        return 2
    transport: Transport
    if rsyslog_only:
        transport = _NoSplunk()
    elif args.fixtures:
        transport = FixtureTransport(Path(args.fixtures))
    elif args.url:
        if not (token := _token(args.token_env)):
            return 2
        transport = HttpTransport(
            args.url, token, verify=_verify(args), search_timeout=args.search_timeout or None
        )
    else:
        transport = FixtureTransport(Path("/nonexistent-delvecat"))  # never queried
    if args.record and splunk_source:
        transport = RecordingTransport(transport, Path(args.record))

    try:
        field_indexes = data.parse_index_list(args.field_indexes)
        addon_settings = parse_addon_settings(args.addon_settings)
        rsyslog_files = _rsyslog_files(args.rsyslog_config or [])
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for name, path in rsyslog_files.items():
        # the report names only the recorded path; the local copy is named here alone
        if path != name and not os.path.exists(path):
            print(f"warning: --rsyslog-config: {path} (for {name}) was not found", file=sys.stderr)
    options = Options(
        inventory_window=args.inventory_window,
        max_hosts=args.max_hosts,
        max_sources=args.max_sources,
        max_hosts_per_sourcetype=args.max_hosts_per_sourcetype,
        max_streams=args.max_streams,
        fields=args.fields,
        field_indexes=field_indexes,
        max_field_sourcetypes=args.max_field_sourcetypes,
        usage=not args.no_usage,
        usage_window=args.usage_window,
        health_window=args.health_window,
        search_concurrency=args.search_concurrency,
        max_adhoc_searches=args.max_adhoc_searches,
        adhoc_objects=args.adhoc_objects,
        adhoc_splunk_apps=args.adhoc_splunk_apps,
        lookup_headers=args.lookup_headers,
        parser_assist=args.parser_assist,
        rsyslog=args.rsyslog or bool(rsyslog_files),
        rsyslog_files=rsyslog_files,
    )
    if rsyslog_files:
        options.rsyslog_paths = tuple(rsyslog_files)
    if addon_settings is not None:
        options.addon_settings = addon_settings
    only = set(args.only.split(",")) if args.only else None
    if only and (unknown := only - set(splunk.EXTRACTORS)):
        print(f"error: unknown extractor(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    if rsyslog_only:
        if only and only != {"rsyslog"}:
            print("error: a build with only rsyslog files runs only part rsyslog", file=sys.stderr)
            return 2
        only = {"rsyslog"}
    result = (
        splunk.extract(transport, args.instance, options, only)
        if splunk_source or rsyslog_only
        else ExtractResult()
    )
    if splunk_source and args.parser_assist:
        result.reports.append(
            {"connector": "splunk.parserAssist", "status": "ok",
             "counts": parser_assist(transport, result.entities, args.parser_assist)}
        )  # fmt: skip
    # --only narrows the run to the named platform extractors unless products are asked for.
    chosen = args.products or ("none" if only else "all")
    products = PRODUCTS if chosen == "all" else set(filter(None, chosen.split(",")))
    if not splunk_source:
        products = set()
    if unknown := products - PRODUCTS - {"none"}:
        print(f"error: unknown product(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    if "deploymentServer" in products:
        apps_dir = Path(args.deployment_apps_dir) if args.deployment_apps_dir else None
        result.extend(deployment_server.extract(transport, args.instance, apps_dir))
    if "dbConnect" in products:
        result.extend(db_connect.extract(transport, args.instance))
    if "stream" in products:
        result.extend(stream.extract(transport, args.instance))
    if "enterpriseSecurity" in products:
        result.extend(enterprise_security.extract(transport, args.instance))
    if "soar" in products:  # SOAR through ES's Mission Control (--soar-url reads SOAR itself)
        result.extend(enterprise_security.extract_soar(transport, args.instance))
    if "exposureAnalytics" in products:
        result.extend(exposure_analytics.extract(transport, args.instance))
    if "splunkbase" in products:
        result.extend(splunkbase.extract(transport, args.instance))
        splunkbase.annotate_build(transport, result.entities)

    # SOAR and UBA are separate servers: each becomes its own instance in the bundle.
    extra_instances: list[dict[str, Any]] = []
    for kind, label in (("soar", "SOAR"), ("ueba", "UBA")):
        fixtures, url = getattr(args, f"{kind}_fixtures"), getattr(args, f"{kind}_url")
        if not (fixtures or url):
            continue
        if fixtures:
            server: Transport = FixtureTransport(Path(fixtures))
        else:
            if not (server_token := _token(getattr(args, f"{kind}_token_env"))):
                return 2
            header = ("ph-auth-token", "") if kind == "soar" else ("Authorization", "Bearer ")
            server = HttpTransport(
                url,
                server_token,
                verify=_verify(args),
                splunk_json=False,
                auth_header=header[0],
                auth_prefix=header[1],
            )
            if args.record:
                server = RecordingTransport(server, Path(args.record) / f"__{kind}__")
        inst_id = getattr(args, f"{kind}_instance")
        if kind == "soar":
            sub = soar.extract(server, inst_id)
        else:
            paths = dict(p.split("=", 1) for p in args.ueba_path or [])
            sub = ueba.extract(server, inst_id, paths)
        facts, sub.instance_facts = sub.instance_facts, {}
        extra_instances.append(
            {
                "id": inst_id,
                "name": f"{label} ({inst_id})",
                "kind": facts.get("kind", "soar" if kind == "soar" else "uba"),
                **({"version": facts["version"]} if facts.get("version") else {}),
                **({"webUrl": url} if url else {}),
                # e.g. SOAR's automation users (names only)
                **({"properties": facts["properties"]} if facts.get("properties") else {}),
            }
        )
        result.extend(sub)

    if args.acs_fixtures or args.acs_stack:
        if args.acs_fixtures:
            acs: Transport = FixtureTransport(Path(args.acs_fixtures))
        else:
            if not (acs_token := _token(args.acs_token_env)):
                return 2
            acs = HttpTransport(
                splunk_cloud_acs.ACS_BASE.format(stack=args.acs_stack),
                acs_token,
                verify=_verify(args),
                splunk_json=False,
            )
            if args.record:
                acs = RecordingTransport(acs, Path(args.record) / "__acs__")
        result.extend(splunk_cloud_acs.extract(acs, args.instance))

    instance: dict[str, Any] = {
        "id": args.instance,
        "name": args.instance_name or args.instance,
        "kind": "splunkEnterprise",
    }
    merge_facts(instance, result.instance_facts)
    if args.kind:
        instance["kind"] = args.kind
    if args.web_url:
        instance["webUrl"] = args.web_url
    set_identity(instance, args.delvecat_role, args.host_name)
    if rsyslog_only:
        # the syslog server's name links its files to inputs of the same machine
        name = args.server_name or socket.gethostname()
        if name:
            instance.setdefault("properties", {})["serverName"] = name
    if isinstance(instance.get("properties"), dict):
        instance["properties"] = {k: v for k, v in instance["properties"].items() if v is not None}

    instances = [instance, *extra_instances] if splunk_source or rsyslog_only else extra_instances

    previous = None
    if args.previous:
        prev_path = Path(args.previous)
        if prev_path.exists():
            previous = load_bundle(prev_path, edge_view=True)
        else:
            print(f"note: previous bundle {prev_path} not found; starting fresh", file=sys.stderr)
    previous, redacted_ids = _comparable(previous, result.entities, args)

    generated_at = parse_iso(args.generated_at) if args.generated_at else None
    bundle = assemble(instances, result, generated_at, previous)
    if args.annotations and (code := _annotate_into(bundle, args)) is not None:
        return code

    if not args.annotations:
        apply_governance(bundle)  # access facts are useful even without classifications
    if (code := _redact_into(bundle, args, redacted_ids)) is not None:
        return code
    bundle["build"] = {"durationSecs": round(time.monotonic() - started, 2)}
    problems = validate(bundle)
    if problems:
        print("bundle failed validation:", *problems[:50], sep="\n  ", file=sys.stderr)
        return 1
    files = write_bundle(bundle, Path(args.out), shard=args.shard, pretty=args.pretty)

    for r in bundle["ingestionReport"]:
        detail = r.get("counts") or ""
        print(f"  {r['connector']:<26} {r['status']:<8} {detail} {r.get('message', '')}".rstrip())
    if ch := bundle.get("changes"):
        print(
            f"changes since {ch['previousGeneratedAt']}: +{len(ch['added'])} "
            f"-{len(ch['removed'])} ~{len(ch['modified'])}"
        )
    print(
        f"wrote {files[0]}{f' (+{len(files) - 1} shards)' if args.shard else ''}: "
        f"{len(bundle['entities'])} entities, {len(bundle['edges'])} edges"
    )
    failed = [r for r in bundle["ingestionReport"] if r["status"] == "failed"]
    return 3 if failed and args.strict else 0


def _annotation_source(args: argparse.Namespace) -> dict[str, str] | None:
    if not args.annotation_repo:
        return None
    return {
        "repoUrl": args.annotation_repo.rstrip("/"),
        "branch": args.annotation_branch,
        "path": Path(args.annotations).name if args.annotations else "annotations",
    }


def _annotate_into(bundle: dict[str, Any], args: argparse.Namespace) -> int | None:
    """Apply annotations; return an exit code on failure, None on success."""
    try:
        annotations = load_annotations(Path(args.annotations))
    except AnnotationError as exc:
        print("invalid annotations:", *exc.problems, sep="\n  ", file=sys.stderr)
        return 4
    report = apply_annotations(bundle, annotations, _annotation_source(args))
    if report["status"] != "ok" and args.strict:
        print(f"annotations: {report.get('message')}", file=sys.stderr)
        return 3
    return None


def _profile(args: argparse.Namespace) -> Profile | None:
    """The redaction profile asked for, if any (ValueError if it is invalid)."""
    if not (args.redact_profile or args.redact_profile_file):
        return None
    return load_profile(
        args.redact_profile,
        Path(args.redact_profile_file) if args.redact_profile_file else None,
    )


def _comparable(
    previous: dict[str, Any] | None, entities: list[dict[str, Any]], args: argparse.Namespace
) -> tuple[dict[str, Any] | None, set[str]]:
    """The previous catalog ready to compare the new build with, and the ids in it that
    are pseudonyms already. A catalog redacted with the profile asked for names objects
    by their pseudonyms, which come out the same with the same DELVECAT_REDACT_SALT: its
    objects are matched with those of the build by the ids they will get, so versions
    and first-seen dates carry over (see redaction.match_previous)."""
    try:
        profile = _profile(args)
    except ValueError:
        return previous, set()  # said when redacting
    if previous is None or profile is None:
        return previous, set()
    if (previous.get("redaction") or {}).get("profile") != profile.name:
        return previous, set()
    salt = os.environ.get("DELVECAT_REDACT_SALT") or ""
    # Without a salt the pseudonyms are new: nothing matches, but nothing is renamed twice.
    return match_previous(previous, entities if salt else [], profile, salt)


def _redact_into(
    bundle: dict[str, Any], args: argparse.Namespace, redacted_ids: Collection[str] = ()
) -> int | None:
    try:
        profile = _profile(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if profile is None:
        return None
    counts = redact_bundle(bundle, profile, redacted_ids=redacted_ids)
    if not bundle["redaction"]["stablePseudonyms"] and profile.users == "pseudonymize":
        print(
            "note: DELVECAT_REDACT_SALT is not set, so pseudonyms change on every build",
            file=sys.stderr,
        )
    print(f"  redaction ({profile.name}): {counts}")
    return None


def _redact(args: argparse.Namespace) -> int:
    bundle = load_bundle(Path(args.bundle))
    if (code := _redact_into(bundle, args)) is not None:
        return code
    if "redaction" not in bundle:
        print("error: redact requires --redact-profile or --redact-profile-file", file=sys.stderr)
        return 2
    problems = validate(bundle)
    if problems:
        print("bundle failed validation:", *problems[:50], sep="\n  ", file=sys.stderr)
        return 1
    files = write_bundle(bundle, Path(args.out), shard=args.shard, pretty=args.pretty)
    print(f"wrote {files[0]}")
    return 0


def _merge(args: argparse.Namespace) -> int:
    started = time.monotonic()
    try:
        inputs = [(path, load_bundle(Path(path))) for path in args.bundles]
        previous = (
            load_bundle(Path(args.previous), edge_view=True)
            if args.previous and Path(args.previous).exists()
            else None
        )
        entities = [e for _, b in inputs for e in b.get("entities", [])]
        previous, redacted_ids = _comparable(previous, entities, args)
        generated_at = parse_iso(args.generated_at) if args.generated_at else None
        bundle = merge_bundles(inputs, generated_at, previous)
    except (MergeError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.annotations and (code := _annotate_into(bundle, args)) is not None:
        return code
    # The builds merged (those that say how long they took) and the merge itself.
    timed = [b["build"] for _, b in inputs if isinstance(b.get("build"), dict)]
    bundle["build"] = {
        "durationSecs": round(
            time.monotonic() - started + sum(t.get("durationSecs", 0) for t in timed), 2
        ),
        "builds": sum(t.get("builds", 1) for t in timed) or 1,
    }
    if (code := _redact_into(bundle, args, redacted_ids)) is not None:
        return code
    problems = validate(bundle)
    if problems:
        print("merged bundle failed validation:", *problems[:50], sep="\n  ", file=sys.stderr)
        return 1
    files = write_bundle(bundle, Path(args.out), shard=args.shard, pretty=args.pretty)
    report = next(r for r in bundle["ingestionReport"] if r["connector"] == "merge")
    print(f"  merge {report['counts']}")
    print(
        f"wrote {files[0]}: {len(bundle['entities'])} entities, {len(bundle['edges'])} edges "
        f"from {len(bundle['instances'])} instances"
    )
    return 0


def _annotate(args: argparse.Namespace) -> int:
    if not args.annotations:
        print("error: annotate requires --annotations DIR", file=sys.stderr)
        return 2
    bundle = load_bundle(Path(args.bundle))
    if (code := _annotate_into(bundle, args)) is not None:
        return code
    problems = validate(bundle)
    if problems:
        print("bundle failed validation:", *problems[:50], sep="\n  ", file=sys.stderr)
        return 1
    files = write_bundle(bundle, Path(args.out), shard=args.shard, pretty=args.pretty)
    r = bundle["ingestionReport"][-1]
    print(f"  annotations {r['status']} {r['counts']} {r.get('message', '')}".rstrip())
    print(f"wrote {files[0]}")
    return 0


def _lint_annotations(args: argparse.Namespace) -> int:
    try:
        annotations = load_annotations(Path(args.annotations))
    except AnnotationError as exc:
        print(*exc.problems, sep="\n", file=sys.stderr)
        return 4
    print(
        f"{args.annotations}: {annotations.files} file(s), {len(annotations.entries)} "
        f"entries, {len(annotations.glossary)} glossary terms"
    )
    if args.bundle:
        report = apply_annotations(load_bundle(Path(args.bundle)), annotations)
        print(f"against {args.bundle}: {report['counts']}")
        notes = [n for n in (report.get("message") or "").split(" | ") if n]
        if notes:
            print(*notes, sep="\n", file=sys.stderr)
        # Missing required properties are a coverage gap, not a broken annotation.
        if any(not n.startswith("objects missing required") for n in notes):
            return 3
    return 0


def _validate(args: argparse.Namespace) -> int:
    bundle = load_bundle(Path(args.bundle))
    problems = validate(bundle)
    if problems:
        print(*problems, sep="\n", file=sys.stderr)
        return 1
    print(
        f"{args.bundle}: valid ({len(bundle['entities'])} entities, {len(bundle['edges'])} edges)"
    )
    return 0


def _synth(args: argparse.Namespace) -> int:
    from .synth import build

    print(f"synthetic catalog, scale {args.scale}, seed {args.seed}")
    bundle = build(args.scale, args.seed, host_indexes=args.host_indexes, topology=args.topology)
    if args.validate:
        t = time.perf_counter()
        problems = validate(bundle)
        print(f"  validate      {time.perf_counter() - t:6.1f}s  {len(problems)} problems")
        if problems:
            print(*problems[:20], sep="\n", file=sys.stderr)
            return 1
    t = time.perf_counter()
    write_bundle(bundle, Path(args.out), shard=args.shard)
    print(f"  write         {time.perf_counter() - t:6.1f}s  {args.out}")
    return 0


REST_EXPOSURE_COLUMNS = (
    "status", "restApp", "restStanza", "path", "handler", "webApp", "webStanza", "pattern",
    "methods", "methodSource", "crossApp", "reason",
)  # fmt: skip


def cmd_rest_exposure_package(args: argparse.Namespace) -> int:
    """Package-only: what an app package's restmap.conf and web.conf say (never deployed
    configuration, and never mixed with a stack's live observations)."""
    import csv

    from .rest_exposure_package import package_report

    report = package_report(args.package)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["sourceKind", *REST_EXPOSURE_COLUMNS])
            for row in report["preview"]["rows"]:
                h = row.get("handler")
                vals = {
                    **row,
                    "handler": h["stanza"] if h else "",
                    "methods": " ".join(row.get("methods") or []),
                }
                w.writerow(["package", *(_csv_safe(vals.get(c)) for c in REST_EXPOSURE_COLUMNS)])
    n = report["preview"]["rows"]
    print(
        f"{args.package}: package-only, {len(report['files'])} files, {len(n)} rows",
        file=sys.stderr,
    )
    return 0


def _csv_safe(v: object) -> str:
    """A CSV cell spreadsheets show as text (no formula)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _read_bundle(path: Path) -> dict[str, Any]:
    """A bundle file (also gzip-compressed, catalog.json.gz), manifest or directory."""
    if path.suffix == ".gz" and path.is_file():
        import gzip

        from .bundle import expand_bundle

        with gzip.open(path, "rt", encoding="utf-8") as f:
            return expand_bundle(json.load(f))
    return load_bundle(path)


def _write_report(args: argparse.Namespace, text: str) -> None:
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _report_input(path: str, what: str) -> Any:
    """A bundle (what="bundle") or a JSON file read for changes or findings; None, with the
    error said, when it is missing or not readable (the caller exits 2, a bad argument,
    which a --fail-on gate tells apart from 1, findings found)."""
    try:
        if what == "bundle":
            return _read_bundle(Path(path))
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, EOFError) as exc:
        print(f"error: cannot read the {what} {path}: {exc}", file=sys.stderr)
        return None


def _changes(args: argparse.Namespace) -> int:
    """What changed between two builds kept in a bundle (offline: the bundle only)."""
    from . import report

    bundle = _report_input(args.bundle, "bundle")
    if not isinstance(bundle, dict):
        if bundle is not None:
            print(f"error: {args.bundle} is not a catalog bundle", file=sys.stderr)
        return 2
    try:
        c = report.change_rows(bundle, args.from_, args.to)
    except report.ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rows = c["rows"]
    if args.change:
        kinds = set(args.change.split(","))
        rows = [r for r in rows if r["change"] in kinds]
    if args.type:
        types = set(args.type.split(","))
        rows = [r for r in rows if r.get("type") in types]
    if args.format == "json":
        text = json.dumps({**c, "rows": rows}, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "csv":
        text = report.to_csv(rows, report.CHANGE_COLUMNS)
    else:
        n = c["builds"]
        title = f"Changes from {c['from']} to {c['to']} ({n} build{'s' if n != 1 else ''})"
        text = report.to_markdown(rows, report.CHANGE_COLUMNS, title)
    _write_report(args, text)
    return 0


def _findings(args: argparse.Namespace) -> int:
    """Open findings in a bundle (offline), with a --fail-on gate for CI."""
    from . import report

    bundle = _report_input(args.bundle, "bundle")
    if not isinstance(bundle, dict):
        if bundle is not None:
            print(f"error: {args.bundle} is not a catalog bundle", file=sys.stderr)
        return 2
    acks = None
    if args.acks:
        raw = _report_input(args.acks, "acknowledgements file")
        if raw is None:
            return 2
        acks = (
            raw
            if isinstance(raw, list)
            else (raw.get("acks") or [])
            if isinstance(raw, dict)
            else None
        )
        if not isinstance(acks, list) or not all(isinstance(a, dict) for a in acks):
            print(f"error: {args.acks} holds no list of acknowledgements", file=sys.stderr)
            return 2
    params = {
        k: v
        for k, v in {
            "severity": args.severity,
            "owner": args.owner,
            "app": args.app,
            "instance": args.instance,
            "check": args.check,
            "type": args.type,
            "since": args.since,
            "acknowledged": "0" if args.hide_handled else None,
        }.items()
        if v
    }
    try:
        f = report.finding_rows(bundle, params, acks)
    except report.ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rows = f["rows"]
    if args.format == "json":
        text = json.dumps(f, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "csv":
        text = report.to_csv(rows, report.FINDING_COLUMNS)
    else:
        text = report.to_markdown(rows, report.FINDING_COLUMNS, f"Findings ({len(rows):,})")
    _write_report(args, text)
    if args.fail_on:
        n = report.open_at_least(rows, args.fail_on)
        if n:
            print(
                f"{n:,} open finding{'s' if n != 1 else ''} at {args.fail_on} or worse",
                file=sys.stderr,
            )
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="delvecat-ingest")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="extract metadata and write a catalog bundle")
    src = b.add_mutually_exclusive_group()
    src.add_argument("--fixtures", help="directory of recorded REST responses")
    src.add_argument("--url", help="Splunk management URL, e.g. https://splunk:8089")
    b.add_argument("--instance", required=True, help="short instance id used in FQNs")
    b.add_argument("--instance-name")
    b.add_argument(
        "--kind",
        choices=["splunkEnterprise", "splunkCloud"],
        help="override auto-detected instance kind",
    )
    b.add_argument("--web-url", help="Splunk Web URL for deep links")
    b.add_argument(
        "--delvecat-role",
        choices=["master", "slave"],
        help="this Delvecat's role, shown in the top bar (as the Build page's tick boxes)",
    )
    b.add_argument("--host-name", help="host name shown with the role in the top bar")
    b.add_argument("--token-env", default="DELVECAT_SPLUNK_TOKEN")
    b.add_argument("--ca-bundle", help="CA bundle for TLS verification")
    b.add_argument("--insecure", action="store_true", help="skip TLS verification (dev only)")
    b.add_argument(
        "--search-timeout",
        type=float,
        default=300,
        metavar="SECONDS",
        help="cancel any search running longer than this (its part is reported as failed); "
        "0 for no limit (default 300)",
    )

    cloud = b.add_argument_group("Splunk Cloud (ACS)")
    cloud.add_argument("--acs-stack", help="Splunk Cloud stack name, enables the ACS connector")
    cloud.add_argument("--acs-token-env", default="DELVECAT_ACS_TOKEN")
    cloud.add_argument("--acs-fixtures", help="directory of recorded ACS responses")

    inv = b.add_argument_group("data inventory")
    inv.add_argument(
        "--inventory-window",
        default="-24h",
        help="time window for observed sourcetypes/hosts/sources (default -24h: a build a day)",
    )
    inv.add_argument("--max-hosts", type=int, default=5000)
    inv.add_argument("--max-sources", type=int, default=5000)
    inv.add_argument(
        "--max-hosts-per-sourcetype",
        type=int,
        default=500,
        help="hosts linked to each sourcetype, those that sent it the most events "
        "(default 500; 0 for no host to sourcetype links)",
    )
    inv.add_argument(
        "--max-streams",
        type=int,
        default=50000,
        help="index, sourcetype, source and host combinations read to confirm the source "
        "and host of each input, those with the most events (default 50000; 0 to link by "
        "settings alone)",
    )
    inv.add_argument(
        "--fields",
        action="store_true",
        help="sample events per sourcetype to discover fields (slower)",
    )
    inv.add_argument("--max-field-sourcetypes", type=int, default=100)
    inv.add_argument(
        "--parser-assist",
        type=int,
        default=200,
        metavar="N",
        help="send up to N searches the SPL analyser cannot follow (parse errors, macros it "
        "cannot see) to Splunk's search/parser, which parses without running them "
        "(default 200; 0 for none)",
    )
    inv.add_argument(
        "--lookup-headers",
        type=int,
        default=300,
        metavar="N",
        help="read the field names of at most N lookup table files no lookup definition "
        "describes (default 300; 0 for none)",
    )
    inv.add_argument(
        "--field-indexes",
        metavar="INDEX,INDEX",
        help="with --fields: sample only sourcetypes in these indexes, and only there "
        "(comma-separated, * wildcards; default all)",
    )
    rs = b.add_argument_group("rsyslog (files of the machine the build runs on; off by default)")
    rs.add_argument(
        "--rsyslog",
        action="store_true",
        help="read the rsyslog configuration /etc/rsyslog.d/remote.conf: its listeners, "
        "templates and rules, which files they write and the checks on them (never "
        "comments or credentials). With --fixtures, the recorded machine's copy",
    )
    rs.add_argument(
        "--rsyslog-config",
        action="append",
        metavar="PATH[=AS]",
        help="an rsyslog configuration file to read instead, from this machine's disk "
        "(repeatable; implies --rsyslog; a * in the file name reads every match, in "
        "rsyslog's order). PATH=AS records a copied file as the path it has on the syslog "
        "server, e.g. remote.conf=/etc/rsyslog.d/remote.conf. Without --url or --fixtures, "
        "the build reads only these files (from this machine's disk). With them, the files "
        "count as that Splunk instance's machine's own: for copies from another syslog "
        "server, build from the files alone and combine the two catalogs",
    )
    rs.add_argument(
        "--server-name",
        help="in a build with only rsyslog files: the syslog server's name, as Splunk and "
        "deployment clients know it (default: this machine's host name)",
    )
    use = b.add_argument_group("usage and health")
    use.add_argument(
        "--no-usage",
        action="store_true",
        help="skip usage and health searches over _audit and _internal",
    )
    use.add_argument(
        "--max-adhoc-searches",
        type=int,
        default=5000,
        metavar="N",
        help="read the N most-run distinct ad-hoc and dashboard searches from _audit for "
        "usage and lineage (default 5000); the build reports when there were more",
    )
    use.add_argument(
        "--adhoc-objects",
        type=int,
        default=1000,
        metavar="N",
        help="keep the N most-run ad-hoc searches as catalog objects, with their SPL "
        "(default 1000; 0 for none)",
    )
    use.add_argument(
        "--adhoc-splunk-apps",
        action="store_true",
        help="also keep ad-hoc searches run by Splunk's own apps (Monitoring Console, "
        "instrumentation...) as objects; they always count for usage",
    )
    use.add_argument(
        "--addon-settings",
        default=None,
        metavar="APP:SETTING,...;APP:...",
        help="add-on settings whose values are kept, by app, from its modular inputs and "
        "<app>_account.conf / <app>_settings.conf (default: ivanti_neurons_mdm and "
        "Splunk_TA_cisco_meraki; '' for none); never secrets, emails or masked values",
    )
    use.add_argument(
        "--usage-window",
        default="-30d",
        help="time range for audit usage, dashboard views, license (default -30d)",
    )
    use.add_argument(
        "--health-window",
        default="-24h",
        help="time range for scheduler and parsing checks (default -24h: a build a day)",
    )
    use.add_argument(
        "--search-concurrency",
        type=int,
        default=2,
        metavar="N",
        help="usage and health searches run at once (default 2; 1 runs them one after "
        "another); Splunk queues a user's searches past the role's quota",
    )

    def annotation_args(p: argparse.ArgumentParser) -> None:
        g = p.add_argument_group("annotations")
        g.add_argument("--annotations", help="directory of annotation YAML files to merge")
        g.add_argument(
            "--annotation-repo",
            help="repository URL holding the annotations, for 'suggest an edit' links",
        )
        g.add_argument("--annotation-branch", default="main")

    annotation_args(b)

    def redaction_args(p: argparse.ArgumentParser) -> None:
        g = p.add_argument_group("redaction (for publishing)")
        g.add_argument(
            "--redact-profile",
            choices=["internal", "public"],
            help="internal: drop personal names; public: also pseudonymize users, "
            "hosts and sources, mask IPs, drop internal URLs",
        )
        g.add_argument("--redact-profile-file", help="YAML profile (see redaction.py)")

    redaction_args(b)
    prod = b.add_argument_group("Splunk products")
    prod.add_argument(
        "--products",
        help="comma-separated: deploymentServer,dbConnect,stream,enterpriseSecurity,soar,"
        "exposureAnalytics,splunkbase "
        "(Splunkbase versions from the Splunkbase Version Catalog app); 'all' (the default "
        "without --only) or 'none'. Each is skipped when not installed.",
    )
    for kind, label, env in (
        ("soar", "Splunk SOAR", "DELVECAT_SOAR_TOKEN"),
        ("ueba", "Splunk UBA", "DELVECAT_UEBA_TOKEN"),
    ):
        g = b.add_argument_group(label)
        g.add_argument(f"--{kind}-url", help=f"{label} base URL, e.g. https://{kind}.example.com")
        g.add_argument(f"--{kind}-token-env", default=env)
        g.add_argument(f"--{kind}-fixtures", help=f"directory of recorded {label} responses")
        g.add_argument(
            f"--{kind}-instance",
            default="soar" if kind == "soar" else "uba",
            help="instance id for its objects",
        )
    b.add_argument(
        "--ueba-path",
        action="append",
        metavar="KIND=/PATH",
        help="override a UBA endpoint (dataSources, models, threatRules, "
        "outputConnectors); unverified defaults otherwise",
    )
    prod.add_argument(
        "--deployment-apps-dir",
        help="Deployment Server's deployment-apps folder, to catalogue the "
        "inputs each app pushes to forwarders",
    )
    b.add_argument("--only", help="comma-separated extractor names to run")
    b.add_argument("--record", help="save every response under this directory as fixtures")
    b.add_argument("--previous", help="previous bundle (file or directory) for versioning")
    b.add_argument(
        "--shard",
        action="store_true",
        help="write --out as a directory: catalog.json manifest + per-type shards",
    )
    b.add_argument("--generated-at", help="fixed ISO timestamp for reproducible builds")
    b.add_argument(
        "--support-table",
        metavar="FILE",
        help="Splunk end-of-support dates (JSON, the shape of the shipped "
        "splunk_support.json) laid over the shipped table; also DELVECAT_SUPPORT_TABLE",
    )
    b.add_argument("--pretty", action="store_true")
    b.add_argument("--strict", action="store_true", help="exit 3 if any extractor failed")
    b.add_argument("--out", required=True)
    b.set_defaults(func=_build)

    v = sub.add_parser("validate", help="validate a bundle (file, manifest or directory)")
    v.add_argument("bundle")
    v.set_defaults(func=_validate)

    a = sub.add_parser("annotate", help="merge annotations into an existing bundle")
    a.add_argument("bundle", help="bundle file, manifest or directory")
    annotation_args(a)
    a.add_argument("--out", required=True)
    a.add_argument("--shard", action="store_true")
    a.add_argument("--pretty", action="store_true")
    a.add_argument(
        "--strict",
        action="store_true",
        help="exit 3 if an entry matches nothing or a term is undefined",
    )
    a.set_defaults(func=_annotate)

    mg = sub.add_parser("merge", help="combine bundles from several instances into one catalog")
    mg.add_argument("bundles", nargs="+", help="bundle files, manifests or directories")
    annotation_args(mg)
    redaction_args(mg)
    mg.add_argument("--previous", help="previous merged bundle, for versions and changes")
    mg.add_argument("--generated-at")
    mg.add_argument(
        "--strict",
        action="store_true",
        help="exit 3 if annotations match nothing (with --annotations)",
    )
    mg.add_argument("--out", required=True)
    mg.add_argument("--shard", action="store_true")
    mg.add_argument("--pretty", action="store_true")
    mg.set_defaults(func=_merge)

    rd = sub.add_parser("redact", help="redact an existing bundle for publishing")
    rd.add_argument("bundle", help="bundle file, manifest or directory")
    redaction_args(rd)
    rd.add_argument("--out", required=True)
    rd.add_argument("--shard", action="store_true")
    rd.add_argument("--pretty", action="store_true")
    rd.set_defaults(func=_redact)

    la = sub.add_parser("lint-annotations", help="validate annotation files")
    la.add_argument("annotations", help="annotations directory")
    la.add_argument("--bundle", help="also check that every entry matches an entity")
    la.set_defaults(func=_lint_annotations)

    sy = sub.add_parser("synth", help="generate a large synthetic catalog for performance testing")
    sy.add_argument("--scale", type=float, default=1.0, help="1.0 is about 100,000 objects")
    sy.add_argument("--seed", type=int, default=7)
    sy.add_argument(
        "--host-indexes",
        type=int,
        default=1,
        help="indexes each host sends to, on average (more relationships per object)",
    )
    sy.add_argument(
        "--topology",
        action="store_true",
        help="add a deployment server, forwarders and an imported part (machine matching at scale)",
    )
    sy.add_argument("--out", required=True)
    sy.add_argument("--shard", action="store_true", help="write a manifest plus per-type shards")
    sy.add_argument("--validate", action="store_true", help="also validate against the schema")
    sy.set_defaults(func=_synth)

    pb = sub.add_parser(
        "publish",
        help="store a catalog in the Licoryx Delvecat Splunk app (its KV store collection only)",
    )
    pb.add_argument("bundle", help="bundle file, manifest or directory")
    pb.add_argument("--url", required=True, help="Splunk management URL, e.g. https://sh:8089")
    pb.add_argument(
        "--token-env",
        default="DELVECAT_PUBLISH_TOKEN",
        help="environment variable holding a token of an account with the delvecat_publisher role",
    )
    pb.add_argument("--app", default="delvecat")
    pb.add_argument("--collection", default="delvecat_catalog")
    pb.add_argument("--part-mb", type=float, default=4, help="size of each stored part")
    pb.add_argument("--ca-bundle")
    pb.add_argument("--insecure", action="store_true", help="skip TLS verification (dev only)")
    pb.add_argument("--dry-run", action="store_true", help="check access and size; write nothing")
    pb.add_argument("--force", action="store_true", help="publish even if unchanged")
    pb.set_defaults(func=_publish)

    rx = sub.add_parser(
        "rest-exposure-package",
        help="package-only preview of REST definitions and Splunk Web exposure in an app package",
    )
    rx.add_argument("package", help=".spl or .tar.gz app package (read in memory, never extracted)")
    rx.add_argument("--out", help="write the JSON evidence here (default: standard output)")
    rx.add_argument("--csv", help="also write the relationship rows as CSV here")
    rx.set_defaults(func=cmd_rest_exposure_package)

    ch = sub.add_parser("changes", help="what changed between builds kept in a bundle (offline)")
    ch.add_argument("bundle", help="bundle file (.json or .json.gz), manifest or directory")
    ch.add_argument(
        "--from",
        dest="from_",
        help="the older build: builds back from the latest (1: the latest build's changes, "
        "the default) or a generatedAt",
    )
    ch.add_argument("--to", help="the newer build, the same way (default 0: the latest)")
    ch.add_argument("--change", help="only these: added, modified, removed (comma-separated)")
    ch.add_argument("--type", help="only these object types (comma-separated)")
    ch.add_argument("--format", choices=("json", "csv", "md"), default="json")
    ch.add_argument("--out", help="write here (default: standard output)")
    ch.set_defaults(func=_changes)

    fd = sub.add_parser("findings", help="open health findings in a bundle (offline)")
    fd.add_argument("bundle", help="bundle file (.json or .json.gz), manifest or directory")
    fd.add_argument("--severity", choices=("warning", "critical"), help="at least this")
    fd.add_argument("--owner", help="the Splunk owner or an owner team")
    fd.add_argument("--app")
    fd.add_argument("--instance")
    fd.add_argument("--check", help="check ids (comma-separated)")
    fd.add_argument("--type", help="object types (comma-separated)")
    fd.add_argument("--since", help="first seen at or after this ISO date or date-time")
    fd.add_argument(
        "--acks", help="an export of the app's delvecat_acks collection (JSON list), for ack state"
    )
    fd.add_argument(
        "--hide-handled",
        action="store_true",
        help="leave out findings an acknowledgement handles (accepted, or snoozed and not ended)",
    )
    fd.add_argument("--format", choices=("json", "csv", "md"), default="json")
    fd.add_argument("--out", help="write here (default: standard output)")
    fd.add_argument(
        "--fail-on",
        choices=("warning", "critical"),
        help="exit 1 when an open finding (not accepted or snoozed) is at this severity or worse",
    )
    fd.set_defaults(func=_findings)

    lst = sub.add_parser("extractors", help="list available extractors")
    lst.set_defaults(func=lambda _: print("\n".join(splunk.EXTRACTORS)) or 0)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
