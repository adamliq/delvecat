"""Splunk platform connector (Enterprise and Cloud, via the REST API on 8089)."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from ...model import ExtractResult
from ...transport import EndpointForbidden, EndpointNotFound, SearchTimeout, Transport
from . import (
    access,
    acs_allowlists,
    ai_assistant,
    capabilities,
    data,
    data_management,
    extras,
    knowledge,
    metric_alerts,
    microsoft,
    mltk_models,
    outputs,
    rest_exposure,
    rsyslog_part,
    server,
    spl2,
    usage,
    workloads,
)
from .common import Ctx, Options

# An extractor returns its entity count, or (count, message) when it only partly succeeded.
Extractor = Callable[[Ctx, ExtractResult], "int | tuple[int, str]"]

# Order matters only where an extractor reads earlier results (fields uses inventory).
EXTRACTORS: dict[str, Extractor] = {
    "serverInfo": server.extract_server_info,
    "healthPlatform": server.extract_platform_health,
    "servers": server.extract_servers,
    "apps": access.extract_apps,
    "users": access.extract_users,
    "roles": access.extract_roles,
    "capabilities": capabilities.extract_capabilities,
    "authGroups": access.extract_auth_groups,
    "authTokens": access.extract_auth_tokens,
    "restExposure": rest_exposure.extract_rest_exposure,
    "aiAssistant": ai_assistant.extract_ai_assistant,
    "indexes": data.extract_indexes,
    "sourcetypes": knowledge.extract_sourcetype_definitions,
    "inventory": data.extract_inventory,
    "hosts": data.extract_hosts,
    "sources": data.extract_sources,
    "hostSourcetypes": data.extract_host_sourcetypes,
    "streams": data.extract_streams,
    "inputs": data.extract_inputs,
    "otherInputs": data.extract_conf_inputs,
    # Off unless asked for (Options.rsyslog): the rsyslog files of the machine it runs on.
    "rsyslog": rsyslog_part.extract_rsyslog,
    # Off unless asked for (Options.acs_allowlists): Splunk Cloud IP allow lists from ACS.
    "acsAllowlists": acs_allowlists.extract_acs_allowlists,
    "modularInputs": data.extract_modular_inputs,
    "microsoftAccounts": microsoft.extract_microsoft_accounts,
    "forwarders": data.extract_forwarders,
    "outputs": outputs.extract_outputs,
    "federated": data.extract_federated,
    "alertActions": knowledge.extract_alert_actions,
    "savedSearches": knowledge.extract_saved_searches,
    "metricAlerts": metric_alerts.extract_metric_alerts,
    "dashboards": knowledge.extract_dashboards,
    "scheduledViews": knowledge.extract_scheduled_views,
    "macros": knowledge.extract_macros,
    "searchCommands": knowledge.extract_search_commands,
    "eventtypes": knowledge.extract_eventtypes,
    "tags": knowledge.extract_tags,
    "fieldExtractions": knowledge.extract_field_extractions,
    "fieldAliases": knowledge.extract_field_aliases,
    "calculatedFields": knowledge.extract_calculated_fields,
    "automaticLookups": knowledge.extract_automatic_lookups,
    "transforms": knowledge.extract_transforms,
    "indexTimeRules": knowledge.extract_index_time_rules,
    "lookupFiles": knowledge.extract_lookup_files,
    "lookupDefinitions": knowledge.extract_lookup_definitions,
    # MLTK models: the lookup files above (__mlspl_*.mlmodel) and MLTK's own REST.
    "mltkModels": mltk_models.extract_mltk_models,
    "kvCollections": knowledge.extract_kv_collections,
    "dataModels": knowledge.extract_data_models,
    "accelerationSummaries": outputs.extract_acceleration_summaries,
    "workflowActions": knowledge.extract_workflow_actions,
    "spl2": spl2.extract_spl2,
    "dataManagementCatalog": data_management.extract_catalog_objects,
    # After saved searches, roles and data models: links those that name a workload pool.
    "workloads": workloads.extract_workloads,
    **extras.EXTRA_EXTRACTORS,
    "fields": data.extract_fields,
    **usage.USAGE_EXTRACTORS,
}


def run_extractors(
    ctx: Ctx,
    extractors: dict[str, Extractor],
    prefix: str,
    out: ExtractResult,
    concurrent: frozenset[str] | set[str] = frozenset(),
) -> None:
    """Run each extractor, recording ok/skipped/failed without aborting the run.

    Consecutive extractors named in ``concurrent`` (ones that only run searches and add
    their own results) run up to ``ctx.options.search_concurrency`` at a time, each into
    a result of its own, merged afterwards in the order given: the catalog is the same
    as when they run one after another, only sooner."""
    workers = max(1, int(ctx.options.search_concurrency or 1))
    items = list(extractors.items())
    i = 0
    while i < len(items):
        j = i
        while workers > 1 and j < len(items) and items[j][0] in concurrent:
            j += 1
        if j - i > 1:
            _run_together(ctx, items[i:j], prefix, out, workers)
            i = j
            continue
        name, fn = items[i]
        _run_one(ctx, name, fn, prefix, out)
        i += 1


def _run_together(
    ctx: Ctx,
    batch: list[tuple[str, Extractor]],
    prefix: str,
    out: ExtractResult,
    workers: int,
) -> None:
    """Run a batch of independent extractors on a few threads (Splunk runs a user's
    searches a few at a time anyway), then merge their results in the batch's order."""
    parts = [ExtractResult() for _ in batch]
    # The progress callback may write the build's status: one call at a time.
    lock = threading.Lock()
    with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as pool:
        futures = [
            pool.submit(_run_one, ctx, name, fn, prefix, part, lock)
            for (name, fn), part in zip(batch, parts)
        ]
        try:
            for f in futures:
                f.result()  # an error the progress callback raised (the build was stopped)
        except BaseException:
            for f in futures:
                f.cancel()  # the ones not started yet
            raise
    for part in parts:
        _merge(out, part)


def _merge(out: ExtractResult, part: ExtractResult) -> None:
    """``part`` added to ``out``, as if its extractor had written to ``out`` itself: the
    instance's nested properties (say ``httpEventCollector``, which an earlier part
    started) are combined key by key rather than replaced."""
    props = part.instance_facts.get("properties")
    rest = {k: v for k, v in part.instance_facts.items() if k != "properties"}
    part.instance_facts = rest
    out.extend(part)
    if props:
        into = out.instance_facts.setdefault("properties", {})
        for k, v in props.items():
            if isinstance(v, dict) and isinstance(into.get(k), dict):
                into[k].update(v)
            else:
                into[k] = v


def _run_one(
    ctx: Ctx,
    name: str,
    fn: Extractor,
    prefix: str,
    out: ExtractResult,
    lock: threading.Lock | None = None,
) -> None:
    connector = f"{prefix}.{name}"
    if ctx.options.progress:
        if lock is None:
            ctx.options.progress(connector)
        else:
            with lock:
                ctx.options.progress(connector)
    started = time.monotonic()
    before = len(out.reports)
    try:
        result = fn(ctx, out)
        if isinstance(result, tuple):
            count, message = result
            out.reports.append(
                {
                    "connector": connector,
                    "status": "partial",
                    "counts": {"entities": count},
                    "message": message,
                }
            )
        else:
            out.reports.append(
                {"connector": connector, "status": "ok", "counts": {"entities": result}}
            )
    except EndpointNotFound as exc:
        out.reports.append(
            {"connector": connector, "status": "skipped", "message": f"not available: {exc}"}
        )
    except EndpointForbidden as exc:
        out.reports.append(
            {
                "connector": connector,
                "status": "skipped",
                "message": f"permission denied: {exc}",
            }
        )
    except SearchTimeout as exc:
        out.reports.append({"connector": connector, "status": "failed", "message": str(exc)})
    except Exception as exc:  # report and keep going with the other extractors
        out.reports.append(
            {
                "connector": connector,
                "status": "failed",
                "message": f"{type(exc).__name__}: {exc}",
            }
        )
    # How long the part took (the Build page shows it).
    for r in out.reports[before:]:
        if r.get("connector") == connector:
            r["durationSecs"] = round(time.monotonic() - started, 2)
            if r.get("message"):
                r["message"] = _no_addresses(str(r["message"]))


# An email address in a report message (a path under the build user's namespace names it:
# /servicesNS/first.last%40domain.com/...), plain or URL-encoded.
_ADDRESS = re.compile(r"[^\s/@%]+(?:@|%40)[^\s/@%]+\.[A-Za-z]{2,}")


def _no_addresses(message: str) -> str:
    """A part's report message without email addresses (people's are not collected)."""
    return _ADDRESS.sub("<user>", message)


def extract(
    transport: Transport,
    instance: str,
    options: Options | None = None,
    only: set[str] | None = None,
) -> ExtractResult:
    ctx = Ctx(transport, instance, options or Options())
    selected = {k: v for k, v in EXTRACTORS.items() if not only or k in only}
    if not ctx.options.fields:
        selected.pop("fields", None)
    if not ctx.options.rsyslog:  # reads local files: only when asked for
        selected.pop("rsyslog", None)
    if not ctx.options.acs_allowlists:  # makes a token and calls ACS: only when asked for
        selected.pop("acsAllowlists", None)
    if not ctx.options.usage:
        for name in usage.USAGE_EXTRACTORS:
            selected.pop(name, None)
    out = ExtractResult()
    out.as_of = getattr(transport, "as_of", None) or usage.now_iso()
    # The usage and health searches read only Splunk and add their own results.
    run_extractors(ctx, selected, "splunk", out, frozenset(usage.USAGE_EXTRACTORS))
    return out


__all__ = ["EXTRACTORS", "Options", "extract", "run_extractors"]
