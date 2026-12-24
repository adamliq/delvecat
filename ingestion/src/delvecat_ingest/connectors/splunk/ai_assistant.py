"""Splunk AI Assistant settings: the app's own config endpoint (GET only), read for the
versions, whether customization and the external LLM are on, which context sources feed
it (modular inputs and saved searches, by name) and their schedules, and the orchestrator
and MCP tool switches. Only these settings are kept: anything else the endpoint returns
(now or in later versions) is left out, as are names or values that look like an email,
a URL or a credential."""

from __future__ import annotations

import re
from typing import Any

from ...hidden_text import has_hidden_chars
from ...model import ExtractResult
from .common import Ctx, add_global, ref

APP = "Splunk_AI_Assistant_Cloud"
CONFIG = f"/servicesNS/-/{APP}/config"
NAME = "Splunk AI Assistant"

_MAX_SOURCES = 200
_MAX_NAME = 200
# A context source's schedule: a cron expression or an interval in seconds, nothing else.
_SCHEDULE = re.compile(r"^[0-9*/,\- ]{1,64}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?$")
_VERSION = re.compile(r"^v?\d+(?:\.\d+){0,3}[A-Za-z0-9.+-]{0,20}$")
# Names not kept: an email, a URL, anything naming a credential (and hidden characters).
_UNSAFE = re.compile(r"@|://|key|secret|password|passwd|token|bearer", re.IGNORECASE)
# The kinds of context source the endpoint names, in words.
_KINDS = {"modular_inputs": "modular input", "saved_searches": "saved search"}


def _flag(v: Any) -> bool | None:
    return v if isinstance(v, bool) else None


def _dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _name(v: Any) -> str | None:
    if (
        not isinstance(v, str)
        or not v.strip()
        or len(v) > _MAX_NAME
        or _UNSAFE.search(v)
        or has_hidden_chars(v)
    ):
        return None
    return v.strip()


def _input_name(name: str) -> str:
    """saia_field_summary/default as the catalog names the input: saia_field_summary://default."""
    scheme, sep, rest = name.partition("/")
    return f"{scheme}://{rest}" if sep and "://" not in name else name


def settings(body: Any) -> dict[str, Any] | None:
    """The kept settings of a config response; None when it is not one."""
    root = _dict(_dict(body).get("metadata_refresh"))
    if not root:
        return None
    versions = _dict(_dict(root.get("version_info")).get("versions"))
    features = _dict(root.get("feature_settings"))
    custom = _dict(features.get("customization"))
    sources: list[dict[str, Any]] = []
    for kind, type_ in _KINDS.items():
        for name, on in _dict(_dict(custom.get("context_source_states")).get(kind)).items():
            if len(sources) >= _MAX_SOURCES:
                break
            if (n := _name(name)) and isinstance(on, bool):
                sources.append({"kind": type_, "name": n, "enabled": on})
    schedules: dict[str, str | None] = {}
    for name, value in _dict(custom.get("context_source_schedules")).items():
        if len(schedules) >= _MAX_SOURCES or not (n := _name(name)):
            continue
        if value is None:
            schedules[n] = None  # no schedule set
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            schedules[n] = str(value)
        elif isinstance(value, str) and _SCHEDULE.match(value.strip()):
            schedules[n] = value.strip()
    version = {k: str(v) for k, v in versions.items() if k in ("Service", "App")}
    updated = root.get("last_updated")
    return {
        "serviceVersion": version.get("Service")
        if _VERSION.match(version.get("Service", ""))
        else None,
        "appVersion": version.get("App") if _VERSION.match(version.get("App", "")) else None,
        "customizationEnabled": _flag(custom.get("enabled")),
        "externalLlmAvailable": _flag(_dict(features.get("external_llm_available")).get("enabled")),
        "orchestratorEnabled": _flag(root.get("orchestrator_enabled")),
        "mcpToolEnabled": _flag(root.get("mcp_tool_enabled")),
        "contextSources": sources or None,
        "contextSchedules": schedules or None,
        "lastUpdated": updated if isinstance(updated, str) and _DATE.match(updated) else None,
    }


def extract_ai_assistant(ctx: Ctx, out: ExtractResult) -> int:
    """One object for the AI Assistant on this stack (skipped where the app is not installed)."""
    kept = settings(ctx.transport.get(CONFIG))
    if kept is None:
        return 0
    ent = add_global(
        ctx,
        out,
        "aiAssistant",
        NAME,
        app=APP,
        properties={k: v for k, v in kept.items() if v is not None},
    )
    for s in kept["contextSources"] or []:
        if s["kind"] == "saved search":
            out.refs.append(ref(ent["id"], "savedSearch", s["name"], "uses"))
        else:
            out.refs.append(ref(ent["id"], "input", _input_name(s["name"]), "uses"))
    return 1
