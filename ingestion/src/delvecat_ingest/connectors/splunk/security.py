"""Enterprise Security metadata carried on saved searches (correlation searches / detections).

ES stores detections as saved searches with ``action.correlationsearch.*``,
``action.notable.*`` and ``action.risk.*`` keys; ESCU content adds
``action.escu.*``. Everything here reads those keys only.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from ...splunk_rest import as_bool
from .common import split_list

_MITRE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
# Alert actions that hand events to SOAR (App for SOAR Export, ES integrations).
_SOAR_ACTION = re.compile(r"phantom|soar|playbook", re.I)


def _json(value: Any) -> Any:
    if isinstance(value, str) and value.strip()[:1] in "[{":
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _items(value: Any) -> list[Any]:
    """An annotation's values: a list as is, a single string as one value, else none
    (a bare string must not be read character by character)."""
    if isinstance(value, list):
        return value
    return [value] if isinstance(value, str) and value.strip() else []


def is_detection(c: dict[str, Any]) -> bool:
    return (
        as_bool(c.get("action.correlationsearch.enabled", False))
        or bool(c.get("action.correlationsearch.detection_type"))
        or any(k.startswith("action.escu.") for k in c)
    )


def _score(value: Any) -> float | int | None:
    """A risk score as a number (Splunk keeps it as text); None when unset or not a number."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    return int(n) if n.is_integer() else n


def risk_properties(c: dict[str, Any], actions: list[str] | None = None) -> dict[str, Any]:
    """What a search's risk action (risk-based alerting) records: whether it creates risk
    events, the risk objects (field, type and score each), the threat objects (field and
    type) and the risk message. ``action.risk.param._risk`` holds both kinds of object
    (Splunk 9 and ES 7+); older searches name one risk object in separate settings."""
    risk = _json(c.get("action.risk.param._risk")) or []
    if isinstance(risk, dict):
        risk = [risk]
    if not isinstance(risk, list):
        risk = []
    if not risk and c.get("action.risk.param._risk_object"):
        risk = [
            {
                "risk_object_field": c.get("action.risk.param._risk_object"),
                "risk_object_type": c.get("action.risk.param._risk_object_type"),
                "risk_score": c.get("action.risk.param._risk_score"),
            }
        ]
    entries = [r for r in risk if isinstance(r, dict)]
    risk_objects = [
        {
            "field": r.get("risk_object_field"),
            "type": r.get("risk_object_type") or None,
            "score": _score(r.get("risk_score")),
        }
        for r in entries
        if r.get("risk_object_field")
    ]
    threat_objects = [
        {"field": r.get("threat_object_field"), "type": r.get("threat_object_type") or None}
        for r in entries
        if r.get("threat_object_field")
    ]
    creates = as_bool(c.get("action.risk", False)) or "risk" in (actions or [])
    return {
        "createsRisk": creates,
        "riskObjects": risk_objects,
        "threatObjects": threat_objects,
        "riskMessage": (c.get("action.risk.param._risk_message") or None) if creates else None,
    }


def detection_properties(c: dict[str, Any]) -> dict[str, Any]:
    ann = _json(c.get("action.correlationsearch.annotations")) or {}
    escu_map = _json(c.get("action.escu.mappings")) or {}
    if not isinstance(ann, dict):
        ann = {}
    if not isinstance(escu_map, dict):
        escu_map = {}

    def merged(*keys: str) -> list[str]:
        out: list[str] = []
        for source in (ann, escu_map):
            for k in keys:
                for v in _items(source.get(k)):
                    if isinstance(v, str) and v not in out:
                        out.append(v)
        return out

    stories = merged("analytic_story")
    for s in _items(_json(c.get("action.escu.analytic_story"))):
        if isinstance(s, str) and s not in stories:
            stories.append(s)
    mitre = [t.upper() for t in merged("mitre_attack") if _MITRE.match(t.upper())]
    return {
        **detection_version(c),
        "detectionLabel": c.get("action.correlationsearch.label") or None,
        "mitreAttack": mitre,
        "killChainPhases": merged("kill_chain_phases"),
        "analyticStories": stories,
        "cis20": merged("cis20"),
        "nist": merged("nist"),
        "dataModels": [
            d for d in _items(_json(c.get("action.escu.data_models"))) if isinstance(d, str)
        ],
        "securityDomain": c.get("action.notable.param.security_domain") or None,
        "severity": c.get("action.notable.param.severity") or None,
        "notableTitle": c.get("action.notable.param.rule_title") or None,
        "createsNotable": as_bool(c.get("action.notable", False)),
        **risk_properties(c),
        "recommendedActions": split_list(c.get("action.notable.param.recommended_actions")),
    }


_NEXT_STEP_ACTION = re.compile(r"\[\[action\|([^\]|]+)\]\]")


def _offset(value: Any) -> str | None:
    v = str(value).strip() if value is not None else ""
    return v or None


def drilldown_properties(c: dict[str, Any]) -> dict[str, Any]:
    """What ES shows an analyst on a finding (notable): its drilldown searches (name, SPL
    and time offsets each: ES 7.3+ keeps a list in ``drilldown_searches``, older versions
    one in ``drilldown_name``/``drilldown_search``), the adaptive response actions named
    in its next steps, their text (email addresses and credential-like values removed),
    and the ids of its investigation profiles."""
    p = "action.notable.param."
    drilldowns: list[dict[str, Any]] = []
    listed = _json(c.get(p + "drilldown_searches"))
    for d in listed if isinstance(listed, list) else []:
        if isinstance(d, dict) and str(d.get("search") or "").strip():
            drilldowns.append(
                {
                    "name": _no_address(d.get("name")),
                    "search": str(d["search"]).strip(),
                    "earliestOffset": _offset(d.get("earliest_offset")),
                    "latestOffset": _offset(d.get("latest_offset")),
                    # ES hides a drilldown marked disabled from the analyst.
                    **({"disabled": True} if as_bool(d.get("disabled", False)) else {}),
                }
            )
    single = str(c.get(p + "drilldown_search") or "").strip()
    if single and not any(d["search"] == single for d in drilldowns):
        drilldowns.append(
            {
                "name": _no_address(c.get(p + "drilldown_name")),
                "search": single,
                "earliestOffset": _offset(c.get(p + "drilldown_earliest_offset")),
                "latestOffset": _offset(c.get(p + "drilldown_latest_offset")),
            }
        )
    raw_steps = c.get(p + "next_steps")
    steps = _json(raw_steps)
    text = steps.get("data") if isinstance(steps, dict) else steps
    if text is None and isinstance(raw_steps, str):
        text = raw_steps  # plain text, also when it starts with an [[action|...]] link
    actions: list[str] = []
    for m in _NEXT_STEP_ACTION.finditer(text if isinstance(text, str) else ""):
        name = m.group(1).strip()
        if name and name not in actions:
            actions.append(name)
    profiles = _json(c.get(p + "investigation_profiles"))
    profile_ids = [
        str(k).removeprefix("profile://")
        for k in (profiles if isinstance(profiles, dict) else {})
        if str(k).strip()
    ]
    return {
        "drilldowns": drilldowns,
        "nextStepActions": actions,
        "nextSteps": next_steps_text(text),
        "investigationProfiles": profile_ids,
        "artifactFields": artifact_fields(c.get(p + "extract_artifacts")),
    }


_NEXT_STEPS_MAX = 4000
# An email address is r"[\w.+-]+@[\w-]+(\.[\w-]+)+". Searched for with that regex, a long
# run of word characters with no "@" after it takes time that grows with the square of its
# length (and a long dotted name a lot of memory), so sub_addresses finds the same matches
# another way.
_ADDRESS_LOCAL = re.compile(r"[\w.+-]+")
_DOMAIN_RUN = re.compile(r"[\w.-]*")


def _domain_end(text: str, start: int) -> int | None:
    """Where ``[\\w-]+(?:\\.[\\w-]+)+`` matched at ``start`` ends (None when it does not):
    the longest stretch of names joined by single dots, with at least one dot."""
    run = _DOMAIN_RUN.match(text, start).group()
    if not run or run[0] == ".":
        return None
    end = run.find("..")
    if end < 0:
        end = len(run) - 1 if run.endswith(".") else len(run)
    return start + end if "." in run[:end] else None


def sub_addresses(text: str, replacement: str | Callable[[str], str]) -> str:
    """``text`` with each email address replaced, exactly as
    ``re.sub(r"[\\w.+-]+@[\\w-]+(\\.[\\w-]+)+", replacement, text)`` would, in time linear in
    the length of the text (``replacement`` may be a function of the address)."""
    if "@" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    # The part before "@" is a whole run of [\w.+-] characters ("@" is not one of them),
    # cut at the end of the previous address; the domain does not depend on where it starts.
    for run in _ADDRESS_LOCAL.finditer(text):
        start, at = max(run.start(), pos), run.end()
        if at >= n or text[at] != "@" or start >= at:
            continue
        end = _domain_end(text, at + 1)
        if end is None:
            continue
        out.append(text[pos:start])
        out.append(replacement if isinstance(replacement, str) else replacement(text[start:end]))
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _no_address(text: Any) -> str | None:
    """A drilldown's name with email addresses replaced by <user>."""
    out = sub_addresses(str(text or ""), "<user>").strip()
    return out or None


# A credential word, one ":" or "=" (not "==", "=~", "!=" or ":="), and its value.
_CREDENTIAL = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_ -]?key|client[_ -]?secret)"
    r"(\s*(?<![=!<>:])[:=](?![=~])\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s\"',;)]+)"
)
# After ":" in prose ("password: ask the helpdesk") a plain word is no credential: only a
# value with a digit or symbol, or a long one, is taken for one.
_SECRETISH = re.compile(r"^(?=.*[\d\W_]).+$|^.{12,}$")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _credential(m: re.Match[str]) -> str:
    word, sep, value = m.group(1), m.group(2), m.group(3)
    quoted = value[:1] in "\"'"
    if ":" in sep and not quoted and not _SECRETISH.match(value):
        return m.group(0)
    return f"{word}{sep}{_quoted(value)}"


def _quoted(value: str) -> str:
    """``<redacted>`` in the quotes the value had."""
    q = value[0] if value[:1] in "\"'" and value[-1:] == value[:1] and len(value) > 1 else ""
    return f"{q}<redacted>{q}"


def scrub_text(text: str) -> str:
    """Free text with email addresses and credential-like values (``password=...``,
    ``token: ...``, ``Bearer ...``) replaced."""
    out = sub_addresses(text, "<email>")
    out = _CREDENTIAL.sub(_credential, out)
    return _BEARER.sub(lambda m: f"{m.group(1)} <redacted>", out)


def next_steps_text(text: Any) -> str | None:
    """A finding's next-step text as the analyst sees it (``[[action|name]]`` links kept),
    with email addresses and credential-like values (``password=...``, ``Bearer ...``)
    replaced, and cut to 4,000 characters."""
    if not isinstance(text, str) or not text.strip():
        return None
    out = scrub_text(text.strip())
    if len(out) > _NEXT_STEPS_MAX:
        out = out[:_NEXT_STEPS_MAX].rstrip() + " …"
    return out


_ARTIFACT_KIND = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_FIELD = re.compile(r"^[A-Za-z_@][A-Za-z0-9_.@:-]{0,127}$")


def artifact_fields(raw: Any) -> dict[str, list[str]]:
    """The result fields ES extracts from a finding as investigation artifacts, by kind
    (``{"asset": ["dest"], "identity": ["src_user"]}``, from
    ``action.notable.param.extract_artifacts``). Field names only; a kind with none is left
    out."""
    parsed = _json(raw)
    out: dict[str, list[str]] = {}
    for kind, fields in (parsed if isinstance(parsed, dict) else {}).items():
        if not _ARTIFACT_KIND.match(str(kind)) or not isinstance(fields, list):
            continue
        names: list[str] = []
        for f in fields:
            name = str(f).strip() if isinstance(f, (str, int)) else ""
            if _FIELD.match(name) and name not in names:
                names.append(name)
        if names:
            out[str(kind)] = names
    return out


# ES 8 detection types (action.correlationsearch.detection_type): "ebd" is documented for
# event-based detections; "fbd" for finding-based ones is assumed by analogy, and anything
# else is kept as written.
_DETECTION_TYPES = {"ebd": "eventBased", "fbd": "findingBased"}


def detection_version(c: dict[str, Any]) -> dict[str, Any]:
    """An ES 8 detection's type and, with detection versioning on, its version: from
    ``action.correlationsearch.detection_type`` and the JSON in
    ``action.correlationsearch.metadata`` (detection id, version, parent version). The
    rest of the metadata (hashes, app version) is not kept."""
    raw = str(c.get("action.correlationsearch.detection_type") or "").strip().lower()
    meta = _json(c.get("action.correlationsearch.metadata"))
    meta = meta if isinstance(meta, dict) else {}

    def text(*keys: str) -> str | None:
        for k in keys:
            v = meta.get(k)
            if v not in (None, ""):
                return str(v)
        return None

    return {
        "detectionType": _DETECTION_TYPES.get(raw, raw) or None,
        "detectionId": text("detection_id"),
        "detectionVersion": text("version", "detection_version"),
        "parentVersion": text("parent_detection_version"),
    }


def soar_servers(c: dict[str, Any], actions: list[str]) -> list[str]:
    """The SOAR servers enabled SOAR-bound alert actions send to, as the Splunk App for SOAR
    names them (``action.sendtophantom.param.phantom_server``, run playbook's server, or the
    server in an adaptive response's ``_cam`` settings): server configuration names, never
    their tokens."""
    servers: list[str] = []

    def add(v: Any) -> None:
        for x in split_list(str(v)) if isinstance(v, (str, int)) else []:
            x = x.strip()
            if x and x not in servers and len(x) <= 256:
                servers.append(x)

    for action in actions:
        if not _SOAR_ACTION.search(action):
            continue
        prefix = f"action.{action}.param."
        for k, v in c.items():
            if not k.startswith(prefix) or not v:
                continue
            param = k[len(prefix) :].lower()
            if param in ("phantom_server", "server", "soar_server", "server_name"):
                add(v)
            elif param == "_cam":
                cam = _json(v)
                for ck, cv in cam.items() if isinstance(cam, dict) else []:
                    if "server" in str(ck).lower():
                        add(cv)
    return servers


def soar_targets(c: dict[str, Any], actions: list[str]) -> tuple[list[str], list[str]]:
    """(SOAR labels, SOAR playbooks) named by enabled SOAR-bound alert actions."""
    labels: list[str] = []
    playbooks: list[str] = []
    for action in actions:
        if not _SOAR_ACTION.search(action):
            continue
        prefix = f"action.{action}.param."
        for k, v in c.items():
            if not k.startswith(prefix) or not v:
                continue
            param = k[len(prefix) :].lower()
            if param.endswith("label"):
                labels.extend(x for x in split_list(v) if x not in labels)
            elif "playbook" in param:
                playbooks.extend(x for x in split_list(v) if x not in playbooks)
    return labels, playbooks
