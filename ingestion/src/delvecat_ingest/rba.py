"""Risk-based alerting across a stack: which searches create risk (risk rules), which turn
risk into findings (incident rules), whether each risk rule's events reach one, and the
checks that need the whole stack to judge.

Run after relationships are resolved (it reads the edges) and before health is worked
out: it sets properties on searches and returns the checks it found, by object id.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

SEARCH_TYPES = ("savedSearch", "correlationSearch")
# Risk events a day from one search above which it is noisy: incident rules then fire on
# its volume rather than on what it found.
RISK_NOISY_PER_DAY = 1000
# Fields of a risk event itself, which a risk message may name without the search making
# them.
_RISK_EVENT_FIELDS = {
    "risk_object",
    "risk_object_type",
    "risk_score",
    "risk_message",
    "threat_object",
    "threat_object_type",
    "source",
    "search_name",
    "orig_sid",
    "info_search_name",
}
_TOKEN = re.compile(r"\$(?:result\.)?([A-Za-z_][A-Za-z0-9_.]*)\$")
# A threshold in an incident rule: risk_score > 100, source_count >= 2,
# mitre_tactic_id_count >= 3.
_THRESHOLD = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*(>=|>)\s*(\d+(?:\.\d+)?)")
_THRESHOLD_NAMES = re.compile(r"risk|score|count|tactic|technique|source", re.I)
# Asset and identity fields ES adds from its lookups: <prefix>_<attribute>.
_AI_FIELD = re.compile(
    r"^(user|src_user|risk_object|src|dest|dvc|orig_host)_"
    r"(category|priority|bunit|watchlist|owner|pci_domain|is_expected|city|country|"
    r"requires_av|should_timesync|should_update|managed_by|work_city|work_country)$",
    re.I,
)
_IDENTITY_PREFIXES = {"user", "src_user"}
_ASSET_PREFIXES = {"src", "dest", "dvc", "orig_host"}


def _secs(t: Any) -> float | None:
    from .health import relative_secs

    return relative_secs(t)


def incident_thresholds(spl: str | None) -> list[str]:
    """The thresholds an incident rule's SPL sets (risk_score > 100...), as written."""
    out: list[str] = []
    for m in _THRESHOLD.finditer(spl or ""):
        if _THRESHOLD_NAMES.search(m.group(1)):
            text = f"{m.group(1)} {m.group(2)} {m.group(3)}"
            if text not in out:
                out.append(text)
    return out[:5]


def _matches_output(name: str, outputs: set[str]) -> bool:
    """A field is made when an output has its name, or ends with it after a data model
    prefix (Authentication.src for src, before drop_dm_object_name)."""
    low = name.lower()
    return any(o.lower() == low or o.lower().endswith("." + low) for o in outputs)


def fields_not_output(e: dict[str, Any]) -> list[str]:
    """Fields a search's risk action names (risk and threat objects, risk message
    tokens) that its results do not have; empty when its outputs are not known."""
    p = e.get("properties") or {}
    fields = ((e.get("lineage") or {}).get("fields")) or {}
    if fields.get("outputs") is None:
        return []
    outputs = {o.get("name") for o in fields["outputs"] if o.get("name")}
    wanted: list[str] = []
    for r in (p.get("riskObjects") or []) + (p.get("threatObjects") or []):
        if isinstance(r, dict) and r.get("field"):
            wanted.append(str(r["field"]))
    for t in _TOKEN.findall(p.get("riskMessage") or ""):
        if t.lower() not in _RISK_EVENT_FIELDS:
            wanted.append(t)
    missing: list[str] = []
    for f in wanted:
        if f not in missing and not _matches_output(f, outputs):
            missing.append(f)
    return missing


def _check(found: dict[str, list[dict[str, str]]], id_: str, check: str, message: str) -> None:
    found[id_].append({"check": check, "status": "warning", "message": message})


def _scheduled(e: dict[str, Any]) -> bool:
    return bool((e.get("properties") or {}).get("isScheduled")) and not e.get("disabled")


def evaluate_rba(
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    available: set[str] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Set risk-based alerting properties on searches and return the checks found."""
    available = available or set()
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_id = {e["id"]: e for e in entities}
    searches = [e for e in entities if e["type"] in SEARCH_TYPES]
    risk_searches = [e for e in searches if (e.get("properties") or {}).get("createsRisk")]

    # Where risk events land: the indexes risk rules write, any index named risk, and the
    # Risk data model built on them.
    writes: dict[str, set[str]] = defaultdict(set)
    reads: dict[str, set[str]] = defaultdict(set)
    for x in edges:
        if x["type"] == "writes":
            writes[x["from"]].add(x["to"])
        elif x["type"] == "reads":
            reads[x["from"]].add(x["to"])
    risk_targets: dict[Any, set[str]] = defaultdict(set)  # instance -> index / model ids

    def written(e: dict[str, Any], key: str, default: str) -> set[str]:
        """The index a search's risk or notable action writes (named in its settings)."""
        name = (e.get("properties") or {}).get(key) or default
        return {
            t
            for t in writes.get(e["id"], ())
            if by_id.get(t, {}).get("type") == "index" and by_id[t]["name"] == name
        }

    for e in risk_searches:
        risk_targets[e.get("instance")] |= written(e, "riskIndex", "risk")
    risk_models: dict[Any, set[str]] = defaultdict(set)
    # Where findings (notables) land: the indexes searches making findings write, and any
    # index named notable.
    finding_targets: dict[Any, set[str]] = defaultdict(set)
    finding_makers = [e for e in searches if (e.get("properties") or {}).get("createsNotable")]
    for e in finding_makers:
        finding_targets[e.get("instance")] |= written(e, "findingIndex", "notable")
    for e in entities:
        if e["type"] == "index" and e["name"] == "notable":
            finding_targets[e.get("instance")].add(e["id"])
        if e["type"] == "index" and e["name"] == "risk":
            risk_targets[e.get("instance")].add(e["id"])
        if e["type"] == "dataModel" and e["name"] == "Risk":
            risk_models[e.get("instance")].add(e["id"])

    def reads_risk(e: dict[str, Any]) -> bool:
        inst = e.get("instance")
        if reads.get(e["id"], set()) & (risk_targets[inst] | risk_models[inst]):
            return True
        unresolved = (e.get("lineage") or {}).get("unresolved") or []
        return any(str(u).lower() in ("datamodel:risk", "index:risk") for u in unresolved)

    def reads_findings(e: dict[str, Any]) -> bool:
        if reads.get(e["id"], set()) & finding_targets[e.get("instance")]:
            return True
        unresolved = (e.get("lineage") or {}).get("unresolved") or []
        return any(str(u).lower() == "index:notable" for u in unresolved)

    # Incident rules (ES 8: finding-based detections): detections, or searches making
    # findings, that read risk events or findings and turn them into findings.
    incident: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    on_findings: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for e in searches:
        p = e.setdefault("properties", {})
        if p.get("detectionType") == "eventBased":
            # ES 8.1+: an event-based detection makes findings or intermediate findings
            # (risk events an analyst does not see on their own).
            p["outputType"] = (
                "finding"
                if p.get("createsNotable")
                else "intermediateFinding"
                if p.get("createsRisk")
                else None
            )
        risky, finding = reads_risk(e), reads_findings(e)
        fbd = p.get("detectionType") == "findingBased"
        if (p.get("createsNotable") or e["type"] == "correlationSearch") and (
            risky or finding or fbd
        ):
            p["rbaRole"] = "incidentRule"
            p["readsFindings"] = finding or None
            p["incidentThresholds"] = incident_thresholds(p.get("search"))
            p["incidentWindow"] = p.get("earliestTime") or None
            if not e.get("disabled"):
                if risky or (fbd and not finding):
                    incident[e.get("instance")].append(e)
                if finding:
                    on_findings[e.get("instance")].append(e)
        elif p.get("createsRisk"):
            p["rbaRole"] = "riskOnly" if not p.get("createsNotable") else "riskAndFinding"
    for inst, rules in incident.items():
        for r in rules:
            r["properties"]["riskRuleCount"] = sum(
                1 for e in risk_searches if e.get("instance") == inst and not e.get("disabled")
            )

    # Each risk rule: the incident rules its events reach; each search making findings:
    # the finding-based detections that read them.
    for e in finding_makers:
        readers = [r for r in on_findings.get(e.get("instance"), []) if r is not e]
        if readers:
            e["properties"]["findingRules"] = sorted(r["id"] for r in readers)
    unsurfaced: dict[str, list[dict[str, Any]]] = defaultdict(list)  # target -> rules
    for e in risk_searches:
        p = e["properties"]
        rules = [r for r in incident.get(e.get("instance"), []) if r is not e]
        p["incidentRules"] = sorted(r["id"] for r in rules)
        if _scheduled(e) and not rules:
            targets = sorted(written(e, "riskIndex", "risk"))
            for t in targets or [e["id"]]:
                unsurfaced[t].append(e)
        missing = fields_not_output(e) if _scheduled(e) else []
        if missing:
            _check(
                found,
                e["id"],
                "riskFieldNotOutput",
                "Its risk action names fields its results do not have: "
                + ", ".join(missing)
                + " (risk events get an empty object or a message with gaps)",
            )
    for target, rules in unsurfaced.items():
        names = sorted(r["name"] for r in rules)
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        _check(
            found,
            target,
            "riskNotSurfaced",
            f"Risk events from {len(rules)} search{'es' if len(rules) != 1 else ''} ({shown}) "
            "but no enabled incident rule on this stack reads them: the risk is never turned "
            "into a finding for an analyst",
        )

    # The Risk data model and the risk index against what incident rules need of them.
    for inst, rules in incident.items():
        windows = (_secs(r["properties"].get("incidentWindow")) or 0 for r in rules)
        lookback = max(windows, default=0)
        for m in risk_models[inst]:
            dm = by_id[m]
            users = [r for r in rules if m in reads.get(r["id"], set())]
            if users and (dm.get("properties") or {}).get("accelerated") is False:
                _check(
                    found,
                    m,
                    "riskModelUnaccelerated",
                    f"Not accelerated, yet {len(users)} incident rule"
                    f"{'s' if len(users) != 1 else ''} read it: those using summariesonly "
                    "find nothing, the others search raw risk events on every run",
                )
        for ix in risk_targets[inst]:
            days = ((by_id[ix].get("properties") or {}).get("retentionDays")) or None
            if days and lookback and days * 86400 < lookback:
                _check(
                    found,
                    ix,
                    "riskRetentionShort",
                    f"Keeps risk events {days:g} days, less than the "
                    f"{lookback / 86400:g}-day look-back of its incident rules: older risk "
                    "is gone before the rules can count it",
                )

    # Risk events each risk rule made (Build page part usageRisk).
    if "usageRisk" in available:
        for e in risk_searches:
            u = e.setdefault("usage", {})
            u.setdefault("riskEvents", 0)
            if not _scheduled(e):
                continue
            days = (_secs(u.get("riskWindow")) or 7 * 86400) / 86400
            runs = ((u.get("scheduler") or {}).get("total")) or 0
            if u["riskEvents"] == 0 and runs:
                _check(
                    found,
                    e["id"],
                    "riskRuleSilent",
                    f"Ran {runs:,} time{'s' if runs != 1 else ''} in the scheduler log's "
                    f"window and made no risk events in the last {days:g} days: "
                    "its risk action never fired (no results, or results without the risk "
                    "object field)",
                )
            elif u["riskEvents"] / days > RISK_NOISY_PER_DAY:
                _check(
                    found,
                    e["id"],
                    "riskRuleNoisy",
                    f"About {u['riskEvents'] / days:,.0f} risk events a day: incident rules "
                    "fire on its volume rather than on what it found",
                )

    _factor_checks(entities, risk_searches, found)
    return found


def _factor_checks(
    entities: list[dict[str, Any]],
    risk_searches: list[dict[str, Any]],
    found: dict[str, list[dict[str, str]]],
) -> None:
    sources: dict[Any, set[str]] = defaultdict(set)  # instance -> asset / identity
    for e in entities:
        if e["type"] == "assetIdentitySource" and not e.get("disabled"):
            p = e.get("properties") or {}
            kind = str(p.get("target") or p.get("category") or "").lower()
            if kind in ("asset", "identity"):
                sources[e.get("instance")].add(kind)
    types_made: dict[Any, set[str]] = defaultdict(set)
    for e in risk_searches:
        if e.get("disabled"):
            continue
        for r in (e.get("properties") or {}).get("riskObjects") or []:
            if isinstance(r, dict) and r.get("type"):
                types_made[e.get("instance")].add(str(r["type"]))
    factors = [e for e in entities if e["type"] == "riskFactor" and not e.get("disabled")]
    seen: dict[tuple[Any, str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    for f in factors:
        p = f.get("properties") or {}
        inst = f.get("instance")
        lacking: list[str] = []
        for name in p.get("conditionFields") or []:
            m = _AI_FIELD.match(name)
            if not m:
                continue
            prefix = m.group(1).lower()
            need = (
                {"identity"}
                if prefix in _IDENTITY_PREFIXES
                else {"asset"}
                if prefix in _ASSET_PREFIXES
                else {"asset", "identity"}
            )
            if not need & sources[inst]:
                lacking.append(f"{name} (needs an {' or '.join(sorted(need))} source)")
        if lacking:
            _check(
                found,
                f["id"],
                "riskFactorNoSource",
                "Tests fields that come from asset and identity lookups, but no enabled "
                "source on this stack provides them: " + ", ".join(lacking) + "; it never applies",
            )
        t = p.get("riskObjectType")
        if t and risk_searches and t not in types_made[inst]:
            _check(
                found,
                f["id"],
                "riskFactorTypeUnused",
                f"For {t} objects, but no enabled search on this stack makes risk events "
                f"about {t} objects: it never applies",
            )
        if p.get("conditionFields"):
            seen[(inst, str(t or ""), tuple(sorted(p["conditionFields"])))].append(f)
    for (_inst, t, fields), same in seen.items():
        if len(same) < 2:
            continue
        for f in same:
            others = ", ".join(sorted(o["name"] for o in same if o is not f))
            _check(
                found,
                f["id"],
                "riskFactorOverlap",
                f"Tests the same fields ({', '.join(fields)}) for the same objects "
                f"({t or 'any type'}) as {others}: where both apply their effects add up or "
                "multiply",
            )
