"""SOAR health findings: what a detection sends to, what playbooks name and use, how they
run, and the assets, apps and labels behind them. Graph checks across instances (a
detection on a search head, the label on a SOAR), so a merge works them out again
(:func:`refresh_soar_health`).

"Active" playbook: one SOAR runs (``active`` true, or not known and not disabled). Input
playbooks run only when another playbook calls them; they are never "inactive" here.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

SOAR_CHECKS = frozenset(
    {
        "soarLabelNoPlaybook",
        "soarMissingRef",
        "soarAssetDisabled",
        "soarAssetUnused",
        "soarAppMissing",
        "soarPython2",
        "soarPlaybookContradiction",
        "soarPlaybookIdle",
        "soarPlaybookFailing",
        "soarLabelIdle",
    }
)
# A playbook is failing from this many runs in the run window, this share of them failed.
FAILING_MIN_RUNS = 5
FAILING_RATIO = 0.25
_SEVERITY = {"ok": 0, "warning": 1, "critical": 2}
# Objects that send events to SOAR labels.
_SENDERS = ("correlationSearch", "savedSearch", "esAutomationRule")


def _active(e: dict[str, Any]) -> bool:
    return not e.get("disabled") and (e.get("properties") or {}).get("active") is not False


def _input(e: dict[str, Any]) -> bool:
    return str((e.get("properties") or {}).get("playbookType") or "").lower() == "input"


def _list(names: list[str], n: int = 5) -> str:
    shown = ", ".join(names[:n])
    return shown + (f" and {len(names) - n} more" if len(names) > n else "")


def _days(window: Any) -> str:
    """A window such as -30d, as 30 days."""
    w = str(window).lstrip("-")
    return f"{w[:-1]} days" if w.endswith("d") and w[:-1].isdigit() else w


def _add(found: dict[str, list[dict[str, str]]], id_: str, check: str, message: str) -> None:
    found[id_].append({"check": check, "status": "warning", "message": message})


def evaluate_soar(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    found: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_id = {e["id"]: e for e in entities}
    soar = [e for e in entities if e["type"].startswith("soar")]
    if not soar:
        return found
    per_inst: dict[Any, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for e in soar:
        per_inst[e.get("instance")][e["type"]].append(e)
    star: dict[Any, list[dict[str, Any]]] = defaultdict(list)  # active playbooks on every label
    for inst, kinds in per_inst.items():
        star[inst] = [
            p
            for p in kinds["soarPlaybook"]
            if (p.get("properties") or {}).get("runsOnAllLabels") and _active(p) and not _input(p)
        ]
    on_label: dict[str, list[dict[str, Any]]] = defaultdict(list)  # label -> its playbooks
    sends_to: dict[str, list[dict[str, Any]]] = defaultdict(list)  # sender -> labels
    fed: set[str] = set()  # labels a detection, rule or polling asset sends to
    used_assets: set[str] = set()
    playbook_assets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in edges:
        a, b = by_id.get(x["from"]), by_id.get(x["to"])
        if a is None or b is None:
            continue
        if x["type"] == "triggers" and b["type"] == "soarLabel":
            if a["type"] != "soarPlaybook":
                sends_to[a["id"]].append(b)
                if not a.get("disabled"):
                    fed.add(b["id"])
        elif x["type"] == "triggers" and a["type"] == "soarLabel" and b["type"] == "soarPlaybook":
            on_label[a["id"]].append(b)
        elif x["type"] == "feeds" and b["type"] == "soarLabel":
            fed.add(b["id"])
        elif x["type"] == "uses" and b["type"] == "soarAsset":
            used_assets.add(b["id"])
            if a["type"] == "soarPlaybook":
                playbook_assets[a["id"]].append(b)

    def runs_there(label: dict[str, Any]) -> bool:
        return any(_active(p) and not _input(p) for p in on_label[label["id"]]) or bool(
            star[label.get("instance")]
        )

    # Detections (and automation rules) sending to a label nothing automates.
    listed = {
        inst: {lab["name"] for lab in kinds["soarLabel"]}
        for inst, kinds in per_inst.items()
        if any((lab.get("properties") or {}).get("listed") for lab in kinds["soarLabel"])
    }
    for e in entities:
        if e["type"] not in _SENDERS or e.get("disabled"):
            continue
        p = e.get("properties") or {}
        labels = sends_to.get(e["id"], [])
        idle = sorted({lab["name"] for lab in labels if not runs_there(lab)})
        named = [str(x) for x in p.get("soarLabels") or []]
        linked = {lab["name"] for lab in labels}
        scope = p.get("soarInstance")
        lists = [listed[scope]] if scope in listed else list(listed.values())
        unknown = sorted(
            n for n in named if n not in linked and lists and all(n not in x for x in lists)
        )
        if idle:
            _add(
                found,
                e["id"],
                "soarLabelNoPlaybook",
                f"Sends to SOAR label{'s' if len(idle) > 1 else ''} {_list(idle)}, on which no "
                "active playbook runs: its containers wait for an analyst",
            )
        if unknown:
            _add(
                found,
                e["id"],
                "soarLabelNoPlaybook",
                f"Sends to SOAR label{'s' if len(unknown) > 1 else ''} {_list(unknown)}, which "
                "SOAR does not list: no playbook runs there",
            )

    for kinds in per_inst.values():
        assets = {a["name"]: a for a in kinds["soarAsset"]}
        apps = {a["name"]: a for a in kinds["soarApp"]}
        playbook_keys = {p["name"] for p in kinds["soarPlaybook"]} | {
            f"{(p.get('properties') or {}).get('repository')}/{p['name']}"
            for p in kinds["soarPlaybook"]
        }
        functions = {f["name"] for f in kinds["soarCustomFunction"]}
        uses_known = any(
            "assets" in (p.get("properties") or {}) or "actions" in (p.get("properties") or {})
            for p in kinds["soarPlaybook"]
        )
        for pb in kinds["soarPlaybook"]:
            _playbook_checks(pb, assets, apps, playbook_keys, functions, playbook_assets, found)
        for f in kinds["soarCustomFunction"]:
            if str((f.get("properties") or {}).get("pythonVersion") or "").startswith("2"):
                _add(
                    found,
                    f["id"],
                    "soarPython2",
                    "Runs on Python 2, which SOAR no longer supports: it fails once SOAR "
                    "drops Python 2",
                )
        for a in kinds["soarAsset"]:
            p = a.get("properties") or {}
            if not uses_known or a["id"] in used_assets or p.get("polls"):
                continue
            _add(
                found,
                a["id"],
                "soarAssetUnused",
                "No playbook or automation rule uses it and it does not poll",
            )
        for lab in kinds["soarLabel"]:
            u = lab.get("usage") or {}
            if "containers30d" not in u or u["containers30d"] or lab["id"] in fed:
                continue
            active = [p for p in on_label[lab["id"]] if _active(p) and not _input(p)]
            if active:
                _add(
                    found,
                    lab["id"],
                    "soarLabelIdle",
                    f"No container on it in {_days(u.get('containerWindow') or '-30d')} and "
                    "nothing in the catalog sends to it, yet active playbook"
                    f"{'s' if len(active) > 1 else ''} "
                    f"{_list([p.get('displayName') or p['name'] for p in active], 3)} run on it",
                )
    return found


def _playbook_checks(
    pb: dict[str, Any],
    assets: dict[str, dict[str, Any]],
    apps: dict[str, dict[str, Any]],
    playbook_keys: set[str],
    functions: set[str],
    playbook_assets: dict[str, list[dict[str, Any]]],
    found: dict[str, list[dict[str, str]]],
) -> None:
    p = pb.get("properties") or {}
    active = _active(pb)
    if str(p.get("pythonVersion") or "").startswith("2"):
        _add(
            found,
            pb["id"],
            "soarPython2",
            "Runs on Python 2, which SOAR no longer supports: it fails once SOAR drops Python 2",
        )
    if _input(pb) and (p.get("trigger") or p.get("labels") or p.get("runsOnAllLabels")):
        what = (
            "labels " + _list(p.get("labels") or ["*"])
            if p.get("labels") or p.get("runsOnAllLabels")
            else f"the trigger {p['trigger']}"
        )
        _add(
            found,
            pb["id"],
            "soarPlaybookContradiction",
            f"An input playbook (it runs only when another playbook calls it) with {what}: "
            "those never start it",
        )
    if not (active or _input(pb)):
        return
    missing: list[str] = []
    if assets:
        missing += [f"asset {a}" for a in p.get("assets") or [] if a not in assets]
    missing += [
        f"playbook {c}"
        for c in p.get("calls") or []
        if c not in playbook_keys and c.rpartition("/")[2] not in playbook_keys
    ]
    if functions:
        missing += [
            f"custom function {c}"
            for c in p.get("customFunctions") or []
            if c.rpartition("/")[2] not in functions
        ]
    if missing:
        _add(
            found,
            pb["id"],
            "soarMissingRef",
            f"Names {_list(missing)}, which SOAR does not have: those blocks fail when it runs",
        )
    if apps:
        names = set(p.get("apps") or [])
        names.update(
            (a.get("properties") or {}).get("app")
            for a in playbook_assets.get(pb["id"], [])
            if (a.get("properties") or {}).get("app")
        )
        gone = sorted(n for n in names if n not in apps)
        off = sorted(n for n in names if n in apps and apps[n].get("disabled"))
        if gone or off:
            parts = []
            if gone:
                parts.append(f"{_list(gone)} {'is' if len(gone) == 1 else 'are'} not installed")
            if off:
                parts.append(f"{_list(off)} {'is' if len(off) == 1 else 'are'} disabled")
            _add(
                found,
                pb["id"],
                "soarAppMissing",
                f"Runs app actions of apps SOAR cannot run: {'; '.join(parts)}",
            )
    if active:
        off_assets = sorted(
            a["name"] for a in playbook_assets.get(pb["id"], []) if a.get("disabled")
        )
        failing = sorted(
            a["name"]
            for a in playbook_assets.get(pb["id"], [])
            if not a.get("disabled")
            and ((a.get("properties") or {}).get("observed") or {}).get("connectivity") == "failed"
        )
        if off_assets or failing:
            parts = []
            if off_assets:
                parts.append(
                    f"{_list(off_assets)} {'is' if len(off_assets) == 1 else 'are'} disabled"
                )
            if failing:
                parts.append(
                    f"{_list(failing)} failed {'its' if len(failing) == 1 else 'their'} last "
                    "connectivity test"
                )
            _add(
                found,
                pb["id"],
                "soarAssetDisabled",
                f"Active, and runs actions on assets that cannot answer: {'; '.join(parts)}",
            )
    u = pb.get("usage") or {}
    if "runWindow" not in u or _input(pb) or not active:
        return
    window = _days(u["runWindow"])
    if not u.get("playbookRuns") and (p.get("labels") or p.get("runsOnAllLabels")):
        where = "every label" if p.get("runsOnAllLabels") else "labels " + _list(p["labels"])
        _add(
            found,
            pb["id"],
            "soarPlaybookIdle",
            f"Active on {where}, but did not run in {window}",
        )
    runs, failed = u.get("playbookRuns") or 0, u.get("playbookRunsFailed") or 0
    if runs >= FAILING_MIN_RUNS and failed / runs >= FAILING_RATIO:
        _add(
            found,
            pb["id"],
            "soarPlaybookFailing",
            f"{failed} of its {runs} runs in {window} failed ({round(100 * failed / runs)}%)",
        )


def refresh_soar_health(entities: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
    """Work the SOAR findings out again on a merged catalog: findings from before (each
    part's own) give way to these, which see every instance; others stay as they were."""
    found = evaluate_soar(entities, edges)
    for e in entities:
        health = e.get("health")
        old = [c for c in (health or {}).get("checks", []) if c["check"] in SOAR_CHECKS]
        new = [] if e.get("disabled") else found.get(e["id"], [])  # as evaluate_health
        if not old and not new:
            continue
        since = {c["check"]: c.get("since") for c in old if c.get("since")}
        for c in new:
            if since.get(c["check"]):
                c["since"] = since[c["check"]]
        checks = [c for c in (health or {}).get("checks", []) if c["check"] not in SOAR_CHECKS]
        checks.extend(new)
        if checks:
            worst = max(checks, key=lambda c: _SEVERITY.get(c["status"], 0))["status"]
            e["health"] = {**(health or {}), "status": worst, "checks": checks}
        else:
            e.pop("health", None)
