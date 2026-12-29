"""Search compute showback: ad-hoc search time is kept by app, ad-hoc object and dashboard,
never by user; saved-search runtime says the window it covers."""

from __future__ import annotations

from pathlib import Path

from delvecat_ingest.connectors.splunk.usage import adhoc_name
from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
WEB = "search index=web sourcetype=access_combined status>=500 | stats count by uri_path"


def row(search, app="search", prov="UI:Search", runs=3, runtime=None):
    r = {"app": app, "provenance": prov, "search": f"'{search}'", "runs": str(runs),
         "users": "2", "last": "1793943191"}  # fmt: skip
    if runtime is not None:
        r["runtime"] = str(runtime)
    return r


class Rows(FixtureTransport):
    def __init__(self, rows):
        super().__init__(FIXTURE)
        self.rows = rows
        self.spl: dict[str, str] = {}

    def search(self, name, spl, earliest="-24h", latest="now"):
        self.spl[name] = spl
        if name == "usage_adhoc_searches":
            return self.rows
        return super().search(name, spl, earliest, latest)


def _build(rows):
    t = Rows(rows)
    return build_here(t, "acme"), t


def test_adhoc_query_sums_runtime_without_user_names():
    _, t = _build([row(WEB, runtime=1.5)])
    spl = t.spl["usage_adhoc_searches"]
    assert "sum(total_run_time) as runtime" in spl
    # Only a distinct count of users: never "by user" nor values(user).
    assert "dc(user)" in spl and "by user" not in spl and "values(user)" not in spl


def test_adhoc_runtime_by_object_app_and_dashboard():
    dash = next(
        e for e in build_here(FixtureTransport(FIXTURE), "acme")["entities"]
        if e["type"] == "dashboard"
    )  # fmt: skip
    bundle, _ = _build(
        [
            row(WEB, runs=7, runtime=10.25),
            row(WEB, prov="rest", runs=2, runtime=4.75),  # the same object
            row("| makeresults", app=dash["app"], prov=f"UI:Dashboard:{dash['name']}", runtime=30),
            row("search index=main", app="acme_web", runtime=None),  # no runtime recorded
        ]
    )
    by_id = {e["id"]: e for e in bundle["entities"]}
    o = by_id[f"acme:adhocSearch:{adhoc_name('search', WEB)}"]
    assert o["usage"]["runtimeSecs"] == 15.0
    assert o["usage"]["runtimeWindow"] == "-30d"
    # An ad-hoc object with no runtime recorded has none (not 0).
    other = by_id[f"acme:adhocSearch:{adhoc_name('acme_web', 'search index=main')}"]
    assert "runtimeSecs" not in other["usage"]
    # By app: every ad-hoc row, dashboard panels included.
    search_app = by_id.get("acme:app:search")
    if dash["app"] == "search":
        assert search_app["usage"]["adhocRuntimeSecs"] == 45.0
    else:
        assert search_app["usage"]["adhocRuntimeSecs"] == 15.0
        assert by_id[f"acme:app:{dash['app']}"]["usage"]["adhocRuntimeSecs"] == 30.0
    assert "adhocRuntimeSecs" not in (by_id["acme:app:acme_web"].get("usage") or {})
    assert by_id[dash["id"]]["usage"]["panelRuntimeSecs"] == 30.0
    # No user names anywhere in what was kept.
    for e in bundle["entities"]:
        assert "user" not in (e.get("usage") or {})


def test_saved_search_runtime_says_its_window():
    bundle, _ = _build([])
    timed = [
        e for e in bundle["entities"]
        if (e.get("usage") or {}).get("runtimeSecs") is not None
        and e["type"] in ("savedSearch", "correlationSearch")
    ]  # fmt: skip
    assert timed
    assert all(e["usage"]["runtimeWindow"] == "-30d" for e in timed)


def test_dashboard_panel_runtime_says_its_window_and_sums():
    dash = next(
        e for e in build_here(FixtureTransport(FIXTURE), "acme")["entities"]
        if e["type"] == "dashboard"
    )  # fmt: skip
    prov = f"UI:Dashboard:{dash['name']}"
    bundle, _ = _build(
        [
            row("| makeresults", app=dash["app"], prov=prov, runs=4, runtime=12.5),
            row("| makeresults count=2", app=dash["app"], prov=prov, runs=2, runtime=7.5),
        ]
    )
    u = next(e for e in bundle["entities"] if e["id"] == dash["id"])["usage"]
    assert u["panelRuntimeSecs"] == 20.0
    assert u["runtimeWindow"] == "-30d"
    assert u["panelSearchRuns"] >= 6


def test_demo_costs_give_searches_and_dashboards_search_time():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "demo_variants", Path(__file__).parent.parent / "tools" / "demo_variants.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    mod.costs(bundle)
    sched = [
        e for e in bundle["entities"]
        if e["type"] in ("savedSearch", "correlationSearch")
        and (e.get("properties") or {}).get("isScheduled") and not e.get("disabled")
    ]  # fmt: skip
    assert sched
    # Seconds a day or more each (shown as more than "0 s"), over the window it says.
    assert all(e["usage"]["runtimeSecs"] / 30 >= 2 for e in sched)
    assert all(e["usage"]["runtimeWindow"] == "-30d" for e in sched)
    assert any((e.get("properties") or {}).get("workloadPool") for e in sched)
    dashes = [e for e in bundle["entities"] if e["type"] == "dashboard"]
    own = [e for e in dashes if str(e.get("app")).startswith("acme_")]
    assert own and all(e["usage"]["panelRuntimeSecs"] > 0 for e in own)
    assert not any("panelRuntimeSecs" in (e.get("usage") or {}) for e in dashes if e not in own)
