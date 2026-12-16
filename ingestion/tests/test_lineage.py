"""SPL lineage over the recorded Splunk 9.4 fixture (cases seeded by deploy/seed_dev_splunk.py)."""

from pathlib import Path

import pytest

from delvecat_ingest.bundle import apply_versions, assemble, validate
from delvecat_ingest.connectors import splunk
from delvecat_ingest.lineage import MacroLibrary, derive
from delvecat_ingest.model import entity
from delvecat_ingest.transport import FixtureTransport

RECORDED = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
SS = "dev:savedSearch:"


@pytest.fixture(scope="module")
def bundle():
    result = splunk.extract(FixtureTransport(RECORDED), "dev")
    return assemble([{"id": "dev", "name": "dev", "kind": "splunkEnterprise"}], result)


@pytest.fixture(scope="module")
def by_id(bundle):
    return {e["id"]: e for e in bundle["entities"]}


def spl_edges(bundle, frm):
    return sorted(
        (e["type"], e["to"])
        for e in bundle["edges"]
        if e["from"] == frm and e.get("origin") == "spl" and e["type"] != "readsField"
    )


def field_edges(bundle, frm):
    return sorted(
        e["to"] for e in bundle["edges"] if e["from"] == frm and e["type"] == "readsField"
    )


def problems(entity):
    """Lineage diagnostics, without what every search has (field lineage, commands run,
    data model datasets named, REST endpoints called)."""
    facts = ("fields", "commands", "dataModelDatasets", "restEndpoints")
    return {k: v for k, v in (entity.get("lineage") or {}).items() if k not in facts}


def test_bundle_valid(bundle):
    assert validate(bundle) == []
    report = next(r for r in bundle["ingestionReport"] if r["connector"] == "lineage")
    assert report["counts"]["brokenReferences"] >= 4


def test_search_through_macro_and_summary_index(bundle):
    assert spl_edges(bundle, SS + "acme_web/Web - Hourly Status Summary") == [
        ("reads", "dev:index:web"),
        ("reads", "dev:sourcetype:access_combined"),
        ("uses", "dev:macro:acme_web/web_status_buckets"),
    ]
    assert spl_edges(bundle, SS + "acme_web/Web - Top Error Pages") == [
        ("reads", "dev:index:summary_web")
    ]


def test_macro_with_arguments_resolves_to_its_arity(bundle):
    assert ("uses", "dev:macro:acme_secops/rare_port_threshold(1)") in spl_edges(
        bundle, SS + "acme_secops/Firewall - Denied Outbound to Rare Ports"
    )


def test_globally_shared_lookup_from_another_app(bundle):
    edges = spl_edges(bundle, SS + "acme_web/Web - Error Owners")
    assert ("uses", "dev:lookup:TA-acme-firewall/asset_owners") in edges
    # the CSV it writes does not exist until the search runs: not reported as broken
    assert not problems(
        {e["id"]: e for e in bundle["entities"]}[SS + "acme_web/Web - Error Owners"]
    )


def test_tags_eventtypes_and_data_models(bundle):
    assert spl_edges(bundle, SS + "acme_secops/Auth - Failures by Tag") == [
        ("uses", "dev:tag:authentication"),
        ("uses", "dev:tag:failure"),
    ]
    assert spl_edges(bundle, SS + "acme_secops/@jlee/Windows - Failed Logons by User") == [
        ("uses", "dev:eventtype:acme_secops/acme_failed_login")
    ]
    assert spl_edges(bundle, "dev:eventtype:acme_secops/acme_failed_login") == [
        ("reads", "dev:index:wineventlog")
    ]
    assert spl_edges(bundle, SS + "acme_web/Web - Requests by Status (Data Model)") == [
        ("reads", "dev:dataModel:acme_web/Acme_Web"),
        ("reads", "dev:dataModelDataset:acme_web/Acme_Web.Requests"),
    ]
    assert spl_edges(bundle, "dev:dataModel:acme_web/Acme_Web") == [
        ("reads", "dev:index:web"),
        ("reads", "dev:sourcetype:access_combined"),
    ]


def test_subsearch_and_kv_lookup_read_and_write(bundle):
    assert spl_edges(bundle, SS + "acme_secops/SOC - Blocked Threat Hosts") == [
        ("reads", "dev:index:firewall"),
        ("reads", "dev:lookup:acme_secops/threat_hosts_lookup"),
        ("writes", "dev:lookup:acme_secops/threat_hosts_lookup"),
    ]


def test_dashboards(bundle, by_id):
    assert spl_edges(bundle, "dev:dashboard:acme_web/storefront_health") == [
        ("reads", SS + "acme_web/Web - Top Error Pages")
    ]
    assert spl_edges(bundle, "dev:dashboard:acme_secops/soc_overview") == [
        ("reads", "dev:index:firewall")
    ]
    explorer = by_id["dev:dashboard:acme_web/web_explorer"]
    assert spl_edges(bundle, explorer["id"]) == [
        ("reads", "dev:index:web"),
        ("reads", SS + "acme_web/Web - Error Owners"),
        ("reads", "dev:sourcetype:access_combined"),
    ]
    assert problems(explorer) == {"dynamic": True}
    kinds = sorted(s["kind"] for s in explorer["properties"]["searches"])
    assert kinds == ["inline", "inline", "inline", "postProcess", "savedSearch"]


def test_broken_references_are_diagnosed(by_id):
    legacy = by_id[SS + "search/Legacy - Proxy Categories"]["lineage"]
    assert sorted(legacy["unresolved"]) == [
        "index:legacy_proxy",
        "lookup:proxy_categories",
        "macro:proxy_filter",
    ]
    soc = by_id[SS + "acme_web/Web - Uses SOC Macro"]["lineage"]
    assert soc["unresolved"] == ["macro:secops_only_filter"]
    assert soc["warnings"] == [
        "macro secops_only_filter exists in acme_secops but is not shared with acme_web"
    ]
    anywhere = by_id[SS + "acme_web/Errors Anywhere"]["lineage"]
    assert anywhere["implicitIndex"] is True


def test_lineage_never_changes_versions(bundle):
    import copy

    prev = copy.deepcopy(bundle)
    apply_versions(prev["entities"], prev["generatedAt"], None)
    current = copy.deepcopy(bundle)
    for e in current["entities"]:
        e.pop("lineage", None)
    changes = apply_versions(current["entities"], "2030-01-01T00:00:00Z", prev)
    assert changes["modified"] == []


def test_macro_visibility_rules():
    def macro(app, name, sharing, owner="nobody"):
        return entity(
            id=f"i:macro:{app}/{name}",
            type="macro",
            name=name,
            instance="i",
            app=app,
            sharing=sharing,
            owner=owner,
            properties={"definition": f"index={app}"},
        )

    lib = MacroLibrary(
        [macro("a", "m", "app"), macro("b", "m", "global"), macro("c", "p", "user", owner="jo")]
    )
    assert lib.visible("m", "a")["app"] == "a"  # same app wins
    assert lib.visible("m", "z")["app"] == "b"  # then globally shared
    assert lib.visible("p", "c", owner="jo") is not None
    assert lib.visible("p", "c", owner="someone") is None  # private to jo
    assert lib.visible("p", "z", owner="jo") is None


def test_unparseable_dashboard_xml_keeps_its_warning():
    d = entity(
        id="i:dashboard:a/x",
        type="dashboard",
        name="x",
        instance="i",
        app="a",
        properties={"searches": []},
    )
    d["lineage"] = {"warnings": ["could not parse dashboard XML: ParseError"]}
    derive([d])
    assert d["lineage"]["warnings"] == ["could not parse dashboard XML: ParseError"]


def test_field_lineage(bundle, by_id):
    det = SS + "acme_secops/Firewall - Denied Outbound to Rare Ports"
    assert field_edges(bundle, det) == ["dev:field:acme:fw/action", "dev:field:acme:fw/src_ip"]
    assert by_id[det]["lineage"]["fields"]["source"] == "events"
    # props.conf definitions become fields of the sourcetype
    alias = "dev:fieldAlias:TA-acme-firewall/acme:fw : FIELDALIAS-src"
    defined = sorted(
        e["to"] for e in bundle["edges"] if e["from"] == alias and e["type"] == "definesField"
    )
    assert defined == ["dev:field:acme:fw/dest", "dev:field:acme:fw/src"]
    assert field_edges(bundle, alias) == ["dev:field:acme:fw/dest_ip", "dev:field:acme:fw/src_ip"]
    assert by_id["dev:field:acme:fw/action"]["properties"]["definedIn"] == "configuration"


def test_subsearches_and_fragments_starting_with_a_command(by_id):
    # join ... [rest ... | fields ...]: the subsearch runs rest, it searches no index.
    integrity = by_id["dev:dashboard:search/integrity_check_of_installed_files"]
    assert problems(integrity) == {}
    # A macro body that starts with eval is an eval, not search terms.
    macro = by_id["dev:macro:search/truncate_search"]
    assert macro["lineage"]["fields"]["used"] == [{"name": "search", "how": ["eval"]}]
    # Post-process searches that start with a command: the fields they compute are not
    # source fields.
    job = by_id["dev:dashboard:search/job_details_dashboard"]
    used = {u["name"] for u in job["lineage"]["fields"]["used"]}
    assert {"scanCount", "runDuration"} <= used
    assert not used & {"eventsScannedPerSec", "searchMode"}


def _assembled(*entities):
    """The edges of a catalog of ``entities``, which are then judged for being unused."""
    from delvecat_ingest.bundle import assemble
    from delvecat_ingest.health import mark_unused
    from delvecat_ingest.model import ExtractResult

    b = assemble(
        [{"id": "i", "name": "i", "kind": "splunkEnterprise"}], ExtractResult(list(entities))
    )
    mark_unused(b["entities"], b["edges"], {"usageSavedSearches"})
    return {(x["from"], x["type"], x["to"]) for x in b["edges"]}


def _ko(type_, name, **props):
    return entity(
        id=f"i:{type_}:a/{name}",
        type=type_,
        name=name,
        instance="i",
        app="a",
        sharing="app",
        owner="nobody",
        properties=props,
    )


def test_macro_with_token_arguments_in_a_dashboard():
    from delvecat_ingest.dashboards import parse_dashboard

    xml = (
        "<form><row><panel><table><search><query>`env_filter($env_tok$)` | stats count by host"
        "</query></search></table></panel></row></form>"
    )
    searches = [s.as_dict() for s in parse_dashboard(xml)[1]]
    board = _ko("dashboard", "d", searches=searches)
    macro = _ko("macro", "env_filter(1)", definition="index=web env=$env$", args=["env"])
    web = entity(id="i:index:web", type="index", name="web", instance="i")
    edges = _assembled(board, macro, web)
    assert (board["id"], "uses", macro["id"]) in edges
    assert (board["id"], "reads", web["id"]) in edges  # through the macro's body
    assert board["lineage"]["dynamic"] is True
    assert "unused" not in macro.get("usage", {})


def test_prebuilt_panel_reads_the_saved_searches_it_refers_to():
    from delvecat_ingest.dashboards import parse_panel

    searches = [
        s.as_dict()
        for s in parse_panel('<panel><table><search ref="Web - Errors"/></table></panel>')[0]
    ]
    panel = _ko("panel", "p", searches=searches)
    saved = _ko("savedSearch", "Web - Errors", search="index=web status>=500")
    assert (panel["id"], "reads", saved["id"]) in _assembled(panel, saved)
    assert "unused" not in saved.get("usage", {})
