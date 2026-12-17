"""Microsoft add-ons: inputs (Cloud Services, Office 365, Azure, Security) and their
accounts and tenants, never their secrets."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.connectors.splunk.microsoft import (
    account_properties,
    microsoft_input,
    resource_graph_query,
    resource_graph_tables,
)
from delvecat_ingest.inapp import build_here
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
TENANT = "0f1e2d3c-aaaa-bbbb-cccc-111122223333"


def _build(transport=None):
    bundle = build_here(transport or FixtureTransport(FIXTURE), "acme")
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    return bundle, {e["id"]: e for e in bundle["entities"]}, edges


def test_accounts_of_all_four_add_ons():
    _, by_id, _ = _build()
    mscs = by_id["acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app"]["properties"]
    assert mscs == {
        "addOn": "Splunk Add-on for Microsoft Cloud Services",
        "accountKind": "Azure App Account",
        "tenantId": TENANT,
        "clientId": "11111111-2222-3333-4444-555555555555",
        "cloudEnvironment": "Azure Public Cloud",
    }
    o365 = by_id["acme:addOnAccount:splunk_ta_o365/acme_tenant"]["properties"]
    assert o365["accountKind"] == "Tenant" and o365["cloudEnvironment"] == "Worldwide"
    assert o365["tenantSubdomain"] == "acme" and o365["tenantDataCenter"] == "eu2"
    aad = by_id["acme:addOnAccount:TA-MS-AAD/aad_reader"]["properties"]
    assert aad["clientId"] == "33333333-4444-5555-6666-777777777777"  # stored as "username"
    sec = by_id["acme:addOnAccount:Splunk_TA_MS_Security/defender"]["properties"]
    assert sec["cloudEnvironment"] == "Global" and sec["authType"] == "client_secret"


def test_secrets_never_read():
    bundle, _, _ = _build()
    text = json.dumps(bundle)
    assert "real-looking-secret-should-not-appear" not in text
    assert "********" not in text
    for e in bundle["entities"]:
        if e["type"] == "addOnAccount":  # only identifiers; "client_secret" may be an auth type
            assert not [k for k in e["properties"] if "secret" in k.lower() or "token" in k.lower()]
    props = account_properties(
        "TA-MS-AAD", {"username": "u", "password": "p", "client_secret": "s"}
    )
    assert "p" not in props.values() and "s" not in props.values()


def test_inputs_name_add_on_service_and_account():
    _, by_id, edges = _build()
    o365 = by_id["acme:input:splunk_ta_o365/splunk_ta_o365_management_activity://exchange_audit"]
    ms = o365["properties"]["microsoft"]
    assert ms["addOn"] == "Splunk Add-on for Microsoft Office 365"
    assert ms["service"] == "Office 365 Management Activity (audit)"
    assert ms["account"] == "acme_tenant" and ms["settings"]["content_type"] == "Audit.Exchange"
    assert (o365["id"], "acme:addOnAccount:splunk_ta_o365/acme_tenant", "uses") in edges
    signins = by_id["acme:input:TA-MS-AAD/MS_AAD_signins://signins"]
    assert signins["properties"]["microsoft"]["service"] == "Entra ID sign-ins"
    assert (signins["id"], "acme:addOnAccount:TA-MS-AAD/aad_reader", "uses") in edges
    defender = by_id[
        "acme:input:Splunk_TA_MS_Security/microsoft_365_defender_endpoint_incidents://incidents"
    ]
    assert defender["properties"]["microsoft"]["service"] == "Microsoft 365 Defender incidents"
    eh = by_id["acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_event_hub://prod_signins"]
    assert (
        eh["id"],
        "acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app",
        "uses",
    ) in edges


def test_service_names():
    for kind, service in [
        ("o365_graph_api_teams", "Teams usage reports"),
        ("splunk_ta_o365_msg_trace", "Exchange Online message trace"),
        ("o365_cloud_application_security", "Defender for Cloud Apps"),
        ("MS_AAD_identity_protection", "Entra ID Identity Protection"),
        ("azure_reservation_recommendation", "Azure reservation recommendations"),
        ("microsoft_defender_endpoint_atp_alerts", "Defender for Endpoint alerts"),
        ("microsoft_defender_threat_intelligence_datasets", "Defender Threat Intelligence"),
        ("mscs_azure_kql", "Log Analytics (KQL)"),
    ]:
        assert microsoft_input(kind, None, {})["service"] == service, kind


RG = "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_resource://ACME_RG_Production"
SUB = "9a8b7c6d-1111-2222-3333-444455556666"


def test_resource_graph_input_query_tables_and_account():
    bundle, by_id, edges = _build()
    rg = by_id[RG]
    p = rg["properties"]
    ms = p["microsoft"]
    assert ms["service"] == "Azure Resource Graph" and ms["account"] == "prod_app"
    assert ms["resourceGraphTables"] == ["resourcechanges", "healthresourcechanges"]
    assert ms["resourceGraphQuery"].startswith("resourcechanges | union healthresourcechanges")
    assert p["index"] == "main" and p["interval"] == "944"
    # Who wrote it is a setting name only.
    assert "author" in p["settingNames"] and "wilma.example" not in json.dumps(rg)
    assert (RG, "acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app", "uses") in edges
    assert (RG, f"acme:azureTenant:{TENANT}", "uses") in edges  # through its account
    assert (RG, "acme:index:main", "feeds") in edges
    # Public: no subscription id, in the settings or in the query.
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    rg_public = next(e for e in public["entities"] if e["name"].endswith("ACME_RG_Production"))
    assert SUB not in json.dumps(rg_public)
    assert '== "<id>"' in rg_public["properties"]["microsoft"]["resourceGraphQuery"]


def test_activity_log_input_start_time_and_no_author_address():
    bundle, by_id, edges = _build()
    audit = by_id[
        "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_audit://ACME_Audit_Production"
    ]
    ms = audit["properties"]["microsoft"]
    assert ms["service"] == "Azure activity log" and ms["account"] == "prod_app"
    assert ms["startTime"] == "2026-04-06T09:00:32+00:00"
    assert ms["settings"]["subscription_id"] == "7a6b5c4d-2222-3333-4444-555566667777"
    assert (audit["id"], f"acme:azureTenant:{TENANT}", "uses") in edges  # through its account
    # The author's address is in no object, relationship or report.
    assert "wilma@corp.example" not in json.dumps(bundle)
    assert (
        microsoft_input("mscs_azure_audit", None, {"start_time": "not a date"}).get("startTime")
        is None
    )


def test_azure_subscriptions_are_objects_with_their_inputs_and_tenant():
    bundle, by_id, edges = _build()
    rg_sub, audit_sub = SUB, "7a6b5c4d-2222-3333-4444-555566667777"
    audit = "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_audit://ACME_Audit_Production"
    for sub_id, inp in ((rg_sub, RG), (audit_sub, audit)):
        sid = f"acme:azureSubscription:{sub_id}"
        s = by_id[sid]
        assert s["displayName"] == f"Azure subscription {sub_id}"
        assert s["name"] == sub_id and "subscriptionId" not in s["properties"]
        assert s["properties"]["addOns"] == ["Splunk Add-on for Microsoft Cloud Services"]
        assert (inp, sid, "uses") in edges
        # The tenant of the inputs' account.
        assert (sid, f"acme:azureTenant:{TENANT}", "memberOf") in edges
    inferred = {
        (x["from"], x["to"]): x.get("origin") for x in bundle["edges"] if x["type"] == "memberOf"
    }
    assert inferred[(f"acme:azureSubscription:{rg_sub}", f"acme:azureTenant:{TENANT}")] == (
        "inferred"
    )
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    text = json.dumps(public)
    assert rg_sub not in text and audit_sub not in text
    subs = [e for e in public["entities"] if e["type"] == "azureSubscription"]
    assert len(subs) == 2 and all("subscriptionId" not in e["properties"] for e in subs)
    # Its relationships survive with the pseudonyms.
    ids = {e["id"] for e in subs}
    assert sum(1 for x in public["edges"] if x["to"] in ids and x["type"] == "uses") == 2


def test_subscription_ids_that_are_not_ids_make_no_object():
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.connectors.splunk.microsoft import link_subscriptions
    from delvecat_ingest.model import ExtractResult

    out = ExtractResult()
    ctx = Ctx(FixtureTransport(FIXTURE), "acme")
    n = link_subscriptions(ctx, out, "x", "$sub$, AAAAAAAA-1111-2222-3333-444444444444,,x")
    assert n == 1 and out.entities[0]["name"] == "aaaaaaaa-1111-2222-3333-444444444444"


def test_resource_graph_query_text_and_tables():
    q = resource_graph_query(
        "Resources | where id =~ '/subscriptions/abc/resourceGroups/rg1/providers/x' "
        "and tags.owner == 'a@b.example' and secret='s3cr3t'"
    )
    assert q == (
        "Resources | where id =~ '<resource id>' and tags.owner == '<email>' "
        "and secret='<redacted>'"
    )
    assert resource_graph_query("  ") is None
    for text, tables in [
        (
            "Resources | join kind=leftouter (ResourceContainers | project a) on a",
            ["resources", "resourcecontainers"],
        ),
        (
            "union withsource=T kind=outer Resources, (AdvisorResources), securityresources",
            ["resources", "advisorresources", "securityresources"],
        ),
        (
            "let x = 1; Resources | lookup (resourcecontainers | project a) on a",
            ["resources", "resourcecontainers"],
        ),
        (
            "Resources | join kind=leftouter ResourceContainers on subscriptionId",
            ["resources", "resourcecontainers"],
        ),
        (
            "Resources | join hint.strategy=broadcast ResourceContainers on tolower(id)",
            ["resources", "resourcecontainers"],
        ),
        ("// all virtual machines\nResources | where type =~ 'vm'", ["resources"]),
        (
            "let a = Resources | where x; a | union ResourceContainers",
            ["resources", "resourcecontainers"],
        ),
        (None, []),
    ]:
        assert resource_graph_tables(text) == tables, text
    # An Azure resource input reads what its resource_type names.
    kind = "mscs_azure_resource"
    assert microsoft_input(kind, None, {"resource_type": "resource_graph"})["service"] == (
        "Azure Resource Graph"
    )
    assert microsoft_input(kind, None, {"resource_type": "virtual_network"})["service"] == (
        "Azure virtual networks"
    )
    assert microsoft_input(kind, None, {})["service"] == "Azure resources"


class NoAddOns(FixtureTransport):
    def get(self, path, params=None):
        if any(
            a in path
            for a in ("ta_mscs_azureaccount", "o365_tenants", "AAD_account", "Security_account")
        ):
            raise EndpointNotFound(path)
        return super().get(path, params)


def test_skipped_without_microsoft_add_ons_and_public_profile():
    bundle, _, _ = _build(NoAddOns(FIXTURE))
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["splunk.microsoftAccounts"] == "skipped"
    bundle, _, _ = _build()
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    text = json.dumps(public)
    assert TENANT not in text and "11111111-2222-3333-4444-555555555555" not in text


def test_accounts_hash_only_the_values_the_catalog_stores():
    from delvecat_ingest.connectors.splunk.microsoft import ACCOUNT_KEEP
    from delvecat_ingest.fingerprint import fingerprint

    _, by_id, _ = _build()
    fp = by_id["acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app"].get("fingerprint")
    assert fp and fp["v"] >= 2
    # An unlisted setting counts by name only: its value changes nothing; a stored one does.
    stored = {"tenant_id"} & set(ACCOUNT_KEEP)
    base = {"tenant_id": "t1", "proxy_host": "a.example"}
    same = fingerprint("addOnAccount", {**base, "proxy_host": "b.example"}, values=stored)
    assert fingerprint("addOnAccount", base, values=stored) == same
    other = fingerprint("addOnAccount", {**base, "tenant_id": "t2"}, values=stored)
    assert stored and other != same


def test_inputs_and_accounts_use_their_entra_tenant():
    bundle, by_id, edges = _build()
    tenant = f"acme:azureTenant:{TENANT}"
    t = by_id[tenant]
    assert t["type"] == "azureTenant" and t["name"] == TENANT
    assert t["properties"]["tenantId"] == TENANT
    assert "Splunk Add-on for Microsoft Cloud Services" in t["properties"]["addOns"]
    account = "acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app"
    assert (account, tenant, "uses") in edges
    # The Event Hub input names its tenant itself; and every input reading with the
    # account uses the account's tenant (inferred), so each Microsoft Cloud Services
    # input is linked to its tenant.
    eh = "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_event_hub://prod_signins"
    assert (eh, tenant, "uses") in edges
    for x in bundle["edges"]:
        if x["type"] == "uses" and x["to"] == account and by_id[x["from"]]["type"] == "input":
            assert (x["from"], tenant, "uses") in edges
    # A public catalog names no tenant: a pseudonym instead.
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    tenants = [e for e in public["entities"] if e["type"] == "azureTenant"]
    assert tenants and all(e["name"].startswith("tenant-") for e in tenants)
    assert TENANT not in json.dumps(public)


def test_tenant_via_account_only_adds_missing_links():
    from delvecat_ingest.connectors.splunk.microsoft import tenant_via_account

    ents = [
        {"id": "i1", "type": "input"},
        {"id": "i2", "type": "input"},
        {"id": "a", "type": "addOnAccount"},
        {"id": "t", "type": "azureTenant"},
    ]
    edges = [
        {"from": "i1", "to": "a", "type": "uses"},
        {"from": "i2", "to": "a", "type": "uses"},
        {"from": "i2", "to": "t", "type": "uses"},
        {"from": "a", "to": "t", "type": "uses"},
    ]
    assert tenant_via_account(ents, edges) == [
        {"from": "i1", "to": "t", "type": "uses", "origin": "inferred"}
    ]


def test_every_subscription_an_input_names_is_kept_and_linked():
    from delvecat_ingest.connectors.splunk.microsoft import subscription_ids

    a, b, c, d = (f"{n}{n}{n}{n}{n}{n}{n}{n}-1111-2222-3333-444455556666" for n in "abcd")
    settings = {
        "subscription_id": f"{a.upper()}, {b}",
        "subscription_ids": f"{b};{c}",
        "resource_group_list": f"/subscriptions/{d}/resourceGroups/rg1",
        "resource_graph_query": (
            f"resources | where subscriptionId in~ ('{a}', '{c}') | where id != '{d}x'"
        ),
        "client_secret": f"/subscriptions/{'e' * 8}-1111-2222-3333-444455556666",
        "author": "nobody",
    }
    assert subscription_ids(settings) == [a, b, c, d]
    # Only ids: a placeholder names none.
    assert subscription_ids({"subscription_id": "$sub$", "prefix": "/subscriptions/x"}) == []
    ms = microsoft_input("mscs_azure_resource", "Splunk_TA_microsoft-cloudservices", settings)
    assert ms["subscriptionIds"] == [a, b, c, d]
    # Built: on the input, and each one an object it uses; searchable on the input.
    bundle, by_id, edges = _build()
    audit = "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_audit://ACME_Audit_Production"
    audit_sub = "7a6b5c4d-2222-3333-4444-555566667777"
    assert by_id[audit]["properties"]["microsoft"]["subscriptionIds"] == [audit_sub]
    assert by_id[RG]["properties"]["microsoft"]["subscriptionIds"] == [SUB]
    # Public: dropped from the input.
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    assert audit_sub not in json.dumps(public)


MSCS = "acme:input:Splunk_TA_microsoft-cloudservices/"


def test_cloud_services_inputs_from_the_add_on_handlers():
    bundle, by_id, edges = _build()
    # Kinds /services/data/modular-inputs does not list: the add-on's handlers give them.
    kql = by_id[MSCS + "mscs_azure_kql://acme_law_heartbeat"]["properties"]
    assert kql["kind"] == "mscs_azure_kql" and kql["modular"] is True
    assert kql["microsoft"]["service"] == "Log Analytics (KQL)"
    assert kql["microsoft"]["settings"] == {"workspace_id": "aa11bb22-cc33-dd44-ee55-ff6677889900"}
    assert "client_secret" in kql["settingNames"] and "kql_query" in kql["settingNames"]
    assert (
        MSCS + "mscs_azure_kql://acme_law_heartbeat",
        "acme:addOnAccount:Splunk_TA_microsoft-cloudservices/prod_app",
        "uses",
    ) in edges
    assert (MSCS + "mscs_azure_kql://acme_law_heartbeat", "acme:index:main", "feeds") in edges
    blob = by_id[MSCS + "mscs_storage_blob://acme_blob_flowlogs"]
    assert blob["disabled"] is True
    assert blob["properties"]["microsoft"]["service"] == "Azure Storage (Blob)"
    assert blob["properties"]["microsoft"]["settings"]["container_name"].startswith("insights-logs")
    # One the inputs endpoint gave already is not added twice.
    assert sum(e["name"] == "mscs_azure_event_hub://prod_signins" for e in bundle["entities"]) == 1
    text = json.dumps(bundle)
    assert "******" not in text and "Heartbeat | take 10" not in text


class InputsForbidden(FixtureTransport):
    def get(self, path, params=None):
        if path.endswith("/data/inputs/mscs_azure_event_hub"):
            raise EndpointForbidden(path)
        return super().get(path, params)


def test_cloud_services_inputs_when_the_inputs_endpoint_is_forbidden():
    bundle, by_id, _ = _build(InputsForbidden(FIXTURE))
    eh = by_id[MSCS + "mscs_azure_event_hub://prod_signins"]["properties"]
    assert eh["microsoft"]["service"] == "Event Hubs" and eh["microsoft"]["account"] == "prod_app"
    # Read from the add-on instead: the part is not partial.
    report = {r["connector"]: r["status"] for r in bundle["ingestionReport"]}
    assert report["splunk.modularInputs"] == "ok"


def test_tenant_services_lists_enabled_inputs_directly_and_through_accounts():
    from delvecat_ingest.connectors.splunk.microsoft import tenant_services

    t = {"id": "t", "type": "azureTenant", "name": "t", "properties": {}}
    ms = lambda svc: {"microsoft": {"service": svc}}  # noqa: E731
    ents = [
        t,
        {"id": "i1", "type": "input", "name": "a", "properties": ms("Entra ID sign-ins")},
        {"id": "i2", "type": "input", "name": "b", "properties": ms("Defender for Cloud")},
        {
            "id": "i3",
            "type": "input",
            "name": "c",
            "disabled": True,
            "properties": ms("Azure activity log"),
        },
        {"id": "i4", "type": "input", "name": "d", "properties": {}},
    ]
    edges = [{"from": i, "to": "t", "type": "uses"} for i in ("i1", "i2", "i3", "i4")]
    assert tenant_services(ents, edges) == 1
    assert t["properties"]["collectedServices"] == ["Defender for Cloud", "Entra ID sign-ins"]


def test_fixture_tenant_records_collected_services():
    from pathlib import Path

    from delvecat_ingest.inapp import build_here
    from delvecat_ingest.transport import FixtureTransport

    b = build_here(FixtureTransport(Path("tests/fixtures/splunk-9.4-dev")), "acme")
    (t,) = [e for e in b["entities"] if e["type"] == "azureTenant"]
    assert "Entra ID sign-ins" in t["properties"]["collectedServices"]


def test_addon_errors_go_on_their_inputs_without_file_names():
    from pathlib import Path

    from delvecat_ingest.inapp import build_here
    from delvecat_ingest.transport import FixtureTransport

    b = build_here(FixtureTransport(Path("tests/fixtures/splunk-9.4-dev")), "acme")
    by_name = {e["name"]: e for e in b["entities"] if e["type"] == "input"}
    hub = by_name["mscs_azure_event_hub://prod_signins"]
    errs = hub["properties"]["observed"]["addOnErrors"]
    assert errs["eventHub"]["errors"] == 42 and errs["throttled"]["errors"] == 3
    check = next(c for c in hub["health"]["checks"] if c["check"] == "addOnErrors")
    assert check["status"] == "warning" and "Event Hub checkpoint" in check["message"]
    o365 = by_name["splunk_ta_o365_management_activity://exchange_audit"]
    check = next(c for c in o365["health"]["checks"] if c["check"] == "addOnErrors")
    assert check["status"] == "critical" and "authentication" in check["message"]

    # By input type: the audit file to the one audit input, TA-MS-AAD's to sign-ins; the
    # only Microsoft Security input takes its add-on's file.
    def kinds(name: str) -> dict[str, int]:
        o = by_name[name]["properties"]["observed"]["addOnErrors"]
        return {k: a["errors"] for k, a in o.items()}

    assert kinds("mscs_azure_audit://ACME_Audit_Production") == {"permission": 5}
    assert kinds("MS_AAD_signins://signins") == {"throttled": 9}
    assert kinds("microsoft_365_defender_endpoint_incidents://incidents") == {"network": 4}
    assert "addOnErrors" not in (
        by_name["mscs_azure_resource://ACME_RG_Production"]["properties"].get("observed") or {}
    )
    # Unmatched (no metrics input; an input the lines name but not catalogued): on the
    # instance, by add-on; bad file names and kinds dropped.
    inst = next(e for e in b["entities"] if e["type"] == "instance")
    assert inst["properties"]["observed"]["addOnErrors"] == {
        "Splunk Add-on for Microsoft Cloud Services": {
            "network": {"errors": 7, "hosts": 2, "last": "2025-11-25T00:20:00Z"}
        },
        "Splunk Add-on for Microsoft Office 365": {
            "other": {"errors": 2, "hosts": 1, "last": "2025-11-25T00:20:00Z"}
        },
    }
    text = str(b)
    assert ".log" not in text.split("addOnErrors", 1)[1][:2000]
    assert "gone_input" not in text and "msAddOnErrors" not in text


def test_addon_error_files_and_lines_read_as_the_add_ons_write_them():
    from delvecat_ingest.connectors.splunk import usage

    assert usage.ms_add_on_of("splunk_ta_microsoft_cloudservices_mscs_azure_event_hub_x.log")
    assert usage.ms_add_on_of("splunk_ta_microsoft-cloudservices_azure_audit.log")
    assert usage.ms_add_on_of("Splunk_TA_MS_Security_Incidents.log").endswith("Security")
    assert usage.ms_add_on_of("ta-ms-aad_MS_AAD_user.log").endswith("Azure")
    assert usage.ms_add_on_of("worker.log", "splunk:ta:o365:log").endswith("Office 365")
    assert usage.ms_add_on_of("other_app.log", "other") is None
    import re

    # The level as the add-ons write it, and never the word "level" itself.
    rex = re.compile(usage.MS_LEVEL_RE.replace("(?<lvl>", "(?P<lvl>"))
    for line, lvl in [
        ("2025-01-01 00:00:00,123 level=ERROR pid=1 tid=T logger=x pos=a.py:b:401 | m", "ERROR"),
        ("2025-01-01 00:00:00,123 log_level=ERROR pid=1 tid=T file=a.py:b:1 | m", "ERROR"),
        ("2025-01-01 00:00:00,123 ERROR pid=1 tid=T file=a.py:b:1 | m", "ERROR"),
        ("2025-01-01 00:00:00,123 level=INFO pid=1 | ERROR in the message", "INFO"),
    ]:
        assert rex.match(line)["lvl"] == lvl
    # HTTP statuses only as statuses, not source line numbers.
    http = re.compile("(?i)" + usage._HTTP.replace("\\\\", "\\") + r"401\b")
    assert http.search("exception=401:{...}") and http.search("Status code: 401")
    assert http.search("requests.exceptions.HTTPError: 401 Client Error")
    assert not http.search("file=base_modinput.py:log_error:401 | x")
    assert not http.search("pos=a.py:run:401 | x")


def test_events_per_event_hub_go_on_the_inputs_that_read_them():
    from pathlib import Path

    from delvecat_ingest.inapp import build_here
    from delvecat_ingest.transport import FixtureTransport

    b = build_here(FixtureTransport(Path("tests/fixtures/splunk-9.4-dev")), "acme")
    hub = next(e for e in b["entities"] if e["name"] == "mscs_azure_event_hub://prod_signins")
    o = hub["properties"]["observed"]
    # Its hub's events naming no consumer group (it does not ask for one in the source);
    # those of another group, a hub nobody reads and a malformed source are not its.
    assert o["eventCount"] == 2000
    assert o["dailyEvents"]["counts"][-2:] == [1200, 800]
    assert o["lastSeen"] == "2025-11-25T05:53:20Z"
    assert "eventHubShared" not in o
    text = str(b)
    assert "eventHubData" not in text and "nobody-reads" not in text


def test_event_hub_inputs_that_name_their_group_get_its_events():
    from delvecat_ingest.health import attach_event_hub_data

    def inp(name: str, cg: str | None = None, flags: str | None = None) -> dict:
        st = {"event_hub_namespace": "ns.servicebus.windows.net", "event_hub_name": "h"}
        if cg:
            st["consumer_group"] = cg
        if flags:
            st["event_format_flags"] = flags
        return {
            "id": name,
            "type": "input",
            "name": f"mscs_azure_event_hub://{name}",
            "instance": "i",
            "properties": {"microsoft": {"settings": st}},
        }

    def d(n: int, cg: str | None = None) -> dict:
        return {
            "namespace": "ns",
            "hub": "h",
            **({"consumerGroup": cg} if cg else {}),
            "eventCount": n,
            "dailyEvents": {"start": "2025-01-01", "counts": [n]},
        }

    a, b, c, g = inp("a"), inp("b"), inp("c", "Splunk", "4"), inp("g", "$Default", "6")
    inst = {"id": "i", "properties": {"eventHubData": [d(10), d(3, "splunk"), d(7, "$default")]}}
    assert attach_event_hub_data([a, b, c, g], [inst]) == 4
    obs = {e["id"]: e["properties"]["observed"] for e in (a, b, c, g)}
    assert obs["a"]["eventCount"] == obs["b"]["eventCount"] == 10
    assert obs["a"]["eventHubShared"] and obs["b"]["eventHubShared"]
    assert obs["c"] == {"eventCount": 3, "dailyEvents": {"start": "2025-01-01", "counts": [3]}}
    assert obs["g"]["eventCount"] == 7
    assert "eventHubData" not in inst["properties"]
