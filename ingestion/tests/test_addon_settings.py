"""Add-on settings a build keeps the values of (Options.addon_settings): from the add-on's
modular inputs, account stanzas and settings stanzas; never secrets, email addresses or
masked values; URLs without credentials or query."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors.splunk import data
from delvecat_ingest.connectors.splunk.common import Ctx, Options, parse_addon_settings
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc)
IVANTI, MERAKI = "ivanti_neurons_mdm", "Splunk_TA_cisco_meraki"


def _entry(name, content, app):
    return {
        "name": name,
        "content": content,
        "acl": {"app": app, "owner": "nobody", "sharing": "app"},
    }


ROUTES = {
    "/services/data/modular-inputs": [
        _entry("ivanti_neurons_mdm_devices", {"title": "Ivanti devices"}, IVANTI),
        _entry("cisco_meraki_devices", {"title": "Meraki devices"}, MERAKI),
    ],
    "/servicesNS/-/-/data/inputs/ivanti_neurons_mdm_devices": [
        _entry(
            "prod",
            {
                "account": "ivanti_prod",
                "devices_index": "mdm_devices",
                "app_inventory_index": "mdm_apps",
                "audit_trails_index": "mdm_audit",
                "index_data": "1",
                "index": "mdm",
                "api_token": "never-store-me",
            },
            IVANTI,
        ),
    ],
    "/servicesNS/-/-/data/inputs/cisco_meraki_devices": [
        _entry(
            "meraki",
            {"organization_name": "Acme Org", "index": "meraki", "api_key": "nope"},
            MERAKI,
        ),
    ],
    f"/servicesNS/nobody/{IVANTI}/configs/conf-{IVANTI}_account": [
        _entry(
            "ivanti_prod",
            {
                "admin_url": "https://svc:hunter2@ivanti.example.com:8443/admin?token=abc#x",
                "username": "svc_splunk",
                "password": "********",
            },
            IVANTI,
        ),
        _entry(
            "ivanti_test",
            {"admin_url": "https://test.example.com", "username": "jane@corp.example"},
            IVANTI,
        ),
    ],
    f"/servicesNS/nobody/{IVANTI}/configs/conf-{IVANTI}_settings": [
        _entry("additional_parameters", {"index_data": "true", "client_secret": "nope"}, IVANTI),
        _entry("logging", {"loglevel": "INFO"}, IVANTI),
    ],
}


class Mem:
    def get(self, path, params=None):
        if path not in ROUTES:
            raise EndpointNotFound(path)
        return {"entry": ROUTES[path]}


def build(options=None):
    out = ExtractResult()
    data.extract_modular_inputs(Ctx(Mem(), "sh", options or Options()), out)
    b = assemble([{"id": "sh", "name": "sh", "kind": "splunkEnterprise"}], out, NOW)
    return {e["id"]: e for e in b["entities"]}, b


def test_keeps_the_settings_asked_for_and_nothing_else():
    by_id, b = build()
    inp = by_id[f"sh:input:{IVANTI}/ivanti_neurons_mdm_devices://prod"]["properties"]
    assert inp["addOnSettings"] == {
        "app_inventory_index": "mdm_apps",
        "audit_trails_index": "mdm_audit",
        "devices_index": "mdm_devices",
        "index_data": "1",
    }
    acct = by_id[f"sh:addOnAccount:{IVANTI}/ivanti_prod"]["properties"]
    # The URL without its user, password, query or fragment.
    assert acct["addOnSettings"] == {
        "admin_url": "https://ivanti.example.com:8443/admin",
        "username": "svc_splunk",
    }
    # An email address as a user name is not kept.
    assert by_id[f"sh:addOnAccount:{IVANTI}/ivanti_test"]["properties"]["addOnSettings"] == {
        "admin_url": "https://test.example.com"
    }
    st = by_id[f"sh:addOnAccount:{IVANTI}/settings: additional_parameters"]["properties"]
    assert st == {
        "addOn": IVANTI,
        "accountKind": "settings",
        "addOnSettings": {"index_data": "true"},
    }
    assert f"sh:addOnAccount:{IVANTI}/settings: logging" not in by_id  # nothing asked for there
    meraki = by_id[f"sh:input:{MERAKI}/cisco_meraki_devices://meraki"]["properties"]
    assert meraki["addOnSettings"] == {"organization_name": "Acme Org"}
    text = json.dumps(b)
    for secret in (
        "hunter2",
        "token=abc",
        "never-store-me",
        "jane@corp.example",
        "client_secret",
        "nope",
        "********",
    ):
        assert secret not in text, secret


def test_secrets_are_never_kept_even_when_asked_for():
    opts = Options(
        addon_settings={IVANTI: ("password", "api_token", "devices_index"), MERAKI: ("api_key",)}
    )
    by_id, b = build(opts)
    assert by_id[f"sh:input:{IVANTI}/ivanti_neurons_mdm_devices://prod"]["properties"][
        "addOnSettings"
    ] == {"devices_index": "mdm_devices"}
    assert "addOnSettings" not in by_id[f"sh:input:{MERAKI}/cisco_meraki_devices://meraki"][
        "properties"
    ] or not by_id[f"sh:input:{MERAKI}/cisco_meraki_devices://meraki"]["properties"].get(
        "addOnSettings"
    )
    assert "never-store-me" not in json.dumps(b) and "nope" not in json.dumps(b)


def test_other_add_ons_keep_no_values_and_the_list_can_be_given():
    by_id, _ = build(Options(addon_settings={}))
    assert not by_id[f"sh:input:{IVANTI}/ivanti_neurons_mdm_devices://prod"]["properties"].get(
        "addOnSettings"
    )
    assert parse_addon_settings(
        "ivanti_neurons_mdm:admin_url, username; Splunk_TA_cisco_meraki:organization_name"
    ) == {
        "ivanti_neurons_mdm": ("admin_url", "username"),
        "Splunk_TA_cisco_meraki": ("organization_name",),
    }
    assert parse_addon_settings("") == {}
    assert parse_addon_settings(None) is None


def test_public_profile_drops_where_and_who():
    from delvecat_ingest.redaction import PROFILES, redact_bundle

    _, b = build()
    redact_bundle(b, PROFILES["public"], salt="s")
    text = json.dumps(b)
    for gone in ("ivanti.example.com", "test.example.com", "Acme Org", "svc_splunk"):
        assert gone not in text, gone


def test_meraki_inputs_take_their_sourcetype_from_the_add_on_reference():
    from delvecat_ingest.connectors.splunk.meraki import INPUTS, meraki_input

    by_id, b = build()
    inp = by_id[f"sh:input:{MERAKI}/cisco_meraki_devices://meraki"]
    p = inp["properties"]
    assert p["sourcetype"] == "meraki:devices" and p["sourcetypeFrom"] == "add-on reference"
    assert p["addOnInput"] == {
        "title": "Devices",
        "group": "Platform / Devices",
        "apiOperation": "getOrganizationDevices",
        "oauthScopes": ["dashboard:general:config:read"],
        "defaultInterval": "daily",
        "sinceVersion": "3.2",
    }
    # It feeds that sourcetype (linked once the sourcetype is in the catalog).
    out = ExtractResult()
    data.extract_modular_inputs(Ctx(Mem(), "sh"), out)
    feeds = [r for r in out.refs if r.edge_type == "feeds" and r.target.type == "sourcetype"]
    assert [r.target.name for r in feeds] == ["meraki:devices"]
    # The whole reference: 51 inputs, 43 writing data; found by kind or title.
    assert len(INPUTS) == 51 and sum(1 for i in INPUTS if i.sourcetype) == 43
    assert meraki_input("cisco_meraki_accesspoints").sourcetype == "meraki:accesspoints"
    assert meraki_input("cisco_meraki_webhook_logs").sourcetype == "meraki:webhooklogs:api"
    assert (
        meraki_input("anything", "Appliance VPN Stats").operation
        == "getOrganizationApplianceVpnStats"
    )
    assert meraki_input("cisco_meraki_webhook_testing").sourcetype is None  # configuration only
    assert meraki_input("cisco_meraki_unknown") is None
    # Other add-ons are not looked up.
    assert (
        "addOnInput"
        not in by_id[f"sh:input:{IVANTI}/ivanti_neurons_mdm_devices://prod"]["properties"]
    )


def test_stream_forwarder_keeps_where_it_takes_its_configuration_from():
    from delvecat_ingest.redaction import load_profile, redact_bundle

    app = "Splunk_TA_stream"
    ROUTES["/services/data/modular-inputs"].append(_entry("streamfwd", {"title": "Stream"}, app))
    ROUTES["/servicesNS/-/-/data/inputs/streamfwd"] = [
        _entry(
            "streamfwd",
            {
                "splunk_stream_app_location": "https://svc:pw@sh01.acme.local:8000/en-us/custom/splunk_app_stream/?k=1",
                "stream_forwarder_id": "",
                "sslVerifyServerCert": "false",
                "index": "_internal",
            },
            app,
        )
    ]
    try:
        by_id, b = build()
        p = by_id[f"sh:input:{app}/streamfwd://streamfwd"]["properties"]
        assert (
            p["streamAppLocation"] == "https://sh01.acme.local:8000/en-us/custom/splunk_app_stream/"
        )
        assert p["streamServer"] == "sh01.acme.local"
        assert "pw" not in json.dumps(p) and "k=1" not in json.dumps(p)
        redact_bundle(b, load_profile("public"), salt="t")
        assert "sh01.acme.local" not in json.dumps(b)
        p = {e["id"]: e for e in b["entities"]}[f"sh:input:{app}/streamfwd://streamfwd"][
            "properties"
        ]
        assert "streamAppLocation" not in p and p["streamServer"] != "sh01.acme.local"
    finally:
        ROUTES["/services/data/modular-inputs"].pop()
        ROUTES.pop("/servicesNS/-/-/data/inputs/streamfwd")
