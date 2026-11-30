"""The add-on account a modular input reads with (account = Account), linked to it."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors.splunk import data
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 11, 30, 3, 0, tzinfo=timezone.utc)
APP = "Splunk_TA_salesforce"


def _entry(name, content, app=APP):
    return {
        "name": name,
        "content": content,
        "acl": {"app": app, "owner": "nobody", "sharing": "app"},
    }


ROUTES = {
    "/services/data/modular-inputs": [_entry("sfdc_object", {"title": "Salesforce Object"})],
    "/servicesNS/-/-/data/inputs/sfdc_object": [
        _entry(
            "Account_object",
            {
                "account": "Account",
                "object": "Account",
                "index": "sfdc",
                "interval": "1200",
                "token": "never-store-token",
            },
        ),
        _entry("Users", {"account": "Account", "index": "sfdc"}),
        _entry(
            "Other", {"account": "jane@corp.example", "index": "sfdc"}
        ),  # an address: not a name
    ],
    f"/servicesNS/nobody/{APP}/configs/conf-splunk_ta_salesforce_account": [
        _entry(
            "Account",
            {
                "username": "integration@corp.example",
                "password": "******",
                "endpoint": "login.salesforce.com",
            },
        ),
        _entry("Sandbox", {"username": "x", "password": "******"}),
    ],
}


class Mem:
    def get(self, path, params=None):
        if path not in ROUTES:
            raise EndpointNotFound(path)
        return {"entry": ROUTES[path]}


def build():
    out = ExtractResult()
    data.extract_modular_inputs(Ctx(Mem(), "sh"), out)
    b = assemble([{"id": "sh", "name": "sh", "kind": "splunkEnterprise"}], out, NOW)
    return (
        {e["id"]: e for e in b["entities"]},
        {(x["from"], x["to"], x["type"]) for x in b["edges"]},
        b,
    )


def test_inputs_name_and_use_their_add_on_account():
    by_id, edges, b = build()
    inp = by_id[f"sh:input:{APP}/sfdc_object://Account_object"]
    assert inp["properties"]["account"] == "Account"
    acct = f"sh:addOnAccount:{APP}/Account"
    assert (inp["id"], acct, "uses") in edges
    assert (f"sh:input:{APP}/sfdc_object://Users", acct, "uses") in edges
    assert by_id[acct]["properties"] == {"addOn": APP, "accountKind": "account", "configured": True}
    # Every account the add-on has, used or not; never its settings.
    assert by_id[f"sh:addOnAccount:{APP}/Sandbox"]["properties"]["configured"] is True
    text = json.dumps(b)
    for secret in (
        "integration@corp.example",
        "login.salesforce.com",
        "never-store-token",
        "jane@corp.example",
    ):
        assert secret not in text
    assert "account" not in by_id[f"sh:input:{APP}/sfdc_object://Other"]["properties"]


def test_accounts_named_by_inputs_when_the_add_on_conf_cannot_be_read():
    saved = ROUTES.pop(f"/servicesNS/nobody/{APP}/configs/conf-splunk_ta_salesforce_account")
    try:
        by_id, edges, _ = build()
    finally:
        ROUTES[f"/servicesNS/nobody/{APP}/configs/conf-splunk_ta_salesforce_account"] = saved
    acct = by_id[f"sh:addOnAccount:{APP}/Account"]
    assert "configured" not in acct["properties"]  # not known
    assert f"sh:addOnAccount:{APP}/Sandbox" not in by_id


def test_input_accounts():
    f = data.input_accounts
    assert f({"account": "Account", "global_account": "prod", "service_account": "svc"}) == [
        "Account",
        "prod",
        "svc",
    ]
    assert f({"account": "a, b", "email_account": "x"}) == ["a", "b"]
    assert f({"account": "x@y.z", "account_key": "k"}) == []
