"""File filters of batch inputs and event filters of Windows event log inputs (inputs.conf
whitelist and blacklist, and their numbered forms)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors.splunk import data
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc)


def _entry(name, content, app="TA-win"):
    return {
        "name": name,
        "content": content,
        "acl": {"app": app, "owner": "nobody", "sharing": "app"},
    }


STANZAS = [
    _entry(
        "WinEventLog://Security",
        {
            "index": "wineventlog",
            "whitelist": "4624,4625",
            "blacklist2": 'EventCode="4662" Message="Object Type:(?!\\s*groupPolicyContainer)"',
            "blacklist1": 'EventCode="4688" User="ACME\\\\svc_backup"',
            "blacklist": "5156",
            "whitelist3": 'EventCode="4740" Message="ops@acme.example"',
            "renderXml": "true",
        },
    ),
    _entry(
        "batch:///var/spool/drop",
        {
            "index": "main",
            "whitelist": "\\.csv$",
            "blacklist": "\\.tmp$",
            "move_policy": "sinkhole",
        },
        "search",
    ),
]


class Mem:
    def get(self, path, params=None):
        if path != f"{data.NS}/configs/conf-inputs":
            raise EndpointNotFound(path)
        return {"entry": STANZAS}


def _build():
    out = ExtractResult()
    data.extract_conf_inputs(Ctx(Mem(), "w"), out)
    b = assemble([{"id": "w", "name": "w", "kind": "splunkEnterprise"}], out, NOW)
    return b, {e["name"]: e for e in b["entities"]}


def test_windows_event_filters_in_splunk_order_without_emails():
    _, by = _build()
    f = by["WinEventLog://Security"]["properties"]["eventFilters"]
    assert f["whitelist"] == ["4624,4625", 'EventCode="4740" Message="<user>"']
    assert f["blacklist"] == [
        "5156",
        'EventCode="4688" User="ACME\\\\svc_backup"',
        'EventCode="4662" Message="Object Type:(?!\\s*groupPolicyContainer)"',
    ]
    assert "acme.example" not in json.dumps(f)


def test_batch_file_filters():
    _, by = _build()
    p = by["batch:///var/spool/drop"]["properties"]
    assert (p["whitelist"], p["blacklist"]) == ("\\.csv$", "\\.tmp$")


def test_public_profile_drops_filters_naming_accounts():
    b, _ = _build()
    redact_bundle(b, load_profile("public"), salt="t")
    win = next(e for e in b["entities"] if e["properties"].get("kind") == "WinEventLog")
    f = win["properties"]["eventFilters"]
    assert "svc_backup" not in json.dumps(b)
    assert f["blacklist"] == [
        "5156",
        'EventCode="4662" Message="Object Type:(?!\\s*groupPolicyContainer)"',
    ]
    assert f["whitelist"] == ["4624,4625", 'EventCode="4740" Message="<user>"']
