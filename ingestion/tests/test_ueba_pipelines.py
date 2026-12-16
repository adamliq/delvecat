"""UEBA in ES (DA-ESS-UEBA): detection data classes and the pipelines that fill them."""

from __future__ import annotations

import json
from pathlib import Path

from delvecat_ingest.connectors.enterprise_security import (
    extract_ueba_classes,
    extract_ueba_pipelines,
    ueba_mapped_fields,
)
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
AUTH = "acme:uebaPipeline:Authentication (default)"


def test_mapped_fields_from_eval_and_null():
    spl = (
        'datamodel Authentication Authentication flat\n| eval class_name="Authentication"\n'
        '| eval status=case(\n    a==1, "x",\n    true(), null())\n| eval user__email_addr=null()\n'
        "``` TESTING ONLY\n| eval hidden=1 ```\n| fields class_name"
    )
    assert ueba_mapped_fields(spl) == {
        "class_name": True,
        "status": True,
        "user__email_addr": False,
    }


def test_classes_and_pipelines_from_the_recording():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    edges = {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    classes = sorted(e["name"] for e in bundle["entities"] if e["type"] == "uebaDataClass")
    assert classes == ["Authentication", "Base Printer", "Base USB", "Email Activity",
                       "Network Activity", "Process Activity"]  # fmt: skip
    auth_class = by_id["acme:uebaDataClass:Authentication"]["properties"]
    assert auth_class["ocsfClassUid"] == 3002 and auth_class["ocsfVersion"] == "1.8.0"
    assert (auth_class["requiredAttributes"], auth_class["recommendedAttributes"]) == (28, 35)
    assert {"name": "device__ip", "requirement": "required", "type": "ip"} in auth_class[
        "attributes"
    ]
    assert by_id["acme:uebaDataClass:Email Activity"]["properties"]["supportedPlatforms"] == [
        "splunkd-cloud"
    ]
    p = by_id[AUTH]["properties"]
    assert by_id[AUTH]["disabled"] is True and p["status"] == "inactive"
    assert p["pipelineId"] == "f0b5f6ee-d850-4ca5-8996-7069065da578"
    assert p["sourceMacro"] == "ueba_udd_cim_map_authentication"
    assert p["materializedSearches"] == [
        "UEBA Pipeline - Authentication - f0b5f6ee-d850-4ca5-8996-7069065da578 - Summary Gen 1"
    ]
    assert p["spl"].startswith("datamodel Authentication Authentication flat")
    assert (p["requiredMapped"], p["requiredTotal"]) == (23, 28)
    assert p["requiredMissing"] == [
        "actor__user__email_addr",
        "device__mac",
        "logon_process__name",
        "session__is_vpn",
        "user__email_addr",
    ]
    assert (AUTH, "acme:uebaDataClass:Authentication", "mapsTo") in edges
    assert (AUTH, "acme:dataModel:Splunk_SA_CIM/Authentication", "reads") in edges
    # A pipeline without a detail answer keeps what the list gives.
    usb = by_id["acme:uebaPipeline:Base USB (default)"]["properties"]
    assert usb["macro"] == "ueba_udd_cim_map_usb_activity" and "spl" not in usb
    assert (
        "acme:uebaPipeline:Base USB (default)",
        "acme:uebaDataClass:Base USB",
        "mapsTo",
    ) in edges


class _Answers:
    def __init__(self, answers):
        self.answers = answers

    def get(self, path, params=None):
        if path not in self.answers:
            raise EndpointNotFound(path)
        return self.answers[path]


def test_emails_and_credentials_are_not_kept():
    base = "/servicesNS/nobody/DA-ESS-UEBA/v1"
    t = _Answers({
        f"{base}/udd-classes": [],
        f"{base}/udd-pipelines": [
            {"pipeline_id": "a", "name": "Mine", "udd_classname": "Authentication",
             "author": "ann@acme.example", "status": "active"},
            {"pipeline_id": "b", "name": "Keyed", "author": "bob"},
        ],
        f"{base}/udd-pipelines/a": {"macro_spl": "search index=x owner=ann@acme.example"},
        f"{base}/udd-pipelines/b": {"macro_spl": "search index=x password=hunter2"},
    })  # fmt: skip
    out = ExtractResult()
    ctx = Ctx(t, "acme")
    extract_ueba_classes(ctx, out)
    extract_ueba_pipelines(ctx, out)
    p = {e["name"]: e for e in out.entities}
    assert p["Mine"]["properties"]["author"] == "<user>"
    assert "disabled" not in p["Mine"] or p["Mine"]["disabled"] is False
    assert "ann@acme.example" not in json.dumps(out.entities)
    assert "spl" not in p["Keyed"]["properties"] and p["Keyed"]["properties"]["splNotKept"] is True
    assert "hunter2" not in json.dumps(out.entities)
