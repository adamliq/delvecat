"""An Event Hub input's calculated_source, and its link to the source its events carry."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.connectors.splunk.microsoft import event_hub_source, microsoft_input
from delvecat_ingest.inapp import build_here
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
EH = "acme:input:Splunk_TA_microsoft-cloudservices/mscs_azure_event_hub://prod_signins"
SOURCE = "eventhub://acme-eh.servicebus.windows.net/aad-signins;"


def test_event_hub_source_is_lower_case_namespace_and_hub_with_a_semicolon():
    c = {
        "event_hub_namespace": "EHN-AUC1-TEST-Logshipping.servicebus.windows.net",
        "event_hub_name": "testhub",
    }
    ms = microsoft_input("mscs_azure_event_hub", "Splunk_TA_microsoft-cloudservices", c)
    assert event_hub_source("mscs_azure_event_hub", ms) == (
        "eventhub://ehn-auc1-test-logshipping.servicebus.windows.net/testhub;"
    )
    assert (
        event_hub_source(
            "mscs_azure_event_hub",
            microsoft_input(
                "mscs_azure_event_hub", "Splunk_TA_microsoft-cloudservices", {"event_hub_name": "x"}
            ),
        )
        is None
    )
    assert event_hub_source("mscs_storage_blob", ms) is None  # only Event Hub inputs
    assert event_hub_source("mscs_azure_event_hub", None) is None


def test_event_hub_input_feeds_its_source():
    bundle = build_here(FixtureTransport(FIXTURE), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    assert by_id[EH]["properties"]["calculated_source"] == SOURCE
    source = next(e for e in bundle["entities"] if e["type"] == "source" and e["name"] == SOURCE)
    assert (EH, source["id"], "feeds") in {(x["from"], x["to"], x["type"]) for x in bundle["edges"]}
    # Only Event Hub inputs get one.
    assert not [
        e
        for e in bundle["entities"]
        if "calculated_source" in (e.get("properties") or {}) and e["id"] != EH
    ]
    public = copy.deepcopy(bundle)
    redact_bundle(public, load_profile("public"), salt="t")
    pub = next(e for e in public["entities"] if e["id"] == EH or e["name"].endswith("prod_signins"))
    assert "calculated_source" not in pub["properties"]  # it names the namespace
    assert "acme-eh.servicebus.windows.net" not in json.dumps(public)
