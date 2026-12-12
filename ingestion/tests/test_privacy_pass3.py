"""Values that must not be kept: keys in Microsoft input settings, full Azure resource ids,
emails in app authors and drilldown names, and where a deployment app's outputs send to."""

from __future__ import annotations

import json

from delvecat_ingest.connectors.splunk import access
from delvecat_ingest.connectors.splunk.microsoft import microsoft_input
from delvecat_ingest.connectors.splunk.security import drilldown_properties
from delvecat_ingest.redaction import load_profile, redact_bundle

SUB = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"


def test_a_connection_string_and_resource_ids_are_not_kept():
    m = microsoft_input(
        "mscs_azure_event_hub",
        None,
        {
            "endpoint": "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=R;SharedAccessKey=AbCd=",
            "prefix": f"resourceId=/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/RG/",
            "event_hub_name": "insights-logs",
        },
    )
    # subscriptionIds are kept on Microsoft inputs (dropped in public); settings never hold them.
    text = json.dumps(m["settings"])
    assert "SharedAccessKey" not in text and SUB not in text.lower()
    assert m["settings"]["event_hub_name"] == "insights-logs"


def test_public_masks_ids_left_in_microsoft_settings():
    b = {
        "instances": [{"id": "i", "name": "i"}],
        "entities": [
            {
                "id": "i:input:x",
                "type": "input",
                "name": "x",
                "instance": "i",
                "properties": {"microsoft": {"settings": {"container_name": f"logs-{SUB}"}}},
            }
        ],
        "edges": [],
    }
    redact_bundle(b, load_profile("public"), salt="s")
    assert SUB not in json.dumps(b)


def test_app_authors_and_drilldown_names_keep_no_email():
    assert access._no_email("Jane Doe <jane.doe@acme.com>") == "Jane Doe"
    d = drilldown_properties(
        {
            "action.notable.param.drilldown_searches": json.dumps(
                [{"name": "Escalate to alice@acme.com", "search": "index=x"}]
            )
        }
    )
    assert d["drilldowns"][0]["name"] == "Escalate to <user>"


def test_public_drops_where_a_deployment_app_forwards():
    b = {
        "instances": [{"id": "ds", "name": "ds"}],
        "entities": [
            {
                "id": "ds:deploymentApp:outs",
                "type": "deploymentApp",
                "name": "outs",
                "instance": "ds",
                "properties": {"forwardsTo": ["idx1.corp.acme.com:9997"]},
            },
            {
                "id": "ds:app:a",
                "type": "app",
                "name": "a",
                "instance": "ds",
                "properties": {"author": "Jane Doe"},
            },
        ],
        "edges": [],
    }
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    assert "idx1.corp" not in text and "Jane Doe" not in text
