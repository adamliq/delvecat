"""Forwarding hops: who each forwarder sent to and where it says it sent, from _internal."""

from __future__ import annotations

from delvecat_ingest.connectors.splunk import data
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointForbidden

# A universal forwarder sends to two heavy forwarders, which send to Splunk Cloud.
FORWARDERS = [
    {
        "hostname": "uf-01",
        "fwdType": "uf",
        "version": "9.4.1",
        "kb": "900",
        "lastSeen": "1793950000",
    },
    {
        "hostname": "hf-a",
        "fwdType": "full",
        "version": "9.4.1",
        "kb": "5000",
        "lastSeen": "1793950000",
    },
    {
        "hostname": "hf-b",
        "fwdType": "full",
        "version": "9.4.1",
        "kb": "4000",
        "lastSeen": "1793950000",
    },
]
RECEIVED = [
    {
        "hostname": "uf-01",
        "host": "hf-a",
        "kb": "500",
        "sourceIp": "10.0.0.5",
        "destPort": "9997",
        "ssl": "false",
        "ack": "true",
        "lastSeen": "1793950000",
    },
    {
        "hostname": "uf-01",
        "host": "hf-b",
        "kb": "400",
        "sourceIp": "10.0.0.5",
        "destPort": "9997",
        "ssl": "false",
        "ack": "true",
        "lastSeen": "1793950000",
    },
    {
        "hostname": "hf-a",
        "host": "idx-i-0a1.acme.splunkcloud.com",
        "kb": "5000",
        "destPort": "9997",
        "ssl": "true",
        "ack": "true",
        "lastSeen": "1793950000",
    },
]
SENT = [
    {
        "host": "hf-b",
        "name": "splunkcloud_indexers:52.1.2.3:9997",
        "destIp": "52.1.2.3",
        "destPort": "9997",
        "kb": "4000",
        "lastSeen": "1793950000",
    },
    {
        "host": "hf-b",
        "name": "splunkcloud_indexers:52.1.2.4:9997",
        "destIp": "52.1.2.4",
        "destPort": "9997",
        "kb": "3900",
        "lastSeen": "1793950000",
    },
    {
        "host": "sh-01",
        "name": "primary:10.0.1.9:9997",
        "destIp": "10.0.1.9",
        "destPort": "9997",
        "kb": "10",
        "lastSeen": "1793950000",
    },
]


class Searches:
    def __init__(self, forbid: bool = False):
        self.forbid = forbid

    def search(self, name, spl, earliest="-24h", latest="now"):
        if name == "forwarders":
            return FORWARDERS
        if self.forbid:
            raise EndpointForbidden(name)
        return {"forwarderReceivers": RECEIVED, "forwarderDestinations": SENT}[name]


def extract(forbid: bool = False) -> dict[str, dict]:
    out = ExtractResult()
    assert data.extract_forwarders(Ctx(Searches(forbid), "cloud", Options()), out) == 3
    return {e["name"]: e for e in out.entities if e["type"] == "forwarder"}


def test_receivers_and_destinations_of_each_forwarder():
    f = extract()
    uf = f["uf-01"]["properties"]
    assert [h["host"] for h in uf["receivers"]] == ["hf-a", "hf-b"]
    assert uf["receivers"][0] == {
        "host": "hf-a",
        "port": 9997,
        "ssl": False,
        "ack": True,
        "kb24h": 500,
        "lastSeen": "2026-11-06T07:26:40Z",
    }
    assert uf["sourceIp"] == "10.0.0.5"
    assert f["hf-a"]["properties"]["receivers"][0]["host"] == "idx-i-0a1.acme.splunkcloud.com"
    # hf-b's receivers are not searchable from here: what it reports sending says where.
    assert [(d["group"], d["ip"]) for d in f["hf-b"]["properties"]["destinations"]] == [
        ("splunkcloud_indexers", "52.1.2.3"),
        ("splunkcloud_indexers", "52.1.2.4"),
    ]
    # Seen only sending: added, marked so.
    assert f["sh-01"]["properties"] == {
        "seenSending": True,
        "destinations": [
            {
                "group": "primary",
                "ip": "10.0.1.9",
                "port": 9997,
                "kb24h": 10,
                "lastSeen": "2026-11-06T07:26:40Z",
            }
        ],
    }


def test_without_the_hop_searches_the_forwarders_are_still_listed():
    f = extract(forbid=True)
    assert sorted(f) == ["hf-a", "hf-b", "uf-01"]
    assert "receivers" not in f["uf-01"]["properties"]
