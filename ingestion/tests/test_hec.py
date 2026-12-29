"""HTTP Event Collector: tokens, HEC's own on/off switch, per-token use and rejections."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from delvecat_ingest.inapp import build_here
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
TOKEN_ID = "acme:input:splunk_httpinput/http://acme_storefront"
SECRET = "8d1f5c3e-0b6a-4c2e-9f77-d2b6a1e0c9aa"


class Patched(FixtureTransport):
    """The recorded Splunk, with some REST answers and searches replaced."""

    def __init__(self, rest: dict[str, Any] | None = None, searches: dict[str, Any] | None = None):
        super().__init__(FIXTURE)
        self.rest = rest or {}
        self.searches = searches or {}

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if path in self.rest:
            if self.rest[path] is None:
                raise EndpointNotFound(path)
            return copy.deepcopy(self.rest[path])
        return super().get(path, params)

    def search(self, name, spl, earliest="-24h", latest="now"):
        if name in self.searches:
            return self.searches[name]
        return super().search(name, spl, earliest, latest)


def _tokens_with(**changes: Any) -> dict[str, Any]:
    """The recorded HEC token list, as a live Splunk returns it (with the token value)."""
    body = json.loads((FIXTURE / "servicesNS/-/-/data/inputs/http.json").read_text())
    for e in body["entry"]:
        e["content"]["token"] = SECRET
        e["content"].update(changes)
    return body


def _global(disabled: bool) -> dict[str, Any]:
    return {
        "entry": [
            {
                "name": "http",
                "acl": {"app": "splunk_httpinput", "owner": "nobody", "sharing": "app"},
                "content": {"disabled": disabled, "port": "8088", "enableSSL": "1"},
            }
        ]
    }


def _build(transport, parts=None):
    bundle = build_here(transport, "acme", parts=parts)
    by_id = {e["id"]: e for e in bundle["entities"]}
    return bundle, by_id


def test_token_use_rejections_and_instance_counts():
    bundle, by_id = _build(FixtureTransport(FIXTURE))
    token = by_id[TOKEN_ID]
    u = token["usage"]
    assert u["hecEvents"] == 2189962 and u["hecBytes"] == 1539953227  # the days summed
    assert u["hecRejections"] == [
        {
            "reason": "Incorrect index",
            "index": "web_debug",
            "count": 50,
            "last": u["hecRejections"][0]["last"],
        }
    ]
    assert u["lastUsed"].startswith("2026-")
    checks = {c["check"]: c for c in token["health"]["checks"]}
    assert "web_debug" in checks["hecRejected"]["message"]
    assert "50 requests rejected" in checks["hecRejected"]["message"]
    hec = bundle["instances"][0]["properties"]["httpEventCollector"]
    assert hec["invalidTokenRequests"] == 17  # counted, nothing else kept about them
    assert not u.get("unused")


def test_ack_daily_totals_queue_and_senders():
    bundle, by_id = _build(FixtureTransport(FIXTURE))
    u = by_id[TOKEN_ID]["usage"]
    assert (u["hecAckQueries"], u["hecAcked"], u["hecWaitingAck"]) == (5120, 5100, 20)
    assert u["hecBytesIndexed"] == 881204330 and u["hecOversizedEvents"] == 3
    days = [d["day"] for d in u["hecDaily"]]
    assert days == sorted(days) and len(days) == 14 and days[-1] == "2026-11-06"
    by_day = {d["day"]: d for d in u["hecDaily"]}
    assert by_day["2026-11-04"]["errors"] == 22  # errors plus parser errors
    assert [s["ip"] for s in u["hecRejectedSenders"]] == ["10.20.30.40", "10.20.30.41"]
    hec = bundle["instances"][0]["properties"]["httpEventCollector"]
    assert hec["totals"]["authFailures"] == 17 and hec["totals"]["acked"] == 663327
    assert [d["day"] for d in hec["daily"]][-3:] == ["2026-11-04", "2026-11-05", "2026-11-06"]
    assert hec["invalidTokenSenders"] == [
        {"ip": "203.0.113.9", "count": 17, "last": hec["invalidTokenSenders"][0]["last"]}
    ]
    assert hec["queue"]["maxSizeKb"] == 500 and hec["queue"]["blockedSamples"] == 2
    assert hec["usageWindow"] == "-30d" and hec["queue"]["window"] == "-24h"
    assert not any(x["name"] == "http://bad" for x in bundle["entities"])


def test_demo_tokens_show_each_kind_of_use():
    _, by_id = _build(FixtureTransport(FIXTURE))

    def tok(name):
        return by_id[f"acme:input:splunk_httpinput/http://{name}"]

    checks = lambda name: {c["check"] for c in tok(name).get("health", {}).get("checks", [])}  # noqa: E731
    assert tok("k8s_cluster_logs")["usage"]["hecEvents"] > 30_000_000
    assert tok("legacy_iot")["usage"].get("unused") is True
    assert "hecRejected" in checks("payments_api")
    assert "hecDisabledInUse" in checks("mobile_app")


def test_sender_addresses_are_dropped_in_public():
    from delvecat_ingest.redaction import load_profile, redact_bundle

    bundle, _ = _build(FixtureTransport(FIXTURE))
    redact_bundle(bundle, load_profile("public"), salt="t")
    text = json.dumps(bundle)
    for ip in ("10.20.30.40", "10.20.30.41", "203.0.113.9"):
        assert ip not in text
    hec = bundle["instances"][0]["properties"]["httpEventCollector"]
    assert hec["totals"]["requests"] == 1653699  # counts stay


def test_token_value_never_reaches_the_catalog():
    transport = Patched(rest={"/servicesNS/-/-/data/inputs/http": _tokens_with()})
    bundle, by_id = _build(transport)
    assert SECRET not in json.dumps(bundle)
    assert by_id[TOKEN_ID]["properties"]["allowedIndexes"] == ["web", "summary_web"]


def test_hec_switched_off_makes_tokens_feed_nothing():
    on = Patched(rest={"/services/data/inputs/http/http": _global(False)})
    off = Patched(rest={"/services/data/inputs/http/http": _global(True)})
    b_on, on_ids = _build(on)
    b_off, off_ids = _build(off)
    assert b_on["instances"][0]["properties"]["httpEventCollector"]["port"] == 8088

    def feeds(b):
        return {x["to"] for x in b["edges"] if x["from"] == TOKEN_ID and x["type"] == "feeds"}

    assert feeds(b_on) and not feeds(b_off)
    token = off_ids[TOKEN_ID]
    assert token["properties"]["hecEnabled"] is False
    assert token["health"]["status"] == "critical"
    assert any(c["check"] == "hecOff" for c in token["health"]["checks"])
    assert b_off["instances"][0]["properties"]["httpEventCollector"]["enabled"] is False


def test_idle_token_is_unused_only_when_measured():
    idle = Patched(searches={"usage_hec_by_day": [], "usage_hec_rejections": []})
    _, by_id = _build(idle)
    assert by_id[TOKEN_ID]["usage"]["unused"] is True
    assert "no events" in by_id[TOKEN_ID]["usage"]["reason"]
    assert not by_id[TOKEN_ID]["usage"].get("builtin")  # tokens live in Splunk's apps
    # Without the HEC usage part, nothing is known, so nothing is judged.
    parts = {"inputs", "indexes", "sourcetypes"}
    _, by_id = _build(idle, parts=parts)
    assert not (by_id[TOKEN_ID].get("usage") or {}).get("unused")


def test_disabled_acs_token_feeds_nothing():
    """As for tokens read over REST: a disabled token sends no data anywhere, so merging
    REST and ACS does not bring its edges back."""
    from delvecat_ingest.bundle import assemble
    from delvecat_ingest.connectors import splunk_cloud_acs

    acs = FixtureTransport(Path(__file__).parent / "fixtures" / "acs-sample")
    b = assemble(
        [{"id": "c", "name": "c", "kind": "splunkCloud"}], splunk_cloud_acs.extract(acs, "c")
    )
    by_id = {e["id"]: e for e in b["entities"]}

    def feeds(token):
        return {x["to"] for x in b["edges"] if x["from"] == token and x["type"] == "feeds"}

    mobile = "c:input:splunk_httpinput/http://mobile_app"  # disabled: true
    assert by_id[mobile]["disabled"] is True and not feeds(mobile)
    store = "c:input:splunk_httpinput/http://acme_storefront"  # enabled
    # Its declared sourcetype has no props.conf stanza here: an object of its own.
    assert feeds(store) == {"c:index:web", "c:sourcetype:access_combined"}
    st = by_id["c:sourcetype:access_combined"]
    assert st["properties"] == {"kind": "declared", "declaredBy": ["http://acme_storefront"]}


def test_disabled_token_still_receiving_requests():
    transport = Patched(
        rest={"/servicesNS/-/-/data/inputs/http": _tokens_with(disabled=True)},
        searches={
            "usage_hec_by_day": [
                {
                    "token": "acme_storefront",
                    "day": "2026-11-06",
                    "events": "0",
                    "toDisabled": "250",
                }
            ],
            "usage_hec_rejections": [],
        },
    )
    _, by_id = _build(transport)
    token = by_id[TOKEN_ID]
    assert token["disabled"] is True
    assert token["health"]["checks"][0]["check"] == "hecDisabledInUse"
    assert "250 requests" in token["health"]["checks"][0]["message"]


def test_disabled_token_or_hec_off_feeds_no_output_group():
    """A token's output group is fed only while the token and HEC are both on."""
    from delvecat_ingest.connectors.splunk import data
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.model import ExtractResult

    def group_refs(token_disabled: bool, hec_disabled: bool) -> list[str]:
        transport = Patched(
            rest={
                "/servicesNS/-/-/data/inputs/http": _tokens_with(
                    disabled=token_disabled, outputgroup="siem"
                ),
                "/services/data/inputs/http/http": _global(hec_disabled),
            }
        )
        out = ExtractResult()
        data.extract_inputs(Ctx(transport, "acme"), out)
        return [
            r.target.name
            for r in out.refs
            if r.known == TOKEN_ID and r.target.type == "outputGroup" and r.edge_type == "feeds"
        ]

    assert group_refs(False, False) == ["tcpout:siem"]
    assert group_refs(True, False) == []  # the token is disabled
    assert group_refs(False, True) == []  # [http] disabled = 1


def test_declared_sourcetype_gives_way_to_the_real_one_on_merge():
    """A stack that only declares a sourcetype (here Splunk Cloud's ACS tokens) keeps the
    input's reference open: merged with a stack that has the sourcetype, the input links
    there and the stub goes."""
    from delvecat_ingest.bundle import assemble
    from delvecat_ingest.connectors import splunk_cloud_acs
    from delvecat_ingest.merge import merge_bundles
    from delvecat_ingest.model import ExtractResult

    acs = FixtureTransport(Path(__file__).parent / "fixtures" / "acs-sample")
    cloud = assemble(
        [{"id": "c", "name": "c", "kind": "splunkCloud"}], splunk_cloud_acs.extract(acs, "c")
    )
    assert any(r["target"]["name"] == "access_combined" for r in cloud.get("references", []))
    res = ExtractResult()
    res.entities.append(
        {
            "id": "s:sourcetype:access_combined",
            "type": "sourcetype",
            "name": "access_combined",
            "product": "splunk",
            "instance": "s",
        }
    )
    sh = assemble([{"id": "s", "name": "s", "kind": "splunkEnterprise"}], res)
    merged = merge_bundles([("cloud", cloud), ("sh", sh)])
    ids = {e["id"] for e in merged["entities"]}
    assert "c:sourcetype:access_combined" not in ids
    store = "c:input:splunk_httpinput/http://acme_storefront"
    edges = {(x["from"], x["to"], x["type"]) for x in merged["edges"]}
    assert (store, "s:sourcetype:access_combined", "feeds") in edges


def test_one_scan_rolls_up_totals_days_and_servers():
    """The usage window's metrics are read once, by token and day: the token's totals,
    when it last received events, the instance's totals and its servers all come from
    those rows."""
    rows = [
        {
            "token": "acme_storefront",
            "day": "2026-11-05",
            "events": "10",
            "bytes": "100",
            "requests": "2",
            "errors": "1",
            "parserErrors": "1",
            "acked": "2",
            "last": "1793800000.5",
        },
        {
            "token": "acme_storefront",
            "day": "2026-11-04",
            "events": "5",
            "bytes": "50",
            "requests": "1",
            "parserErrors": "2",
            "acked": "1",
            "last": "1793700000",
        },
        {
            "token": "*",
            "day": "2026-11-04",
            "events": "5",
            "requests": "1",
            "authFailures": "3",
            "servers": ["idx1", "idx2"],
        },
        {"token": "*", "day": "2026-11-05", "events": "10", "requests": "2", "servers": "idx2"},
        {"token": "", "day": "2026-11-05", "events": "99"},  # no token: dropped
    ]
    transport = Patched(searches={"usage_hec_by_day": rows, "usage_hec_rejections": []})
    seen = []
    search = transport.search

    def counting(name, spl, earliest="-24h", latest="now"):
        seen.append(name)
        return search(name, spl, earliest, latest)

    transport.search = counting
    bundle, by_id = _build(transport)
    u = by_id[TOKEN_ID]["usage"]
    assert (u["hecEvents"], u["hecBytes"], u["hecRequests"], u["hecErrors"]) == (15, 150, 3, 4)
    assert u["hecAcked"] == 3
    assert u["lastUsed"] == "2026-11-04T13:46:40Z"  # the later of the two days
    assert [d["day"] for d in u["hecDaily"]] == ["2026-11-04", "2026-11-05"]
    assert u["hecDaily"][1]["errors"] == 2
    hec = bundle["instances"][0]["properties"]["httpEventCollector"]
    assert hec["totals"]["events"] == 15 and hec["totals"]["authFailures"] == 3
    assert hec["totals"]["servers"] == 2
    assert [d["events"] for d in hec["daily"]] == [5, 10]
    hec_scans = [n for n in seen if n.startswith("usage_hec") and n != "usage_hec_rejections"]
    assert hec_scans == ["usage_hec_by_day"]
