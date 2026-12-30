"""Index storage tiers and retention (Splunk Enterprise and Splunk Cloud), and the inputs
only inputs.conf lists (batch, Windows, ...)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from delvecat_ingest.connectors import splunk
from delvecat_ingest.connectors.splunk.data import INPUT_ENDPOINTS, frozen_action, index_storage
from delvecat_ingest.inapp import build_here
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _build(parts=None):
    bundle = build_here(FixtureTransport(FIXTURE), "acme", parts=parts)
    return bundle, {e["id"]: e for e in bundle["entities"]}


def _tiers(index):
    return {t["tier"]: t for t in index["properties"]["storage"]["tiers"]}


def test_retention_and_tiers_of_a_classic_index():
    _, by_id = _build()
    web = by_id["acme:index:web"]
    p = web["properties"]
    assert p["retentionDays"] == 2184.0 and p["maxTotalDataSizeMB"] == 500000
    assert p["frozenAction"] == "delete"
    assert p["storage"]["model"] == "classic"
    t = _tiers(web)
    assert list(t) == ["hot", "warm", "cold", "frozen", "thawed"]
    assert t["hot"]["buckets"] == 2 and t["warm"]["buckets"] == 14
    assert t["warm"]["sizeMB"] == 820.5
    assert t["cold"] == {
        "tier": "cold",
        "path": t["cold"]["path"],
        "buckets": 40,
        "sizeMB": 3120.25,
    }
    assert p["storage"]["oldestEventInHome"].startswith("2026-")


def test_index_near_its_size_limit_freezes_by_size():
    _, by_id = _build()
    fw = by_id["acme:index:firewall"]
    assert fw["properties"]["frozenAction"] == "archiveDir"
    assert _tiers(fw)["frozen"] == {
        "tier": "frozen",
        "action": "archiveDir",
        "path": "/archive/firewall",
    }
    assert _tiers(fw)["hot"]["maxSizeMB"] == 5000  # homePath.maxDataSizeMB
    checks = {c["check"]: c["message"] for c in fw["health"]["checks"]}
    assert "Uses 19,200 MB of its 20,000 MB limit" in checks["retentionBySize"]
    assert "before its 365-day retention" in checks["retentionBySize"]
    assert "retentionBySize" not in {
        c["check"] for c in (by_id["acme:index:web"].get("health") or {}).get("checks", [])
    }


def test_smartstore_has_remote_warm_and_no_cold():
    s = index_storage(
        {
            "homePath": "$SPLUNK_DB/web/db",
            "remotePath": "volume:remote_store/$_index_name",
            "maxHotBuckets": "auto",
            "coldPath": "$SPLUNK_DB/web/colddb",
        },
        {},
    )
    tiers = {t["tier"]: t for t in s["tiers"]}
    assert s["model"] == "smartStore" and "cold" not in tiers
    assert tiers["warm"] == {
        "tier": "warm",
        "path": "volume:remote_store/$_index_name",
        "remote": True,
        "volume": "remote_store",  # not in the volumes read: provider unknown
    }
    assert "maxBuckets" not in tiers["hot"]  # "auto"


def test_splunk_cloud_archives():
    ddaa = {
        "archiver.enableDataArchive": "1",
        "archiver.coldStorageProvider": "Glacier",
        "archiver.coldStorageRetentionPeriod": "1095",
    }
    assert frozen_action(ddaa) == {
        "action": "activeArchive",
        "provider": "Glacier",
        "archiveRetentionDays": 1095,
    }
    ddss = {
        "archiver.selfStorageProvider": "S3",
        "archiver.selfStorageBucketPath": "s3://acme-frozen/web",
    }
    assert frozen_action(ddss) == {
        "action": "selfStorage",
        "provider": "S3",
        "path": "s3://acme-frozen/web",
        "bucket": "acme-frozen",
    }
    assert frozen_action({"coldToFrozenScript": "/opt/archive.sh"})["action"] == "archiveScript"
    assert frozen_action({}) == {"action": "delete"}


def test_public_profile_drops_object_store_locations():
    bundle, _ = _build()
    web = next(e for e in bundle["entities"] if e["id"] == "acme:index:web")
    web["properties"]["remotePath"] = "s3://acme-smartstore/web"
    web["properties"]["storage"]["tiers"][1]["path"] = "s3://acme-smartstore/web"
    redact_bundle(bundle, load_profile("public"), salt="t")
    assert "acme-smartstore" not in json.dumps(bundle)


def test_batch_windows_and_other_inputs_from_inputs_conf():
    bundle, by_id = _build()
    batch = by_id["acme:input:search/batch://$SPLUNK_HOME/var/spool/splunk"]
    assert batch["properties"]["kind"] == "batch"
    assert batch["properties"]["deletesFilesAfterReading"] is True
    win = by_id["acme:input:TA-acme-firewall/WinEventLog://Security"]
    assert win["properties"]["renderXml"] is True
    perf = by_id["acme:input:TA-acme-firewall/perfmon://CPU"]
    assert perf["disabled"] is True and perf["properties"]["counters"] == "% Processor Time"
    assert by_id["acme:input:search/fschange:///etc"]["properties"]["kind"] == "fschange"
    feeds = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "feeds"}
    assert (win["id"], "acme:index:wineventlog") in feeds
    assert not any(f == perf["id"] for f, _ in feeds)  # disabled feeds nothing
    # Kinds with their own REST list are not read twice.
    udp = [e for e in bundle["entities"] if e["type"] == "input" and e["name"] == "udp://5514"]
    assert len(udp) <= 1


CONF_INPUTS = "/servicesNS/-/-/configs/conf-inputs"


class Patched(FixtureTransport):
    """The recorded Splunk, with some REST answers replaced (None: 404, 403: forbidden)."""

    def __init__(self, rest):
        super().__init__(FIXTURE)
        self.rest = rest

    def get(self, path, params=None):
        if path not in self.rest:
            return super().get(path, params)
        if self.rest[path] is None:
            raise EndpointNotFound(path)
        if self.rest[path] == 403:
            raise EndpointForbidden(f"{path} (HTTP 403)")
        return copy.deepcopy(self.rest[path])


def _conf_inputs_with(*stanzas):
    body = json.loads((FIXTURE / "servicesNS/-/-/configs/conf-inputs.json").read_text())
    acl = {"app": "search", "owner": "nobody", "sharing": "app"}
    body["entry"] += [{"name": n, "acl": acl, "content": c} for n, c in stanzas]
    body["paging"]["total"] = len(body["entry"])
    return body


def test_ssl_receiving_inputs_from_inputs_conf():
    """inputs.conf writes [splunktcp-ssl:9997] and [tcp-ssl:9998], with one colon."""
    conf = _conf_inputs_with(
        ("splunktcp-ssl:9997", {"disabled": False}),
        ("tcp-ssl:9998", {"disabled": False, "index": "firewall", "sourcetype": "acme:fw"}),
        ("tcp-ssl:9999", {"disabled": True, "index": "firewall"}),
        ("SSL", {"serverCert": "$SPLUNK_HOME/etc/auth/server.pem", "sslPassword": "$7$ssl-pw"}),
    )
    bundle = build_here(Patched({CONF_INPUTS: conf}), "acme")
    by_id = {e["id"]: e for e in bundle["entities"]}
    cooked = by_id["acme:input:search/splunktcp-ssl://9997"]
    assert cooked["properties"]["kind"] == "splunktcp-ssl"
    raw = by_id["acme:input:search/tcp-ssl://9998"]
    assert raw["properties"]["kind"] == "tcp-ssl"
    feeds = {(x["from"], x["to"]) for x in bundle["edges"] if x["type"] == "feeds"}
    assert (raw["id"], "acme:index:firewall") in feeds
    assert (raw["id"], "acme:sourcetype:acme:fw") in feeds
    off = by_id["acme:input:search/tcp-ssl://9999"]
    assert off["disabled"] is True and not any(f == off["id"] for f, _ in feeds)
    # The [SSL] settings stanza is not an input, and its password is never read.
    assert not [e for e in bundle["entities"] if e["name"].startswith("SSL")]
    assert "$7$ssl-pw" not in json.dumps(bundle)


def test_deployment_apps_push_ssl_and_file_change_inputs(tmp_path):
    from delvecat_ingest.connectors.deployment_server import extract_app_inputs
    from delvecat_ingest.connectors.splunk.common import Ctx
    from delvecat_ingest.model import ExtractResult

    local = tmp_path / "relay_inputs" / "local"
    local.mkdir(parents=True)
    (local / "inputs.conf").write_text(
        "[splunktcp-ssl:9997]\n\n[tcp-ssl:9998]\nindex = firewall\n\n"
        "[fschange:/etc]\nindex = os\n\n[SSL]\nsslPassword = $7$ssl-pw\n"
    )
    out = ExtractResult()
    extract_app_inputs(Ctx(None, "ds"), out, tmp_path)
    kinds = {e["properties"]["stanza"]: e["properties"]["kind"] for e in out.entities
             if e["type"] == "input"}  # fmt: skip
    assert kinds == {
        "splunktcp-ssl:9997": "splunktcp-ssl",
        "tcp-ssl:9998": "tcp-ssl",
        "fschange:/etc": "fschange",
    }
    assert "$7$ssl-pw" not in json.dumps(out.entities)


def _reports(transport, parts=("inputs", "otherInputs", "modularInputs")):
    result = splunk.extract(transport, "acme", only=set(parts))
    return {r["connector"].split(".", 1)[1]: r for r in result.reports}, result


INPUT_PATHS = [f"/servicesNS/-/-/{p}" for p in INPUT_ENDPOINTS.values()]


def test_input_endpoints_the_account_cannot_read_are_skipped_not_empty():
    unreadable = {
        **{p: 403 for p in INPUT_PATHS},
        CONF_INPUTS: 403,
        "/services/data/modular-inputs": None,
    }
    reports, result = _reports(Patched(unreadable))
    for part in ("inputs", "otherInputs"):
        assert reports[part]["status"] == "skipped", reports[part]
        assert "permission denied" in reports[part]["message"]
    assert reports["modularInputs"]["status"] == "skipped"
    assert "not available" in reports["modularInputs"]["message"]
    assert not [e for e in result.entities if e["type"] == "input"]


def test_some_input_endpoints_unreadable_is_partial():
    monitor = "/servicesNS/-/-/data/inputs/monitor"
    cloudtrail = "/servicesNS/-/-/data/inputs/aws_cloudtrail"
    reports, result = _reports(Patched({monitor: 403, cloudtrail: 403}))
    inputs = reports["inputs"]
    assert inputs["status"] == "partial" and inputs["counts"]["entities"] > 0
    assert "monitor (permission denied)" in inputs["message"]
    modular = reports["modularInputs"]
    assert modular["status"] == "partial" and modular["counts"]["entities"] > 0
    assert "aws_cloudtrail (permission denied)" in modular["message"]
    names = {e["name"] for e in result.entities if e["type"] == "input"}
    assert "udp://5514" in names and not any(n.startswith("monitor://") for n in names)
    # A kind Splunk lists without an inputs endpoint of its own is not a failure.
    assert "checkapp" not in modular["message"]
    assert reports["otherInputs"]["status"] == "ok"


def test_smartstore_raw_data_cap_is_kept():
    from delvecat_ingest.connectors.splunk.common import Ctx, Options
    from delvecat_ingest.connectors.splunk.data import extract_indexes
    from delvecat_ingest.model import ExtractResult
    from delvecat_ingest.transport import FixtureTransport

    out = ExtractResult()
    extract_indexes(Ctx(FixtureTransport(FIXTURE), "acme", Options()), out)
    (infra,) = [e for e in out.entities if e["type"] == "index" and e["name"] == "infra_metrics"]
    assert infra["properties"]["maxGlobalDataSizeMB"] == 512000
    assert infra["properties"]["maxGlobalRawDataSizeMB"] == 1536000
    (web,) = [e for e in out.entities if e["type"] == "index" and e["name"] == "web"]
    assert web["properties"].get("maxGlobalRawDataSizeMB") is None  # not set: no cap
