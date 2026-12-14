"""Whether inputs and outputs that can use SSL do: an explicit true or false on each."""

from __future__ import annotations

import json
from typing import Any

from delvecat_ingest.connectors import deployment_server as ds
from delvecat_ingest.connectors.splunk import data, outputs
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound


def _rest(answers: dict[str, list[tuple[str, dict[str, Any]]]]):
    class T:
        def get(self, path, params=None):
            if path not in answers:
                raise EndpointNotFound(path)
            return {"entry": [{"name": n, "content": c, "acl": {"app": "search"}}
                              for n, c in answers[path]]}  # fmt: skip

    return T()


def _ssl(out: ExtractResult) -> dict[str, Any]:
    return {e["name"]: (e.get("properties") or {}).get("ssl") for e in out.entities}


def test_rest_inputs_say_whether_they_take_data_over_ssl():
    t = _rest(
        {
            "/servicesNS/-/-/data/inputs/tcp/cooked": [("9997", {}), ("9998", {})],
            "/servicesNS/-/-/data/inputs/tcp/raw": [("514", {})],
            "/servicesNS/-/-/data/inputs/udp": [("514", {})],
            "/servicesNS/-/-/data/inputs/http": [("http://shop", {"index": "web"})],
            "/services/data/inputs/http/http": [("http", {"enableSSL": "0"})],
            "/servicesNS/-/-/configs/conf-inputs": [
                ("splunktcp-ssl:9997", {}),
                ("splunktcp://9998", {}),
                ("tcp://514", {}),
                ("tcp-ssl:6514", {"index": "net"}),
            ],
        }
    )
    out = ExtractResult()
    ctx = Ctx(t, "acme")
    data.extract_inputs(ctx, out)
    data.extract_conf_inputs(ctx, out)
    ssl = _ssl(out)
    assert ssl["splunktcp://9997"] is True  # [splunktcp-ssl:9997]
    assert ssl["splunktcp://9998"] is False
    assert ssl["tcp://514"] is False
    assert ssl["tcp-ssl://6514"] is True
    assert ssl["http://shop"] is False  # [http] enableSSL = 0
    assert ssl["udp://514"] is None  # UDP has no SSL


def test_tcp_inputs_ssl_is_unknown_when_inputs_conf_cannot_be_read():
    t = _rest({"/servicesNS/-/-/data/inputs/tcp/cooked": [("9997", {})]})
    out = ExtractResult()
    data.extract_inputs(Ctx(t, "acme"), out)
    assert _ssl(out)["splunktcp://9997"] is None


def test_http_outputs_use_ssl_when_the_uri_is_https():
    t = _rest(
        {
            "/servicesNS/-/-/configs/conf-outputs": [
                ("httpout", {"uri": "https://hec.acme.example:8088"}),
                ("syslog:siem", {"server": "siem:514"}),
            ]
        }
    )
    out = ExtractResult()
    outputs.extract_outputs(Ctx(t, "acme"), out)
    ssl = _ssl(out)
    assert ssl["httpout"] is True
    assert ssl["syslog:siem"] is None  # syslog output has no SSL


def _write(root, app, name, text):
    d = root / app / "local"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.conf").write_text(text)


def test_deployment_app_inputs_and_outputs_say_whether_they_use_ssl(tmp_path):
    _write(
        tmp_path,
        "org_receive",
        "inputs",
        "[splunktcp-ssl:9997]\n\n[splunktcp://9996]\n\n[tcp://514]\n\n[tcp-ssl:6514]\n\n"
        "[udp://514]\n\n[monitor:///var/log]\n\n[http]\nenableSSL = 0\n\n[http://shop]\n",
    )
    _write(tmp_path, "org_hec", "inputs", "[http://store]\n")
    _write(
        tmp_path,
        "org_out",
        "outputs",
        "[tcpout]\ndefaultGroup = a\nclientCert = /opt/c.pem\n\n[tcpout:a]\nserver = i:9997\n\n"
        "[tcpout:b]\nserver = j:9997\nuseSSL = false\n\n[syslog:s]\nserver = s:514\n",
    )
    out = ds.extract(_rest({}), "ds", tmp_path)
    ssl = _ssl(out)
    assert ssl["org_receive:splunktcp-ssl:9997"] is True
    assert ssl["org_receive:splunktcp://9996"] is False
    assert ssl["org_receive:tcp://514"] is False
    assert ssl["org_receive:tcp-ssl:6514"] is True
    assert ssl["org_receive:udp://514"] is None
    assert ssl["org_receive:monitor:///var/log"] is None
    assert ssl["org_receive:http://shop"] is False  # this app's [http] enableSSL = 0
    assert ssl["org_hec:http://store"] is True  # Splunk's default
    assert ssl["org_out:tcpout:a"] is True  # legacy: the [tcpout] client certificate
    assert ssl["org_out:tcpout:b"] is False
    assert ssl["org_out:syslog:s"] is None


def test_network_inputs_keep_connection_host(tmp_path):
    t = _rest(
        {
            "/servicesNS/-/-/data/inputs/tcp/cooked": [("9997", {"connection_host": "dns"})],
            "/servicesNS/-/-/configs/conf-inputs": [
                ("splunktcp-ssl:9998", {"connection_host": "none"}),
                ("batch:///opt/drop", {"connection_host": "dns"}),
            ],
        }
    )
    out = ExtractResult()
    ctx = Ctx(t, "acme")
    data.extract_inputs(ctx, out)
    data.extract_conf_inputs(ctx, out)
    got = {e["name"]: e["properties"].get("connectionHost") for e in out.entities}
    assert got["splunktcp://9997"] == "dns"
    assert got["splunktcp-ssl://9998"] == "none"
    assert got["batch:///opt/drop"] is None  # not a network input

    _write(
        tmp_path,
        "org_receive",
        "inputs",
        "[splunktcp://9997]\nconnection_host = dns\n\n[splunktcp-ssl:9998]\n\n"
        "[udp://514]\nconnection_host = ip\n\n[monitor:///var/log]\nconnection_host = dns\n",
    )
    ent = {e["name"]: e["properties"] for e in ds.extract(_rest({}), "ds", tmp_path).entities}
    assert ent["org_receive:splunktcp://9997"]["connectionHost"] == "dns"
    assert "connectionHost" not in ent["org_receive:splunktcp-ssl:9998"]  # not set
    assert ent["org_receive:udp://514"]["connectionHost"] == "ip"
    assert "connectionHost" not in ent["org_receive:monitor:///var/log"]


def test_ssl_listeners_keep_what_they_ask_of_senders():
    t = _rest(
        {
            "/servicesNS/-/-/data/inputs/tcp/cooked": [("9997", {}), ("9996", {})],
            "/servicesNS/-/-/data/inputs/http": [("http://shop", {})],
            "/services/data/inputs/http/http": [
                ("http", {"enableSSL": "1", "sslVersions": "tls1.2", "sslPassword": "Pw-1"})
            ],
            "/servicesNS/-/-/configs/conf-inputs": [
                ("splunktcp-ssl:9997", {}),
                ("splunktcp://9996", {}),
                (
                    "SSL",
                    {
                        "requireClientCert": "false",
                        "sslVersions": "*,-ssl2",
                        "serverCert": "/opt/s.pem",
                        "sslPassword": "Pw-2",
                    },
                ),  # fmt: skip
            ],
        }
    )
    out = ExtractResult()
    data.extract_inputs(Ctx(t, "acme"), out)
    p = {e["name"]: e["properties"] for e in out.entities}
    assert p["splunktcp://9997"]["requireClientCert"] is False
    assert p["splunktcp://9997"]["sslVersions"] == "*,-ssl2"
    assert "requireClientCert" not in p["splunktcp://9996"]  # not over SSL
    assert p["http://shop"]["sslVersions"] == "tls1.2"
    text = json.dumps(out.entities) + json.dumps(out.instance_facts)
    assert "Pw-1" not in text and "Pw-2" not in text and "/opt/s.pem" not in text


def test_tcpout_groups_say_whether_they_check_the_indexers():
    t = _rest(
        {
            "/servicesNS/-/-/configs/conf-outputs": [
                ("tcpout", {"useSSL": "true", "sslVerifyServerCert": "true"}),
                ("tcpout:checked", {"sslCommonNameToCheck": "idx.acme.example"}),
                ("tcpout:any_name", {}),
                ("tcpout:unchecked", {"sslVerifyServerCert": "false"}),
                ("tcpout:clear", {"useSSL": "false"}),
            ]
        }
    )
    out = ExtractResult()
    outputs.extract_outputs(Ctx(t, "acme"), out)
    p = {e["name"]: e["properties"] for e in out.entities}
    assert (p["tcpout:checked"]["verifyServerCert"], p["tcpout:checked"]["checksServerName"]) == (
        True,
        True,
    )
    assert p["tcpout:any_name"]["checksServerName"] is False
    assert p["tcpout:unchecked"]["verifyServerCert"] is False
    assert "verifyServerCert" not in p["tcpout:clear"]
    assert "idx.acme.example" not in json.dumps(out.entities)  # names are not kept


def test_deployment_apps_keep_listener_and_server_checks(tmp_path):
    _write(
        tmp_path,
        "org_receive",
        "inputs",
        "[SSL]\nrequireClientCert = true\nsslVersions = tls1.2\n\n[splunktcp-ssl:9997]\n\n"
        "[http]\nsslVersions = tls,-tls1.0\n\n[http://shop]\n",
    )
    _write(
        tmp_path,
        "org_out",
        "outputs",
        "[tcpout:a]\nserver = i:9997\nuseSSL = true\nsslVerifyServerCert = true\n"
        "sslAltNameToCheck = idx\n",
    )
    p = {e["name"]: e["properties"] for e in ds.extract(_rest({}), "ds", tmp_path).entities}
    assert p["org_receive:splunktcp-ssl:9997"]["requireClientCert"] is True
    assert p["org_receive:http://shop"]["sslVersions"] == "tls,-tls1.0"
    assert (
        p["org_out:tcpout:a"]["verifyServerCert"],
        p["org_out:tcpout:a"]["checksServerName"],
    ) == (
        True,
        True,
    )


def test_allowed_tls_versions():
    from delvecat_ingest.connectors.splunk.data import allowed_tls

    assert allowed_tls(None) is None
    assert allowed_tls("tls1.2") == ["tls1.2"]
    assert allowed_tls("*,-ssl2") == ["ssl3", "tls1.0", "tls1.1", "tls1.2", "tls1.3"]
    assert allowed_tls("tls,-tls1.0") == ["tls1.1", "tls1.2", "tls1.3"]
    assert allowed_tls("TLS1.2, tls1.3") == ["tls1.2", "tls1.3"]


def test_ssl_findings_on_inputs_and_outputs():
    from delvecat_ingest.health import _input_ssl_checks, _output_checks

    def checks(fn, props):
        out: list[dict[str, str]] = []
        fn({"properties": props}, out)
        return [c["message"] for c in out]

    tcp = {"kind": "splunktcp-ssl", "ssl": True}
    weak = checks(_input_ssl_checks, {**tcp, "requireClientCert": False, "sslVersions": "*,-ssl2"})
    assert len(weak) == 1
    assert "requireClientCert" in weak[0] and "SSL 3, TLS 1.0, TLS 1.1" in weak[0]
    good = {**tcp, "requireClientCert": True, "sslVersions": "tls1.2"}
    assert checks(_input_ssl_checks, good) == []
    # HEC senders show a token: no certificate needed; Splunk's default versions are fine.
    assert (
        checks(_input_ssl_checks, {"kind": "http", "ssl": True, "requireClientCert": False}) == []
    )
    assert checks(_input_ssl_checks, {"kind": "tcp", "ssl": False}) == []

    base = {"kind": "tcpout", "useAck": True, "ssl": True}
    assert "sslVerifyServerCert" in checks(_output_checks, {**base, "verifyServerCert": False})[0]
    named = checks(_output_checks, {**base, "verifyServerCert": True, "checksServerName": False})
    assert "sslCommonNameToCheck" in named[0]
    assert (
        checks(_output_checks, {**base, "verifyServerCert": True, "checksServerName": True}) == []
    )
    assert checks(_output_checks, base) == []  # read before these settings were collected
