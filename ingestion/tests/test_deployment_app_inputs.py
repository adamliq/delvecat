"""Inputs and output groups inside a Deployment Server's deployment apps, read from disk."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from delvecat_ingest import inapp
from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors import deployment_server as ds
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc)
SECRETS = ("Hec-Token-1", "Out-Pass-1", "aws-secret-1", "acme-queue")


class NoRest:
    def get(self, path, params=None):
        raise EndpointNotFound(path)


def _write(root, app, layer, name, text):
    d = root / app / layer
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.conf").write_text(text)


def _apps(root):
    _write(
        root,
        "org_inputs",
        "default",
        "inputs",
        """
[default]
host = $decideOnStartup

[monitor:///var/log/secure]
index = os
sourcetype = linux_secure

[http://hec1]
token = Hec-Token-1
index = web

[aws_cloudtrail://trail]
aws_account = prod
sqs_queue = acme-queue
secret_key = aws-secret-1
index = aws

[WinEventLog://Security]
disabled = 1

[http]
port = 8088
""",
    )
    _write(
        root,
        "org_inputs",
        "local",
        "inputs",
        """
[monitor:///var/log/secure]
index = os_secure
_TCP_ROUTING = siem
""",
    )
    _write(
        root,
        "org_inputs",
        "default",
        "app",
        "[launcher]\nversion = 1.2.0\n[ui]\nlabel = Org inputs\n",
    )
    _write(
        root,
        "org_outputs",
        "default",
        "outputs",
        """
[tcpout]
defaultGroup = primary

[tcpout:primary]
server = idx1:9997, idx2:9997
sslPassword = Out-Pass-1
useACK = true

[tcpout:siem]
server = siem:9997
""",
    )
    _write(root, "org_fwd", "default", "inputs", "[tcp://514]\nindex = net\n")
    _write(
        root,
        "org_fwd",
        "default",
        "outputs",
        "[tcpout]\ndefaultGroup = local\n\n[tcpout:local]\nserver = hf:9997\n",
    )


def build(tmp_path):
    _apps(tmp_path)
    out = ds.extract(NoRest(), "ds", tmp_path)
    b = assemble([{"id": "ds", "name": "ds", "kind": "deploymentServer"}], out, NOW)
    by_id = {e["id"]: e for e in b["entities"]}
    edges = {(x["from"], x["to"], x["type"]) for x in b["edges"]}
    return by_id, edges, b, out


def test_every_input_kind_layered_without_secrets(tmp_path):
    by_id, edges, b, _ = build(tmp_path)
    secure = by_id["ds:input:org_inputs:monitor:///var/log/secure"]["properties"]
    assert (secure["index"], secure["tcpRouting"]) == ("os_secure", ["siem"])  # local wins
    assert by_id["ds:input:org_inputs:WinEventLog://Security"]["disabled"] is True
    aws = by_id["ds:input:org_inputs:aws_cloudtrail://trail"]
    p = aws["properties"]
    assert p["modular"] is True and p["account"] == "prod"
    assert p["settingNames"] == ["aws_account", "secret_key", "sqs_queue"]
    assert "ds:input:org_inputs:http" not in by_id  # global settings, not an input
    assert "ds:input:org_inputs:http://hec1" in by_id
    text = json.dumps(b)
    for secret in SECRETS:
        assert secret not in text
    assert (
        "ds:deploymentApp:org_inputs",
        "ds:input:org_inputs:aws_cloudtrail://trail",
        "deploys",
    ) in edges


def test_output_groups_and_routing(tmp_path):
    by_id, edges, _, _ = build(tmp_path)
    primary = by_id["ds:outputGroup:org_outputs:tcpout:primary"]["properties"]
    assert primary["servers"] == ["idx1:9997", "idx2:9997"] and primary["default"] is True
    assert primary["useAck"] is True
    # Routed explicitly to a group another deployment app defines.
    assert (
        "ds:input:org_inputs:monitor:///var/log/secure",
        "ds:outputGroup:org_outputs:tcpout:siem",
        "feeds",
    ) in edges
    # No routing: the default group of its own app.
    assert ("ds:input:org_fwd:tcp://514", "ds:outputGroup:org_fwd:tcpout:local", "feeds") in edges
    assert (
        "ds:deploymentApp:org_outputs",
        "ds:outputGroup:org_outputs:tcpout:primary",
        "deploys",
    ) in edges


def test_deployed_inputs_are_fingerprinted(tmp_path):
    by_id, _, _, _ = build(tmp_path)
    aws = by_id["ds:input:org_inputs:aws_cloudtrail://trail"]["fingerprint"]
    assert aws["v"] >= 2
    # An add-on's own values are not hashed: another queue or key, the same fingerprint.
    other = tmp_path / "other"
    _apps(other)
    text = (other / "org_inputs/default/inputs.conf").read_text().replace("acme-queue", "q2")
    (other / "org_inputs/default/inputs.conf").write_text(text.replace("aws-secret-1", "k2"))
    out = ds.extract(NoRest(), "ds", other)
    again = next(e for e in out.entities if e["id"] == "ds:input:org_inputs:aws_cloudtrail://trail")
    assert again["fingerprint"] == aws


def test_an_unreadable_app_makes_the_part_partial(tmp_path, monkeypatch):
    real = ds.read_app_conf

    def flaky(app_dir, name):
        if app_dir.name == "org_fwd":
            raise PermissionError(13, "Permission denied")
        return real(app_dir, name)

    monkeypatch.setattr(ds, "read_app_conf", flaky)
    _, _, _, out = build(tmp_path)
    report = {r["connector"]: r for r in out.reports}["deploymentServer.appInputs"]
    assert report["status"] == "partial" and "org_fwd (Permission denied)" in report["message"]


def test_in_splunk_build_reads_its_own_folder_only_on_a_deployment_server(tmp_path, monkeypatch):
    apps = tmp_path / "etc" / "deployment-apps"
    apps.mkdir(parents=True)
    _apps(apps)
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    assert ds.local_apps_dir(NoRest()) == apps
    # Not a Deployment Server (no server classes or apps over REST): the folder is left alone.
    out = ds.extract(NoRest(), "sh", apps, only_on_server=True)
    assert not [e for e in out.entities if e["type"] == "input"]
    monkeypatch.delenv("SPLUNK_HOME")
    assert ds.local_apps_dir(NoRest()) is None
    assert inapp  # the in-Splunk build passes this folder (see inapp.build_here)


def test_repository_location_is_followed(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()

    class Conf:
        def get(self, path, params=None):
            if path.endswith("/configs/conf-serverclass"):
                loc = "$SPLUNK_HOME/repo"
                return {
                    "entry": [{"name": "global", "content": {"repositoryLocation": loc}, "acl": {}}]
                }
            raise EndpointNotFound(path)

    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))
    assert ds.local_apps_dir(Conf()) == repo


def test_the_repository_location_is_kept(tmp_path):
    _, _, b, out = build(tmp_path)
    facts = out.instance_facts["properties"]["deploymentServer"]
    assert facts == {
        "repositoryLocation": "$SPLUNK_HOME/etc/deployment-apps",
        "repositoryLocationChanged": False,
        "appsFolderRead": str(tmp_path),
    }

    class Global(NoRest):
        def get(self, path, params=None):
            if path.endswith("/configs/conf-serverclass"):
                return {
                    "entry": [
                        {
                            "name": "global",
                            "content": {"repositoryLocation": "/data/apps"},
                            "acl": {},
                        }
                    ]
                }
            return super().get(path, params)

    facts = ds.extract(Global(), "ds", tmp_path).instance_facts["properties"]["deploymentServer"]
    assert (facts["repositoryLocation"], facts["repositoryLocationChanged"]) == ("/data/apps", True)
    # Splunk's own default, as its serverclass.conf sets it: not a change.

    class Default(NoRest):
        def get(self, path, params=None):
            if path.endswith("/configs/conf-serverclass"):
                loc = "$SPLUNK_HOME/etc/deployment-apps"
                return {
                    "entry": [{"name": "global", "content": {"repositoryLocation": loc}, "acl": {}}]
                }
            return super().get(path, params)

    facts = ds.extract(Default(), "ds", tmp_path).instance_facts["properties"]["deploymentServer"]
    assert facts["repositoryLocationChanged"] is False
    # Not a Deployment Server: nothing recorded.
    assert "deploymentServer" not in (
        ds.extract(NoRest(), "sh").instance_facts.get("properties") or {}
    )


def test_a_stream_forwarder_keeps_the_stream_app_it_takes_its_configuration_from(tmp_path):
    _write(
        tmp_path,
        "Splunk_TA_stream",
        "local",
        "inputs",
        """
[streamfwd://streamfwd]
splunk_stream_app_location = https://admin:Secret-1@stream-sh.acme.example:8000/en-us/custom/splunk_app_stream/?key=Key-1
stream_forwarder_id =
disabled = 0
""",
    )
    out = ds.extract(NoRest(), "ds", tmp_path)
    (fwd,) = [e for e in out.entities if e["type"] == "input"]
    p = fwd["properties"]
    assert p["kind"] == "streamfwd"
    assert p["streamAppLocation"] == (
        "https://stream-sh.acme.example:8000/en-us/custom/splunk_app_stream/"
    )
    assert p["streamServer"] == "stream-sh.acme.example"
    assert not fwd.get("disabled")
    text = json.dumps(out.entities)
    assert "Secret-1" not in text and "Key-1" not in text and "admin" not in text


def test_a_stream_forwarder_without_a_location_keeps_none(tmp_path):
    _write(tmp_path, "Splunk_TA_stream", "default", "inputs", "[streamfwd://streamfwd]\n")
    (fwd,) = [e for e in ds.extract(NoRest(), "ds", tmp_path).entities if e["type"] == "input"]
    assert "streamAppLocation" not in fwd["properties"]
    assert "streamServer" not in fwd["properties"]


def test_a_disabled_output_group_is_fed_by_nothing(tmp_path):
    _write(
        tmp_path,
        "org_outputs",
        "default",
        "outputs",
        "[tcpout]\ndefaultGroup = primary\n\n[tcpout:primary]\nserver = idx1:9997\ndisabled = 1\n\n"
        "[tcpout:siem]\nserver = siem:9997\ndisabled = true\n\n[tcpout:spare]\nserver = s:9997\n",
    )
    _write(tmp_path, "org_outputs", "default", "inputs", "[tcp://514]\nindex = net\n")
    _write(
        tmp_path,
        "org_inputs",
        "local",
        "inputs",
        "[monitor:///var/log/secure]\n_TCP_ROUTING = siem\n\n"
        "[monitor:///var/log/messages]\n_TCP_ROUTING = spare\n",
    )
    out = ds.extract(NoRest(), "ds", tmp_path)
    b = assemble([{"id": "ds", "name": "ds", "kind": "deploymentServer"}], out, NOW)
    by_id = {e["id"]: e for e in b["entities"]}
    feeds = {(x["from"], x["to"]) for x in b["edges"] if x["type"] == "feeds"}
    primary, siem = (
        "ds:outputGroup:org_outputs:tcpout:primary",
        "ds:outputGroup:org_outputs:tcpout:siem",
    )
    assert by_id[primary]["disabled"] is True and by_id[siem]["disabled"] is True
    assert not [f for f in feeds if f[1] in (primary, siem)]  # default and routed: none
    assert ("ds:input:org_inputs:monitor:///var/log/messages",
            "ds:outputGroup:org_outputs:tcpout:spare") in feeds  # fmt: skip
    # Still listed as the app's own groups.
    edges = {(x["from"], x["to"], x["type"]) for x in b["edges"]}
    assert ("ds:deploymentApp:org_outputs", primary, "deploys") in edges


def test_a_hec_token_feeds_no_disabled_output_group():
    from delvecat_ingest.connectors.splunk.common import ref
    from delvecat_ingest.model import ExtractResult, entity

    out = ExtractResult()
    tok = entity(id="acme:input:http://shop", type="input", name="http://shop", instance="acme",
                 properties={"kind": "http"})  # fmt: skip
    groups = [
        entity(
            id=f"acme:outputGroup:tcpout:{g}",
            type="outputGroup",
            name=f"tcpout:{g}",
            instance="acme",
            disabled=off,
            properties={"kind": "tcpout"},
        )  # fmt: skip
        for g, off in (("siem", True), ("main", False))
    ]
    out.entities.extend([tok, *groups])
    out.refs.extend(ref(tok["id"], "outputGroup", f"tcpout:{g}", "feeds") for g in ("siem", "main"))
    b = assemble([{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}], out, NOW)
    feeds = {(x["from"], x["to"]) for x in b["edges"] if x["type"] == "feeds"}
    assert (tok["id"], "acme:outputGroup:tcpout:main") in feeds
    assert (tok["id"], "acme:outputGroup:tcpout:siem") not in feeds
