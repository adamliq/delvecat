"""The rsyslog build part: off unless asked for, which files it reads (and refuses), the
objects and links it makes, the host checks, a merge and what a public catalog leaves out.

Never the real /etc/rsyslog*: recorded files (``__files__``), samples and tmp_path only."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from delvecat_ingest import rsyslog
from delvecat_ingest.bundle import assemble, load_bundle, validate
from delvecat_ingest.cli import main
from delvecat_ingest.connectors.splunk import rsyslog_part
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.inapp import build_here
from delvecat_ingest.merge import merge_bundles
from delvecat_ingest.model import ExtractResult, entity
from delvecat_ingest.redaction import load_profile, redact_bundle
from delvecat_ingest.transport import EndpointForbidden, EndpointNotFound, FixtureTransport

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "splunk-9.4-dev"
SAMPLES = HERE / "fixtures" / "rsyslog-samples"
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
REMOTE = "/etc/rsyslog.d/remote.conf"
# What the samples' rules compare with: never in a public catalog, nor in any id.
SAMPLE_VALUES = ("10.1.1.1", "192.168.5.5", "5.5.5.1", "nfw.domain.com")

# A syslog server's configuration: one folder per kind of device, one per sender below it.
SMALL = """\
# Owner: Jane Example <jane.example@example.com>
module(load="imudp")
input(type="imudp" port="514" address="10.20.30.40")
template(name="fw" type="string" string="/data/syslog/fw/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="rt" type="string" string="/data/syslog/rt/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="lb" type="string" string="/data/syslog/lb/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="ap" type="string" string="/data/syslog/ap/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="rx" type="string" string="/data/syslog/rx/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="sy" type="string" string="/data/syslog/sy/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="un" type="string" string="/data/syslog/un/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
template(name="all" type="string" string="/data/syslog/all/%HOSTNAME%/%$YEAR%%$MONTH%%$DAY%.log")
if $fromhost-ip == '10.1.1.1' then { action(type="omfile" dynaFile="fw") stop }
if $hostname startswith 'rtr-' then { action(type="omfile" dynaFile="rt") stop }
if $fromhost-ip == '192.168.5.5' then { action(type="omfile" dynaFile="lb") stop }
if $msg contains 'nfw.domain.com' then { action(type="omfile" dynaFile="ap") stop }
if $fromhost-ip == '5.5.5.1' then { action(type="omfile" dynaFile="rx") stop }
if $fromhost-ip == '172.16.0.8' then { action(type="omfile" dynaFile="sy") stop }
if $fromhost-ip == '172.16.0.9' then { action(type="omfile" dynaFile="un") stop }
if $fromhost-ip == '172.16.0.10' then {
  action(type="omfwd" target="relay.example.net" port="6514" protocol="tcp")
  stop
}
*.* action(type="omfile" dynaFile="all")
"""


def _machine(root: Path, text: str = SMALL, name: str = REMOTE) -> Path:
    """A recorded machine with one rsyslog file (``__files__``)."""
    f = root.joinpath("__files__", *name.strip("/").split("/"))
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(text.encode())
    return root


def _extract(transport, instance: str = "sys", **options) -> tuple[ExtractResult, object]:
    """What the part makes, and what it returned (a count, or a count and a message)."""
    out = ExtractResult()
    ctx = Ctx(transport, instance, Options(rsyslog=True, **options))
    return out, rsyslog_part.extract_rsyslog(ctx, out)


def _input(inst: str, path: str, sourcetype: str, app: str | None = None, **props) -> dict:
    stanza = f"monitor://{path}"
    name = f"{app}:{stanza}" if app else stanza
    return entity(
        id=f"{inst}:input:{name}",
        type="input",
        name=stanza,
        instance=inst,
        properties={
            "kind": "monitor",
            "stanza": stanza,
            "sourcetype": sourcetype,
            "index": "network",
            "deploymentApp": app,
            **props,
        },
    )


def _checks(e: dict) -> dict[str, str]:
    return {c["check"]: c["message"] for c in (e.get("health") or {}).get("checks", [])}


# --- reading -------------------------------------------------------------------------


def test_recorded_file_is_the_sample_byte_for_byte():
    recorded = (FIXTURE / "__files__" / "etc" / "rsyslog.d" / "remote.conf").read_bytes()
    assert recorded == (SAMPLES / "template2.conf").read_bytes()
    assert b"\r\n" in recorded  # git must not turn it into LF (.gitattributes: -text)


def test_fixture_transport_reads_recorded_files_only():
    t = FixtureTransport(FIXTURE)
    assert t.read_file(REMOTE).startswith(b"#")
    assert t.list_files("/etc/rsyslog.d/*.conf") == [REMOTE]
    assert t.list_files("/etc/nothing/*.conf") == []
    for bad in ("/etc/rsyslog.conf", "etc/rsyslog.d/remote.conf", "/etc/rsyslog.d/../../x"):
        with pytest.raises(EndpointNotFound):
            t.read_file(bad)


class _NoFiles(FixtureTransport):
    """A recorded machine whose files must not be touched."""

    def read_file(self, path):
        raise AssertionError(f"read {path}")

    def list_files(self, pattern):
        raise AssertionError(f"listed {pattern}")


def test_off_unless_asked_for(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a local file was read")

    monkeypatch.setattr(rsyslog_part, "_read_local", refuse)
    monkeypatch.setattr(FixtureTransport, "read_file", _NoFiles.read_file)
    monkeypatch.setattr(FixtureTransport, "list_files", _NoFiles.list_files)
    # In the app, all parts (parts=None) and the default build leave it out.
    steps: list[str] = []
    here = build_here(FixtureTransport(FIXTURE), "acme", progress=steps.append)
    assert "splunk.rsyslog" not in steps
    out = tmp_path / "cli.json"
    assert main(["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--out", str(out)]) == 0
    for b in (here, load_bundle(out)):
        assert not [e for e in b["entities"] if e["type"].startswith("rsyslog")]
        assert "splunk.rsyslog" not in {r["connector"] for r in b["ingestionReport"]}
    assert Options().rsyslog is False


def test_cli_reads_the_recorded_machine_and_named_files(tmp_path):
    out = tmp_path / "b.json"
    base = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog"]
    assert main([*base, "--rsyslog", "--out", str(out)]) == 0
    b = load_bundle(out)
    configs = [e for e in b["entities"] if e["type"] == "rsyslogConfig"]
    assert [c["id"] for c in configs] == [f"acme:rsyslogConfig:{REMOTE}"]

    # Copies on this machine's disk, one recorded as the path it has on the server.
    t1, t2 = SAMPLES / "template1.conf", SAMPLES / "template2.conf"
    args = ["--rsyslog-config", f"{t2}={REMOTE}", "--rsyslog-config", str(t1)]
    assert main([*base, *args, "--out", str(out)]) == 0
    b = load_bundle(out)
    assert validate(b) == []
    by_id = {e["id"]: e for e in b["entities"]}
    names = sorted(e["name"] for e in b["entities"] if e["type"] == "rsyslogConfig")
    assert names == sorted([REMOTE, str(t1)])
    dests = [e for e in b["entities"] if e["type"] == "rsyslogDestination"]
    assert len(dests) == 3 + 7
    contains = {(x["from"], x["to"]) for x in b["edges"] if x["type"] == "contains"}
    for d in dests:
        assert (f"acme:rsyslogConfig:{d['properties']['config']}", d["id"]) in contains
    # No id or edge names what a rule compares with.
    ids = json.dumps([[e["id"] for e in b["entities"]], b["edges"]])
    assert not [v for v in SAMPLE_VALUES if v in ids]
    remote = by_id[f"acme:rsyslogConfig:{REMOTE}"]
    assert remote["properties"]["destinations"] == 7
    assert {r["status"] for r in remote["properties"]["rules"]} >= {"ok", "shadowed"}
    assert "rsyslogFileMode" in _checks(remote)
    found = {c for d in dests for c in _checks(d)}
    assert {"rsyslogRegex", "rsyslogPathFromMessage", "rsyslogRuleShadowed"} <= found
    report = next(r for r in b["ingestionReport"] if r["connector"] == "splunk.rsyslog")
    assert report["status"] == "ok"


def test_cli_rsyslog_config_errors(tmp_path, capsys):
    base = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog",
            "--out", str(tmp_path / "x")]  # fmt: skip
    assert main([*base, "--rsyslog-config", " "]) == 2
    assert main([*base, "--rsyslog-config", f"{tmp_path}/*.conf=/etc/rsyslog.d/x.conf"]) == 2
    err = capsys.readouterr().err
    assert "no file named" in err and "several files" in err
    # Without an absolute path after "=", the whole value names the file (not there here).
    assert main([*base, "--rsyslog-config", "a.conf=relative.conf"]) == 0
    report = load_bundle(tmp_path / "x")["ingestionReport"]
    r = next(r for r in report if r["connector"] == "splunk.rsyslog")
    assert r["status"] == "skipped" and "a.conf=relative.conf was not found" in r["message"]


def test_in_app_reads_the_recorded_machine_and_reports_what_is_missing():
    steps: list[str] = []
    b = build_here(FixtureTransport(FIXTURE), "acme", parts={"rsyslog"}, progress=steps.append)
    assert [s for s in steps if "." in s] == ["splunk.rsyslog"]
    assert any(e["id"] == f"acme:rsyslogConfig:{REMOTE}" for e in b["entities"])

    def report(paths):
        b = build_here(FixtureTransport(FIXTURE), "acme", parts={"rsyslog"}, rsyslog_paths=paths)
        return next(r for r in b["ingestionReport"] if r["connector"] == "splunk.rsyslog")

    gone = report("/etc/rsyslog.d/gone.conf")
    assert gone["status"] == "skipped"
    assert (
        gone["message"] == "not available: /etc/rsyslog.d/gone.conf was not found on this machine"
    )
    some = report("/etc/rsyslog.conf, /etc/rsyslog.d/*.conf")
    assert some["status"] == "partial"
    assert some["message"] == f"read {REMOTE}; /etc/rsyslog.conf was not found on this machine"


def test_unreadable_file_is_permission_denied(tmp_path):
    class Denied(FixtureTransport):
        def read_file(self, path):
            raise EndpointForbidden(path)

    b = build_here(Denied(FIXTURE), "acme", parts={"rsyslog"})
    r = next(r for r in b["ingestionReport"] if r["connector"] == "splunk.rsyslog")
    assert r["status"] == "skipped" and r["message"].startswith("permission denied: ")
    assert REMOTE in r["message"]


def test_in_app_paths_are_restricted(monkeypatch):
    for bad in ("/etc/shadow", "/etc/rsyslog.d/../shadow.conf", "rsyslog.conf",
                "/etc/rsyslog.d/x.conf;/etc/passwd", "/etc/rsyslog.d/sub/x.conf"):  # fmt: skip
        with pytest.raises(ValueError):
            build_here(FixtureTransport(FIXTURE), "acme", parts={"rsyslog"}, rsyslog_paths=bad)

    # Without recorded files (Splunk's REST), this machine's disk, restricted.
    class Rest:
        def __init__(self):
            self.inner = FixtureTransport(FIXTURE)

        def __getattr__(self, name):
            if name in ("read_file", "list_files"):
                raise AttributeError(name)
            return getattr(self.inner, name)

    calls = []

    def fake(path, restricted):
        calls.append((path, restricted))
        raise FileNotFoundError(path)

    monkeypatch.setattr(rsyslog_part, "_read_local", fake)
    b = build_here(Rest(), "acme", parts={"rsyslog"})
    assert calls == [(REMOTE, True)]
    r = next(r for r in b["ingestionReport"] if r["connector"] == "splunk.rsyslog")
    assert r["status"] == "skipped"


def test_local_reads_refuse_links_out_folders_pipes_and_large_files(tmp_path, monkeypatch):
    outside = tmp_path / "secret.txt"
    outside.write_text("x")
    with pytest.raises(rsyslog_part._Refused, match="leads outside"):
        rsyslog_part._read_local(str(outside), True)
    # Pretend tmp_path/etc is /etc: a link in it to a file outside is still refused.
    etc = tmp_path / "etc" / "rsyslog.d"
    etc.mkdir(parents=True)
    allowed = re.compile(rf"^{re.escape(str(etc))}/[A-Za-z0-9_.-]+\.conf$")
    monkeypatch.setattr(rsyslog, "RSYSLOG_PATH", allowed)
    (etc / "ok.conf").write_text("*.* /var/log/all.log\n")
    assert rsyslog_part._read_local(str(etc / "ok.conf"), True) == b"*.* /var/log/all.log\n"
    (etc / "link.conf").symlink_to(outside)
    with pytest.raises(rsyslog_part._Refused, match="leads outside"):
        rsyslog_part._read_local(str(etc / "link.conf"), True)
    (etc / "dir.conf").mkdir()
    with pytest.raises(rsyslog_part._Refused):
        rsyslog_part._read_local(str(etc / "dir.conf"), True)
    if hasattr(os, "mkfifo"):
        os.mkfifo(etc / "pipe.conf")
        with pytest.raises(rsyslog_part._Refused, match="not a regular file"):
            rsyslog_part._read_local(str(etc / "pipe.conf"), True)
    monkeypatch.setattr(rsyslog, "MAX_FILE_BYTES", 10)
    (etc / "big.conf").write_text("x" * 11)
    with pytest.raises(rsyslog_part._Refused, match="larger than"):
        rsyslog_part._read_local(str(etc / "big.conf"), True)
    with pytest.raises(FileNotFoundError):
        rsyslog_part._read_local(str(etc / "gone.conf"), True)
    # A * reads every allowed match, sorted (not the folder, link or pipe as files).
    assert rsyslog_part._expand_local(str(etc / "*.conf"), True) == [
        str(etc / n) for n in ("big.conf", "link.conf", "ok.conf")
    ]


def test_local_files_named_on_the_command_line(tmp_path):
    (tmp_path / "b.conf").write_text(SMALL)
    (tmp_path / "a.conf").write_text('template(name="fw" type="string" string="/x/%HOSTNAME%")\n')
    (tmp_path / "c.conf").write_bytes(b"\xff\xfe broken \x00")
    every = str(tmp_path / "*.conf")
    out, found = _extract(
        FixtureTransport(tmp_path), rsyslog_paths=(every,), rsyslog_files={every: every}
    )
    configs = [e["name"] for e in out.entities if e["type"] == "rsyslogConfig"]
    assert configs == [str(tmp_path / n) for n in ("a.conf", "b.conf", "c.conf")]
    assert found == len(out.entities)
    out, _ = _extract(FixtureTransport(tmp_path), rsyslog_paths=("/etc/rsyslog.d/x.conf",),
                   rsyslog_files={"/etc/rsyslog.d/x.conf": str(tmp_path / "b.conf")})  # fmt: skip
    assert [e["name"] for e in out.entities if e["type"] == "rsyslogConfig"] == [
        "/etc/rsyslog.d/x.conf"
    ]
    with pytest.raises(EndpointNotFound, match="was not found"):
        _extract(FixtureTransport(tmp_path), rsyslog_paths=("/x.conf",),
                 rsyslog_files={"/x.conf": str(tmp_path / "gone.conf")})  # fmt: skip


def test_too_many_files_are_cut(tmp_path, monkeypatch):
    for i in range(4):
        _machine(tmp_path, "*.* /var/log/all.log\n", f"/etc/rsyslog.d/f{i}.conf")
    monkeypatch.setattr(rsyslog, "MAX_FILES", 3)
    out, (n, message) = _extract(
        FixtureTransport(tmp_path), rsyslog_paths=("/etc/rsyslog.d/*.conf",)
    )
    assert message.endswith("only the first 3 of 4 files were read")
    assert len([e for e in out.entities if e["type"] == "rsyslogConfig"]) == 3


# --- links and host checks -------------------------------------------------------------


def _small_catalog(tmp_path, inputs: list[dict]) -> dict:
    out, _ = _extract(FixtureTransport(_machine(tmp_path)))
    out.entities.extend(inputs)
    out.entities.append(
        entity(id="sys:sourcetype:fortigate", type="sourcetype", name="fortigate", instance="sys")
    )
    insts = [{"id": "sys", "name": "sys", "kind": "splunkEnterprise"},
             {"id": "other", "name": "other", "kind": "splunkEnterprise"}]  # fmt: skip
    return assemble(insts, out, NOW)


def test_links_and_host_checks(tmp_path):
    inputs = [
        _input("sys", "/data/syslog/fw", "fortigate", hostSegment="4"),  # right
        _input("other", "/data/syslog/fw/*/*.log", "fortigate", hostSegment="4"),  # elsewhere
        _input("sys", "/data/syslog/rt/*/*.log", "cisco:ios", hostSegment="3"),  # wrong folder
        _input("sys", "/data/syslog/lb", "f5:bigip"),  # neither
        _input("sys", "/data/syslog/ap", "app", hostRegex=r"^/data/syslog/ap/([^/]+)/"),
        _input("sys", "/data/syslog/rx", "rx", hostRegex=r"^/data/([^/]+)/"),  # wrong group
        _input("sys", "/data/syslog/sy", "syslog"),  # the event gives the host
        _input("sys", "/var/log/secure", "linux_secure"),
    ]
    b = _small_catalog(tmp_path, inputs)
    assert validate(b) == []
    by_id = {e["id"]: e for e in b["entities"]}
    feeds = {(x["from"], x["to"]) for x in b["edges"] if x["type"] == "feeds"}
    dest = {e["displayName"]: e for e in b["entities"] if e["type"] == "rsyslogDestination"}
    fw = dest["fw"]["id"]
    # The same machine's input wins over a more specific one on another stack.
    assert (fw, "sys:input:monitor:///data/syslog/fw") in feeds
    assert (fw, "other:input:monitor:///data/syslog/fw/*/*.log") not in feeds
    assert all(x["origin"] == "inferred" for x in b["edges"] if x["type"] == "feeds")
    assert not {"rsyslogHostSegment", "rsyslogNotRead"} & set(_checks(dest["fw"]))
    rt = _checks(dest["rt"])["rsyslogHostSegment"]
    assert "host_segment = 3" in rt and "segment 3 of the path (rt)" in rt
    assert "segment 4 (%HOSTNAME%)" in rt and rt.endswith("Set host_segment = 4.")
    assert "neither host_segment nor host_regex" in _checks(dest["lb"])["rsyslogHostSegment"]
    assert "rsyslogHostSegment" not in _checks(dest["ap"])
    assert "host_regex does not capture" in _checks(dest["rx"])["rsyslogHostSegment"]
    assert "rsyslogHostSegment" not in _checks(dest["sy"])
    un = _checks(dest["un"])["rsyslogNotRead"]
    assert "/data/syslog/un" in un and "host_segment = 4" in un
    assert "rsyslogNotRead" not in _checks(dest["all"])  # the catch-all stays on the server
    assert "rsyslogNotRead" not in _checks(dest["Forward (tcp)"])
    assert by_id["sys:input:monitor:///data/syslog/rt/*/*.log"]["type"] == "input"


def test_no_file_inputs_no_not_read(tmp_path):
    b = _small_catalog(tmp_path, [])
    assert not [e for e in b["entities"] if "rsyslogNotRead" in _checks(e)]


def test_index_time_host_rule_is_fine(tmp_path):
    inputs = [_input("sys", "/data/syslog/lb", "f5:bigip")]
    out, _ = _extract(FixtureTransport(_machine(tmp_path)))
    out.entities.extend(inputs)
    out.entities.append(
        entity(id="sys:sourcetype:f5:bigip", type="sourcetype", name="f5:bigip", instance="sys",
               properties={"indexTime": [{"actions": ["setHost"]}]})
    )  # fmt: skip
    b = assemble([{"id": "sys", "name": "sys", "kind": "splunkEnterprise"}], out, NOW)
    lb = next(e for e in b["entities"] if e.get("displayName") == "lb")
    assert "rsyslogHostSegment" not in _checks(lb)


def test_deployment_app_reaching_the_syslog_server_counts_as_the_same_machine():
    from delvecat_ingest.rsyslog_links import link_rsyslog

    dest = entity(id="sys:rsyslogDestination:x#fw", type="rsyslogDestination", name="fw",
                  instance="sys", properties={"kind": "dynafile", "hostProperty": "hostname",
                  "pathParts": [{"text": "/data/syslog/fw/"}, {"property": "hostname"},
                                {"text": "/a.log"}]})  # fmt: skip
    near = _input("ds", "/data/syslog/...", "fortigate", app="acme_syslog")
    far = _input("ds", "/data/syslog/fw", "fortigate", app="acme_other")
    apps = [entity(id=f"ds:deploymentApp:{a}", type="deploymentApp", name=a, instance="ds")
            for a in ("acme_syslog", "acme_other")]  # fmt: skip
    client = entity(id="ds:deploymentClient:c1", type="deploymentClient", name="c1",
                    instance="ds", properties={"hostname": "syslog01"})  # fmt: skip
    edges = [{"from": "ds:deploymentApp:acme_syslog", "to": client["id"], "type": "deploys"}]
    insts = [{"id": "sys", "properties": {"serverName": "syslog01.acme.example"}}]
    got = link_rsyslog([dest, near, far, *apps, client], edges, insts)
    assert [(x["from"], x["to"]) for x in got] == [(dest["id"], near["id"])]
    # Not reached: the most specific input anywhere.
    got = link_rsyslog([dest, near, far, *apps, client], [], insts)
    assert [(x["from"], x["to"]) for x in got] == [(dest["id"], far["id"])]


def test_merge_links_across_stacks_and_refreshes_the_checks(tmp_path):
    sys_b = _small_catalog(tmp_path, [_input("sys", "/var/log/secure", "linux_secure")])
    fw = next(e for e in sys_b["entities"] if e.get("displayName") == "fw")
    assert "rsyslogNotRead" in _checks(fw)
    hf = ExtractResult(entities=[_input("hf", "/data/syslog/fw", "fortigate", hostSegment="3")])
    hf_b = assemble([{"id": "hf", "name": "hf", "kind": "splunkEnterprise"}], hf, NOW)
    sys_b["instances"] = [i for i in sys_b["instances"] if i["id"] == "sys"]
    m = merge_bundles([("sys", sys_b), ("hf", hf_b)], generated_at=NOW)
    assert validate(m) == []
    fw = next(e for e in m["entities"] if e.get("displayName") == "fw")
    feeds = [x for x in m["edges"] if x["type"] == "feeds" and x["from"] == fw["id"]]
    assert [x["to"] for x in feeds] == ["hf:input:monitor:///data/syslog/fw"]
    checks = _checks(fw)
    assert "rsyslogNotRead" not in checks and "host_segment = 3" in checks["rsyslogHostSegment"]
    assert "rsyslogNotRead" in _checks(
        next(e for e in m["entities"] if e.get("displayName") == "un")
    )


def test_deployment_app_inputs_keep_host_segment_and_regex(tmp_path):
    from delvecat_ingest.connectors import deployment_server as ds

    d = tmp_path / "acme_syslog" / "local"
    d.mkdir(parents=True)
    (d / "inputs.conf").write_text(
        "[monitor:///data/syslog/fw]\nhost_segment = 4\nsourcetype = fortigate\n\n"
        "[monitor:///data/syslog/rt]\nhost_regex = ^/data/syslog/rt/([^/]+)/\n"
    )

    class NoRest:
        def get(self, path, params=None):
            raise EndpointNotFound(path)

    out = ds.extract(NoRest(), "ds", tmp_path)
    props = {e["name"]: e["properties"] for e in out.entities if e["type"] == "input"}
    assert props["acme_syslog:monitor:///data/syslog/fw"]["hostSegment"] == "4"
    assert (
        props["acme_syslog:monitor:///data/syslog/rt"]["hostRegex"] == "^/data/syslog/rt/([^/]+)/"
    )


# --- privacy -------------------------------------------------------------------------


def _sample_bundle(tmp_path, *extra: str) -> dict:
    out = tmp_path / "s.json"
    (tmp_path / "small.conf").write_text(SMALL)
    args = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog",
            "--rsyslog-config", f"{SAMPLES / 'template2.conf'}={REMOTE}",
            "--rsyslog-config", str(SAMPLES / "template1.conf"),
            "--rsyslog-config", f"{tmp_path / 'small.conf'}=/etc/rsyslog.d/small.conf",
            "--out", str(out), *extra]  # fmt: skip
    assert main(args) == 0
    return load_bundle(out)


PRIVATE = (*SAMPLE_VALUES, "relay.example.net", "10.20.30.40", "172.16.0.9", "rtr-",
           "Jane Example", "jane.example@example.com", "devname=")  # fmt: skip


def test_internal_keeps_values_and_never_comments_or_emails(tmp_path):
    text = json.dumps(_sample_bundle(tmp_path))
    for value in (*SAMPLE_VALUES, "relay.example.net", "10.20.30.40", "rtr-", "devname="):
        assert value in text, value
    assert "Jane Example" not in text and "jane.example@example.com" not in text


def test_public_catalog_leaves_out_what_rules_compare_with(tmp_path):
    b = _sample_bundle(tmp_path, "--redact-profile", "public")
    assert validate(b) == []
    rsys = [e for e in b["entities"] if e["type"].startswith("rsyslog")]
    assert rsys
    text = json.dumps(rsys) + json.dumps(b["edges"])
    assert not [v for v in PRIVATE if v in text]
    small = next(e for e in rsys if e["name"] == "/etc/rsyslog.d/small.conf")
    rules = small["properties"]["rules"]
    # Which property, how and whether negated stay; not what it is compared with.
    assert rules[0]["filter"]["conditions"] == [
        {"negate": False, "operator": "isequal", "property": "fromhost-ip"}
    ]
    assert all("examples" not in i for e in rsys for i in e["properties"].get("lint") or [])
    fwd = next(e for e in rsys if e["properties"].get("kind") == "forward")
    assert "target" not in fwd["properties"] and fwd["properties"]["port"] == "6514"
    assert b["redaction"]["counts"]["rsyslogValues"] > 0
    # The paths and the findings stay.
    assert any(e["name"].startswith("/data/syslog/firewall/new/") for e in rsys)
    assert any((e.get("health") or {}).get("checks") for e in rsys)


def test_redact_command_on_a_built_catalog(tmp_path):
    b = _sample_bundle(tmp_path)
    counts = redact_bundle(b, load_profile("public"), salt="s")
    assert counts["rsyslogValues"] > 0
    text = json.dumps([e for e in b["entities"] if e["type"].startswith("rsyslog")])
    assert not [v for v in PRIVATE if v in text]


def test_the_build_command_checks_the_paths_as_the_part_does():
    source = Path(__file__).parents[2] / "splunk-app" / "delvecat" / "bin" / "delvecatbuild.py"
    text = source.read_text(encoding="utf-8")
    assert 'Match("rsyslogpaths", RSYSLOG_PATHS.pattern)' in text
    assert "rsyslog_paths=self.rsyslogpaths" in text
    ok = "/etc/rsyslog.conf, /etc/rsyslog.d/*.conf,/etc/rsyslog.d/remote.conf"
    assert rsyslog.RSYSLOG_PATHS.match(ok)
    for bad in ("/etc/shadow", "/etc/rsyslog.d/../x.conf", "/etc/rsyslog.d/a.conf,/tmp/x.conf"):
        assert not rsyslog.RSYSLOG_PATHS.match(bad)


def test_the_build_page_checks_the_paths_as_the_part_does():
    """The Build page's paths field (web/src/lib/splunkBuild.ts) refuses what the app refuses."""
    source = Path(__file__).parents[2] / "web" / "src" / "lib" / "splunkBuild.ts"
    text = source.read_text(encoding="utf-8")
    m = re.search(r"export const RSYSLOG_PATH = /(.+)/;", text)
    assert m, "RSYSLOG_PATH is not in splunkBuild.ts"
    assert m.group(1).replace("\\/", "/") == rsyslog.RSYSLOG_PATH.pattern
    assert f'DEFAULT_RSYSLOG_PATH = "{rsyslog.DEFAULT_RSYSLOG_PATH}"' in text
    assert f"MAX_RSYSLOG_FILES = {rsyslog.MAX_FILES};" in text
