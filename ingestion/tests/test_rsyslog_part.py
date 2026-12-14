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


def test_cli_builds_from_rsyslog_files_alone(tmp_path, capsys, monkeypatch):
    """On a syslog server with no Splunk to ask: only the files, and the machine's name."""
    out = tmp_path / "s.json"
    t2 = SAMPLES / "template2.conf"
    base = ["build", "--instance", "syslog01", "--rsyslog-config", f"{t2}={REMOTE}"]
    monkeypatch.setattr("socket.gethostname", lambda: "syslog01.acme.example")
    assert main([*base, "--out", str(out)]) == 0
    b = load_bundle(out)
    assert validate(b) == []
    assert b["instances"][0]["properties"]["serverName"] == "syslog01.acme.example"
    assert {e["type"] for e in b["entities"]} == {"rsyslogConfig", "rsyslogDestination"}
    parts = [r["connector"] for r in b["ingestionReport"] if r["connector"].startswith("splunk")]
    assert parts == ["splunk.rsyslog"]
    assert main([*base, "--server-name", "syslog01", "--out", str(out)]) == 0
    assert load_bundle(out)["instances"][0]["properties"]["serverName"] == "syslog01"
    # Nothing else to read, and no name to give a Splunk instance.
    assert main([*base, "--only", "inputs", "--out", str(out)]) == 2
    assert main(["build", "--fixtures", str(FIXTURE), "--instance", "x", "--server-name", "s",
                 "--out", str(out)]) == 2  # fmt: skip
    err = capsys.readouterr().err
    assert "runs only part rsyslog" in err and "--server-name is for a build" in err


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
    # A missing copy is named by the path it stands for: the report never holds the local
    # copy's path (a home folder with a login name); the command line warns with it.
    with pytest.raises(EndpointNotFound, match="the local copy of /x.conf was not found") as e:
        _extract(FixtureTransport(tmp_path), rsyslog_paths=("/x.conf",),
                 rsyslog_files={"/x.conf": str(tmp_path / "gone.conf")})  # fmt: skip
    assert str(tmp_path) not in str(e.value)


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


HOSTS = """\
template(name="ip" type="string" string="/data/syslog/ip/%fromhost-ip%/%$YEAR%.log")
template(name="nm" type="string" string="/data/syslog/nm/%HOSTNAME%.log")
if $fromhost-ip == '10.1.1.1' then { action(type="omfile" dynaFile="ip") stop }
if $fromhost-ip == '10.1.1.2' then { action(type="omfile" dynaFile="nm") stop }
"""


def _host_checks(tmp_path, inputs: list[dict]) -> dict[str, str]:
    """The host check of each destination of HOSTS, by its name."""
    out, _ = _extract(FixtureTransport(_machine(tmp_path, HOSTS)))
    out.entities.extend(inputs)
    b = assemble([{"id": "sys", "name": "sys", "kind": "splunkEnterprise"}], out, NOW)
    return {
        e["displayName"]: _checks(e).get("rsyslogHostSegment", "")
        for e in b["entities"]
        if e["type"] == "rsyslogDestination"
    }


@pytest.mark.parametrize(
    ("regex", "fine"),
    [
        (r"^/data/syslog/ip/(\d+\.\d+\.\d+\.\d+)/", True),  # only an address fits: fine
        (r"/ip/(?<host>[^/]+)/", True),  # a PCRE named group
        (r"^/data/syslog/(ip)/", False),  # the wrong folder
        (r"^/data/syslog/ip/(\d+)\.", False),  # stops inside the address
        (r"^/data/syslog/ip/[^/]+/(\d+)", False),  # the year
        (r"(?<=ip/)([^/]+)(?=/)", True),  # look-arounds are fine
        (r"^/data/syslog/ip/(?:[^/]+)/", False),  # no group at all
        # Read otherwise by PCRE than by Python: no verdict rather than a wrong one.
        (r"^/data/syslog/(ip)/[[:digit:]]", True),
        (r"^/data/syslog/(ip)/\1", True),
        (r"^/data/syslog/(ip)/\K", True),
        (r"^/data/syslog/(?|(ip)|(x))/", True),
        (r"^/data/syslog/(ip)/[0-9]++", True),
        (r"^/data/syslog/(ip)/x{,64}", True),  # {,n}: a count to Python, text to older PCRE
        (r"^/data/syslog/(ip)/x{,}", True),
        (r"^(?=/data/syslog/(ip)/)", True),  # a first group inside a look-around
        (r"\_?/(ip)/", False),  # \_ is "_" to all of them: a verdict
        # Python's re backtracks for hours on the first and runs out of memory on the
        # second; the check runs them without backtracking, and gives up on the second
        (r"^(?:.|.)*/x/([^/]+)/", False),
        (r"^/data/syslog/ip/([^/]+)/(?:(?:(?:){1000}){1000}){1000}", True),
    ],
)
def test_host_regex_is_tried_on_real_looking_names(tmp_path, regex, fine):
    checks = _host_checks(tmp_path, [_input("sys", "/data/syslog/ip", "fw", hostRegex=regex)])
    assert (checks["ip"] == "") is fine, checks["ip"]
    if not fine:
        assert "host_regex does not capture segment 4 of the path" in checks["ip"]


def test_host_regex_parity_with_the_web():
    """The same lists as web/src/lib/rsyslog.test.ts: both sides give a verdict on the same
    patterns, those PCRE and Python's re read alike."""
    from delvecat_ingest.rsyslog_links import _shared_pcre

    for p in (r"a{,2}", r"a{,}", r"(a)\1", r"[[:digit:]]", r"\K", r"a++", r"(?|a)", r"a(?i)b",
              r"a{1001}", "\\\u00e9"):  # fmt: skip
        assert not _shared_pcre(p), p
    for p in (r"(?i)a{2,3}", r"\_", r"(?<h>x)", r"(?P<h>x)", r"\d\.\Z", r"[\]a]", r"a{}"):
        assert _shared_pcre(p), p


def test_host_inside_a_file_name_needs_a_host_regex(tmp_path):
    def check(**props) -> str:
        return _host_checks(tmp_path, [_input("sys", "/data/syslog/nm", "fw", **props)])["nm"]

    assert "neither host_segment nor host_regex" in check()
    assert "Set a host_regex whose first group is the sender's name in %HOSTNAME%.log." in check()
    seg = check(hostSegment="4")
    assert "host_segment = 4, but the sender's name is only part of a name" in seg
    assert check(hostRegex=r"^/data/syslog/nm/(.+)\.log$") == ""
    assert check(hostRegex=r"/nm/([^/.]+)") == ""  # the short name, up to the first dot
    assert "does not capture the sender's name" in check(hostRegex=r"/(nm)/")


def _dest_checks(tmp_path, text: str, inputs: list[dict]) -> tuple[dict, dict, set]:
    """Each destination's checks and the configuration's, by name, and the feeds links."""
    out, _ = _extract(FixtureTransport(_machine(tmp_path, text)))
    out.entities.extend(inputs)
    b = assemble([{"id": "sys", "name": "sys", "kind": "splunkEnterprise"}], out, NOW)
    dests = {e["displayName"]: e for e in b["entities"] if e["type"] == "rsyslogDestination"}
    config = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    names = {e["id"]: n for n, e in dests.items()}
    feeds = {(names[x["from"]], x["to"]) for x in b["edges"] if x["type"] == "feeds"}
    return {n: _checks(e) for n, e in dests.items()}, _checks(config), feeds


def test_a_file_whose_template_rsyslog_cannot_find_is_never_written(tmp_path):
    text = (
        'input(type="imudp" port="514")\n'
        'if $fromhost-ip startswith \'10.\' then { action(type="omfile" dynaFile="nosuch") '
        "stop }\n"
        'if $fromhost-ip startswith \'11.\' then { action(type="omfile" dynaFile="Later") '
        "stop }\n"
        'template(name="Later" type="string" string="/data/later/%HOSTNAME%/a.log")\n'
    )
    inputs = [_input("sys", "/data/later", "fw", hostSegment="2"), _input("sys", "/x", "y")]
    dests, config, feeds = _dest_checks(tmp_path, text, inputs)
    assert "rsyslogTemplateMissing" in config
    assert dests["nosuch"] == {} and dests["Later"] == {}  # neither NotRead nor HostSegment
    assert feeds == set()
    # defined before the rule: written, linked and checked
    moved = text.splitlines()
    moved.insert(1, moved.pop())
    dests, config, feeds = _dest_checks(tmp_path, "\n".join(moved) + "\n", inputs)
    assert {n for n, _ in feeds} == {"Later"}
    assert "host_segment = 2" in dests["Later"]["rsyslogHostSegment"]


def test_template_from_another_file_read_is_found(tmp_path):
    template = 'template(name="T" type="string" string="/data/t/%HOSTNAME%/a.log")\n'
    rule = 'if $fromhost-ip == \'10.1.1.1\' then { action(type="omfile" dynaFile="T") }\n'
    root = _machine(tmp_path, template, "/etc/rsyslog.conf")
    _machine(root, rule)
    out, _ = _extract(FixtureTransport(root), rsyslog_paths=("/etc/rsyslog.conf", REMOTE))
    dest = next(e for e in out.entities if e["type"] == "rsyslogDestination")
    assert "templateMissing" not in dest["properties"] and dest["properties"]["hostSegment"] == 3


# The stock rules of a server's own logs, and no listener.
OWN_LOGS = """\
*.info;mail.none;authpriv.none;cron.none /var/log/messages
authpriv.* /var/log/secure
mail.* -/var/log/maillog
cron.* /var/log/cron
local7.* /var/log/boot.log
"""


def test_the_servers_own_logs_are_not_reported_unread(tmp_path):
    splunkd = [_input("sys", "/opt/splunk/var/log/splunk", "splunkd")]
    dests, _, _ = _dest_checks(tmp_path, OWN_LOGS, splunkd)
    assert len(dests) == 5 and not any("rsyslogNotRead" in c for c in dests.values())
    # a listener feeds them: other machines' messages go there too
    dests, _, _ = _dest_checks(tmp_path, 'input(type="imudp" port="514")\n' + OWN_LOGS, splunkd)
    assert all("rsyslogNotRead" in c for c in dests.values())
    # a listener with a ruleset of its own (called from there too), or a rule on the sender
    text = (
        'input(type="imtcp" port="514" ruleset="Remote")\n'
        'ruleset(name="remote") {\n  local7.* /data/net.log\n  call Archive\n}\n'
        'ruleset(name="archive") {\n  *.* /data/archive.log\n}\n'
        'if $fromhost-ip startswith \'10.\' then { action(type="omfile" file="/data/ten.log") }\n'
        + OWN_LOGS
    )
    dests, _, _ = _dest_checks(tmp_path, text, splunkd)
    unread = {n for n, c in dests.items() if "rsyslogNotRead" in c}
    assert unread == {"net.log", "ten.log"}  # archive.log is a catch-all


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
    # a heavy forwarder on the syslog server itself: the same machine, another stack
    hf = ExtractResult(entities=[_input("hf", "/data/syslog/fw", "fortigate", hostSegment="3")])
    hf_b = assemble([{"id": "hf", "name": "hf", "kind": "splunkEnterprise",
                      "properties": {"serverName": "syslog01"}}], hf, NOW)  # fmt: skip
    sys_b["instances"] = [i for i in sys_b["instances"] if i["id"] == "sys"]
    sys_b["instances"][0].setdefault("properties", {})["serverName"] = "syslog01.acme.example"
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


def test_another_machines_inputs_never_read_the_files(tmp_path):
    from delvecat_ingest.rsyslog_links import link_rsyslog

    sys_b = _small_catalog(tmp_path, [])
    dest = next(e for e in sys_b["entities"] if e.get("displayName") == "fw")
    own = _input("idx", "/data/syslog/fw", "fortigate", hostSegment="4")
    app_elsewhere = _input("ds", "/data/syslog/fw", "fortigate", app="acme_web")
    app_unknown = _input("ds", "/data/syslog/...", "fortigate", app="acme_syslog")
    apps = [entity(id=f"ds:deploymentApp:{a}", type="deploymentApp", name=a, instance="ds")
            for a in ("acme_web", "acme_syslog")]  # fmt: skip
    web = entity(id="ds:deploymentClient:w", type="deploymentClient", name="w", instance="ds",
                 properties={"hostname": "web01"})  # fmt: skip
    edges = [{"from": "ds:deploymentApp:acme_web", "to": web["id"], "type": "deploys"}]
    insts = [{"id": "sys", "properties": {"serverName": "syslog01"}},
             {"id": "idx", "properties": {"serverName": "idx01"}}]  # fmt: skip
    # an indexer's own input on the same path is on another machine: no link
    assert link_rsyslog([dest, own, app_elsewhere, *apps, web], edges, insts) == []
    # an app whose clients are not known may well reach the syslog server
    got = link_rsyslog([dest, own, app_elsewhere, app_unknown, *apps, web], edges, insts)
    assert [(x["from"], x["to"]) for x in got] == [(dest["id"], app_unknown["id"])]


def test_deployment_app_inputs_keep_host_segment_and_regex(tmp_path):
    from delvecat_ingest.connectors import deployment_server as ds

    d = tmp_path / "acme_syslog" / "local"
    d.mkdir(parents=True)
    (d / "inputs.conf").write_text(
        "[monitor:///data/syslog/fw]\nhost_segment = 4\nsourcetype = fortigate\n\n"
        "[monitor:///data/syslog/rt]\nhost_regex = ^/data/syslog/rt/([^/]+)/\n"
        "recursive = false\n"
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
    assert props["acme_syslog:monitor:///data/syslog/rt"]["recursive"] is False
    assert "recursive" not in props["acme_syslog:monitor:///data/syslog/fw"]


def test_a_folder_read_without_recursion_misses_files_below_it():
    from delvecat_ingest.rsyslog_links import link_rsyslog

    def dest(name: str, parts: list) -> dict:
        return entity(id=f"sys:rsyslogDestination:x#{name}", type="rsyslogDestination",
                      name=name, instance="sys", properties={"kind": "dynafile",
                      "pathParts": parts})  # fmt: skip

    per_host = dest("fw", [{"text": "/data/syslog/fw/"}, {"property": "hostname"},
                           {"text": "/a.log"}])  # fmt: skip
    flat = dest("flat", [{"text": "/data/syslog/fw/"}, {"property": "hostname"},
                         {"text": ".log"}])  # fmt: skip
    shallow = _input("sys", "/data/syslog/fw", "fortigate", recursive=False)
    got = link_rsyslog([per_host, flat, shallow], [], [{"id": "sys"}])
    assert [(x["from"], x["to"]) for x in got] == [(flat["id"], shallow["id"])]
    deep = _input("sys", "/data/syslog/fw", "fortigate")
    got = link_rsyslog([per_host, deep], [], [{"id": "sys"}])
    assert [(x["from"], x["to"]) for x in got] == [(per_host["id"], deep["id"])]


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


# --- review fixes: what a catalog keeps -----------------------------------------------

VENDOR = r"""
$template DatadogFormat,"0f1e2d3c4b5a69788796a5b4c3d2e1f0 <%pri%>%HOSTNAME% %msg%\n"
template(name="LogglyFormat" type="string"
         string="<%pri%> [a1b2c3d4-e5f6-7a8b-9c0d-e1f2a3b4c5d6@41058 tag=\"x\"] %msg%\n")
$template logzFormat,"[AbCdEfGhIjKlMnOpQrStUvWxYz123456] %HOSTNAME% %msg%\n"
template(name="hec" type="list") {
  constant(value="{\"token\":\"7c3e9a1b-2222-4444-8888-abcdefabcdef\",\"event\":\"")
  property(name="msg" format="json") constant(value="\"}")
}
template(name="byip" type="string" string="/data/syslog/%FROMHOST-IP%/x.log")
template(name="fw_172.31.9.9" type="string" string="/data/fw/%HOSTNAME%.log")
*.* @@intake.logs.datadoghq.com:10516;DatadogFormat
*.* action(type="omfwd" target="logs-01.loggly.com" port="6514" protocol="tcp"
           template="LogglyFormat")
*.* @@listener.logz.io:5000;logzFormat
*.* action(type="omhttp" server="hec.example" template="hec")
:fromhost-ip, isequal, "10.9.8.7" /data/static/10.9.8.7.log
& stop
:fromhost-ip, isequal, "10.9.8.6" /data/static/10.9.8.6.log
& stop
:fromhost-ip, isequal, "10.9.8.5" ?fw_172.31.9.9
& stop
*.* ?byip
"""
VENDOR_SECRETS = ("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "a1b2c3d4-e5f6", "AbCdEfGhIjKlMnOp",
                  "7c3e9a1b-2222")  # fmt: skip


def _vendor_bundle(tmp_path, text: str = VENDOR) -> dict:
    out, _ = _extract(FixtureTransport(_machine(tmp_path, text)))
    return {"entities": out.entities, "edges": out.edges, "instances": []}


def test_message_formats_never_keep_a_vendor_key(tmp_path):
    b = _vendor_bundle(tmp_path)
    text = json.dumps(b)
    assert not [v for v in VENDOR_SECRETS if v in text]
    cfg = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    tpl = {t["name"]: t for t in cfg["properties"]["templates"]}
    assert tpl["DatadogFormat"]["text"].startswith("<secret> <%pri%>")
    assert '"token":"<secret>"' in tpl["hec"]["text"]
    assert "[<id>@41058" in tpl["LogglyFormat"]["text"]
    # a path template is kept as written
    assert tpl["byip"]["text"] == "/data/syslog/%FROMHOST-IP%/x.log"
    # a public catalog keeps no message format at all, only the paths
    redact_bundle(b, load_profile("public"), salt="s")
    cfg = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    tpl = {t["name"]: t for t in cfg["properties"]["templates"]}
    assert "text" not in tpl["DatadogFormat"] and "parts" not in tpl["hec"]
    assert tpl["byip"]["text"] == "/data/syslog/%FROMHOST-IP%/x.log"


def test_public_ids_hold_no_address_and_still_match(tmp_path):
    b = _vendor_bundle(tmp_path)
    before = {e["id"] for e in b["entities"]}
    assert any("10.9.8.7" in i for i in before) and any("172.31.9.9" in i for i in before)
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b)
    for address in ("10.9.8.7", "10.9.8.6", "172.31.9.9"):
        assert address not in text, address
    ids = {e["id"] for e in b["entities"]}
    assert len(ids) == len(before)  # two files named after two addresses stay two
    dests = {e["id"]: e for e in b["entities"] if e["type"] == "rsyslogDestination"}
    cfg = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    for rule in cfg["properties"]["rules"]:
        for a in rule["actions"]:
            if a.get("destination"):
                # the web builds the id from the key: it names an object that exists
                assert f"sys:rsyslogDestination:{a['destination']}" in dests, a
    for d in dests.values():
        assert d["id"] == f"sys:rsyslogDestination:{d['properties']['key']}"
    for e in b["edges"]:
        assert e["from"] in ids or not e["from"].startswith("sys:rsyslog")


def test_forward_targets_follow_the_url_and_host_settings(tmp_path):
    from delvecat_ingest.redaction import Profile

    b = _vendor_bundle(tmp_path)
    redact_bundle(b, Profile("urls-only", urls="drop"), salt="s")
    text = json.dumps(b)
    assert "datadoghq" not in text and "loggly.com" not in text and "logz.io" not in text
    b = _vendor_bundle(tmp_path)
    redact_bundle(b, Profile("hosts-only", hosts="pseudonymize"), salt="s")
    fwd = [e for e in b["entities"] if e["properties"].get("kind") == "forward"]
    assert fwd and all(e["properties"]["target"].startswith("host-") for e in fwd)
    assert "datadoghq" not in json.dumps(b)


def test_regex_without_end_is_not_kept(tmp_path):
    text = '$template t,"/data/syslog/%msg:R,ERE,1,DFLT:tenant=(secretcust[a-z]+)%/x.log"\n*.* ?t\n'
    b = _vendor_bundle(tmp_path, text)
    assert "secretcust" not in json.dumps(b)
    cfg = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    assert any("has no --end" in i["message"] for i in cfg["properties"]["lint"])


# --- review round 2: files read together, and what a public catalog keeps ---------------

TENANT = "3f2a5c1e-0b7d-4e8a-9c6f-1a2b3c4d5e6f"
TEMPLATES = (
    f'template(name="tenantA" type="string" string="/var/log/tenants/{TENANT}/%HOSTNAME%'
    '/messages.log")\n'
    'template(name="PerHost" type="string"\n'
    '         string="/srv/syslog/paloalto2024firewalls/%FROMHOST%/%$YEAR%-%$MONTH%.log")\n'
    'template(name="Vendor" type="string" string="[oCwtQDtWjDOMcHXHGGNrnRgkEMxCDuiO] %msg%\\n")\n'
)
LISTEN = 'input(type="imtcp" port="514" ruleset="remote")\nruleset(name="remote") {\n  call fw\n}\n'
FW = """\
ruleset(name="fw") {
  if $fromhost-ip startswith '10.20.' then { action(type="omfile" dynaFile="tenantA") stop }
  if $fromhost-ip startswith '10.9.' then { action(type="omfile" dynaFile="PerHost") stop }
  if $programname == 'filterlog' then { action(type="omfile" file="/var/log/firewall.log") stop }
  action(type="omfwd" target="relay.example.net" port="514" template="Vendor")
}
"""


def _files_catalog(tmp_path, files: dict[str, str], inputs: list[dict]) -> dict:
    """A catalog of several rsyslog files read together, with these inputs."""
    for name, text in files.items():
        _machine(tmp_path, text, name)
    out, _ = _extract(FixtureTransport(tmp_path), rsyslog_paths=tuple(files))
    out.entities.extend(inputs)
    return assemble([{"id": "sys", "name": "sys", "kind": "splunkEnterprise"}], out, NOW)


def test_files_read_together_keep_paths_and_listeners(tmp_path):
    inputs = [
        _input("sys", f"/var/log/tenants/{TENANT}", "t", hostSegment="5"),
        _input("sys", "/srv/syslog/paloalto2024firewalls", "pan", hostSegment="4"),
        _input("sys", "/opt/splunk/var/log/splunk", "splunkd"),
    ]
    files = {
        "/etc/rsyslog.d/00-templates.conf": TEMPLATES,
        "/etc/rsyslog.d/10-listen.conf": LISTEN,
        "/etc/rsyslog.d/20-fw.conf": FW,
    }
    b = _files_catalog(tmp_path, files, inputs)
    dests = {e["displayName"]: e for e in b["entities"] if e["type"] == "rsyslogDestination"}
    # a template another file defines is a path, kept as written, not a message format
    tenant = dests["tenantA"]["properties"]
    assert tenant["pathTemplate"] == f"/var/log/tenants/{TENANT}/%HOSTNAME%/messages.log"
    feeds = {x["from"] for x in b["edges"] if x["type"] == "feeds"}
    assert {dests["tenantA"]["id"], dests["PerHost"]["id"]} <= feeds
    assert "rsyslogNotRead" not in _checks(dests["tenantA"])
    assert "rsyslogNotRead" not in _checks(dests["PerHost"])
    # the message format is masked all the same
    assert "oCwtQDtWjDOM" not in json.dumps(b)
    # the listener's ruleset in another file calls the one that writes the firewall log
    firewall = dests["firewall.log"]
    assert firewall["properties"]["remote"] is True
    assert "/var/log/firewall.log" in _checks(firewall)["rsyslogNotRead"]


def test_public_catalog_names_files_as_their_ids_do(tmp_path):
    p1 = tmp_path / "p1.conf"
    p1.write_text(
        'input(type="imtcp" port="514" ruleset="remote")\n'
        'template(name="fw_10.1.2.9" type="string" string="/var/log/net/%msg:F,32:2%/x.log")\n'
        'ruleset(name="remote") {\n'
        "  if $fromhost-ip == '10.1.2.3' then {\n"
        '    action(type="omfile" file="/var/log/fw_10.1.2.3.log")\n    stop\n  }\n'
        "  if $fromhost-ip == '10.1.2.9' then {\n"
        '    action(type="omfile" dynaFile="fw_10.1.2.9")\n    stop\n  }\n'
        "  if $fromhost-ip == '10.1.2.10' then {\n"
        '    action(type="omfile" dynaFile="dev_10.1.2.10")\n    stop\n  }\n'
        '  if $hostname startswith "fd00" then {\n'
        '    action(type="omfile" file="/var/log/v6/fd00:1:2:3::5/all.log")\n'
        '    action(type="omfile" file="/var/log/v6/host_fd00:1:2:3:4:5:6:7.log")\n'
        "    stop\n  }\n"
        '  action(type="omfile" file="/var/log/remote/other.log")\n'
        "}\n"
    )
    p2 = tmp_path / "p2.conf"
    p2.write_text(
        'input(type="imtcp" port="514" ruleset="remote")\n'
        'ruleset(name="remote") {\n  action(type="omfile" file="/var/log/remote/other.log")\n}\n'
    )

    def build(conf: Path, out: Path, *extra: str) -> dict:
        args = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog",
                "--rsyslog-config", f"{conf}={REMOTE}", "--out", str(out), *extra]  # fmt: skip
        assert main(args) == 0
        return load_bundle(out)

    before = build(p1, tmp_path / "1.json")
    b = build(p1, tmp_path / "pub.json", "--redact-profile", "public")
    text = json.dumps(b)
    for address in ("10.1.2.3", "10.1.2.9", "10.1.2.10", "fd00:1:2", "fd00:"):
        assert address not in text, address
    rsys = [e for e in b["entities"] if e["type"].startswith("rsyslog")]
    dests = {e["id"]: e for e in rsys if e["type"] == "rsyslogDestination"}
    assert len(dests) == len([e for e in before["entities"] if e["type"] == "rsyslogDestination"])
    # each rule's destination names an object that exists, the IPv6 folder's too
    cfg = next(e for e in rsys if e["type"] == "rsyslogConfig")
    written = [a["destination"] for r in cfg["properties"]["rules"] for a in r["actions"]
               if a.get("destination")]  # fmt: skip
    assert written and all(f"acme:rsyslogDestination:{d}" in dests for d in written)
    # the checks name the templates as the ids do
    by_name = {e["id"].split("#", 1)[1]: e for e in dests.values()}
    fw = next(n for n in by_name if n.startswith("fw_ip-") and not n.endswith(".log"))
    assert f"template {fw} " in _checks(by_name[fw])["rsyslogPathFromMessage"]
    dev = next(n for n in by_name if n.startswith("dev_ip-"))
    assert f"uses template {dev}," in _checks(cfg)["rsyslogTemplateMissing"]
    # a catalog redacted after the build: the files in the checks are named as in the ids
    out, _ = _extract(FixtureTransport(_machine(tmp_path / "m", p1.read_text())))
    out.entities.append(_input("sys", "/opt/splunk/var/log/splunk", "splunkd"))
    m = assemble([{"id": "sys", "name": "sys", "kind": "splunkEnterprise"}], out, NOW)
    redact_bundle(m, load_profile("public"), salt="s")
    assert "10.1.2.3" not in json.dumps(m)
    fw = next(e for e in m["entities"] if re.search(r"#/var/log/fw_ip-\w+\.log$", e["id"]))
    assert f"({fw['id'].split('#', 1)[1]})" in _checks(fw)["rsyslogNotRead"]
    # a rule removed since the last build: its file is named as its id was
    after = build(p2, tmp_path / "2.json", "--previous", str(tmp_path / "1.json"),
                  "--redact-profile", "public")  # fmt: skip
    removed = after["changes"]["removed"]
    assert any("/var/log/fw_" in r["name"] for r in removed)
    assert not [a for a in ("10.1.2.3", "fd00:") if a in json.dumps(after)]


def test_masked_addresses_with_double_colons(tmp_path):
    from delvecat_ingest.redaction import Profile

    b = _vendor_bundle(tmp_path, "*.* @[2001:db8::10]:514\n*.* @@fd00::1:514\n")
    redact_bundle(b, Profile("ips-only", ips="mask"), salt="s")
    text = json.dumps(b)
    assert "2001:db8" not in text and "fd00::1" not in text


def test_public_catalog_masks_networks_that_end_in_double_colons():
    """Every other object's addresses (the generic mask): a network written a:b:c::/48 or
    a:b:c::* is masked whole, as one written in full is, and one in full before a port."""
    b = {
        "instances": [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        "entities": [
            entity(id="acme:input:splunktcp://9997", type="input", name="splunktcp://9997",
                   instance="acme",
                   properties={"acceptFrom": "10.1.0.0/16, fd00:1234:5678::/48, a:b:c::/48"}),
            entity(id="acme:savedSearch:search/v6", type="savedSearch", name="v6",
                   instance="acme",
                   properties={"search": 'index=fw | where cidrmatch("fd00:99:5678::/48", src)',
                               "description": "src_ip fd00:a:b::* only, ::ffff:a:b, "
                                              "2001:db8:1:2:3:4:5:6:9997"}),
        ],
        "edges": [],
    }  # fmt: skip
    redact_bundle(b, load_profile("public"), salt="s")
    text = json.dumps(b["entities"])
    for leaked in ("fd00", "a:b:c", "::ffff", "2001", "5678", "0.0/16"):
        assert leaked not in text, leaked
    props = {e["type"]: e["properties"] for e in b["entities"]}
    assert props["input"]["acceptFrom"] == "<ip>/16, <ip>/48, <ip>/48"
    assert props["savedSearch"]["description"] == "src_ip <ip>* only, <ip>, <ip>:9997"


def test_public_catalog_keeps_when_rsyslog_findings_were_first_seen():
    """A finding's first-seen time (2026-12-07T15:16:53Z) is a time, not an address (its
    15:16:53 reads as one): the Findings page shows it and flags new ones by it."""
    since = "2026-12-07T15:16:53Z"
    check = {"check": "rsyslogRuleShadowed", "status": "warning", "since": since,
             "message": "The rule writes /var/log/fw_10.1.2.3.log."}  # fmt: skip
    b = {
        "instances": [{"id": "acme", "name": "acme", "kind": "splunkEnterprise"}],
        "entities": [
            {**entity(id=f"acme:rsyslogConfig:{REMOTE}", type="rsyslogConfig", name=REMOTE,
                      instance="acme", properties={"path": REMOTE, "rules": []}),
             "health": {"status": "warning", "checks": [dict(check)]}},
        ],
        "edges": [],
        "resolvedFindings": [
            {"id": "acme:rsyslogConfig:/etc/rsyslog.d/old.conf", "type": "rsyslogConfig",
             "name": "/etc/rsyslog.d/old.conf", **check, "how": "removed"},
        ],
    }  # fmt: skip
    redact_bundle(b, load_profile("public"), salt="s")
    (got,) = b["entities"][0]["health"]["checks"]
    (gone,) = b["resolvedFindings"]
    assert got["since"] == gone["since"] == since
    for c in (got, gone):  # the files they name are still pseudonymized
        assert "10.1.2.3" not in c["message"] and "fw_ip-" in c["message"]


def test_a_file_removed_since_the_last_build_is_listed_without_its_message_regex(tmp_path):
    """A public catalog lists a destination removed since the previous (internal) build by
    the name it would have had: the regex its template takes from message text left out."""
    p1 = tmp_path / "p1.conf"
    p1.write_text(
        'template(name="ByUser" type="string" '
        'string="/var/log/byuser/%msg:R,ERE,1,DFLT:acct=(svc_payroll[0-9]+)--end%.log")\n'
        'template(name="Bad" type="string" '
        'string="/var/log/bad/%msg:R,ERE,1,DFLT:(svc_hr[0-9]+)")\n'
        'template(name="Keep" type="string" string="/var/log/keep/%HOSTNAME%.log")\n'
        'if $msg contains "acct=" then action(type="omfile" dynaFile="ByUser")\n'
        'if $msg contains "hr=" then action(type="omfile" dynaFile="Bad")\n'
        '*.* action(type="omfile" dynaFile="Keep")\n'
    )
    p2 = tmp_path / "p2.conf"
    p2.write_text(
        'template(name="Keep" type="string" string="/var/log/keep/%HOSTNAME%.log")\n'
        '*.* action(type="omfile" dynaFile="Keep")\n'
    )

    def build(conf: Path, out: Path, *extra: str) -> dict:
        args = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog",
                "--rsyslog-config", f"{conf}={REMOTE}", "--out", str(out), *extra]  # fmt: skip
        assert main(args) == 0
        return load_bundle(out)

    build(p1, tmp_path / "1.json")
    live = build(p1, tmp_path / "pub.json", "--redact-profile", "public")
    after = build(p2, tmp_path / "2.json", "--previous", str(tmp_path / "1.json"),
                  "--redact-profile", "public")  # fmt: skip
    for b in (live, after):
        text = json.dumps(b)
        assert "svc_payroll" not in text and "svc_hr" not in text
    names = {r["id"]: r["name"] for r in after["changes"]["removed"]}
    by_user = f"acme:rsyslogDestination:{REMOTE}#ByUser"
    assert names[by_user] == "/var/log/byuser/%msg%.log"
    assert by_user in {e["id"] for e in live["entities"]}
    assert names[by_user] == next(e["name"] for e in live["entities"] if e["id"] == by_user)


def test_a_name_with_an_address_is_the_same_in_every_build(tmp_path):
    """A template named after an address gets the same pseudonym in each build (each a
    process of its own, with no DELVECAT_REDACT_SALT): its file is not removed and added
    again every time."""
    import subprocess
    import sys

    conf = tmp_path / "r.conf"
    conf.write_text(
        'template(name="noc@example.com" type="string" string="/var/log/noc/%HOSTNAME%.log")\n'
        'template(name="soc@example.com" type="string" string="/var/log/soc/%HOSTNAME%.log")\n'
        'if $fromhost-ip == \'10.1.1.1\' then action(type="omfile" dynaFile="noc@example.com")\n'
        '*.* action(type="omfile" dynaFile="soc@example.com")\n'
    )
    env = {k: v for k, v in os.environ.items() if k != "DELVECAT_REDACT_SALT"}
    ids = []
    for step in ("1", "2"):
        out = tmp_path / f"{step}.json"
        args = ["build", "--fixtures", str(FIXTURE), "--instance", "acme", "--only", "rsyslog",
                "--rsyslog-config", f"{conf}={REMOTE}", "--out", str(out)]  # fmt: skip
        if step == "2":
            args += ["--previous", str(tmp_path / "1.json")]
        code = "import sys; from delvecat_ingest.cli import main; sys.exit(main(sys.argv[1:]))"
        run = subprocess.run([sys.executable, "-c", code, *args], env=env, capture_output=True)
        assert run.returncode == 0, run.stderr.decode()
        b = load_bundle(out)
        ids.append(sorted(e["id"] for e in b["entities"] if e["type"] == "rsyslogDestination"))
    assert ids[0] == ids[1] and len(set(ids[0])) == 2
    assert "example.com" not in json.dumps(b)
    changes = b["changes"]
    assert changes["added"] == [] and changes["removed"] == [] and changes["modified"] == []


@pytest.mark.parametrize(
    "token",
    [
        "[oCwtQDtWjDOMcHXHGGNrnRgkEMxCDuiO]",  # letters only
        "key=AbCdEfGhIjKlMnOpQrStUvWx",
        "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "[ZaYbXcWdVeUfTgShRiQjPkOlNmMnLoK/AbCdEfGhIjKlMn@41123]",
    ],
)
def test_message_formats_never_keep_a_key_of_letters_or_its_second_half(tmp_path, token):
    text = f'$template F,"{token} <%pri%>%msg%\\n"\n*.* @@relay.example.net:514;F\n'
    b = _vendor_bundle(tmp_path, text)
    out = json.dumps(b)
    for part in re.split(r"[\[\]/@= ]", token):
        if len(part) >= 14:
            assert part not in out, part


def test_host_in_the_folder_and_the_file_name_takes_either_regex(tmp_path):
    text = (
        'input(type="imtcp" port="514")\n'
        'template(name="device44" type="string" string="/data/syslog/applications/device44/'
        '%FROMHOST%/%FROMHOST%_%$YEAR%%$MONTH%%$DAY%_%$HOUR%.log")\n'
        'if $fromhost-ip startswith \'10.\' then { action(type="omfile" dynaFile="device44") '
        "stop }\n"
    )
    folder = "/data/syslog/applications/device44"
    for regex in (r"/device44/[^/]+/([^/_]+)_\d+", r"([^/_]+)_\d{8}_\d\d\.log$"):
        dests, _, feeds = _dest_checks(
            tmp_path, text, [_input("sys", folder, "a", hostRegex=regex)]
        )
        assert dests["device44"] == {}, regex
    # a folder above the sender's is still wrong
    regex = r"/applications/([^/]+)/"
    dests, _, _ = _dest_checks(tmp_path, text, [_input("sys", folder, "a", hostRegex=regex)])
    assert "host_regex does not capture" in dests["device44"]["rsyslogHostSegment"]


@pytest.mark.parametrize(
    ("folder", "tail", "regex", "fine"),
    [
        # (?i) and a class on a letter whose other case is two characters ("ß".upper() is
        # "SS", "İ".lower() is "i" and a dot): a verdict, as the page gives, not a crash
        ("/data/syslog/außen", "/messages.log", r"(?i)^/data/syslog/[a-z]+/([a-z0-9.-]+)/", False),
        ("/data/syslog/außen", ".log", r"(?i)/([a-z0-9.-]+)\.log$", True),
        ("/var/log/İstanbul", "/messages.log", r"(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", False),
        ("/var/log/ﬁles", "/messages.log", r"(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", False),
        ("/var/log/Files", "/messages.log", r"(?i)^/var/log/[a-z]+/([a-z0-9.-]+)/", True),
        # \w, \d, \s and \b are ASCII to PCRE (Splunk) and the page: "é" is not a word
        # character there, so these take nothing
        ("/var/log/remote", "/sécurité.log", r"/([^/]+)/\w+\.log$", False),
        ("/var/log/remote", "/securite.log", r"/([^/]+)/\w+\.log$", True),
        ("/srv/rsyslog/Geräte", "/messages.log", r"^(?:/\w+){3}/([\w.-]+)", False),
        ("/srv/rsyslog/Gerate", "/messages.log", r"^(?:/\w+){3}/([\w.-]+)", True),
        ("/srv/rsyslog/Geräte", "/messages.log", r"(?i)^(?:/\w+){3}/([\w.-]+)", False),
    ],
)
def test_host_regex_reads_letters_as_pcre_and_the_page_do(tmp_path, folder, tail, regex, fine):
    text = (
        'input(type="imtcp" port="514")\n'
        f'template(name="t" type="string" string="{folder}/%HOSTNAME%{tail}")\n'
        'if $fromhost-ip startswith \'10.\' then { action(type="omfile" dynaFile="t") stop }\n'
    )
    dests, _, feeds = _dest_checks(tmp_path, text, [_input("sys", folder, "a", hostRegex=regex)])
    assert feeds
    got = dests["t"].get("rsyslogHostSegment", "")
    assert (got == "") is fine, got
    if not fine:
        assert "host_regex does not capture" in got


def test_templates_named_after_people_stay_apart(tmp_path):
    text = (
        'input(type="imudp" port="514")\n'
        'template(name="alice@acme.example" type="string"\n'
        '         string="/var/log/alice/%HOSTNAME%/a.log")\n'
        'template(name="bob@acme.example" type="string" string="/var/log/bob/%HOSTNAME%/b.log")\n'
        'if $hostname == \'a\' then { action(type="omfile" dynaFile="alice@acme.example") stop }\n'
        'if $hostname == \'b\' then { action(type="omfile" dynaFile="bob@acme.example") stop }\n'
    )
    b = _vendor_bundle(tmp_path, text)
    out = json.dumps(b)
    assert "@acme" not in out and "acme.example" not in out
    cfg = next(e for e in b["entities"] if e["type"] == "rsyslogConfig")
    names = [t["name"] for t in cfg["properties"]["templates"]]
    assert len(set(names)) == 2 and all(n.startswith("<user-") for n in names)
    said = [i["message"] for k in ("lint", "notes") for i in cfg["properties"].get(k) or []]
    assert said and not [n for n in said if "defined again" in n]
    dests = [e for e in b["entities"] if e["type"] == "rsyslogDestination"]
    assert sorted(e["properties"]["pathTemplate"].split("/")[3] for e in dests) == ["alice", "bob"]
