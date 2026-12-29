"""The Splunk app's own scripts (| delvecatbuild, | delvecatexport, the transfer endpoint),
run here on the recorded Splunk with the app's KV store in memory. splunklib and Splunk's
REST handler base, which only Splunk has, are replaced by the little the scripts use."""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import sys
import time
import types
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from delvecat_ingest.compat import UTC
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import publish_bundle, read_published, save_doc
from delvecat_ingest.transfer import import_catalog
from delvecat_ingest.transport import FixtureTransport

from .test_publish import DATA, FakeKV, read_back, transport

BIN = Path(__file__).parents[2] / "splunk-app" / "delvecat" / "bin"
FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"


def _stand_ins() -> dict[str, types.ModuleType]:
    """splunklib.searchcommands and splunk.persistconn, as far as the scripts use them."""
    validators = types.ModuleType("splunklib.searchcommands.validators")

    class Boolean:
        def __call__(self, value):
            if value is None or isinstance(value, bool):
                return value
            return str(value).lower() in ("1", "t", "true", "y", "yes")

    class Set:
        def __init__(self, *values):
            self.values = set(values)

        def __call__(self, value):
            if value is not None and value not in self.values:
                raise ValueError(f"Unrecognized value: {value}")
            return value

    class Match:  # as splunklib's: the pattern must match from the start
        def __init__(self, name, pattern, flags=0):
            self.name, self.pattern = name, re.compile(pattern, flags)

        def __call__(self, value):
            if value is None:
                return None
            if self.pattern.match(str(value)) is None:
                raise ValueError(f"Expected {self.name}, not {value!r}")
            return str(value)

    class Integer:
        def __init__(self, minimum=None, maximum=None):
            self.minimum, self.maximum = minimum, maximum

        def __call__(self, value):
            return None if value is None else int(value)

    validators.Boolean, validators.Set = Boolean, Set
    validators.Match, validators.Integer = Match, Integer

    class Option:  # set on a command: validated, as splunklib does with the search's options
        def __init__(self, require=False, validate=None, default=None, **_):
            self.validate, self.default = validate, default

        def __set_name__(self, owner, name):
            self.name = name

        def __get__(self, obj, objtype=None):
            return self if obj is None else obj.__dict__.get(self.name, self.default)

        def __set__(self, obj, value):
            obj.__dict__[self.name] = self.validate(value) if self.validate else value

    class GeneratingCommand:
        logger = logging.getLogger("delvecat.app.test")

    commands = types.ModuleType("splunklib.searchcommands")
    commands.Option, commands.GeneratingCommand, commands.validators = (
        Option,
        GeneratingCommand,
        validators,
    )
    commands.Configuration = lambda **_: lambda cls: cls
    commands.dispatch = lambda *_a, **_k: None
    splunklib = types.ModuleType("splunklib")
    splunklib.searchcommands = commands

    application = types.ModuleType("splunk.persistconn.application")

    class PersistentServerConnectionApplication:
        def __init__(self):
            pass

    application.PersistentServerConnectionApplication = PersistentServerConnectionApplication
    splunk = types.ModuleType("splunk")
    persistconn = types.ModuleType("splunk.persistconn")
    splunk.persistconn, persistconn.application = persistconn, application
    return {
        "splunklib": splunklib,
        "splunklib.searchcommands": commands,
        "splunklib.searchcommands.validators": validators,
        "splunk": splunk,
        "splunk.persistconn": persistconn,
        "splunk.persistconn.application": application,
    }


@pytest.fixture
def app(monkeypatch):
    """Loads one of the app's scripts."""
    for name, module in _stand_ins().items():
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(sys, "path", list(sys.path))  # the scripts add their folders
    monkeypatch.delitem(sys.modules, "delvecat_connectivity", raising=False)

    def load(name):
        spec = importlib.util.spec_from_file_location(f"delvecat_app_{name}", BIN / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    return load


class Stack:
    """This Splunk: its REST API and searches as recorded, its app's KV store in memory."""

    def __init__(self, kv):
        self.kv, self._kv, self._recorded = kv, transport(kv), FixtureTransport(FIXTURE)

    def get(self, path, params=None):
        if path.startswith(DATA) or path.startswith("/services/search/jobs/"):
            return self._kv.get(path, params)
        return self._recorded.get(path, params)

    def request(self, method, path, **kwargs):
        return self._kv.request(method, path, **kwargs)

    def __getattr__(self, name):  # searches, parsing
        return getattr(self._recorded, name)


def build(module, stack, monkeypatch, sid="1764000000.1", **options):
    """Run | delvecatbuild (instance=hub) as alice; returns its rows."""
    monkeypatch.setattr(module, "HttpTransport", lambda *_a, **_k: stack)
    cmd = module.DelveCatBuild()
    for name, value in {"instance": "hub", **options}.items():
        setattr(cmd, name, value)
    cmd._metadata = SimpleNamespace(
        searchinfo=SimpleNamespace(
            sid=sid, username="alice", splunkd_uri="https://127.0.0.1:8089", session_key="k"
        )
    )
    return list(cmd.generate())


def ago(minutes):
    return (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat(timespec="seconds")


@pytest.fixture(scope="module")
def es():
    return build_here(FixtureTransport(FIXTURE), "es", "ES search head")


def test_a_build_with_an_imported_stack_carries_its_history_on(app, monkeypatch, es):
    mod, kv = app("delvecatbuild"), FakeKV()
    build(mod, Stack(kv), monkeypatch, sid="s1")
    import_catalog(transport(kv), es, "combine", "bob", "file es.json.gz")
    build(mod, Stack(kv), monkeypatch, sid="s2")
    rows = build(mod, Stack(kv), monkeypatch, sid="s3")
    catalog = read_back(kv)
    assert rows[0]["status"] == "done" and {i["id"] for i in catalog["instances"]} == {"hub", "es"}
    changes = catalog["changes"]
    assert (changes["added"], changes["removed"], changes["modified"]) == ([], [], [])
    # The first rebuild's changes, then the import's (the first build had none).
    assert [h["generatedAt"] for h in catalog["changeHistory"]] == [
        catalog["changes"]["previousGeneratedAt"],
        catalog["changeHistory"][1]["generatedAt"],
    ]
    assert {i.split(":", 1)[0] for i in catalog["changeHistory"][1]["added"]} == {"es"}
    assert kv.docs["build"]["keptInstances"] == ["es"]


def test_a_build_waits_for_an_import(app, monkeypatch):
    mod, kv = app("delvecatbuild"), FakeKV()
    claim = {
        "_key": "build",
        "state": "importing",
        "sid": "importing-1",
        "user": "bob",
        "startedAt": ago(2),
        "updatedAt": ago(1),
    }
    save_doc(transport(kv), claim)
    with pytest.raises(RuntimeError, match="an import by bob is in progress"):
        build(mod, Stack(kv), monkeypatch)
    assert "current" not in kv.docs and kv.docs["build"] == claim
    # An import that died (no word for 15 minutes) is taken over.
    save_doc(transport(kv), {**claim, "updatedAt": ago(20)})
    assert build(mod, Stack(kv), monkeypatch)[0]["status"] == "done"


def test_a_build_waits_for_the_scheduled_import_to_finish_writing(app, monkeypatch):
    from delvecat_ingest import exchange

    mod, kv = app("delvecatbuild"), FakeKV()
    held = {
        "_key": "build",
        "state": "importing",
        "sid": "importing-3",
        "user": "scheduled import",
        "step": f"{exchange.CHECK_STEP} delvecat_exchange",
        "startedAt": ago(1),
        "updatedAt": ago(0),
    }
    save_doc(transport(kv), held)
    last = {"_key": "build", "state": "done", "sid": "s0", "user": "carol"}
    # The check gives the catalog back while the build waits: the build goes on.
    monkeypatch.setattr(exchange, "_sleep", lambda _s: save_doc(transport(kv), last))
    assert build(mod, Stack(kv), monkeypatch)[0]["status"] == "done"


def test_a_build_never_takes_over_a_search_still_running(app, monkeypatch):
    mod, kv = app("delvecatbuild"), FakeKV()
    # Last word two hours ago (a long part), its search still running.
    old = {
        "_key": "build",
        "state": "running",
        "sid": "s-old",
        "user": "carol",
        "startedAt": ago(150),
        "updatedAt": ago(120),
    }
    save_doc(transport(kv), old)
    kv.jobs["s-old"] = "RUNNING"
    with pytest.raises(RuntimeError, match="a build started by carol is still running"):
        build(mod, Stack(kv), monkeypatch, sid="s-new")
    assert kv.docs["build"] == old
    kv.jobs["s-old"] = "DONE"  # it ended without saying so: taken over
    assert build(mod, Stack(kv), monkeypatch, sid="s-new")[0]["status"] == "done"


def test_a_catalog_that_cannot_be_read_is_not_built_over(app, monkeypatch, es):
    mod, kv = app("delvecatbuild"), FakeKV()
    publish_bundle(es, transport(kv), part_chars=20_000, log=lambda _m: None)
    gen = kv.docs["current"]["generation"]
    del kv.docs[f"{gen}-3"]
    with pytest.raises(RuntimeError, match="cannot be read whole: part 4 of .* missing.*try again"):
        build(mod, Stack(kv), monkeypatch)
    assert kv.docs["current"]["generation"] == gen
    assert (
        kv.docs["build"]["state"] == "failed"
        and "replacesmaller=true" in kv.docs["build"]["message"]
    )
    build(mod, Stack(kv), monkeypatch, replacesmaller=True)  # asked for: replaced
    assert [i["id"] for i in read_back(kv)["instances"]] == ["hub"]


def test_an_import_taking_over_stops_the_build_before_it_publishes(app, monkeypatch):
    mod, kv = app("delvecatbuild"), FakeKV()
    real = mod.build_here

    def taken_over_meanwhile(*args, **kwargs):
        bundle = real(*args, **kwargs)
        kv.docs["build"] = {
            "_key": "build",
            "state": "importing",
            "sid": "importing-2",
            "user": "bob",
            "updatedAt": ago(0),
        }
        return bundle

    monkeypatch.setattr(mod, "build_here", taken_over_meanwhile)
    with pytest.raises(mod.Superseded):
        build(mod, Stack(kv), monkeypatch)
    assert "current" not in kv.docs and kv.docs["build"]["sid"] == "importing-2"


def test_a_build_taken_for_ended_is_not_given_its_turn_back(app, monkeypatch, es):
    """An import that took a build for ended (its search not found) gives the status back
    marked failed: the build, alive after all, stops instead of publishing over it."""
    mod, kv = app("delvecatbuild"), FakeKV()
    real = mod.build_here
    publish_bundle(es, transport(kv), log=lambda _m: None)

    def import_meanwhile(*args, **kwargs):
        bundle = real(*args, **kwargs)
        sid = kv.docs["build"]["sid"]
        kv.docs["build"]["updatedAt"] = ago(5)  # not heard from for a while, search not found
        import_catalog(transport(kv), es, "replace", "bob", "file es.json.gz")
        given_back = kv.docs["build"]
        assert (given_back["sid"], given_back["state"]) == (sid, "failed")
        assert "ended before it finished" in given_back["message"]
        return bundle

    monkeypatch.setattr(mod, "build_here", import_meanwhile)
    with pytest.raises(mod.Superseded):
        build(mod, Stack(kv), monkeypatch)
    assert [i["id"] for i in read_back(kv)["instances"]] == ["es"]  # the import stays
    assert kv.docs["build"]["state"] == "failed"


def test_the_status_is_kept_fresh_during_a_long_part(app, monkeypatch):
    mod, kv = app("delvecatbuild"), FakeKV()
    monkeypatch.setattr(mod, "HEARTBEAT_SECONDS", 0.05)
    real = mod.build_here
    seen = []

    def long_part(*args, **kwargs):
        start = len(kv.writes)
        time.sleep(0.4)  # one part, for a long time
        seen.extend(k for _, k in kv.writes[start:])
        return real(*args, **kwargs)

    monkeypatch.setattr(mod, "build_here", long_part)
    assert build(mod, Stack(kv), monkeypatch)[0]["status"] == "done"
    assert seen.count("build") >= 3
    assert kv.docs["build"]["state"] == "done"  # never written over by a late heartbeat
    time.sleep(0.15)
    assert kv.docs["build"]["state"] == "done"


def test_the_index_name_is_checked_before_anything_runs(app):
    mod = app("delvecatbuild")
    cmd = mod.DelveCatBuild()
    cmd.importindex = "delvecat_exchange"
    with pytest.raises(ValueError, match="Expected importindex"):
        cmd.importindex = "x" * 90  # the exchange takes up to 80 characters


def test_a_build_with_no_parts_is_refused_before_anything_runs(app, monkeypatch):
    mod, kv = app("delvecatbuild"), FakeKV()
    for parts in ("", " , "):
        with pytest.raises(ValueError, match="parts names no part"):
            build(mod, Stack(kv), monkeypatch, parts=parts, replacesmaller=True)
    assert "build" not in kv.docs and "current" not in kv.docs


def test_a_build_that_keeps_no_imported_stack_says_so(app, monkeypatch, es):
    mod, kv = app("delvecatbuild"), FakeKV()
    build(mod, Stack(kv), monkeypatch, sid="s1")
    import_catalog(transport(kv), es, "combine", "bob", "file es.json.gz")
    build(
        mod,
        Stack(kv),
        monkeypatch,
        sid="s2",
        keepimported=False,
        importindex="delvecat_exchange",
        replacesmaller=True,
    )
    problems = kv.docs["build"]["problems"]
    said = [p["message"] for p in problems if p["connector"] == "exchange.refresh"]
    assert said == ["not refreshed: keepimported=false builds this stack alone"]


def test_export_tells_a_catalog_it_cannot_read_from_none(app, monkeypatch, es):
    mod, kv = app("delvecatexport"), FakeKV()
    monkeypatch.setattr(mod, "HttpTransport", lambda *_a, **_k: transport(kv))
    cmd = mod.DelveCatExport()
    cmd._metadata = SimpleNamespace(
        searchinfo=SimpleNamespace(splunkd_uri="https://127.0.0.1:8089", session_key="k")
    )
    with pytest.raises(RuntimeError, match="No catalog is published here yet"):
        list(cmd.generate())
    publish_bundle(es, transport(kv), part_chars=20_000, log=lambda _m: None)
    assert list(cmd.generate())[0]["delvecat_kind"] == "manifest"
    del kv.docs[f"{kv.docs['current']['generation']}-1"]
    with pytest.raises(RuntimeError, match="cannot be read whole .*being replaced, so try again"):
        list(cmd.generate())


def _post(handler, body):
    request = {
        "method": "POST",
        "session": {"authtoken": "k", "user": "bob"},
        "server": {"rest_uri": "https://127.0.0.1:8089"},
        "payload": json.dumps(body),
    }
    reply = handler.handle(json.dumps(request))
    return reply["status"], json.loads(reply["payload"])


def test_transfer_reads_another_stack_at_an_ipv6_address(app, monkeypatch, es):
    mod, kv = app("delvecat_transfer"), FakeKV()
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"delvecat_publisher"}})
    monkeypatch.setattr(mod, "_local", lambda *_a: transport(kv))
    other = FakeKV()
    publish_bundle(es, transport(other), log=lambda _m: None)
    seen = []

    from delvecat_ingest.connectivity import parse_target

    def remote(url, *_a, **_k):
        target = parse_target(url)  # as remote_transport does, without the network
        seen.append(target.url)
        httpx.URL(target.url)  # a valid URL
        stack = transport(other)
        stack.target = target
        return stack

    monkeypatch.setattr(mod, "remote_transport", remote)
    monkeypatch.setattr(mod, "stack_ca", lambda *_a: None)
    handler = mod.TransferHandler(None, None)
    body = {"source": "stack", "url": "https://[fd00::5]:8089", "token": "t", "mode": "replace"}
    status, reply = _post(handler, body)
    assert status == 200, reply
    assert seen == ["https://[fd00::5]:8089"] and reply["source"] == "stack [fd00::5]:8089"
    assert [i["id"] for i in read_back(kv)["instances"]] == ["es"]


def test_transfer_waits_for_a_live_build_only(app, monkeypatch, es):
    mod, kv = app("delvecat_transfer"), FakeKV()
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"delvecat_publisher"}})
    monkeypatch.setattr(mod, "_local", lambda *_a: transport(kv))
    handler = mod.TransferHandler(None, None)
    publish_bundle(es, transport(kv), log=lambda _m: None)
    save_doc(
        transport(kv),
        {
            "_key": "build",
            "state": "running",
            "sid": "s-live",
            "user": "carol",
            "updatedAt": ago(30),
        },
    )
    kv.jobs["s-live"] = "RUNNING"
    status, body = _post(handler, {"action": "remove", "instance": "es"})
    assert status == 409 and body["error"].startswith("A build started by carol is still running")
    # The build was killed: its "running" status no longer blocks imports and removals.
    del kv.jobs["s-live"]
    status, body = _post(handler, {"action": "remove", "instance": "es"})
    assert status == 400 and "built here, not imported" in body["error"]
    # The status it found, given back as failed: the build taken for ended cannot go on.
    assert (kv.docs["build"]["sid"], kv.docs["build"]["state"]) == ("s-live", "failed")
    # Another import holds the catalog: 409, not a failure.
    save_doc(
        transport(kv),
        {
            "_key": "build",
            "state": "importing",
            "sid": "importing-9",
            "user": "dave",
            "updatedAt": ago(1),
        },
    )
    status, body = _post(handler, {"action": "remove", "instance": "es"})
    assert status == 409 and body["error"].startswith("An import by dave is in progress;")
    assert read_published(transport(kv))["instances"][0]["id"] == "es"


def test_a_build_adds_the_new_stacks_its_allowed_hosts_send(app, monkeypatch, es):
    from delvecat_ingest.exchange import export_rows

    from .test_exchange import FakeIndex

    index = FakeIndex()
    index.send(export_rows(es), "es-sh")

    class WithIndex(Stack):
        def search(self, name, *a, **kw):
            if name.startswith("exchange"):
                return index.search(name, *a, **kw)
            return self._recorded.search(name, *a, **kw)

    mod, kv = app("delvecatbuild"), FakeKV()
    build(mod, Stack(kv), monkeypatch, sid="s1")
    with pytest.raises(ValueError, match="name it with importindex"):
        build(mod, WithIndex(kv), monkeypatch, sid="s2", importhosts="es-sh")
    with pytest.raises(ValueError, match="Expected importhosts"):
        mod.DelveCatBuild().importhosts = "es sh"
    build(
        mod,
        WithIndex(kv),
        monkeypatch,
        sid="s3",
        importindex="delvecat_exchange",
        importhosts="other, ES-SH",
    )
    catalog = read_back(kv)
    assert {i["id"] for i in catalog["instances"]} == {"hub", "es"}
    mark = next(i for i in catalog["instances"] if i["id"] == "es")["imported"]
    assert mark["host"] == "es-sh" and mark["by"] == "alice"
    assert kv.docs["build"]["options"]["importHosts"] == ["other", "ES-SH"]
    said = [
        r["message"] for r in catalog["ingestionReport"] if r["connector"] == "exchange.refresh"
    ]
    assert said and said[0].startswith("ES search head: added, sent by es-sh")


def test_a_build_with_importnew_adds_new_stacks_from_any_host(app, monkeypatch, es):
    from delvecat_ingest.exchange import export_rows

    from .test_exchange import FakeIndex

    index = FakeIndex()
    index.send(export_rows(es), "any-host")

    class WithIndex(Stack):
        def search(self, name, *a, **kw):
            if name.startswith("exchange"):
                return index.search(name, *a, **kw)
            return self._recorded.search(name, *a, **kw)

    mod, kv = app("delvecatbuild"), FakeKV()
    build(mod, Stack(kv), monkeypatch, sid="s1")
    with pytest.raises(ValueError, match="importnew adds the new stacks"):
        build(mod, WithIndex(kv), monkeypatch, sid="s2", importnew=True)
    build(
        mod, WithIndex(kv), monkeypatch, sid="s3", importindex="delvecat_exchange", importnew=True
    )
    catalog = read_back(kv)
    assert {i["id"] for i in catalog["instances"]} == {"hub", "es"}
    options = kv.docs["build"]["options"]
    assert options["importNew"] is True and options["importHosts"] is None


def test_a_broken_support_table_stops_the_build_before_splunk_is_read(app, monkeypatch, tmp_path):
    from delvecat_ingest import support

    bad = tmp_path / "site.json"
    bad.write_text("{not json")
    monkeypatch.setenv(support.ENV, str(bad))
    mod, kv = app("delvecatbuild"), FakeKV()
    stack = Stack(kv)
    read = []
    monkeypatch.setattr(stack, "get", lambda path, params=None: read.append(path))
    try:
        with pytest.raises(ValueError, match="support table .* cannot be read"):
            build(mod, stack, monkeypatch, replacesmaller=True)
    finally:
        support.configure(None)
    assert not [p for p in read if not p.startswith(DATA)]
    assert "current" not in kv.docs
