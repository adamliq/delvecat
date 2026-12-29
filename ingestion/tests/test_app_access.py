"""The Splunk app's scripts: who the REST handlers let in (inherited roles too), the app's
own log (delvecat.log), the scheduled build's failure row the report alerts on, and the KV
store checked before a build, an import or an export starts."""

from __future__ import annotations

import io
import json
import logging
from types import SimpleNamespace

import pytest

from delvecat_ingest.kvstore import KVSTORE_STATUS

from .test_app_commands import Stack, app, build  # noqa: F401 - app is a fixture
from .test_publish import FakeKV

SECRET = "tok-0123456789abcdef0123456789abcdef"


# -- who may publish ---------------------------------------------------------------------


def test_a_role_importing_the_publisher_role_may_publish(app):  # noqa: F811
    conn = app("delvecat_connectivity")
    # A custom role importing delvecat_publisher: current-context lists only soc_lead as a
    # role, but the app's capability, which it inherits.
    assert conn.may_publish({"roles": {"soc_lead"}, "capabilities": {"delvecat_publish", "search"}})
    assert conn.may_publish({"roles": {"delvecat_publisher"}, "capabilities": set()})
    assert conn.may_publish({"roles": {"sc_admin"}})
    # Look-alike names are not the role, nor is a role named like the capability.
    assert not conn.may_publish(
        {"roles": {"delvecat_publisher_old", "Admin"}, "capabilities": set()}
    )
    assert not conn.may_publish({"roles": {"delvecat_publish"}, "capabilities": {"search"}})
    assert not conn.may_publish({"roles": {"user"}, "capabilities": {"delvecat_publisher"}})


def test_the_caller_is_read_from_current_context_with_their_own_session(app, monkeypatch):  # noqa: F811
    conn = app("delvecat_connectivity")
    seen = []

    class Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(req, context=None, timeout=None):
        seen.append((req.full_url, req.get_header("Authorization")))
        body = {
            "entry": [{"content": {"roles": ["soc_lead"], "capabilities": ["delvecat_publish"]}}]
        }
        return Answer(json.dumps(body).encode())

    monkeypatch.setattr(conn.urllib.request, "urlopen", urlopen)
    caller = conn._caller("https://127.0.0.1:8089/", "sess")
    assert caller == {"roles": {"soc_lead"}, "capabilities": {"delvecat_publish"}}
    assert seen == [
        (
            "https://127.0.0.1:8089/services/authentication/current-context?output_mode=json",
            "Splunk sess",
        )
    ]


def _request(body, user="carol"):
    return json.dumps(
        {
            "method": "POST",
            "payload": json.dumps(body),
            "session": {"authtoken": "user-key", "user": user},
            "server": {"rest_uri": "https://127.0.0.1:8089"},
            "system_authtoken": "system-key",
        }
    )


def test_the_schedule_endpoint_lets_an_inherited_publisher_probe_it(app, monkeypatch):  # noqa: F811
    app("delvecat_connectivity")
    mod = app("delvecat_schedule")
    monkeypatch.setattr(mod, "_system", lambda *_a: pytest.fail("a probe writes nothing"))
    monkeypatch.setattr(
        mod, "_caller", lambda *_a: {"roles": {"soc_lead"}, "capabilities": {"delvecat_publish"}}
    )
    reply = mod.ScheduleHandler(None, None).handle(_request({"probe": True}))
    assert reply["status"] == 200 and json.loads(reply["payload"]) == {"loaded": True}
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"user"}, "capabilities": set()})
    assert mod.ScheduleHandler(None, None).handle(_request({"probe": True}))["status"] == 403


# -- delvecat.log ------------------------------------------------------------------------


@pytest.fixture
def log_file(tmp_path, monkeypatch):
    """delvecat.log under a SPLUNK_HOME of its own, set up afresh for the test."""
    folder = tmp_path / "var" / "log" / "splunk"
    folder.mkdir(parents=True)
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))

    def reset():
        log = logging.getLogger("delvecat.app")
        for h in list(log.handlers):
            log.removeHandler(h)
            h.close()

    reset()
    yield folder / "delvecat.log", reset
    reset()


def _lines(path):
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def test_a_refused_call_is_one_line_without_the_token(app, monkeypatch, log_file):  # noqa: F811
    path, _ = log_file
    app("delvecat_connectivity")
    mod = app("delvecat_transfer")
    mod.delvecat_log._state["logger"] = None
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"user"}, "capabilities": set()})
    body = {"source": "stack", "url": "https://sh2:8089", "token": SECRET, "mode": "combine"}
    # A user name with a line break cannot forge a second line.
    reply = mod.TransferHandler(None, None).handle(_request(body, user="eve\nforged=1"))
    assert reply["status"] == 403
    [line] = _lines(path)
    assert "action=transfer outcome=refused status=403" in line
    assert 'user="eve forged' in line and "source=stack" in line and "mode=combine" in line
    assert SECRET not in line and "user-key" not in line and "system-key" not in line


def test_a_large_payload_is_decoded_once_and_still_logged(app, monkeypatch, log_file):  # noqa: F811
    path, _ = log_file
    app("delvecat_connectivity")
    mod = app("delvecat_transfer")
    mod.delvecat_log._state["logger"] = None
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"delvecat_publisher"}})
    decoded = []
    real_loads = mod.delvecat_log.json.loads

    def counting(text, *a, **kw):
        if text.startswith('{"source"'):  # the body, not the request around it
            decoded.append(len(text))
        return real_loads(text, *a, **kw)

    class Local:
        def get(self, path, params=None):
            raise OSError("stop here")

    monkeypatch.setattr(mod, "_local", lambda *_a: Local())
    monkeypatch.setattr(mod.json, "loads", counting)
    body = {"source": "file", "mode": "replace", "catalog": "A" * 200_000}
    mod.TransferHandler(None, None).handle(_request(body))
    # The large body is decoded by the handler only, not again for the log line.
    assert len(decoded) == 1
    line = _lines(path)[-1]
    assert "source=file" in line and "mode=replace" in line and "AAAA" not in line


def test_an_unexpected_error_is_logged_with_where_not_its_text(app, monkeypatch, log_file):  # noqa: F811
    path, _ = log_file
    app("delvecat_connectivity")
    mod = app("delvecat_transfer")
    mod.delvecat_log._state["logger"] = None
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"delvecat_publisher"}})

    class Local:
        def get(self, path, params=None):
            # An error whose text quotes the token, as an HTTP library's may.
            raise OSError(f"bad header {SECRET!r}")

    monkeypatch.setattr(mod, "_local", lambda *_a: Local())
    reply = mod.TransferHandler(None, None).handle(_request({"action": "verifySent"}))
    assert reply["status"] == 502
    text = path.read_text(encoding="utf-8")
    assert SECRET not in text
    error, summary = _lines(path)
    assert "action=transfer outcome=error error=OSError" in error
    assert "where=" in error and "delvecat_transfer.py:" in error
    assert "outcome=failed status=502" in summary and "request=verifySent" in summary


def test_the_catalog_endpoint_logs_only_errors(app, monkeypatch, log_file):  # noqa: F811
    path, _ = log_file
    app("delvecat_connectivity")
    mod = app("delvecat_catalog")
    mod.delvecat_log._state["logger"] = None
    handler = mod.CatalogHandler(None, None)
    assert handler.handle(json.dumps({"method": "PUT"}))["status"] == 405
    [line] = _lines(path)
    assert "action=catalog outcome=refused status=405" in line


def test_a_handler_put_on_the_logger_by_something_else_does_not_stop_the_file(app, log_file):  # noqa: F811
    path, _ = log_file
    mod = app("delvecat_log")
    mod._state["logger"] = None
    other = logging.NullHandler()  # as a test runner capturing logs adds one
    logging.getLogger("delvecat.app").addHandler(other)
    mod.event("build", "done", user="alice")
    assert "action=build outcome=done user=alice" in _lines(path)[-1]


def test_without_splunk_home_nothing_is_written(app, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.delenv("SPLUNK_HOME", raising=False)
    mod = app("delvecat_log")
    mod._state["logger"] = None
    logging.getLogger("delvecat.app").handlers.clear()
    mod.event("build", "done", user="alice")  # goes nowhere, and does not fail
    assert all(isinstance(h, logging.NullHandler) for h in mod.logger().handlers)
    assert mod.line("x", "ok", a="b c", n=None, e="") == 'action=x outcome=ok a="b c"'


# -- the scheduled build's failure row ---------------------------------------------------


def _failing(mod, monkeypatch, message="the indexers did not answer"):
    def fail(*_a, **_k):
        raise RuntimeError(message)

    monkeypatch.setattr(mod, "build_here", fail)


def test_a_failing_scheduled_build_returns_a_row_with_its_streak(app, monkeypatch, log_file):  # noqa: F811
    path, _ = log_file
    mod, kv = app("delvecatbuild"), FakeKV()
    mod.delvecat_log._state["logger"] = None
    works = mod.build_here
    _failing(mod, monkeypatch)
    rows = [build(mod, Stack(kv), monkeypatch, sid=f"scheduler__nobody_{n}")[0] for n in range(2)]
    assert [r["failures_in_row"] for r in rows] == [1, 2]
    assert rows[0]["status"] == "failed" and "indexers did not answer" in rows[0]["message"]
    assert kv.docs["build"]["scheduledFailuresInRow"] == 2
    # A build by hand that fails raises, as before, and leaves the streak alone.
    with pytest.raises(RuntimeError, match="indexers"):
        build(mod, Stack(kv), monkeypatch, sid="manual-1")
    assert kv.docs["build"]["scheduledFailuresInRow"] == 2
    # One that works clears it, and its row says 0.
    monkeypatch.setattr(mod, "build_here", works)
    [row] = build(mod, Stack(kv), monkeypatch, sid="scheduler__nobody_3", replacesmaller=True)
    assert row["status"] == "done" and row["failures_in_row"] == 0
    assert kv.docs["build"]["scheduledFailuresInRow"] == 0
    lines = _lines(path)
    assert sum("action=build outcome=failed" in x for x in lines) == 3
    assert any('user="scheduled build"' in x and "indexers did not answer" in x for x in lines)


def test_a_failing_scheduled_send_keeps_the_error_text_out_of_the_index(app, monkeypatch):  # noqa: F811
    mod, kv = app("delvecatbuild"), FakeKV()
    _failing(mod, monkeypatch, "secret-ish detail of this stack")
    [row] = build(mod, Stack(kv), monkeypatch, sid="scheduler__nobody_9", send=True)
    # The row goes on to | collect into the index other stacks read.
    assert row["status"] == "failed" and row["failures_in_row"] == 1
    assert "message" not in row and "secret-ish" not in json.dumps(row)


# -- the KV store first ------------------------------------------------------------------


class KVOff(Stack):
    """This Splunk with its KV store turned off."""

    def get(self, path, params=None):
        if path == KVSTORE_STATUS:
            return {"entry": [{"content": {"current": {"status": "unknown", "disabled": True}}}]}
        return super().get(path, params)


def test_a_build_stops_at_once_when_the_kv_store_is_off(app, monkeypatch):  # noqa: F811
    mod, kv = app("delvecatbuild"), FakeKV()
    with pytest.raises(mod.KVStoreNotReady, match="KV store is turned off"):
        build(mod, KVOff(kv), monkeypatch)
    assert kv.docs == {}  # nothing claimed or written
    # Scheduled: a row the report alerts on at once (the streak cannot be read).
    [row] = build(mod, KVOff(kv), monkeypatch, sid="scheduler__nobody_1")
    assert row["kvstore"] == "disabled" and row["failures_in_row"] == 1
    assert "Nothing was built" in row["message"]


def _searchinfo(sid="1"):
    return SimpleNamespace(
        searchinfo=SimpleNamespace(
            sid=sid,
            username="alice",
            splunkd_uri="https://127.0.0.1:8089",
            session_key="k",
            search="| delvecatexport | collect index=delvecat_exchange",
        )
    )


def test_an_import_check_and_an_export_say_the_kv_store_is_off(app, monkeypatch):  # noqa: F811
    kv = FakeKV()
    imp = app("delvecatimport")
    monkeypatch.setattr(imp, "HttpTransport", lambda *_a, **_k: KVOff(kv))
    monkeypatch.setattr(imp, "import_updates", lambda *_a, **_k: pytest.fail("not reached"))
    cmd = imp.DelveCatImport()
    cmd.index = "delvecat_exchange"
    cmd._metadata = _searchinfo()
    [row] = list(cmd.generate())
    assert row["status"] == "failed" and row["kvstore"] == "disabled"
    assert "Nothing was imported" in row["message"]

    exp = app("delvecatexport")
    monkeypatch.setattr(exp, "HttpTransport", lambda *_a, **_k: KVOff(kv))
    cmd = exp.DelveCatExport()
    cmd._metadata = _searchinfo()
    with pytest.raises(exp.KVStoreNotReady if hasattr(exp, "KVStoreNotReady") else RuntimeError):
        list(cmd.generate())
