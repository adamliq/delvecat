"""The scheduled reports: the app's /delvecat/schedule endpoint writes their search itself,
from checked options only, because they run as Splunk's system user."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from delvecat_ingest.confparse import parse_conf
from delvecat_ingest.schedule import (
    BUILD_REPORT,
    IMPORT_REPORT,
    ScheduleError,
    build_search,
    check_cron,
    import_search,
    save_schedule,
    schedule_allowlist,
    schedule_fields,
)
from delvecat_ingest.transport import HttpTransport, WriteAttemptError

ROOT = Path(__file__).parents[2]
APP_DIR = ROOT / "splunk-app" / "delvecat"
CASES = json.loads((Path(__file__).parent / "fixtures" / "schedule_searches.json").read_text())
BUILD_PATH = "/servicesNS/nobody/delvecat/saved/searches/Licoryx%20Delvecat%20-%20scheduled%20build"
IMPORT_PATH = (
    "/servicesNS/nobody/delvecat/saved/searches/Licoryx%20Delvecat%20-%20scheduled%20import"
)
SYSTEM_KEY = "system-session-key-0123456789abcdef"
USER_KEY = "user-session-key-0123456789abcdef"


@pytest.mark.parametrize("case", CASES["build"], ids=lambda c: c["search"][:60])
def test_the_build_search_is_the_one_the_build_page_makes(case):
    # The Build page's buildSearch makes the same searches (web/src/lib/schedule.test.ts).
    assert build_search(case["options"], case.get("sendIndex"), case.get("send")) == case["search"]


@pytest.mark.parametrize("case", CASES["import"], ids=lambda c: c["search"])
def test_the_import_search_is_the_one_the_build_page_makes(case):
    assert import_search(case["options"]) == case["search"]


def test_the_parts_go_with_what_they_need():
    assert build_search({"parts": ["fields"]}).startswith(
        '| delvecatbuild parts="fields,inventory" searchtimeout=300 redact=none'
    )


BASE = {"parts": ["apps"], "searchTimeout": 300, "redact": "none"}


@pytest.mark.parametrize(
    "change",
    [
        {"parts": []},
        {"parts": ["apps | delete"]},
        {"parts": "apps"},
        {"searchTimeout": -1},
        {"searchTimeout": True},
        {"searchTimeout": "300 | delete"},
        {"redact": "public"},
        {"instance": 'x" | delete'},
        {"instanceName": "`evil_macro`"},
        {"instanceName": "line\n| delete"},
        {"instanceName": "x" * 201},
        {"role": "boss"},
        {"hostName": "a b"},
        {"webUrl": "javascript:alert(1)"},
        {"webUrl": "https://x/ | delete"},
        # A $ would be a token that dispatch (args.q=...) fills in after the quoting.
        {"instanceName": "$q$"},
        {"webUrl": "https://x/$r$"},
        {"importIndex": "hub", "importNew": True, "importHosts": "$h$"},
        {"parts": ["rsyslog"], "rsyslogPaths": "$p$"},
        {"parts": ["acsAllowlists"], "acsStack": "$s$"},
        {"replaceSmaller": "yes"},
        {"importIndex": "a|b"},
        {"importIndex": "hub", "importNew": True, "importHosts": "ok, not ok"},
        {"parts": ["fields"], "fieldIndexes": "web]"},
        {"parts": ["rsyslog"], "rsyslogPaths": "/etc/passwd"},
        {"parts": ["acsAllowlists"], "acsStack": "a..b"},
    ],
)
def test_options_that_are_not_offered_are_refused(change):
    with pytest.raises(ScheduleError):
        build_search({**BASE, **change})


def test_the_index_to_send_to_and_the_import_options_are_checked():
    with pytest.raises(ScheduleError):
        build_search(BASE, "x | delete")
    for bad in ({"index": ""}, {"index": "a b"}, {"index": "x", "importNew": "1"}):
        with pytest.raises(ScheduleError):
            import_search(bad)
    with pytest.raises(ScheduleError):
        import_search({"index": "x", "importNew": True, "importHosts": "a;b"})
    # The size limits: whole numbers in the commands' ranges.
    for bad in (0, -1, 1.5, True, "9000", 1_000_001):
        with pytest.raises(ScheduleError, match="maxParts"):
            import_search({"index": "x", "maxParts": bad})
    with pytest.raises(ScheduleError, match="maxSizeMb"):
        build_search({**BASE, "importIndex": "hub", "maxSizeMb": 100_001})


def test_free_text_stays_inside_its_quotes():
    search = build_search({**BASE, "instanceName": 'EU" | delete "x'})
    assert 'instancename="EU\\" | delete \\"x"' in search


def test_cron_expressions():
    assert check_cron(" 17  2 * * * ") == "17 2 * * *"
    assert check_cron("7,22,37,52 */4 * * 1-5") == "7,22,37,52 */4 * * 1-5"
    for bad in ("", "60 * * * *", "* 24 * * *", "1 2 3 4", "1 2 * * * *", "1 2 * * |", None):
        with pytest.raises(ScheduleError):
            check_cron(bad)


def test_what_is_written_and_turning_off_keeps_the_search():
    name, fields = schedule_fields({"report": "build", "enabled": False, "search": "| x"})
    assert (name, fields) == (BUILD_REPORT, {"disabled": "1"})
    name, fields = schedule_fields(
        {"report": "import", "enabled": True, "cron": "37 * * * *", "options": {"index": "hub"}}
    )
    assert name == IMPORT_REPORT
    assert fields == {
        "search": "| delvecatimport index=hub",
        "cron_schedule": "37 * * * *",
        "is_scheduled": "1",
        "disabled": "0",
    }
    # Search text from the caller is never taken.
    _, fields = schedule_fields(
        {
            "report": "build",
            "enabled": True,
            "cron": "17 2 * * *",
            "search": "| delete",
            "options": BASE,
        }
    )
    assert fields["search"] == '| delvecatbuild parts="apps" searchtimeout=300 redact=none'
    for bad in (
        {"report": "other", "enabled": True},
        {"report": "build", "enabled": "true"},
        {
            "report": "import",
            "enabled": True,
            "cron": "37 * * * *",
            "options": {"index": "x"},
            "sendIndex": "y",
        },
        [],
    ):
        with pytest.raises(ScheduleError):
            schedule_fields(bad)


def _transport(handler):
    return HttpTransport(
        "https://127.0.0.1:8089",
        SYSTEM_KEY,
        auth_prefix="Splunk ",
        verify=False,
        trust_env=False,
        retries=0,
        allowed_writes=schedule_allowlist("delvecat"),
        http_transport=httpx.MockTransport(handler),
    )


def test_only_the_two_reports_can_be_written():
    t = _transport(lambda r: httpx.Response(200, json={}))
    for path in (
        "/servicesNS/nobody/delvecat/saved/searches/other",
        "/servicesNS/nobody/search/saved/searches/Licoryx%20Delvecat%20-%20scheduled%20build",
        BUILD_PATH + "/acl",
        "/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog",
    ):
        with pytest.raises(WriteAttemptError):
            t.request("POST", path)
    with pytest.raises(WriteAttemptError):
        t.request("DELETE", BUILD_PATH)
    assert t.request("POST", BUILD_PATH).status_code == 200
    assert t.request("POST", IMPORT_PATH).status_code == 200


def test_save_posts_the_fields_to_the_report():
    seen = []

    def answer(request):
        seen.append(
            (request.method, request.url.raw_path.decode(), parse_qs(request.content.decode()))
        )
        return httpx.Response(201, json={})

    out = save_schedule(
        _transport(answer),
        "delvecat",
        {
            "report": "build",
            "enabled": True,
            "cron": "17 2 * * *",
            "options": BASE,
            "sendIndex": "hub",
        },
    )
    method, path, form = seen[0]
    assert (method, path) == ("POST", BUILD_PATH)
    assert form["search"] == [
        '| delvecatbuild parts="apps" searchtimeout=300 redact=none send=true | collect index=hub'
    ]
    assert form["disabled"] == ["0"] and form["cron_schedule"] == ["17 2 * * *"]
    assert out == {
        "report": BUILD_REPORT,
        "enabled": True,
        "search": form["search"][0],
        "cron": "17 2 * * *",
    }


def test_save_says_what_splunk_said():
    t = _transport(lambda r: httpx.Response(400, json={"messages": [{"text": "bad cron"}]}))
    with pytest.raises(RuntimeError, match="HTTP 400.*bad cron"):
        save_schedule(t, "delvecat", {"report": "build", "enabled": False})
    t = _transport(lambda r: httpx.Response(404, text="nope"))
    with pytest.raises(ScheduleError, match="not in this app"):
        save_schedule(t, "delvecat", {"report": "import", "enabled": False})


def _handler(monkeypatch, roles):
    import importlib.util
    import sys
    import types

    class App:
        def __init__(self):
            pass

    application = types.ModuleType("splunk.persistconn.application")
    application.PersistentServerConnectionApplication = App
    for module_name in ("splunk", "splunk.persistconn"):
        monkeypatch.setitem(sys.modules, module_name, types.ModuleType(module_name))
    monkeypatch.setitem(sys.modules, "splunk.persistconn.application", application)
    monkeypatch.setattr(sys, "path", list(sys.path))  # the handlers add their folders
    monkeypatch.delitem(sys.modules, "delvecat_connectivity", raising=False)
    path = APP_DIR / "bin" / "delvecat_schedule.py"
    spec = importlib.util.spec_from_file_location("delvecat_schedule", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "delvecat_schedule", module)
    spec.loader.exec_module(module)
    asked = []

    def who(uri, key):
        asked.append(key)
        return {"roles": roles}

    monkeypatch.setattr(module, "_caller", who)
    return module, asked


def _request(body, system=SYSTEM_KEY, method="POST"):
    request = {
        "method": method,
        "payload": json.dumps(body),
        "session": {"authtoken": USER_KEY, "user": "pub"},
        "server": {"rest_uri": "https://127.0.0.1:8089"},
    }
    if system:
        request["system_authtoken"] = system
    return json.dumps(request)


def test_the_handler_writes_with_the_system_session_for_a_publisher(monkeypatch):
    mod, asked = _handler(monkeypatch, {"delvecat_publisher"})
    seen = []

    def answer(request):
        seen.append((request.headers["Authorization"], parse_qs(request.content.decode())))
        return httpx.Response(200, json={})

    monkeypatch.setattr(mod, "_system", lambda uri, key: _transport(answer))
    body = {
        "report": "import",
        "enabled": True,
        "cron": "37 * * * *",
        "options": {"index": "hub", "importNew": True, "importHosts": "es-sh"},
    }
    reply = mod.ScheduleHandler(None, None).handle(_request(body))
    assert reply["status"] == 200, reply
    assert asked == [USER_KEY]  # the roles are asked with the caller's own session
    auth, form = seen[0]
    assert auth == "Splunk " + SYSTEM_KEY
    assert form["search"] == ['| delvecatimport index=hub importnew=true importhosts="es-sh"']
    # Neither session is ever in the answer.
    assert SYSTEM_KEY not in reply["payload"] and USER_KEY not in reply["payload"]


def test_the_handler_refuses_others_and_bad_options_before_writing(monkeypatch):
    mod, _ = _handler(monkeypatch, {"delvecat_user"})
    monkeypatch.setattr(mod, "_system", lambda *a: pytest.fail("must not write"))
    reply = mod.ScheduleHandler(None, None).handle(_request({"report": "build", "enabled": False}))
    assert reply["status"] == 403

    mod, _ = _handler(monkeypatch, {"admin"})
    monkeypatch.setattr(mod, "_system", lambda *a: _transport(lambda r: pytest.fail("no write")))
    handler = mod.ScheduleHandler(None, None)
    bad = {
        "report": "build",
        "enabled": True,
        "cron": "17 2 * * *",
        "options": {**BASE, "instanceName": "`x`"},
    }
    reply = handler.handle(_request(bad))
    assert reply["status"] == 400 and "backticks" in json.loads(reply["payload"])["error"]
    assert handler.handle(_request({}, method="GET"))["status"] == 405
    assert (
        handler.handle(_request({"report": "build", "enabled": False}, system=""))["status"] == 500
    )


def test_the_handler_answers_without_the_session_when_splunk_fails(monkeypatch):
    mod, _ = _handler(monkeypatch, {"admin"})

    def fail(request):
        raise httpx.ConnectError(f"refused with {SYSTEM_KEY}")

    monkeypatch.setattr(mod, "_system", lambda *a: _transport(fail))
    reply = mod.ScheduleHandler(None, None).handle(_request({"report": "build", "enabled": False}))
    assert reply["status"] == 502
    assert SYSTEM_KEY not in reply["payload"]


def _conf(path):
    return parse_conf(path.read_text(encoding="utf-8"))


def test_publishers_cannot_write_the_reports_directly():
    meta = _conf(APP_DIR / "metadata" / "default.meta")
    for name in (BUILD_REPORT, IMPORT_REPORT):
        stanza = meta["savedsearches/" + name.replace(" ", "%20")]
        write = stanza["access"].split("write :")[1]
        assert "delvecat_publisher" not in write
        assert "delvecat_publisher" in stanza["access"].split("write :")[0]  # still read
        assert stanza["owner"] == "nobody"


@pytest.mark.parametrize(
    "restmap",
    [
        APP_DIR / "default" / "restmap.conf",
        ROOT / "splunk-app" / "legacy" / "default" / "restmap.conf",
    ],
)
def test_the_endpoint_is_registered(restmap):
    stanza = _conf(restmap)["script:delvecat_schedule"]
    assert stanza["match"] == "/delvecat/schedule"
    assert stanza["handler"] == "delvecat_schedule.ScheduleHandler"
    assert stanza["passSystemAuth"] == "true" and stanza["passSession"] == "true"
    assert stanza["requireAuthentication"] == "true"
    web = _conf(APP_DIR / "default" / "web.conf")["expose:delvecat_schedule"]
    assert (web["pattern"], web["methods"]) == ("delvecat/schedule", "POST")


def test_a_report_started_by_hand_runs_as_the_person_who_starts_it():
    # Publishers can read, so dispatch, the reports; dispatchAs = user keeps that from
    # running with the system user's rights.
    saved = _conf(APP_DIR / "default" / "savedsearches.conf")
    for name in (BUILD_REPORT, IMPORT_REPORT):
        assert saved[name]["dispatchAs"] == "user"


def test_the_shipped_reports_are_the_ones_the_endpoint_writes():
    saved = _conf(APP_DIR / "default" / "savedsearches.conf")
    assert saved[BUILD_REPORT]["search"] == "| delvecatbuild"
    assert saved[IMPORT_REPORT]["search"] == import_search({"index": "delvecat_exchange"})
