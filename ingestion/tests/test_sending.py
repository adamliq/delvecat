"""The sending side of the exchange: a stack sends its catalog only when it changed (with a
keep-alive), notes what it sent and can check it arrived; the main stack does not read
again a copy whose content it holds, says which version sent a copy, and keeps where a
relayed stack came from."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from delvecat_ingest import exchange, sending
from delvecat_ingest.exchange import (
    CHECK,
    MANIFEST,
    export_copy,
    export_rows,
    import_offer,
    import_updates,
    offers,
    refresh,
    senders_of,
)
from delvecat_ingest.health import IMPORT_STALE, imported_stack_checks
from delvecat_ingest.inapp import build_here
from delvecat_ingest.publish import data_path, publish_bundle, read_published
from delvecat_ingest.schedule import ScheduleError, build_search, schedule_fields, send_args
from delvecat_ingest.sending import (
    collect_index,
    content_sha,
    last_sent_of,
    master_view,
    sent_record,
    unchanged_since,
    verify_sent,
    version_gap,
)
from delvecat_ingest.transfer import combine, import_catalog, mark_imported
from delvecat_ingest.transport import EndpointNotFound, FixtureTransport

from .test_app_commands import Stack, _post, app  # noqa: F401 - the fixture loads the app's scripts
from .test_exchange import FakeIndex, Local
from .test_publish import FakeKV, read_back, transport

FIXTURE = Path(__file__).parent / "fixtures" / "splunk-9.4-dev"
INDEX = "delvecat_exchange"
T1 = datetime(2026, 11, 20, 3, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 11, 21, 3, 0, tzinfo=timezone.utc)
T5 = datetime(2026, 11, 25, 3, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def hub():
    return build_here(FixtureTransport(FIXTURE), "hub", "Main search head")


@pytest.fixture(scope="module")
def es():
    return build_here(FixtureTransport(FIXTURE), "es", "ES search head")


@pytest.fixture
def version(monkeypatch):
    """This app's version, as its app.conf would say."""

    def set_to(v):
        monkeypatch.setattr(sending, "_version_override", v)

    set_to("0.181.0")
    return set_to


def manifest_of(rows):
    text = rows[0][MANIFEST]
    return json.loads(base64.b64decode(text + "=" * (-len(text) % 4)))


def rebuilt(bundle, changed: str = ""):
    """``bundle`` as another build that saw the same Splunk would make it (with one object
    described otherwise, given ``changed``)."""
    again = json.loads(json.dumps(bundle))
    if changed:
        again["entities"][0]["description"] = changed
    again["generatedAt"] = "2026-12-01T00:00:00+00:00"
    again["build"] = {"durationSecs": 99.5}
    for r in again.get("ingestionReport", []):
        if "durationSecs" in r:
            r["durationSecs"] = 1234.5
        if r.get("connector") == "health":
            r["message"] = "as of 2026-12-01T00:00:00+00:00"
    return again


# --- what a copy says ----------------------------------------------------------------------


def test_the_content_sha_leaves_out_what_changes_on_every_build(es):
    assert content_sha(es) == content_sha(rebuilt(es))
    assert content_sha(es) != content_sha(rebuilt(es, "changed"))
    # Two copies of the same content sent at different times: different copies, one content.
    a, b = export_copy(es, now=T1)[1], export_copy(rebuilt(es), now=T2)[1]
    assert a["generation"] != b["generation"] and a["contentSha"] == b["contentSha"]


def test_data_that_keeps_arriving_is_a_change(es):
    # As documented: when an index last had data, and a health check's age, are content.
    # (A stack whose data keeps arriving sends each build; quiet stacks send less.)
    again = rebuilt(es)
    again["entities"][0]["lastSeen"] = "2026-12-01T00:00:00+00:00"
    assert content_sha(es) != content_sha(again)
    aged = rebuilt(es)
    aged["entities"][0]["health"] = {"checks": [{"check": "x", "message": "Last data 3 hours ago"}]}
    assert content_sha(es) != content_sha(aged)


def test_a_copy_says_which_version_sent_it(es, version):
    m = manifest_of(export_rows(es, now=T1))
    assert m["generator"] == {"name": "Licoryx Delvecat", "version": "0.181.0"}
    version("")  # not known: says nothing rather than something wrong
    assert "generator" not in manifest_of(export_rows(es, now=T1))


def test_what_a_manifest_says_of_itself_is_checked(es):
    index = FakeIndex()
    rows = export_rows(es, now=T1)
    m = manifest_of(rows)
    m.update(
        contentSha="not-a-sha",
        generator={"name": "x" * 500, "version": "1"},
        provenance=[{"id": "someone-else", "via": "relay"}],
    )
    rows[0][MANIFEST] = base64.b64encode(json.dumps(m).encode()).decode()
    index.send(rows, "es-sh")
    (offer,) = offers(index)
    assert offer["importable"]
    assert not {"contentSha", "generator", "provenance"} & set(offer)


def test_the_app_version_is_read_from_app_conf(tmp_path, monkeypatch):
    app_dir = tmp_path / "delvecat"
    (app_dir / "default").mkdir(parents=True)
    (app_dir / "local").mkdir()
    (app_dir / "default" / "app.conf").write_text("[launcher]\nversion = 0.180.0\n")
    here = app_dir / "bin" / "lib" / "delvecat_ingest" / "sending.py"
    monkeypatch.setattr(sending, "__file__", str(here))
    assert sending.app_version() == "0.180.0"
    (app_dir / "local" / "app.conf").write_text("[id]\nversion = 0.181.0\n")
    assert sending.app_version() == "0.181.0"


def test_version_gaps():
    assert version_gap("0.150.0", "0.180.0") == 30
    assert version_gap("0.180.1", "0.180.0") == 0
    assert version_gap("1.0.0", "0.180.0") == 1000
    assert version_gap(None, "0.180.0") is None


def test_the_index_a_search_sends_to():
    assert collect_index("| delvecatbuild send=true | collect index=hub_x") == "hub_x"
    assert collect_index('| delvecatexport | collect  index="ex-1" source=x') == "ex-1"
    assert collect_index("| delvecatbuild") is None


# --- sending only what changed ----------------------------------------------------------------


def test_an_unchanged_copy_is_not_sent_again_until_the_keep_alive(es):
    _rows, m = export_copy(es, now=T1)
    last = last_sent_of(sent_record(m, INDEX, "scheduled build"))
    _rows, again = export_copy(rebuilt(es), now=T2)
    assert unchanged_since(last, again, INDEX, now=T2) == m["sentAt"]
    # Older than the keep-alive, to another index, or other content: sent.
    assert unchanged_since(last, again, INDEX, now=T1 + timedelta(days=3)) is None
    assert unchanged_since(last, again, "other", now=T2) is None
    changed = export_copy(rebuilt(es, "changed"), now=T2)[1]
    assert unchanged_since(last, changed, INDEX, now=T2) is None
    assert unchanged_since(None, again, INDEX, now=T2) is None


def test_the_last_send_is_read_back_field_by_field():
    assert last_sent_of({"generation": "nope", "sentAt": "2026-11-20T03:00:00Z"}) is None
    doc = {
        "generation": "x20261120T030000Z-0123456789ab",
        "sentAt": "2026-11-20T03:00:00Z",
        "index": "bad index!",
        "instances": ["es", "<b>"],
        "parts": -1,
        "bytes": 10,
        "unchangedRuns": 2,
    }
    got = last_sent_of(doc)
    assert got["instances"] == ["es"] and "index" not in got and "parts" not in got
    assert got["bytes"] == 10 and got["unchangedRuns"] == 2


def build(module, stack, monkeypatch, sid, search="", **options):
    monkeypatch.setattr(module, "HttpTransport", lambda *_a, **_k: stack)
    cmd = module.DelveCatBuild()
    for name, value in {"instance": "hub", **options}.items():
        setattr(cmd, name, value)
    cmd._metadata = SimpleNamespace(
        searchinfo=SimpleNamespace(
            sid=sid,
            username="alice",
            splunkd_uri="https://127.0.0.1:8089",
            session_key="k",
            search=search,
        )
    )
    return list(cmd.generate())


SEND = "| delvecatbuild instance=hub send=true | collect index=delvecat_exchange"


def test_a_build_sends_only_when_its_catalog_changed(app, monkeypatch):  # noqa: F811
    mod, kv = app("delvecatbuild"), FakeKV()
    first = build(mod, Stack(kv), monkeypatch, "s1", SEND, send=True)
    assert first and first[0]["delvecat_kind"] == "manifest"
    sent = kv.docs["lastSent"]
    assert sent["index"] == INDEX and sent["instances"] == ["hub"] and sent["how"] == "build"
    assert kv.docs["build"]["sent"]["generation"] == sent["generation"]
    # Nothing changed: nothing for collect to write, and noted.
    assert build(mod, Stack(kv), monkeypatch, "s2", SEND, send=True) == []
    assert kv.docs["lastSent"]["generation"] == sent["generation"]
    assert kv.docs["lastSent"]["unchangedRuns"] == 1
    assert kv.docs["build"]["sent"] == {
        "index": INDEX,
        "relay": None,
        "unchanged": True,
        "lastSentAt": sent["sentAt"],
    }
    # force sends anyway; so does a copy for another index.
    assert build(mod, Stack(kv), monkeypatch, "s3", SEND, send=True, force=True)
    other = SEND.replace("delvecat_exchange", "hub_x")
    assert build(mod, Stack(kv), monkeypatch, "s4", other, send=True)
    assert kv.docs["lastSent"]["index"] == "hub_x"


class Indexed(Stack):
    """This Splunk, with the exchange index searchable here (``index``)."""

    def __init__(self, kv, index):
        super().__init__(kv)
        self.index = index

    def search(self, name, spl, earliest, latest="now"):
        if name.startswith("exchange "):
            return self.index.search(name, spl, earliest, latest)
        return self._recorded.search(name, spl, earliest, latest)


def test_a_send_that_never_reached_the_index_is_sent_again(app, monkeypatch):  # noqa: F811
    mod, kv, index = app("delvecatbuild"), FakeKV(), FakeIndex()
    rows = build(mod, Indexed(kv, index), monkeypatch, "s1", SEND, send=True)
    index.send(rows, "hub-sh")  # what | collect wrote
    # There whole: nothing to send.
    assert build(mod, Indexed(kv, index), monkeypatch, "s2", SEND, send=True) == []
    # A send whose | collect wrote nothing (failed, or cancelled), though noted here.
    lost = build(mod, Indexed(kv, index), monkeypatch, "s3", SEND, send=True, force=True)
    assert lost and kv.docs["lastSent"]["generation"] == lost[0]["delvecat_generation"]
    again = build(mod, Indexed(kv, index), monkeypatch, "s4", SEND, send=True)
    assert again and kv.docs["build"]["sent"]["resent"].startswith("the copy sent ")
    index.send(again, "hub-sh")
    assert build(mod, Indexed(kv, index), monkeypatch, "s5", SEND, send=True) == []


def test_whether_a_send_arrived_is_known_only_where_the_index_can_be_seen(es):
    index = FakeIndex()
    rows, m = export_copy(es, now=T1, part_chars=4096)
    record = last_sent_of(sent_record(m, INDEX, "alice"))
    assert sending.sent_arrived(index, record) is None  # nothing of es here: not known
    index.send(rows, "es-sh")
    assert sending.sent_arrived(index, record) is True
    later, m2 = export_copy(es, now=T2, part_chars=4096)
    newer = last_sent_of(sent_record(m2, INDEX, "alice"))
    assert sending.sent_arrived(index, newer) is False  # es is seen there, not this copy
    index.send(later[:-1], "es-sh")
    assert sending.sent_arrived(index, newer) is False  # not whole

    class Broken:
        def search(self, *_a):
            raise RuntimeError("no")

    assert sending.sent_arrived(Broken(), newer) is None


def test_a_build_relays_imported_stacks_with_where_they_came_from(app, monkeypatch, es):  # noqa: F811
    mod, kv = app("delvecatbuild"), FakeKV()
    build(mod, Stack(kv), monkeypatch, "s1")
    mark = {"index": INDEX, "host": "es-sh", "generation": "g", "sentAt": "2026-11-20T03:00:00Z"}
    import_catalog(transport(kv), es, "combine", "bob", "index", marker=mark)
    rows = build(mod, Stack(kv), monkeypatch, "s2", SEND, send=True, relay="es")
    m = manifest_of(rows)
    assert sorted(i["id"] for i in m["instances"]) == ["es", "hub"]
    assert m["provenance"] == [
        {"id": "es", "via": "hub", "originHost": "es-sh", "originSentAt": "2026-11-20T03:00:00Z"}
    ]
    assert kv.docs["lastSent"]["relay"] == ["es"]
    # Not a stack imported here: not sent, and said (the catalog is published all the same).
    assert build(mod, Stack(kv), monkeypatch, "s3", SEND, send=True, relay="nope") == []
    assert "not a stack imported here" in kv.docs["build"]["sent"]["failed"]
    assert kv.docs["build"]["state"] == "done"


# --- the main stack ---------------------------------------------------------------------------


def with_es_imported(hub, es):
    kv, index = FakeKV(), FakeIndex()
    publish_bundle(hub, transport(kv), log=lambda _m: None)
    index.send(export_rows(es, now=T1), "es-sh")
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    return kv, index


def marks(catalog):
    return {i["id"]: i.get("imported") or {} for i in catalog["instances"]}


def test_the_mark_keeps_the_content_sha_and_the_version(hub, es, version):
    kv, _index = with_es_imported(hub, es)
    mark = marks(read_back(kv))["es"]
    assert mark["contentSha"] == export_copy(es, now=T1)[1]["contentSha"]
    assert mark["generator"]["version"] == "0.181.0"


def test_a_copy_sent_again_unchanged_is_not_read_again(hub, es):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(rebuilt(es), now=T1 + timedelta(hours=6)), "es-sh")
    generation = kv.docs["current"]["generation"]
    index.searches.clear()
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    # Noted, not fetched, and not published (it is soon after the copy held).
    assert result["state"] == "nothing" and "exchange fetch" not in index.searches
    assert kv.docs["current"]["generation"] == generation
    assert any("unchanged (re-sent" in r["message"] for r in result["reports"])
    (sender,) = senders_of(kv.docs[CHECK])
    assert sender["unchanged"] is True


def test_a_long_unchanged_stack_is_noted_alive_without_reading_it(hub, es):
    kv, index = with_es_imported(hub, es)
    index.send(export_rows(rebuilt(es), now=T1 + timedelta(days=3)), "es-sh")
    index.searches.clear()
    result = import_updates(Local(kv, index), INDEX, "scheduled import")
    assert result["state"] == "imported" and result["confirmed"] == ["ES search head"]
    assert "sent the same catalog again" in result["message"]
    assert "exchange fetch" not in index.searches
    mark = marks(read_back(kv))["es"]
    assert mark["confirmedAt"] == "2026-11-23T03:00:00Z"
    assert mark["sentAt"] == "2026-11-20T03:00:00Z"  # the copy held stays the one sent then
    # And then nothing new again.
    assert import_updates(Local(kv, index), INDEX, "scheduled import")["state"] == "nothing"


def test_a_build_notes_a_re_sent_copy_and_a_changed_one_is_taken(hub, es):
    kv, index = with_es_imported(hub, es)
    current = read_published(transport(kv))
    kept = {
        **current,
        "instances": [i for i in current["instances"] if i["id"] == "es"],
    }
    index.send(export_rows(rebuilt(es), now=T2), "es-sh")
    fresh, reports = refresh(Local(kv, index), kept, INDEX, "build", "hub", own_ids={"hub"})
    assert marks(fresh)["es"]["confirmedAt"] == "2026-11-21T03:00:00Z"
    assert [r["status"] for r in reports] == ["ok"] and "unchanged" in reports[0]["message"]
    index.send(export_rows(rebuilt(es, "changed"), now=T5), "es-sh")
    fresh, reports = refresh(Local(kv, index), kept, INDEX, "build", "hub", own_ids={"hub"})
    assert "refreshed with the copy sent 2026-11-25" in reports[-1]["message"]


def test_a_copy_from_a_version_far_apart_is_said(hub, es, version):
    version("0.150.0")
    kv, index = with_es_imported(hub, es)
    version("0.181.0")
    index.send(export_rows(rebuilt(es, "one"), now=T2), "es-sh")
    current = read_published(transport(kv))
    kept = {**current, "instances": [i for i in current["instances"] if i["id"] == "es"]}
    version("0.150.0")
    index.send(export_rows(rebuilt(es, "two"), now=T5), "es-sh")
    version("0.181.0")
    _fresh, reports = refresh(Local(kv, index), kept, INDEX, "build", "hub", own_ids={"hub"})
    said = [r["message"] for r in reports if r["status"] == "skipped"]
    assert said == [
        "ES search head: sent by Licoryx Delvecat 0.150.0 (this is 0.181.0): versions this far "
        "apart may not show everything the same; upgrade the older one"
    ]


def test_a_relayed_stack_keeps_its_origin_and_its_age_is_judged_by_it(hub, es):
    origin = {"index": INDEX, "host": "es-sh", "generation": "g", "sentAt": "2026-11-01T03:00:00Z"}
    relay = combine(hub, mark_imported(es, "index", "bob", origin))[0]
    kv, index = FakeKV(), FakeIndex()
    main = build_here(FixtureTransport(FIXTURE), "main", "Main stack")
    publish_bundle(main, transport(kv), log=lambda _m: None)
    index.send(export_rows(relay, {"hub", "es"}, now=T5), "hub-sh")
    import_offer(Local(kv, index), INDEX, offers(index)[0]["generation"], "alice")
    got = marks(read_back(kv))
    assert got["es"]["origin"] == {"via": "hub", "host": "es-sh", "sentAt": "2026-11-01T03:00:00Z"}
    assert "origin" not in got["hub"]  # the relay's own stack is not relayed
    # Relayed on the 25th, but made on the 1st: old.
    stale = read_back(kv)
    imported_stack_checks(stale, datetime(2026, 11, 26, tzinfo=timezone.utc))
    checks = {
        e["instance"]: [c["check"] for c in (e.get("health") or {}).get("checks", [])]
        for e in stale["entities"]
        if e["type"] == "instance"
    }
    assert IMPORT_STALE in checks.get("es", []) and IMPORT_STALE not in checks.get("hub", [])


def test_a_relayed_stack_alive_but_unchanged_is_not_judged_by_its_first_copy():
    from delvecat_ingest.health import _copy_time

    # The relay holds es from es-sh, sent on the 1st and re-sent unchanged on the 10th.
    relay = {
        "instances": [
            {"id": "hub"},
            {
                "id": "es",
                "imported": {
                    "host": "es-sh",
                    "sentAt": "2026-12-01T00:00:00Z",
                    "at": "2026-12-01T00:05:00Z",
                    "confirmedAt": "2026-12-10T00:00:00Z",
                },
            },
        ]
    }
    [p] = sending.provenance(relay, {"es"}, "hub")
    assert p["originSentAt"] == "2026-12-10T00:00:00Z" and p["originHost"] == "es-sh"
    # A relay of a relay passes on its origin's time as it holds it.
    relayed = {
        "instances": [
            {
                "id": "es",
                "imported": {
                    "origin": {"via": "a", "sentAt": "2026-12-09T00:00:00Z"},
                    "confirmedAt": "2026-12-20T00:00:00Z",
                },
            }
        ]
    }
    assert sending.provenance(relayed, {"es"}, "b")[0]["originSentAt"] == "2026-12-09T00:00:00Z"
    # On the main stack: the relay re-sends it unchanged; its origin's time moves on, never
    # past when the relay sent its copy.
    kept = {
        "instances": [
            {
                "id": "es",
                "imported": {
                    "generation": "g1",
                    "sentAt": "2026-12-01T00:00:00Z",
                    "origin": {"via": "hub", "sentAt": "2026-12-01T00:00:00Z"},
                },
            }
        ]
    }
    offer = {
        "sentAt": "2026-12-12T00:00:00Z",
        "provenance": [{"id": "es", "via": "hub", "originSentAt": "2026-12-11T00:00:00Z"}],
    }
    mark = exchange._confirmed(kept, ["es"], offer)["instances"][0]["imported"]
    assert mark["origin"] == {"via": "hub", "sentAt": "2026-12-11T00:00:00Z"}
    assert mark["confirmedAt"] == "2026-12-12T00:00:00Z"
    assert _copy_time(mark) == datetime(2026, 12, 11, tzinfo=timezone.utc)
    future = {
        **offer,
        "provenance": [{"id": "es", "via": "hub", "originSentAt": "2027-06-01T00:00:00Z"}],
    }
    mark = exchange._confirmed(kept, ["es"], future)["instances"][0]["imported"]
    assert mark["origin"]["sentAt"] == "2026-12-12T00:00:00Z"
    # An older origin time does not move it back.
    older = {
        **offer,
        "provenance": [{"id": "es", "via": "hub", "originSentAt": "2026-11-01T00:00:00Z"}],
    }
    mark = exchange._confirmed(kept, ["es"], older)["instances"][0]["imported"]
    assert mark["origin"]["sentAt"] == "2026-12-01T00:00:00Z"


# --- checking that it arrived -----------------------------------------------------------------


def test_verify_finds_the_copy_and_counts_its_parts(es):
    index = FakeIndex()
    rows, m = export_copy(es, now=T1, part_chars=4096)
    record = last_sent_of(sent_record(m, INDEX, "alice"))
    assert verify_sent(index, record)["found"] is False
    index.send(rows[:-1], "es-sh")
    got = verify_sent(index, record)
    assert got["found"] and not got["complete"]
    assert got["hosts"][0]["received"] == m["parts"] - 1
    index.send(rows[-1:], "es-sh")
    assert verify_sent(index, record)["complete"]


class Remote:
    def __init__(self, doc):
        self.doc, self.asked = doc, []

    def get(self, path, params=None):
        self.asked.append(path)
        if self.doc is None:
            raise EndpointNotFound(path)
        return self.doc


def test_the_master_is_asked_for_its_last_check_only():
    doc = {
        "state": "nothing",
        "finishedAt": "2026-11-20T03:15:00+00:00",
        "senders": [
            {"stack": "Main", "ids": ["hub"], "host": "hub-sh", "heldGeneration": "x1"},
            {"stack": "Other", "ids": ["other"], "host": "o"},
        ],
    }
    remote = Remote(doc)
    view = master_view(remote, ["hub"])
    assert remote.asked == [f"{data_path()}/{CHECK}"]
    assert [s["stack"] for s in view["senders"]] == ["Main"] and view["state"] == "nothing"
    assert master_view(Remote(None), ["hub"]) == {"checked": False}


# --- the scheduled build's search -------------------------------------------------------------


def test_the_scheduled_build_s_sending_options_are_checked():
    base = {"parts": ["apps"]}
    assert send_args({"relay": "es, idx", "force": True, "keepAliveDays": 7}) == [
        'relay="es,idx"',
        "force=true",
        "keepalive=7",
    ]
    assert send_args({"keepAliveDays": sending.KEEP_ALIVE_DAYS}) == []
    for bad in (
        {"relay": "a b"},
        {"keepAliveDays": 0},
        {"keepAliveDays": 30},
        {"force": "yes"},
        {"search": "| delete"},
        "relay",
    ):
        with pytest.raises(ScheduleError):
            send_args(bad)
    with pytest.raises(ScheduleError):
        build_search(base, None, {"force": True})  # sending options without an index
    with pytest.raises(ScheduleError):
        schedule_fields(
            {
                "report": "import",
                "enabled": True,
                "cron": "7 * * * *",
                "options": {"index": "x"},
                "send": {},
            }  # fmt: skip
        )


def test_exchange_still_exports_rows(es):
    # export_rows is export_copy's rows, as the commands used it before.
    assert export_rows(es, now=T1) == export_copy(es, now=T1)[0]
    assert exchange.CONFIRM_AFTER < 7 * 86400


# --- the app's endpoint -----------------------------------------------------------------------


def test_the_endpoint_verifies_and_asks_the_master_keeping_no_token(app, monkeypatch, es):  # noqa: F811
    mod, kv = app("delvecat_transfer"), FakeKV()
    index = FakeIndex()
    monkeypatch.setattr(mod, "_caller", lambda *_a: {"roles": {"delvecat_publisher"}})
    monkeypatch.setattr(mod, "_local", lambda *_a: Local(kv, index))
    handler = mod.TransferHandler(None, None)
    status, body = _post(handler, {"action": "verifySent"})
    assert status == 400 and "No copy sent to an index" in body["error"]
    status, body = _post(handler, {"action": "checkMaster", "url": "https://m:8089", "token": "t"})
    assert status == 400 and "send one first" in body["error"]
    rows, m = export_copy(es, now=T1)
    sending.save_last_sent(transport(kv), sent_record(m, INDEX, "alice"))
    index.send(rows, "es-sh")
    status, body = _post(handler, {"action": "verifySent"})
    assert status == 200 and body["verify"]["complete"] is True
    asked = []

    def remote(url, token, **kwargs):
        asked.append((url, token))
        return Remote({"senders": [{"stack": "ES", "ids": ["es"], "host": "es-sh"}]})

    # remote_transport checks and pins the address and is read-only (test_remote_targets).
    monkeypatch.setattr(mod, "remote_transport", remote)
    monkeypatch.setattr(mod, "stack_ca", lambda *_a: None)
    Remote.close = lambda self: None
    body = {"action": "checkMaster", "url": "https://m:8089", "token": "secret-t"}
    status, reply = _post(handler, body)
    assert status == 200 and reply["master"]["senders"][0]["host"] == "es-sh"
    assert asked == [("https://m:8089", "secret-t")]
    assert "secret-t" not in json.dumps(reply) and "secret-t" not in json.dumps(kv.docs)
