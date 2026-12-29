from __future__ import annotations

import pytest

from delvecat_ingest.transport import (
    EndpointNotFound,
    FixtureTransport,
    WriteAttemptError,
    check_read_only,
)


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/servicesNS/-/-/saved/searches"),
        ("HEAD", "/services/server/info"),
        ("POST", "/services/search/jobs"),
        ("POST", "/servicesNS/admin/search/search/v2/jobs"),
        ("POST", "/services/search/parser"),
    ],
)
def test_read_only_allows(method, path):
    check_read_only(method, path)


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/servicesNS/nobody/search/saved/searches"),
        ("POST", "/services/search/jobs/1234/control/extra"),
        ("POST", "/servicesNS/admin/search/search/jobs/1234/control"),
        ("DELETE", "/services/data/indexes/main"),
        ("PUT", "/services/apps/local/search"),
        ("PATCH", "/services/search/jobs"),
    ],
)
def test_read_only_refuses(method, path):
    with pytest.raises(WriteAttemptError):
        check_read_only(method, path)


def test_fixture_transport_missing_endpoint(tmp_path):
    with pytest.raises(EndpointNotFound):
        FixtureTransport(tmp_path).get("/services/nope")


@pytest.mark.parametrize(
    "path",
    [
        "/servicesNS/nobody/search/data/lookup-table-files/_reload",
        "/services/data/inputs/monitor/_reload?foo=1",
        "/servicesNS/nobody/search/saved/searches/x/dispatch",
        "/services/server/control/restart",
    ],
)
def test_read_only_refuses_side_effecting_gets(path):
    with pytest.raises(WriteAttemptError):
        check_read_only("GET", path)


def test_reload_like_names_are_not_blocked():
    check_read_only("GET", "/servicesNS/-/-/saved/searches/enabled_reports")


# --- HttpTransport against a mocked HTTP layer ---------------------------------

import httpx  # noqa: E402

from delvecat_ingest.transport import (  # noqa: E402
    EndpointForbidden,
    HttpTransport,
    RecordingTransport,
    SearchError,
)


def _http(handler):
    return HttpTransport(
        "https://splunk:8089", "tok", backoff=0, http_transport=httpx.MockTransport(handler)
    )


def test_http_sends_bearer_and_json_mode():
    seen = {}

    def handler(req):
        seen["auth"] = req.headers["authorization"]
        seen["params"] = dict(req.url.params)
        return httpx.Response(200, json={"entry": []})

    _http(handler).get("/services/apps/local", {"count": 5})
    assert seen == {"auth": "Bearer tok", "params": {"count": "5", "output_mode": "json"}}


def test_http_maps_status_codes():
    t404 = _http(lambda r: httpx.Response(404))
    t403 = _http(lambda r: httpx.Response(403))
    with pytest.raises(EndpointNotFound):
        t404.get("/services/x")
    with pytest.raises(EndpointForbidden):
        t403.get("/services/x")


def test_http_retries_transient_errors():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503 if len(calls) < 3 else 200, json={"ok": True})

    assert _http(handler).get("/services/x") == {"ok": True}
    assert len(calls) == 3


def test_http_search_uses_oneshot_and_raises_on_fatal_messages():
    def handler(req):
        body = dict(httpx.QueryParams(req.content.decode()))
        assert req.method == "POST" and req.url.path == "/services/search/jobs"
        assert body["exec_mode"] == "oneshot" and body["search"].startswith("| tstats")
        if "bad" in body["search"]:
            return httpx.Response(200, json={"messages": [{"type": "FATAL", "text": "nope"}]})
        return httpx.Response(200, json={"results": [{"a": "1"}]})

    t = _http(handler)
    assert t.search("ok", "| tstats count") == [{"a": "1"}]
    with pytest.raises(SearchError, match="nope"):
        t.search("bad", "| tstats bad")


def test_http_search_prefixes_plain_queries():
    def handler(req):
        sent = dict(httpx.QueryParams(req.content.decode()))["search"]
        # Licoryx Delvecat tags its own searches so usage reports can exclude them
        assert sent == "search index=x ```delvecat-ingest```"
        return httpx.Response(200, json={"results": []})

    _http(handler).search("q", "index=x")
    _http(handler).search("q", "search index=x")  # never doubled


def test_recording_combines_pages_and_redacts(tmp_path):
    pages = [
        {
            "entry": [{"name": "a", "content": {"password": "p", "v": 1}}],
            "paging": {"total": 2, "offset": 0},
        },
        {"entry": [{"name": "b", "content": {"v": 2}}], "paging": {"total": 2, "offset": 1}},
    ]

    class Paged:
        def get(self, path, params=None):
            return pages[params["offset"]]

        def search(self, name, spl, earliest="-24h", latest="now"):
            return [{"x": 1}]

    rec = RecordingTransport(Paged(), tmp_path)
    rec.get("/services/things", {"offset": 0})
    rec.get("/services/things", {"offset": 1})
    rec.search("q1", "| tstats count")
    replay = FixtureTransport(tmp_path)
    body = replay.get("/services/things")
    assert [e["name"] for e in body["entry"]] == ["a", "b"]
    assert "password" not in json.dumps(body)
    assert replay.search("q1", "ignored") == [{"x": 1}]


import json  # noqa: E402


def _job_server(states: list[dict], results: list[dict] | None = None):
    """A Splunk that runs one search job through ``states`` (one per status poll)."""
    seen: list[tuple[str, str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        seen.append((req.method, path, req.content.decode() if req.content else ""))
        if req.method == "POST" and path == "/services/search/jobs":
            return httpx.Response(201, json={"sid": "1700.42"})
        if path == "/services/search/jobs/1700.42":
            state = states.pop(0) if len(states) > 1 else states[0]
            return httpx.Response(200, json={"entry": [{"content": state}]})
        if path == "/services/search/jobs/1700.42/results":
            return httpx.Response(200, json={"results": results or []})
        if path == "/services/search/jobs/1700.42/control":
            return httpx.Response(200, json={})
        return httpx.Response(404)

    return handler, seen


def _limited(handler, limit: float) -> HttpTransport:
    return HttpTransport(
        "https://splunk:8089",
        "tok",
        backoff=0,
        http_transport=httpx.MockTransport(handler),
        search_timeout=limit,
        poll=0.01,
    )


def test_search_time_limit_returns_results_of_a_quick_search():
    handler, seen = _job_server(
        [{"dispatchState": "RUNNING"}, {"dispatchState": "DONE", "isDone": True}],
        [{"index": "main"}],
    )
    assert _limited(handler, 5).search("q", "| tstats count") == [{"index": "main"}]
    create = seen[0]
    assert "exec_mode=normal" in create[2] and "delvecat-ingest" in create[2]
    assert not any(p.endswith("/control") for _, p, _ in seen)
    # Not cut at the job's default 10,000 events (searches returning events, not stats).
    assert "max_count=1000000" in create[2]


def test_search_over_the_time_limit_is_cancelled():
    from delvecat_ingest.transport import SearchError, SearchTimeout

    handler, seen = _job_server([{"dispatchState": "RUNNING"}])
    with pytest.raises(SearchTimeout, match="time limit"):
        _limited(handler, 0.05).search("slow", "index=_audit")
    assert ("POST", "/services/search/jobs/1700.42/control", "action=cancel") in seen
    assert issubclass(SearchTimeout, SearchError)  # field sampling skips just that sourcetype


def test_failed_search_job_raises():
    from delvecat_ingest.transport import SearchError

    handler, _ = _job_server(
        [{"isFailed": True, "messages": [{"type": "FATAL", "text": "bad command"}]}]
    )
    with pytest.raises(SearchError, match="bad command"):
        _limited(handler, 5).search("q", "| nope")


def test_a_broken_automatic_lookup_does_not_fail_every_search():
    # Splunk 10.4: a search that extracts fields reports every automatic lookup it cannot
    # load as an ERROR, yet runs and returns its results.
    broken = {"type": "ERROR", "text": "Could not load lookup=LOOKUP-dctest"}

    def oneshot(req):
        return httpx.Response(200, json={"messages": [broken], "results": [{"a": "1"}]})

    assert _http(oneshot).search("q", "| tstats count") == [{"a": "1"}]
    handler, _ = _job_server([{"isDone": True, "messages": [broken]}], [{"a": "2"}])
    assert _limited(handler, 5).search("q", "index=_internal") == [{"a": "2"}]
    # With a real error too, the search still fails.
    handler, _ = _job_server(
        [{"isDone": True, "messages": [broken, {"type": "ERROR", "text": "bad field"}]}]
    )
    with pytest.raises(SearchError, match="bad field") as raised:
        _limited(handler, 5).search("q", "index=_internal")
    assert "LOOKUP-dctest" not in str(raised.value)


def test_only_job_cancel_is_allowed_besides_searching():
    check_read_only("POST", "/services/search/jobs/1700.42/control")
    with pytest.raises(WriteAttemptError):
        check_read_only("POST", "/services/saved/searches/x/control")
    with pytest.raises(WriteAttemptError):
        check_read_only("DELETE", "/services/search/jobs/1700.42")


# --- searches wait as long as they may run, and are never started twice -----------


def test_a_search_without_a_time_limit_waits_until_it_is_done(http_server):
    import time

    def answer(method, path, body):
        if method == "POST":
            time.sleep(1.0)  # longer than the HTTP timeout below
        return 200, {"results": [{"n": "1"}]}

    url, seen = http_server(answer)
    t = HttpTransport(url, "tok", timeout=0.3, backoff=0)  # search time limit 0: none
    assert t.search("usage", "| tstats count") == [{"n": "1"}]
    assert [r["method"] for r in seen] == ["POST"]


def test_how_long_requests_may_wait_for_an_answer():
    seen = {}

    def handler(req):
        seen[req.method, req.url.path] = req.extensions["timeout"]
        if req.method == "POST":
            return httpx.Response(201, json={"sid": "9", "results": []})
        state = {"isDone": True, "dispatchState": "DONE"}
        return httpx.Response(200, json={"entry": [{"content": state}], "results": []})

    def transport(limit):
        return HttpTransport(
            "https://splunk:8089",
            "tok",
            timeout=120,
            http_transport=httpx.MockTransport(handler),
            search_timeout=limit,
            poll=0,
        )

    transport(None).search("q", "| tstats count")
    assert seen.pop(("POST", "/services/search/jobs"))["read"] is None  # as long as it runs
    transport(300).search("q", "| tstats count")
    assert seen.pop(("POST", "/services/search/jobs"))["read"] == 300 + HttpTransport.SEARCH_MARGIN
    assert {t["read"] for t in seen.values()} == {120}  # everything else: the usual timeout


@pytest.mark.parametrize("limit", [None, 300])
def test_a_search_is_never_sent_again_once_splunk_may_have_it(limit):
    posts = []

    def handler(req):
        if req.method == "POST":
            posts.append(req.url.path)
            if len(posts) == 1:
                raise httpx.ReadTimeout("timed out", request=req)
        return httpx.Response(500)

    t = HttpTransport(
        "https://splunk:8089",
        "tok",
        backoff=0,
        http_transport=httpx.MockTransport(handler),
        search_timeout=limit,
    )
    with pytest.raises(httpx.ReadTimeout):
        t.search("usage", "| tstats count")
    assert len(posts) == 1
    # A gateway that gave up waiting: the search runs on in Splunk.
    t = HttpTransport(
        "https://splunk:8089",
        "tok",
        backoff=0,
        http_transport=httpx.MockTransport(lambda req: posts.append(req) or httpx.Response(504)),
        search_timeout=limit,
    )
    posts.clear()
    with pytest.raises(httpx.HTTPStatusError):
        t.search("usage", "| tstats count")
    assert len(posts) == 1


def test_a_search_is_sent_again_when_it_never_reached_splunk_or_splunk_was_busy():
    answers = ["unreachable", 503, 429, 200]

    def handler(req):
        answer = answers.pop(0)
        if answer == "unreachable":
            raise httpx.ConnectError("connection refused", request=req)
        return httpx.Response(answer, json={"results": [{"n": "1"}]})

    t = HttpTransport(
        "https://splunk:8089", "tok", backoff=0, http_transport=httpx.MockTransport(handler)
    )
    assert t.search("q", "| tstats count") == [{"n": "1"}] and not answers


def test_reads_are_sent_again_after_a_read_timeout():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) < 3:
            raise httpx.ReadTimeout("timed out", request=req)
        return httpx.Response(200, json={"ok": True})

    assert _http(handler).get("/services/x") == {"ok": True} and len(calls) == 3


# --- tokens never reach a header unchecked, nor an error message ------------------

SECRET = "eyJraWQiOiJzcGx1bmsuc2VjcmV0In0.c2VjcmV0LXBheWxvYWQ.AbCdEf0123456789"


@pytest.mark.parametrize("around", ["{}\r", "{}\n", "{}\r\n", "{} ", " {}\t"])
def test_whitespace_around_a_token_is_dropped(http_server, around):
    url, seen = http_server(lambda method, path, body: (200, {"entry": []}))
    t = HttpTransport(url, around.format(SECRET), backoff=0)
    assert t.get("/services/server/info") == {"entry": []}
    assert seen[0]["headers"]["Authorization"] == f"Bearer {SECRET}"


@pytest.mark.parametrize("bad", ["a b", "a\nb", "a\rb", "a\x00b", "aéb"])
def test_a_token_with_characters_no_token_has_is_refused_without_naming_it(bad):
    token = SECRET[:24] + bad + SECRET[24:]
    with pytest.raises(ValueError, match="token") as err:
        HttpTransport("https://splunk:8089", token)
    assert SECRET[:24] not in str(err.value) and SECRET[24:] not in str(err.value)
    with pytest.raises(ValueError, match="token"):
        HttpTransport("https://splunk:8089", " \r\n")  # nothing but whitespace


def test_errors_never_carry_the_token_or_the_header():
    import traceback

    from delvecat_ingest.connectors import splunk

    calls = []

    def handler(req):
        calls.append(req)
        # What h11 says of a header it refuses: the whole value, token included.
        raise httpx.LocalProtocolError(f"Illegal header value b'Bearer {SECRET}\\r'")

    t = HttpTransport(
        "https://splunk:8089", SECRET, backoff=0, http_transport=httpx.MockTransport(handler)
    )
    with pytest.raises(httpx.LocalProtocolError) as err:
        t.get("/services/server/info")
    shown = "".join(traceback.format_exception(err.type, err.value, err.tb))
    assert "Illegal header value" in shown and SECRET not in shown
    assert len(calls) == 1  # what the HTTP library refuses, it refuses again: not retried
    # What a build reports for the part.
    reports = splunk.extract(t, "acme", only={"serverInfo"}).reports
    assert reports[0]["status"] == "failed" and SECRET not in json.dumps(reports)
