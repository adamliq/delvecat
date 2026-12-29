"""Connection test to another stack: each step and what it says when it fails."""

from __future__ import annotations

import json
import socket

import pytest

from delvecat_ingest.connectivity import check_stack, parse_target


def test_address_rules():
    t = parse_target("sh.example.com")
    assert (t.host, t.port) == ("sh.example.com", 8089)
    assert str(parse_target("https://sh.example.com:9089/")) == "sh.example.com:9089"
    assert parse_target("sh.example.com").url == "https://sh.example.com:8089"
    # An IPv6 address keeps its brackets in the URL (without them it is no URL at all).
    v6 = parse_target("https://[fd00::5]:9089")
    assert (v6.host, v6.port, str(v6)) == ("fd00::5", 9089, "[fd00::5]:9089")
    assert parse_target("[fd00::5]").url == "https://[fd00::5]:8089"
    for bad, why in [
        ("http://sh:8089", "https"),
        ("https://user:pw@sh:8089", "credentials"),
        ("https://sh:8089/services", "only the address"),
        ("https://sh:port", "not a number"),
    ]:
        with pytest.raises(ValueError, match=why):
            parse_target(bad)
    r = check_stack("http://sh:8089", None)
    assert not r["ok"] and r["steps"][0]["step"] == "address"


def _getter(answers):
    seen = []

    def get(path):
        seen.append(path)
        for prefix, answer in answers.items():
            if path.startswith(prefix):
                return answer
        return 404, None

    return get, seen


INFO = (200, {"entry": [{"content": {"serverName": "sh2", "version": "10.4.5"}}]})
APP = (200, {"entry": [{"content": {"version": "0.21.0", "disabled": False}}]})
POINTER = (
    200,
    {
        "generatedAt": "2026-11-21T10:00:00Z",
        "publishedAt": "2026-11-21T10:01:00Z",
        "entities": 8649,
    },
)


def test_all_good():
    kv = "/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/current"
    get, seen = _getter(
        {"/services/server/info": INFO, "/services/apps/local/delvecat": APP, kv: POINTER}
    )
    r = check_stack("https://sh2:8089", "tok", local_version="0.21.0", get=get)
    assert r["ok"] and r["target"] == "sh2:8089"
    by = {s["step"]: s for s in r["steps"]}
    assert by["auth"]["status"] == "ok" and "sh2: Splunk 10.4.5" in by["auth"]["message"]
    assert by["app"]["status"] == "ok" and by["app"]["version"] == "0.21.0"
    assert by["catalog"]["entities"] == 8649 and "8,649 objects" in by["catalog"]["message"]
    assert all("tok" not in str(s) for s in r["steps"])  # the token is never returned
    assert all(p.startswith(("/services/", "/servicesNS/nobody/delvecat/")) for p in seen)


def test_refused_token_stops_there():
    get, _ = _getter({"/services/server/info": (401, None)})
    r = check_stack("https://sh2:8089", "bad", get=get)
    assert not r["ok"]
    assert r["steps"][-1]["step"] == "auth" and "refused" in r["steps"][-1]["message"]


def test_app_missing_disabled_or_another_version():
    get, _ = _getter({"/services/server/info": INFO})
    r = check_stack("https://sh2:8089", "t", get=get)
    assert not r["ok"] and "not installed" in r["steps"][-1]["message"]
    get, _ = _getter(
        {
            "/services/server/info": INFO,
            "/services/apps/local/delvecat": (
                200,
                {"entry": [{"content": {"version": "0.21.0", "disabled": True}}]},
            ),
        }
    )
    assert "disabled" in check_stack("https://sh2:8089", "t", get=get)["steps"][-1]["message"]
    get, _ = _getter({"/services/server/info": INFO, "/services/apps/local/delvecat": APP})
    r = check_stack("https://sh2:8089", "t", local_version="0.20.1", get=get)
    app = next(s for s in r["steps"] if s["step"] == "app")
    assert app["status"] == "warning" and "0.20.1" in app["message"]
    # No catalog yet: reachable, with a warning.
    assert r["ok"] and r["steps"][-1]["status"] == "warning"


def test_without_a_token_only_the_network_is_checked():
    get, seen = _getter({})
    r = check_stack("https://sh2:8089", None, get=get)
    assert r["ok"] and not seen
    assert [s["status"] for s in r["steps"]] == ["skipped", "skipped", "skipped"]
    r = check_stack("https://sh2:8089", " \r\n", get=get)  # only whitespace: no token
    assert r["ok"] and not seen
    assert [s["status"] for s in r["steps"]] == ["skipped", "skipped", "skipped"]


SECRET = "eyJraWQiOiJzcGx1bmsuc2VjcmV0In0.c2VjcmV0LXBheWxvYWQ.AbCdEf0123456789"


def test_a_token_with_characters_no_token_has_fails_the_step_without_showing_it():
    for bad in ("\n", "\r", " ", "\x00", "é"):
        get, seen = _getter({"/services/server/info": INFO})
        r = check_stack("https://sh2:8089", SECRET[:24] + bad + SECRET[24:], get=get)
        auth = r["steps"][-1]
        assert not r["ok"] and not seen  # nothing was sent
        assert auth["step"] == "auth" and auth["status"] == "failed" and "token" in auth["message"]
        assert SECRET[:24] not in json.dumps(r) and SECRET[24:] not in json.dumps(r)


def test_requests_get_the_token_without_the_whitespace_around_it(monkeypatch):
    from delvecat_ingest import connectivity

    class Socket:
        def close(self):
            pass

    class TLS:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def version(self):
            return "TLSv1.3"

    class Context:
        def wrap_socket(self, sock, server_hostname=None):
            return TLS()

    tokens = []

    def getter(target, token, ctx, timeout):
        tokens.append(token)
        return _getter({"/services/server/info": INFO, "/services/apps/local/delvecat": APP})[0]

    # The name, port and TLS steps pass without a network; the requests are recorded.
    address = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 8089))]
    monkeypatch.setattr(connectivity.socket, "getaddrinfo", lambda *a, **k: address)
    monkeypatch.setattr(connectivity.socket, "create_connection", lambda *a, **k: Socket())
    monkeypatch.setattr(connectivity, "_context", lambda *a, **k: Context())
    monkeypatch.setattr(connectivity, "_getter", getter)
    r = check_stack("https://sh2:8089", SECRET + "\r\n", verify=False)
    assert tokens == [SECRET]
    assert r["ok"] and [s["step"] for s in r["steps"]] == [
        "dns",
        "tcp",
        "tls",
        "auth",
        "app",
        "catalog",
    ]


def _rest_handler(monkeypatch, name="delvecat_connectivity"):
    """One of the app's REST handlers, loaded with a stand-in for Splunk's own module;
    the caller is an admin."""
    import importlib.util
    import sys
    import types
    from pathlib import Path

    class App:
        def __init__(self):
            pass

    application = types.ModuleType("splunk.persistconn.application")
    application.PersistentServerConnectionApplication = App
    for module_name in ("splunk", "splunk.persistconn"):
        monkeypatch.setitem(sys.modules, module_name, types.ModuleType(module_name))
    monkeypatch.setitem(sys.modules, "splunk.persistconn.application", application)
    monkeypatch.setattr(sys, "path", list(sys.path))  # the handlers add their folders
    path = Path(__file__).parents[2] / "splunk-app" / "delvecat" / "bin" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)  # gone again after the test
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_caller", lambda uri, key: {"roles": {"admin"}})
    return module


def test_the_transfer_handler_never_answers_with_the_token(monkeypatch):
    import httpx

    from delvecat_ingest.transport import EndpointNotFound, HttpTransport

    _rest_handler(monkeypatch)  # the transfer handler imports it
    handler = _rest_handler(monkeypatch, "delvecat_transfer")

    class Local:  # this stack, with no build running
        def get(self, path, params=None):
            raise EndpointNotFound(path)

    def refuse(req):
        # What the HTTP library says of a header it will not send: the value, quoted.
        raise httpx.LocalProtocolError(f"Illegal header value {req.headers['authorization']!r}")

    from delvecat_ingest.connectivity import remote_transport

    address = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 8089))]

    def remote(*args, **kwargs):
        kwargs.update(resolve=lambda *a, **k: address, inner=httpx.MockTransport(refuse))
        return remote_transport(*args, **kwargs, backoff=0)

    monkeypatch.setattr(handler, "_local", lambda uri, key: Local())
    monkeypatch.setattr(handler, "stack_ca", lambda uri, key: None)
    monkeypatch.setattr(handler, "remote_transport", remote)
    assert HttpTransport  # the transfer handler's own transport is not used for the stack
    for token, status in ((SECRET + "\r\n", 502), (SECRET[:24] + "\n" + SECRET[24:], 400)):
        body = {"source": "stack", "url": "https://sh2.example.com:8089", "token": token}
        request = json.dumps({"method": "POST", "payload": json.dumps(body)})
        reply = handler.TransferHandler(None, None).handle(request)
        assert reply["status"] == status
        assert SECRET[:24] not in reply["payload"] and SECRET[24:] not in reply["payload"]


def test_the_rest_handler_answers_without_error_details(monkeypatch):
    handler = _rest_handler(monkeypatch)
    with socket.socket() as s:  # a free port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    body = {"url": f"https://127.0.0.1:{port}", "token": SECRET + "\r\n", "timeout": 3}
    request = json.dumps({"method": "POST", "payload": json.dumps(body)})
    reply = handler.ConnectivityHandler(None, None).handle(request)
    # This server's own address is never connected to (the test cannot probe it).
    assert reply["status"] == 200 and "loopback" in reply["payload"]

    def broken(*args, **kwargs):
        raise ValueError(f"Invalid header value b'Bearer {SECRET}\\r'")

    monkeypatch.setattr(handler, "check_stack", broken)
    reply = handler.ConnectivityHandler(None, None).handle(request)
    assert reply["status"] == 500 and SECRET not in reply["payload"]


def test_a_request_that_fails_later_fails_its_step():
    kv = "/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/current"
    answers = {"/services/server/info": INFO, "/services/apps/local/delvecat": APP}
    for broken, step in (("/services/apps/local/delvecat", "app"), (kv, "catalog")):

        def get(path, broken=broken):
            if path.startswith(broken):
                raise socket.timeout("timed out")
            return answers.get(path.split("?")[0], (404, None))

        r = check_stack("https://sh2:8089", "tok", get=get)
        assert not r["ok"] and r["steps"][-1]["step"] == step
        assert r["steps"][-1]["status"] == "failed" and "timed out" in r["steps"][-1]["message"]

        def refused(path, broken=broken):
            if path.startswith(broken):
                raise ConnectionResetError(104, "Connection reset by peer")
            return answers.get(path.split("?")[0], (404, None))

        r = check_stack("https://sh2:8089", "tok", get=refused)
        assert not r["ok"] and r["steps"][-1]["status"] == "failed"


def test_name_that_does_not_resolve():
    r = check_stack("https://no-such-host.invalid:8089", "t", timeout=3)
    assert not r["ok"] and r["steps"][0]["step"] == "dns" and r["steps"][0]["status"] == "failed"


def test_port_that_refuses():
    address = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 8089))]

    def refuse(*args, **kwargs):
        raise ConnectionRefusedError(111, "Connection refused")

    r = check_stack(
        "https://sh2:8089", "t", timeout=3, resolve=lambda *a, **k: address, connect=refuse
    )
    tcp = next(x for x in r["steps"] if x["step"] == "tcp")
    assert tcp["status"] == "failed" and "refused" in tcp["message"]
