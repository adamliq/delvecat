"""Where the connection test and imports may connect, and which CAs they trust."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading

import httpx
import pytest

from delvecat_ingest import trust
from delvecat_ingest.connectivity import (
    Target,
    _trusted_by,
    check_stack,
    parse_target,
    refused_address,
    remote_transport,
    resolve_target,
)


def _resolving(*ips):
    def resolve(host, port, type=None):
        fam = socket.AF_INET6
        return [(fam if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                for ip in ips]  # fmt: skip

    return resolve


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.8.9.1",
        "::1",
        "169.254.169.254",
        "fe80::1%eth0",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
        "240.0.0.1",
        "255.255.255.255",
    ],  # fmt: skip
)
def test_addresses_no_stack_is_at_are_refused(address):
    assert refused_address(address)


@pytest.mark.parametrize(
    "address", ["10.1.2.3", "172.16.0.9", "192.168.1.20", "fd12:3456::5", "203.0.113.7", "8.8.8.8"]
)
def test_private_and_public_addresses_are_allowed(address):
    assert refused_address(address) is None


def test_a_name_resolving_to_a_refused_address_is_not_connected_to():
    target = parse_target("https://sh2.example.com:8089")
    with pytest.raises(ValueError, match="169.254.169.254, a link-local"):
        resolve_target(target, _resolving("10.0.0.5", "169.254.169.254"))
    assert target.address is None
    assert resolve_target(target, _resolving("10.0.0.5", "10.0.0.6")) == ["10.0.0.5", "10.0.0.6"]
    assert target.address == "10.0.0.5"


def test_the_connection_test_stops_at_a_refused_address_without_connecting():
    connected = []
    r = check_stack(
        "https://metadata.example:8089",
        "tok",
        resolve=_resolving("169.254.169.254"),
        connect=lambda *a, **k: connected.append(a),
    )
    assert not r["ok"] and connected == []
    assert [s["step"] for s in r["steps"]] == ["dns"]
    assert "link-local" in r["steps"][0]["message"]


def test_the_connection_test_connects_to_the_address_it_checked():
    connected = []

    def connect(addr, timeout=None):
        connected.append(addr)
        raise ConnectionRefusedError(111, "refused")

    check_stack("https://sh2:8089", "t", resolve=_resolving("10.9.8.7"), connect=connect)
    assert connected == [("10.9.8.7", 8089)]


def test_imports_go_to_the_checked_address_with_the_name_for_tls():
    seen = []

    def answer(request):
        seen.append(request)
        return httpx.Response(200, json={"entry": []})

    remote = remote_transport(
        "https://sh2.example.com:8089",
        "tok",
        resolve=_resolving("10.1.2.3"),
        inner=httpx.MockTransport(answer),
    )
    remote.get("/services/server/info")
    (req,) = seen
    assert req.url.host == "10.1.2.3" and req.url.port == 8089
    assert req.headers["host"] == "sh2.example.com:8089"
    assert req.extensions["sni_hostname"] == "sh2.example.com"
    assert str(remote.target) == "sh2.example.com:8089"
    with pytest.raises(ValueError, match="loopback"):
        remote_transport("https://sh2.example.com", "tok", resolve=_resolving("127.0.0.1"))


def test_ipv6_addresses_are_pinned_in_brackets():
    seen = []
    remote = remote_transport(
        "https://sh6.example.com",
        "tok",
        resolve=_resolving("fd12::5"),
        inner=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={})),
    )
    remote.get("/x")
    assert seen[0].url.host == "fd12::5" and "[fd12::5]" in str(seen[0].url)


# --- one CA store for the test and imports ----------------------------------------------

needs_openssl = pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")


def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _ca(tmp, name, cn):
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
             "-out", f"{name}.pem", "-days", "2", "-subj", f"/CN={cn}",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=tmp)  # fmt: skip
    return tmp / f"{name}.pem"


def _server_cert(tmp, ca):
    (tmp / "ext.cnf").write_text("subjectAltName=DNS:sh2.example.com\n", encoding="ascii")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
             "-subj", "/CN=sh2.example.com", cwd=tmp)  # fmt: skip
    _openssl("x509", "-req", "-in", "srv.csr", "-CA", ca.name, "-CAkey", ca.stem + ".key",
             "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf",
             cwd=tmp)  # fmt: skip
    return tmp / "srv.pem", tmp / "srv.key"


@needs_openssl
def test_splunks_default_ca_is_never_trusted(tmp_path):
    corp = _ca(tmp_path, "corp", "Acme Internal CA")
    default = _ca(tmp_path, "default", "SplunkCommonCA")
    both = tmp_path / "cacert.pem"
    both.write_text(default.read_text() + corp.read_text(), encoding="ascii")
    assert len(trust._stack_cas(str(both))) == 1
    assert trust._stack_cas(str(default)) == []
    assert not trust.has_store("stack", str(default)) and trust.has_store("stack", str(both))


@needs_openssl
def test_a_stack_signed_by_this_splunks_ca_is_trusted_and_the_store_reported(tmp_path):
    ca = _ca(tmp_path, "corp", "Acme Internal CA")
    cert, key = _server_cert(tmp_path, ca)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(str(cert), str(key))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        target = Target("sh2.example.com", port)
        target.address = "127.0.0.1"  # the test's own server: set, not resolved
        connect = socket.create_connection
        assert _trusted_by(target, str(ca), 5, connect) == "stack"
        assert _trusted_by(target, None, 5, connect) is None
        # The combined store (what imports use) trusts it too, by name.
        ctx = trust.context(True, str(ca))
        with (
            connect(("127.0.0.1", port), timeout=5) as sock,
            ctx.wrap_socket(sock, server_hostname="sh2.example.com") as tls,
        ):
            assert tls.version()
        with (
            pytest.raises(ssl.SSLCertVerificationError),
            connect(("127.0.0.1", port), timeout=5) as sock,
        ):
            trust.context(True, None).wrap_socket(sock, server_hostname="sh2.example.com")
    finally:
        stop.set()
        listener.close()


def test_the_stack_ca_is_read_from_server_conf(tmp_path, monkeypatch):
    ca = tmp_path / "etc" / "auth" / "corp.pem"
    ca.parent.mkdir(parents=True)
    ca.write_text("x", encoding="ascii")
    monkeypatch.setenv("SPLUNK_HOME", str(tmp_path))

    class Local:
        def __init__(self, value):
            self.value = value

        def get(self, path, params=None):
            assert path == "/services/configs/conf-server/sslConfig"
            if isinstance(self.value, Exception):
                raise self.value
            return {"entry": [{"content": {"sslRootCAPath": self.value}}]}

    assert trust.splunk_root_ca(Local("$SPLUNK_HOME/etc/auth/corp.pem")) == str(ca)
    assert trust.splunk_root_ca(Local("/nowhere/ca.pem")) is None
    assert trust.splunk_root_ca(Local(PermissionError("403"))) is None


def test_verification_off_checks_nothing():
    ctx = trust.context(False)
    assert ctx.verify_mode == ssl.CERT_NONE and not ctx.check_hostname
    on = trust.context(True)
    assert on.verify_mode == ssl.CERT_REQUIRED and on.check_hostname


def test_the_transport_to_another_stack_is_read_only():
    from delvecat_ingest.transport import WriteAttemptError

    remote = remote_transport(
        "https://sh2.example.com",
        "tok",
        resolve=_resolving("10.1.2.3"),
        inner=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
    )
    with pytest.raises(WriteAttemptError):
        remote.request("POST", "/servicesNS/nobody/delvecat/storage/collections/data/x")
