"""Test the connection from this Splunk to another stack that has the app installed.

Each step says what it checked, how long it took and, when it fails, the likely
cause: the name resolves, the management port answers, TLS is trusted, the token is
accepted, the app is installed (and which version), and the other stack has a
published catalog. Every request is a GET to a fixed Splunk REST path; redirects
are not followed. The token is used for these requests only: it is never stored,
logged or returned.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from . import trust
from .compat import UTC
from .redact import clean_token, hide

APP = "delvecat"
COLLECTION = "delvecat_catalog"
MAX_BODY = 1_000_000
DEFAULT_PORT = 8089

Step = dict[str, Any]


class Target:
    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        # The address the name resolved to and was checked (resolve_target): connections
        # go there, so a name that resolves elsewhere the second time is not followed.
        self.address: str | None = None

    def __str__(self) -> str:
        # An IPv6 address in brackets, as in a URL: fd00::5 port 8089 is [fd00::5]:8089.
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def url(self) -> str:
        """The base URL of its REST API."""
        return f"https://{self}"


def parse_target(url: str) -> Target:
    """``https://host[:port]`` (the management port, 8089 by default). Anything else
    (http, a path, credentials in the URL) is refused."""
    text = (url or "").strip()
    if "://" not in text:
        text = f"https://{text}"
    parts = urlsplit(text)
    if parts.scheme != "https":
        raise ValueError("Use https:// and the management port (usually 8089).")
    if parts.username or parts.password:
        raise ValueError("Leave credentials out of the address; give a token instead.")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("Give only the address and port, e.g. https://sh.example.com:8089.")
    if not parts.hostname:
        raise ValueError("No host name in the address.")
    try:
        port = parts.port or DEFAULT_PORT
    except ValueError:
        raise ValueError("The port is not a number.") from None
    return Target(parts.hostname, port)


# Addresses a stack is never at, which only reach this server itself or its cloud's
# metadata service: refused, so the test and imports cannot be used to probe them.
_METADATA = (
    ipaddress.ip_network("0.0.0.0/8"),  # "this host": connecting to it reaches localhost
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS metadata over IPv6
)


def refused_address(address: str) -> str | None:
    """Why a stack cannot be at ``address`` (loopback, link-local such as the cloud
    metadata address 169.254.169.254, unspecified, multicast, reserved), or None. Private
    ranges (10/8, 172.16/12, 192.168/16, fc00::/7) are allowed: on-premises stacks are
    there."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return "not an IP address"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "a loopback address (this server itself)"
    if ip.is_link_local:
        return "a link-local address (such as the cloud metadata service)"
    if ip.is_unspecified:
        return "the unspecified address"
    if ip.is_multicast:
        return "a multicast address"
    if any(ip in net for net in _METADATA if net.version == ip.version):
        return "an address of this server or its cloud's metadata service"
    if ip.is_reserved:
        return "a reserved address"
    return None


Resolve = Callable[..., list[Any]]


def resolve_target(target: Target, resolve: Resolve | None = None) -> list[str]:
    """Resolve the target's name, refuse it (ValueError) when any address it has is one
    no stack is at (refused_address), and note the first address on ``target`` to connect
    to. Returns its addresses; OSError when the name does not resolve."""
    infos = (resolve or socket.getaddrinfo)(target.host, target.port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(a[4][0]) for a in infos))
    if not addresses:
        raise OSError(f"{target.host} has no address")
    for a in addresses:
        if why := refused_address(a):
            raise ValueError(
                f"{target.host} resolves to {a}, {why}: another stack cannot be there, so "
                "it is not connected to. Give the other stack's own name or address."
            )
    target.address = addresses[0]
    return addresses


class _PinnedHTTPS(http.client.HTTPSConnection):
    """An HTTPS connection to the checked address, with the name kept for the Host
    header, SNI and the certificate check."""

    def __init__(self, target: Target, **kwargs: Any):
        super().__init__(target.host, target.port, **kwargs)
        self._address = target.address or target.host

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def remote_transport(
    url: str,
    token: str,
    verify: bool = True,
    timeout: float = 300,
    ca_file: str | None = None,
    resolve: Resolve | None = None,
    inner: Any = None,
    **options: Any,
) -> Any:
    """A read-only transport to another stack for imports and checks: the address is
    checked as for the connection test (resolve_target), every connection goes to the
    address checked, and certificates are checked against the same stores (trust).
    ``inner`` replaces the HTTP transport underneath (tests); ``options`` go to
    HttpTransport. Its ``target`` is the Target connected to."""
    import httpx

    from .transport import HttpTransport

    target = parse_target(url)
    resolve_target(target, resolve)
    address = str(target.address)

    class _Pinned(httpx.BaseTransport):
        """Sends each request to the checked address; the name stays in the Host header
        and is the TLS server name the certificate is checked against."""

        def __init__(self, under: httpx.BaseTransport):
            self._under = under

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            request.url = request.url.copy_with(host=address)
            request.extensions = {**request.extensions, "sni_hostname": target.host}
            return self._under.handle_request(request)

        def close(self) -> None:
            self._under.close()

    under = inner or httpx.HTTPTransport(verify=trust.context(verify, ca_file), trust_env=False)
    remote = HttpTransport(
        target.url,
        token,
        verify=verify,
        trust_env=False,
        timeout=timeout,
        allowed_writes=(),
        http_transport=_Pinned(under),
        **options,
    )
    remote.target = target
    return remote


def _trusted_by(
    target: Target, ca_file: str | None, timeout: float, connect: Callable[..., Any]
) -> str | None:
    """Which store (trust.STORES) trusts the certificate on its own: the first that does."""
    for store in trust.STORES:
        if not trust.has_store(store, ca_file):
            continue
        ctx = trust.context(True, ca_file, stores=(store,))
        try:
            sock = connect((target.address or target.host, target.port), timeout=timeout)
        except OSError:
            return None
        try:
            with ctx.wrap_socket(sock, server_hostname=target.host):
                return store
        except (ssl.SSLError, OSError):
            continue
        finally:
            sock.close()
    return None


def _ms(start: float) -> int:
    return round((time.monotonic() - start) * 1000)


def _step(
    id_: str, title: str, status: str, message: str, start: float | None = None, **extra: Any
) -> Step:
    s: Step = {"step": id_, "title": title, "status": status, "message": message}
    if start is not None:
        s["ms"] = _ms(start)
    s.update({k: v for k, v in extra.items() if v is not None})
    return s


def _context(verify: bool, ca_file: str | None = None) -> ssl.SSLContext:
    """The same stores imports trust (trust.context)."""
    return trust.context(verify, ca_file)


def _cert_summary(cert: dict[str, Any] | None, now: datetime) -> tuple[str, int | None]:
    if not cert:
        return "", None
    subject = dict(x[0] for x in cert.get("subject", ()) if x)
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    days = None
    if cert.get("notAfter"):
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
        days = (expires - now).days
    by = issuer.get("commonName", issuer.get("organizationName", "?"))
    text = f"certificate for {subject.get('commonName', '?')}, issued by {by}"
    if days is not None:
        text += f", expires in {days} days"
    return text, days


Get = Callable[[str], tuple[int, Any]]

# A request that got no answer: no connection, a timeout, a reset, a broken reply (and,
# from http.client, a header or address it refuses to send).
REQUEST_ERRORS = (OSError, http.client.HTTPException, ValueError)


def _getter(target: Target, token: str, ctx: ssl.SSLContext, timeout: float) -> Get:
    def get(path: str) -> tuple[int, Any]:
        conn = _PinnedHTTPS(target, context=ctx, timeout=timeout)
        try:
            sep = "&" if "?" in path else "?"
            conn.request(
                "GET", f"{path}{sep}output_mode=json", headers={"Authorization": f"Bearer {token}"}
            )
            resp = conn.getresponse()
            body = resp.read(MAX_BODY)
            try:
                data = json.loads(body or b"null")
            except ValueError:
                data = None
            return resp.status, data
        finally:
            conn.close()

    return get


def _entry(data: Any) -> dict[str, Any]:
    entries = (data or {}).get("entry") if isinstance(data, dict) else None
    return (entries[0].get("content") or {}) if entries else {}


def _messages(data: Any) -> str:
    msgs = (data or {}).get("messages") if isinstance(data, dict) else None
    return "; ".join(str(m.get("text", "")).strip() for m in msgs or [] if m.get("text"))[:300]


def check_stack(
    url: str,
    token: str | None,
    verify: bool = True,
    timeout: float = 10,
    local_version: str | None = None,
    now: datetime | None = None,
    get: Get | None = None,
    ca_file: str | None = None,
    resolve: Resolve | None = None,
    connect: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run the checks in order; a failed network step skips the ones after it.
    ``ca_file``: this Splunk's sslRootCAPath (trust.splunk_root_ca), trusted as imports
    trust it. ``get`` replaces the HTTPS requests, ``resolve`` and ``connect`` the name
    lookup and the connection (tests)."""
    connect = connect or socket.create_connection
    now = now or datetime.now(UTC)
    steps: list[Step] = []
    try:
        target = parse_target(url)
    except ValueError as exc:
        return {
            "target": url,
            "ok": False,
            "steps": [_step("address", "Address", "failed", str(exc))],
        }

    def done(ok: bool) -> dict[str, Any]:
        return {
            "target": str(target),
            "ok": ok,
            "checkedAt": now.isoformat(timespec="seconds"),
            "steps": steps,
        }

    def no_answer(id_: str, title: str, exc: Exception, start: float) -> dict[str, Any]:
        """A request that failed (timeout, reset...): its step fails, the rest are skipped."""
        reason = hide(str(exc), token) or type(exc).__name__
        steps.append(_step(id_, title, "failed", f"Request failed: {reason}.", start))
        return done(False)

    # Whitespace around the token goes (a token file saved with Windows line endings ends
    # in a carriage return); one with characters no token has is refused, unsent.
    try:
        token, refused = clean_token(token or ""), ""
    except ValueError as exc:
        token, refused = "", str(exc)

    if get is None:
        # Name, port and TLS, one at a time, so a failure says which.
        start = time.monotonic()
        try:
            addresses = resolve_target(target, resolve)
            steps.append(_step("dns", "Name resolves", "ok", ", ".join(addresses[:4]), start))
        except ValueError as exc:
            steps.append(_step("dns", "Name resolves", "failed", str(exc), start))
            return done(False)
        except OSError as exc:
            steps.append(
                _step(
                    "dns",
                    "Name resolves",
                    "failed",
                    f"{target.host} does not resolve ({exc.strerror or exc}). "
                    "Check the name, or this Splunk's DNS.",
                    start,
                )
            )
            return done(False)

        start = time.monotonic()
        try:
            sock = connect((target.address, target.port), timeout=timeout)
            steps.append(
                _step(
                    "tcp",
                    "Management port answers",
                    "ok",
                    f"connected to {target.address} port {target.port}",
                    start,
                )
            )
        except socket.timeout:
            steps.append(
                _step(
                    "tcp",
                    "Management port answers",
                    "failed",
                    f"No answer from port {target.port} in {timeout:g} s: a firewall drops it. "
                    "On Splunk Cloud, the other stack's "
                    "search-api allow list (ACS) must include this stack's outbound IP addresses.",
                    start,
                )
            )
            return done(False)
        except ConnectionRefusedError:
            steps.append(
                _step(
                    "tcp",
                    "Management port answers",
                    "failed",
                    f"Port {target.port} refused the connection: splunkd does not listen there "
                    "(another port, or the management port is off).",
                    start,
                )
            )
            return done(False)
        except OSError as exc:
            steps.append(
                _step(
                    "tcp",
                    "Management port answers",
                    "failed",
                    f"Cannot connect: {exc.strerror or exc}.",
                    start,
                )
            )
            return done(False)

        start = time.monotonic()
        ctx = _context(verify, ca_file)
        trusted = None
        try:
            with ctx.wrap_socket(sock, server_hostname=target.host) as tls:
                cert_text, days = _cert_summary(tls.getpeercert() if verify else None, now)
                detail = f"{tls.version()}" + (
                    f"; {cert_text}" if cert_text else "; certificate not checked"
                )
            if verify:
                # Which store trusted it, so a stack that only this Splunk's own CA file
                # trusts is told apart from one any client trusts.
                trusted = _trusted_by(target, ca_file, timeout, connect)
                if trusted:
                    detail += f"; trusted by {trust.STORE_LABELS[trusted]}"
            status = "warning" if (not verify or (days is not None and days < 30)) else "ok"
            if not verify:
                detail += " (verification is off: use it for a test only)"
            elif days is not None and days < 30:
                detail += ": renew it soon"
            steps.append(_step("tls", "TLS", status, detail, start, trustedBy=trusted))
        except ssl.SSLCertVerificationError as exc:
            steps.append(
                _step(
                    "tls",
                    "TLS",
                    "failed",
                    f"The certificate is not trusted ({exc.verify_message or exc}) by the "
                    "public certificate authorities, this server's certificate store or "
                    "this Splunk's sslRootCAPath"
                    + ("" if trust.has_store("stack", ca_file) else " (none readable here)")
                    + ". Add the CA that signed it to one of them, "
                    "or turn verification off for a test only.",
                    start,
                )
            )
            return done(False)
        except (ssl.SSLError, OSError) as exc:
            steps.append(_step("tls", "TLS", "failed", f"TLS handshake failed: {exc}.", start))
            return done(False)
        finally:
            sock.close()
        get = _getter(target, token, ctx, timeout)

    if refused:
        steps.append(_step("auth", "Token accepted", "failed", refused))
        return done(False)
    if not token:
        for id_, title in (
            ("auth", "Token accepted"),
            ("app", "App installed"),
            ("catalog", "Catalog published"),
        ):
            steps.append(
                _step(
                    id_,
                    title,
                    "skipped",
                    "Give a token of an account on the other stack to check this.",
                )
            )
        return done(all(s["status"] != "failed" for s in steps))

    start = time.monotonic()
    try:
        status, data = get("/services/server/info")
    except REQUEST_ERRORS as exc:
        return no_answer("auth", "Token accepted", exc, start)
    if status in (401, 403):
        steps.append(
            _step(
                "auth",
                "Token accepted",
                "failed",
                "The token was refused: it may be expired, disabled, or for another stack; "
                "token authentication must be on there.",
                start,
            )
        )
        return done(False)
    if status != 200:
        steps.append(
            _step(
                "auth",
                "Token accepted",
                "failed",
                f"HTTP {status}: {_messages(data) or 'unexpected answer'}.",
                start,
            )
        )
        return done(False)
    info = _entry(data)
    remote = {
        "serverName": info.get("serverName"),
        "version": info.get("version"),
        "product": info.get("product_type") or info.get("instance_type"),
    }
    steps.append(
        _step(
            "auth",
            "Token accepted",
            "ok",
            f"{remote['serverName'] or '?'}: Splunk {remote['version'] or '?'}"
            + (" (Splunk Cloud)" if info.get("instance_type") == "cloud" else ""),
            start,
            remote=remote,
        )
    )

    start = time.monotonic()
    try:
        status, data = get(f"/services/apps/local/{APP}")
    except REQUEST_ERRORS as exc:
        return no_answer("app", "App installed", exc, start)
    if status == 404:
        steps.append(
            _step(
                "app",
                "App installed",
                "failed",
                "Licoryx Delvecat is not installed there, or this account cannot see it "
                "(it needs the delvecat_user or delvecat_publisher role).",
                start,
            )
        )
        return done(False)
    if status != 200:
        steps.append(
            _step(
                "app",
                "App installed",
                "failed",
                f"HTTP {status}: {_messages(data) or 'unexpected answer'}.",
                start,
            )
        )
        return done(False)
    app = _entry(data)
    version = str(app.get("version") or "")
    disabled = str(app.get("disabled")).lower() in ("1", "true")
    if disabled:
        steps.append(
            _step(
                "app",
                "App installed",
                "failed",
                f"Installed (version {version}) but disabled.",
                start,
                version=version,
            )
        )
        return done(False)
    same = not local_version or version == local_version
    steps.append(
        _step(
            "app",
            "App installed",
            "ok" if same else "warning",
            f"version {version}"
            + ("" if same else f"; this stack has {local_version}: upgrade one so they match"),
            start,
            version=version,
        )
    )

    start = time.monotonic()
    try:
        status, data = get(
            f"/servicesNS/nobody/{APP}/storage/collections/data/{COLLECTION}/current"
        )
    except REQUEST_ERRORS as exc:
        return no_answer("catalog", "Catalog published", exc, start)
    if status == 404:
        steps.append(
            _step(
                "catalog",
                "Catalog published",
                "warning",
                "No catalog there yet (or this account lacks delvecat_user): "
                "build one on its Build page.",
                start,
            )
        )
        return done(True)
    if status != 200 or not isinstance(data, dict):
        steps.append(
            _step(
                "catalog",
                "Catalog published",
                "warning",
                f"HTTP {status}: {_messages(data) or 'unexpected answer'}.",
                start,
            )
        )
        return done(True)
    generated = data.get("generatedAt") or data.get("publishedAt")
    entities = data.get("entities")
    text = f"{entities:,} objects" if isinstance(entities, int) else "published"
    if generated:
        text += f", built {generated}"
    steps.append(
        _step(
            "catalog",
            "Catalog published",
            "ok",
            text,
            start,
            generatedAt=generated,
            publishedAt=data.get("publishedAt"),
            entities=entities,
        )
    )
    return done(True)
