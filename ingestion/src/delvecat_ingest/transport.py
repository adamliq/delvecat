"""Transports that fetch Splunk REST responses and run searches.

Every transport is read-only. ``HttpTransport`` enforces this with
:func:`check_read_only` before any request leaves the process. The one
exception is ``delvecat-ingest publish``, which may write the Licoryx Delvecat app's own
catalog collection and nothing else (:func:`publish_allowlist`).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Protocol

import httpx

from .redact import clean_token, hide

# POST is only permitted to endpoints that read or compute, never configure.
_POST_ALLOWLIST = (
    re.compile(r"^/services(NS/[^/]+/[^/]+)?/search/jobs/?$"),
    re.compile(r"^/services(NS/[^/]+/[^/]+)?/search/v2/jobs/?$"),
    re.compile(r"^/services(NS/[^/]+/[^/]+)?/search/parser/?$"),
    # Cancelling a search job: Licoryx Delvecat cancels its own searches when they exceed the
    # search time limit. It affects that job only, never configuration.
    re.compile(r"^/services/search/jobs/[A-Za-z0-9_.-]+/control/?$"),
)


SEARCH_MARKER = "```delvecat-ingest```"
# Errors Splunk reports on a search that still ran and returned its results: an automatic
# lookup that cannot be loaded (its definition or file is missing) is applied to every
# search that extracts fields. The build reports the automatic lookup itself
# (automaticLookupMissing); its searches keep their results.
_NOT_FATAL = re.compile(r"Could not load lookup=LOOKUP-")


def _fatal(messages: Any) -> list[str]:
    """The texts of a search's messages that mean it failed."""
    return [
        str(m.get("text") or "")
        for m in messages or []
        if isinstance(m, dict)
        and m.get("type") in ("FATAL", "ERROR")
        and not _NOT_FATAL.search(str(m.get("text") or ""))
    ]


USER_AGENT = "delvecat-ingest"
# The events a search run as a job keeps for its results (oneshot searches return all of
# theirs: count=0). Above the most any search here returns: the parts of a catalog sent
# through an index, from every host that sent them.
MAX_JOB_EVENTS = 1_000_000


class WriteAttemptError(RuntimeError):
    """Raised when code tries to send a request that could modify Splunk."""


class EndpointNotFound(LookupError):
    """The endpoint (or recorded fixture) does not exist — e.g. an app is not installed."""


class SearchError(RuntimeError):
    """Splunk accepted the search request but reported a fatal error in its messages."""


class SearchTimeout(SearchError):
    """A search ran longer than the search time limit and was cancelled."""


class EndpointForbidden(PermissionError):
    """The service account may not read this endpoint (common on Splunk Cloud)."""


# Some Splunk endpoints act on GET (e.g. ``_reload`` re-reads config). Never call them.
_GET_DENYLIST = re.compile(r"/(_reload|_new|control|restart|enable|disable|move|dispatch)(/|$|\?)")


def publish_allowlist(app: str, collection: str) -> tuple[re.Pattern[str], ...]:
    """The one place Licoryx Delvecat may write: its own app's catalog collection in the KV
    store (``delvecat-ingest publish``). Nothing else in Splunk is ever changed."""
    for name in (app, collection):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError(f"invalid app or collection name {name!r}")
    base = f"/servicesNS/nobody/{re.escape(app)}/storage/collections/data/{re.escape(collection)}"
    return (re.compile(rf"^{base}(/batch_save)?/?$"),)


def tls_verify(verify: Any, trust_env: bool) -> Any:
    """What to verify server certificates with. httpx, trusting the environment, loads
    ``SSL_CERT_FILE`` (or ``SSL_CERT_DIR``) as it is, and fails when the file is not there:
    Splunk's own Python sets ``SSL_CERT_FILE`` to a file it does not ship
    (``$SPLUNK_HOME/openssl/cert.pem``). So a file or folder named there is used only when it
    exists; otherwise the certificates shipped with certifi."""
    if verify is not True or not trust_env:
        return verify
    import ssl

    cafile = os.environ.get("SSL_CERT_FILE")
    if cafile and os.path.isfile(cafile):
        return ssl.create_default_context(cafile=cafile)
    capath = os.environ.get("SSL_CERT_DIR")
    if capath and os.path.isdir(capath):
        return ssl.create_default_context(capath=capath)
    import certifi

    return ssl.create_default_context(cafile=certifi.where())


def token_allowlist() -> tuple[re.Pattern[str], ...]:
    """The one token Licoryx Delvecat makes: for the person building, to read Splunk Cloud
    IP allow lists from ACS (``acsAllowlists``), deleted by id straight after. These
    patterns name their method: making a token (POST to the list) and deleting one
    (DELETE of the person's tokens); nothing else (no change to a token)."""
    return (
        re.compile(r"^POST /services/authorization/tokens/?$"),
        re.compile(r"^DELETE /services/authorization/tokens/[^/?#]+/?$"),
    )


def check_read_only(
    method: str, path: str, allowed_writes: tuple[re.Pattern[str], ...] = ()
) -> None:
    method = method.upper()
    # A pattern matches the path, or (a pattern naming its method) "METHOD path".
    if method in ("POST", "DELETE") and any(
        p.match(path) or p.match(f"{method} {path}") for p in allowed_writes
    ):
        return
    if method in ("GET", "HEAD"):
        if _GET_DENYLIST.search(path):
            raise WriteAttemptError(f"Licoryx Delvecat is read-only; refusing {method} {path}")
        return
    if method == "POST" and any(p.match(path) for p in _POST_ALLOWLIST):
        return
    raise WriteAttemptError(f"Licoryx Delvecat is read-only; refusing {method} {path}")


def parser_fixture_path(app: str, spl: str) -> str:
    import hashlib

    return "__parser__/" + hashlib.sha1(f"{app}\0{spl}".encode()).hexdigest()[:16]


def search_fixture_path(name: str) -> str:
    """Fixture path for a named search; characters invalid on Windows are percent-encoded."""
    from urllib.parse import quote

    return "__search__/" + quote(name, safe="/ -_.()")


class Transport(Protocol):
    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]: ...

    def search(
        self, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        """Run a read-only search and return its result rows.

        ``name`` identifies the query so recorded fixtures can be replayed.
        """
        ...


def fixture_path(path: str) -> str:
    """Where a request's fixture is: its path, or for a request to another host (a full
    URL: the Splunk Cloud tenant's API) ``__hosts__/<host>/<path>``."""
    m = re.match(r"(?i)^https?://([^/?#]+)(/[^?#]*)?", path)
    if not m:
        return path
    return f"__hosts__/{m.group(1).lower()}/{(m.group(2) or '').strip('/')}"


class _FixtureResponse:
    """What a fixture write answers, shaped like an httpx response."""

    def __init__(self, status_code: int, body: Any) -> None:
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body)

    def json(self) -> Any:
        return self._body


class FixtureTransport:
    """Replays recorded responses.

    REST: ``<root>/<path>.json``. Searches: ``<root>/__search__/<name>.json``
    containing ``{"results": [...]}``. Paging parameters are ignored; each
    fixture holds the complete result. A missing fixture behaves like a 404,
    and a fixture of ``{"__status__": 403}`` like a permission error.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.writes: list[tuple[str, str]] = []
        meta = root / "__meta__.json"
        # When the responses were captured: "now" for health checks on replayed data.
        self.as_of: str | None = (
            json.loads(meta.read_text(encoding="utf-8")).get("recordedAt")
            if meta.is_file()
            else None
        )

    def _load(self, relative: str, label: str) -> dict[str, Any]:
        file = self.root / (relative.strip("/") + ".json")
        if not file.is_file():
            raise EndpointNotFound(label)
        body = json.loads(file.read_text(encoding="utf-8"))
        if body.get("__status__") == 403:
            raise EndpointForbidden(label)
        return body

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        check_read_only("GET", path)
        body = self._load(fixture_path(path), path)
        return body.get("__list__", body)

    def get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        """A binary response (a download): ``<root>/<path>.bin``."""
        check_read_only("GET", path)
        file = self.root / (path.strip("/") + ".bin")
        if not file.is_file():
            raise EndpointNotFound(path)
        return file.read_bytes()

    def search(
        self, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        return self._load(search_fixture_path(name), f"search {name}").get("results", [])

    def _file(self, path: str) -> Path | None:
        """Where a file of the recorded machine is kept: ``<root>/__files__/<path>``; None
        for a path that is not a plain absolute one (no ``.`` or ``..`` parts)."""
        parts = path.replace("\\", "/").split("/")
        if not path.startswith("/") or any(p in (".", "..") for p in parts[1:]):
            return None
        kept = [p for p in parts if p]
        return self.root.joinpath("__files__", *kept) if kept else None

    def request(self, method: str, path: str, **kwargs: Any) -> _FixtureResponse:
        """A write the fixtures answer: making a token (``__tokens__/create.json``) and
        deleting one; a GET as ``get``. Every write is noted in ``writes``."""
        method = method.upper()
        if method == "GET":
            try:
                return _FixtureResponse(200, self.get(path, kwargs.get("params")))
            except EndpointNotFound:
                return _FixtureResponse(404, {"messages": [{"text": "not found"}]})
            except EndpointForbidden:
                return _FixtureResponse(403, {"messages": [{"text": "forbidden"}]})
        self.writes.append((method, path))
        if method == "POST" and path.rstrip("/") == "/services/authorization/tokens":
            f = self.root / "__tokens__" / "create.json"
            return (
                _FixtureResponse(201, json.loads(f.read_text("utf-8")))
                if f.is_file()
                else _FixtureResponse(404, {})
            )
        if method == "DELETE" and path.startswith("/services/authorization/tokens/"):
            return _FixtureResponse(200, {})
        raise WriteAttemptError(f"Licoryx Delvecat is read-only; refusing {method} {path}")

    def read_file(self, path: str) -> bytes:
        """A file of the recorded machine (``<root>/__files__/etc/...``), as bytes. A
        missing one behaves like a file that is not there."""
        file = self._file(path)
        if file is None or not file.is_file():
            raise EndpointNotFound(path)
        return file.read_bytes()

    def list_files(self, pattern: str) -> list[str]:
        """The recorded files a pattern with ``*`` in its file name matches, sorted."""
        file = self._file(pattern)
        if file is None or not file.parent.is_dir():
            return []
        base = self.root / "__files__"
        found = [f for f in file.parent.glob(file.name) if f.is_file()]
        return sorted("/" + f.relative_to(base).as_posix() for f in found)

    def search_in_app(
        self, app: str, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        return FixtureTransport.search(self, name, spl, earliest, latest)

    def parse_spl(self, app: str, spl: str) -> dict[str, Any] | None:
        """A recorded search/parser answer for this SPL, if there is one."""
        try:
            return self._load(parser_fixture_path(app, spl), "search parser")
        except (EndpointNotFound, EndpointForbidden):
            return None


def search_in_app(
    transport: Any, app: str, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
) -> list[dict[str, Any]]:
    """Run a search in an app's context (what an app-private lookup needs), where the
    transport can; otherwise in the default context."""
    fn = getattr(transport, "search_in_app", None)
    if fn is None:
        return transport.search(name, spl, earliest, latest)
    return fn(app, name, spl, earliest, latest)


# Errors that sending the request again cannot fix: the request itself is wrong.
_LOCAL_ERRORS = (httpx.LocalProtocolError, httpx.UnsupportedProtocol)
# Starting a search: Splunk runs it as soon as the request arrives (a one-shot search
# cannot even be cancelled), so it is sent again only when it cannot have arrived or
# Splunk turned it away (too busy), never after Splunk or a gateway was slow to answer.
_SEARCH_START = re.compile(r"^/services(NS/[^/]+/[^/]+)?/search(/v2)?/jobs/?$")
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ProxyError)
_TURNED_AWAY = (429, 503)


def _worth_again(error: Exception, search: bool) -> bool:
    """Whether a request that failed with ``error`` may be sent again (``search``: it
    starts a search)."""
    if not isinstance(error, httpx.TransportError) or isinstance(error, _LOCAL_ERRORS):
        return False
    return not search or isinstance(error, _NOT_SENT)


class HttpTransport:
    """Read-only HTTP client for the Splunk management port (8089) or the ACS API.

    The token loses the whitespace around it and is refused (ValueError) if anything else
    in it cannot be part of a token. It never appears in an error this class raises."""

    RETRY_STATUSES = (429, 502, 503, 504)
    # How much longer than the search time limit a request that runs a search may wait
    # for Splunk's answer (queueing, finalizing, sending the results).
    SEARCH_MARGIN = 60.0

    def __init__(
        self,
        base_url: str,
        token: str,
        verify: bool | str = True,
        timeout: float = 120,
        retries: int = 3,
        splunk_json: bool = True,
        backoff: float = 2.0,
        auth_header: str = "Authorization",
        auth_prefix: str = "Bearer ",
        http_transport: httpx.BaseTransport | None = None,
        allowed_writes: tuple[re.Pattern[str], ...] = (),
        trust_env: bool = True,
        search_timeout: float | None = None,
        poll: float = 0.5,
    ):
        token = clean_token(token or "")
        if not token:
            raise ValueError("No token was given.")
        # None or 0: searches run as one blocking request with no limit (oneshot).
        self._search_timeout = search_timeout
        self._poll = poll
        # Set to stop this transport's running search jobs (they are cancelled in Splunk).
        self._cancel = threading.Event()
        self._allowed_writes = allowed_writes
        self._auth = (auth_header, auth_prefix)
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            # The build's own calls say who they are, so the REST API part leaves them out.
            headers={auth_header: f"{auth_prefix}{token}", "User-Agent": USER_AGENT},
            verify=tls_verify(verify, trust_env),
            timeout=timeout,
            transport=http_transport,
            trust_env=trust_env,  # False for splunkd on the same machine: no proxy
        )
        self._timeout = timeout
        self._backoff = backoff
        self._retries = retries
        self._splunk_json = splunk_json

    def close(self) -> None:
        """Close the connections (and drop the client holding the credential)."""
        self._client.close()

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        check_read_only(method, path, self._allowed_writes)
        search = method.upper() == "POST" and bool(_SEARCH_START.match(path))
        statuses = _TURNED_AWAY if search else self.RETRY_STATUSES
        for attempt in range(self._retries + 1):
            failure: Exception | None = None
            try:
                resp = self._client.request(method, path, **kwargs)
            except Exception as exc:
                if attempt == self._retries or not _worth_again(exc, search):
                    failure = self._without_token(exc)
                    if failure is exc:
                        raise
            else:
                if resp.status_code not in statuses or attempt == self._retries:
                    return resp
            if failure is not None:
                raise failure  # raised here, not in the except block: nothing chained to it
            time.sleep(self._backoff**attempt if self._backoff else 0)
        raise AssertionError("unreachable")

    def _search_wait(self) -> httpx.Timeout:
        """Timeouts for a request that runs a search: it may wait as long as the search may
        run (with no time limit, a one-shot search answers only when it is done)."""
        limit = self._search_timeout
        read = max(self._timeout, limit + self.SEARCH_MARGIN) if limit else None
        return httpx.Timeout(self._timeout, read=read)

    def _without_token(self, error: Exception) -> Exception:
        """``error``, or a copy of it without the token if its message, or that of an error
        it came from, quotes the token (HTTP libraries quote a header value they refuse)."""
        header, prefix = self._auth
        token = self._client.headers.get(header, "")[len(prefix) :]
        chain: list[BaseException] = []
        e: BaseException | None = error
        while e is not None and not any(e is seen for seen in chain):
            chain.append(e)
            e = e.__cause__ or e.__context__
        if all(hide(str(e), token) == str(e) for e in chain):
            return error
        text = hide(str(error), token)
        try:
            copy = type(error)(text)
        except Exception:  # an error type that takes other arguments
            copy = RuntimeError(f"{type(error).__name__}: {text}")
        if isinstance(error, httpx.HTTPError) and isinstance(copy, httpx.HTTPError):
            with contextlib.suppress(RuntimeError):  # RuntimeError: it had no request
                copy.request = error.request
        return copy

    def _check(self, resp: httpx.Response, label: str) -> None:
        if resp.status_code == 404:
            raise EndpointNotFound(label)
        if resp.status_code in (401, 403):
            raise EndpointForbidden(f"{label} (HTTP {resp.status_code})")
        resp.raise_for_status()

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = dict(params or {})
        if self._splunk_json:
            query.setdefault("output_mode", "json")
        resp = self.request("GET", path, params=query)
        self._check(resp, path)
        return resp.json()

    # A download larger than this is not read (a playbook export is a few hundred KB).
    MAX_DOWNLOAD = 20 * 1024 * 1024

    def get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        """A binary response (a download such as a playbook export), at most MAX_DOWNLOAD."""
        resp = self.request("GET", path, params=dict(params or {}))
        self._check(resp, path)
        if len(resp.content) > self.MAX_DOWNLOAD:
            raise ValueError(f"{path}: download larger than {self.MAX_DOWNLOAD} bytes")
        return resp.content

    def search(
        self, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        return self._search(name, spl, earliest, latest, "/services/search/jobs")

    def search_in_app(
        self, app: str, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        from urllib.parse import quote

        jobs = f"/servicesNS/-/{quote(app, safe='')}/search/jobs"
        return self._search(name, spl, earliest, latest, jobs)

    def parse_spl(self, app: str, spl: str) -> dict[str, Any] | None:
        """Splunk's own parse of a search, in an app's context (its macros expanded).
        Read-only: the search is parsed, not run. None if Splunk cannot parse it."""
        from urllib.parse import quote

        stripped = spl.lstrip()
        explicit = stripped.startswith("|") or stripped.lower().startswith("search ")
        query = stripped if explicit else f"search {stripped}"
        resp = self.request(
            "POST",
            f"/servicesNS/-/{quote(app, safe='')}/search/parser",
            data={"q": query, "parse_only": "true", "output_mode": "json"},
        )
        if resp.status_code >= 400:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        return body if isinstance(body, dict) and body.get("commands") else None

    def can_cancel(self) -> bool:
        """Searches run as jobs (with a time limit) can be cancelled; oneshot ones cannot."""
        return bool(self._search_timeout)

    def cancel_searches(self) -> None:
        """Cancel the search jobs running now, and any started before resume_searches()."""
        self._cancel.set()

    def resume_searches(self) -> None:
        self._cancel.clear()

    def _search(
        self, name: str, spl: str, earliest: str, latest: str, jobs: str
    ) -> list[dict[str, Any]]:
        stripped = spl.lstrip()
        if stripped.startswith("|") or stripped.lower().startswith("search "):
            query = stripped
        else:
            query = f"search {stripped}"
        # Tag Licoryx Delvecat's own searches so usage reports can leave them out (SPL comment).
        query = f"{query} {SEARCH_MARKER}"
        if self._search_timeout:
            return self._search_job(name, query, earliest, latest, jobs)
        resp = self.request(
            "POST",
            jobs,
            data={
                "search": query,
                "exec_mode": "oneshot",
                "output_mode": "json",
                "count": 0,
                "earliest_time": earliest,
                "latest_time": latest,
            },
            timeout=self._search_wait(),
        )
        self._check(resp, f"search {name}")
        body = resp.json()
        fatal = _fatal(body.get("messages"))
        if fatal:
            raise SearchError(f"search {name}: {'; '.join(fatal)}")
        return body.get("results", [])

    def _search_job(
        self, name: str, query: str, earliest: str, latest: str, jobs: str = "/services/search/jobs"
    ) -> list[dict]:
        """Run a search as a job, cancelling it past the search time limit."""
        resp = self.request(
            "POST",
            jobs,
            data={
                "search": query,
                "exec_mode": "normal",
                "output_mode": "json",
                "earliest_time": earliest,
                "latest_time": latest,
                "timeout": 120,  # keep the finished job only briefly
                # A job keeps 10,000 events by default and drops the rest without a word:
                # a search that returns events (not a table of stats) would come back cut.
                "max_count": MAX_JOB_EVENTS,
            },
            timeout=self._search_wait(),
        )
        self._check(resp, f"search {name}")
        sid = resp.json()["sid"]
        job = f"/services/search/jobs/{sid}"
        limit = float(self._search_timeout or 0)
        deadline = time.monotonic() + limit
        while True:
            content = self.get(job)["entry"][0]["content"]
            fatal = _fatal(content.get("messages"))
            if content.get("isFailed") or content.get("dispatchState") == "FAILED":
                raise SearchError(f"search {name}: {'; '.join(fatal) or 'failed'}")
            if content.get("isDone"):
                if fatal:
                    raise SearchError(f"search {name}: {'; '.join(fatal)}")
                break
            if self._cancel.is_set():
                self.request("POST", f"{job}/control", data={"action": "cancel"})
                raise SearchTimeout(f"search {name} was cancelled")
            if time.monotonic() >= deadline:
                self.request("POST", f"{job}/control", data={"action": "cancel"})
                raise SearchTimeout(
                    f"search {name} ran longer than the search time limit "
                    f"({limit:g} s) and was cancelled"
                )
            time.sleep(self._poll)
        results: list[dict[str, Any]] = []
        page = 10000
        while True:
            body = self.get(f"{job}/results", {"count": page, "offset": len(results)})
            batch = body.get("results", [])
            results.extend(batch)
            if len(batch) < page:
                return results


class RecordingTransport:
    """Wraps another transport and saves every response as a replayable fixture.

    Paged responses are combined into one fixture. Secrets are removed before
    anything is written (see :mod:`delvecat_ingest.redact`).
    """

    def __init__(self, inner: Transport, root: Path) -> None:
        from datetime import datetime

        from .compat import UTC

        self.inner = inner
        self.root = root
        self._pages: dict[str, dict[str, Any]] = {}
        root.mkdir(parents=True, exist_ok=True)
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        (root / "__meta__.json").write_text(json.dumps({"recordedAt": now}) + "\n", "utf-8")

    def _write(self, relative: str, body: dict[str, Any]) -> None:
        from .redact import redact

        file = self.root / (fixture_path(relative).strip("/") + ".json")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(redact(body), indent=1, sort_keys=True) + "\n", "utf-8")

    def get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        # Downloads (playbook exports hold code, which may hold secrets) are never recorded.
        return self.inner.get_bytes(path, params)  # type: ignore[attr-defined]

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            body = self.inner.get(path, params)
        except EndpointForbidden:
            self._write(path, {"__status__": 403})
            raise
        offset = int((params or {}).get("offset", 0))
        if isinstance(body, dict) and "entry" in body:
            combined = self._pages.get(path) if offset else None
            if combined is None:
                combined = {k: v for k, v in body.items() if k not in ("links", "origin")}
                combined["entry"] = []
                self._pages[path] = combined
            combined["entry"].extend(body["entry"])
            combined["paging"] = {"total": len(combined["entry"]), "offset": 0}
            self._write(path, combined)
        else:
            self._write(path, body if isinstance(body, dict) else {"__list__": body})
        return body

    def search(
        self, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        rows = self.inner.search(name, spl, earliest, latest)
        self._write(search_fixture_path(name), {"spl": spl, "earliest": earliest, "results": rows})
        return rows

    def can_cancel(self) -> bool:
        return bool(getattr(self.inner, "can_cancel", lambda: False)())

    def parse_spl(self, app: str, spl: str) -> dict[str, Any] | None:
        fn = getattr(self.inner, "parse_spl", None)
        body = fn(app, spl) if fn else None
        if body is not None:
            self._write(parser_fixture_path(app, spl), body)
        return body

    def cancel_searches(self) -> None:
        self.inner.cancel_searches()  # type: ignore[attr-defined]

    def resume_searches(self) -> None:
        self.inner.resume_searches()  # type: ignore[attr-defined]

    def search_in_app(
        self, app: str, name: str, spl: str, earliest: str = "-24h", latest: str = "now"
    ) -> list[dict[str, Any]]:
        rows = search_in_app(self.inner, app, name, spl, earliest, latest)
        self._write(search_fixture_path(name), {"spl": spl, "earliest": earliest, "results": rows})
        return rows
