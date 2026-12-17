"""Splunk Cloud IP allow lists, read from the Admin Config Service (ACS) as the person
building (off unless asked for: ``Options.acs_allowlists``).

ACS does not take a splunkd session, so the part makes a short-lived token for the person
building and uses it for these reads only:

1. ``GET /services/authentication/current-context``: who is building, and whether their
   roles have ``acs_list_ip_allow_list`` (ACS checks it) and ``edit_tokens_own`` (to make
   the token). Without either the part is skipped and no token is made.
2. The stack: the Splunk Cloud tenant's ``cloudStack`` (``server/scs/tenantinfo``), else
   ``server/info`` host without ``.splunkcloud.com``. A Splunk Enterprise build (no stack)
   skips the part.
3. ``POST /services/authorization/tokens`` for that person: audience saying what it is for,
   ``expires_on=+5m``.
4. ``GET https://admin.splunk.com/<stack>/adminconfig/v2/access/<feature>/ipallowlists`` and
   ``…/ipallowlists-v6`` (``acs`` is IPv4 only): 13 reads. Only that host, over HTTPS; the
   address cannot be configured. A 401, or a 404 about the stack, stops the reads; a 403
   for one feature goes on with the next.
5. ``DELETE /services/authorization/tokens/<user>?id=…``: always, also after an error. If
   that fails the token runs out after five minutes.

The token and its id are never kept, logged, reported or put in an error. Nothing in
Splunk Cloud is changed.

Kept: in the catalog, the number of subnets per feature (both IP versions) and how each
feature's read went. The subnets themselves never go in the catalog: they are handed to
``Options.acs_subnets`` for the Splunk app to keep in its KV store (kind
``cloudIpAllowlist``, ``source: acs``), alongside subnets imported on the Build page.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from ...model import ExtractResult
from ...transport import EndpointForbidden, EndpointNotFound, HttpTransport
from .common import Ctx

# Commercial Splunk Cloud only (not GovCloud / FedRAMP): the one host the token goes to.
ACS_BASE = "https://admin.splunk.com"
FEATURES = ("acs", "search-api", "hec", "s2s", "search-ui", "idm-ui", "idm-api")
IPV4_ONLY = frozenset({"acs"})
AUDIENCE = "Licoryx Delvecat build - ACS IP allow lists (deleted after use)"
TOKEN_TTL = "+5m"
NEEDED = ("acs_list_ip_allow_list", "edit_tokens_own")
TENANT = "/servicesNS/-/-/server/scs/tenantinfo"
SERVER_INFO = "/services/server/info/server-info"
_CLOUD = ".splunkcloud.com"
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
# What a token or a secret could look like in text shown to people (an error from ACS).
_SECRETISH = re.compile(r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){0,2}|[A-Za-z0-9+/_-]{40,}={0,2}")
MAX_SUBNETS = 20_000


class AcsStopped(RuntimeError):
    """ACS refused the token or does not know the stack: every other read would too."""


def valid_stack(name: str) -> bool:
    """A stack name: DNS labels joined by dots (no empty label, so no "..")."""
    return 0 < len(name) <= 253 and all(_LABEL.match(p) for p in name.split("."))


def _content(body: Any) -> dict[str, Any]:
    try:
        c = body["entry"][0]["content"]
    except (TypeError, KeyError, IndexError):
        return {}
    return c if isinstance(c, dict) else {}


def _list(v: Any) -> list[str]:
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v] if isinstance(v, list) else []


def _short(text: Any, n: int = 160) -> str:
    """Text from Splunk or ACS as it may be shown: one line, short, nothing token-like."""
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    # A link (a docs page) stays readable, without its query; anything else token-like goes.
    parts = re.split(r"(https?://[^\s?#\"'<>]+)(?:[?#][^\s\"'<>]*)?", s)
    return "".join(p if i % 2 else _SECRETISH.sub("[hidden]", p) for i, p in enumerate(parts))[:n]


def _message(body: Any) -> str:
    if isinstance(body, dict):
        msgs = body.get("messages")
        if isinstance(msgs, list) and msgs:
            return _short(
                "; ".join(str(m.get("text", m)) if isinstance(m, dict) else str(m) for m in msgs)
            )
        for k in ("message", "error", "detail", "code"):
            if body.get(k):
                return _short(body[k])
    return _short(body if isinstance(body, str) else json.dumps(body) if body else "")


def who(ctx: Ctx) -> tuple[str, set[str]]:
    c = _content(
        ctx.transport.get("/services/authentication/current-context", {"output_mode": "json"})
    )
    return str(c.get("username") or ""), set(_list(c.get("capabilities")))


def stack_candidates(ctx: Ctx) -> list[tuple[str, str]]:
    """The ACS stack names this Splunk Cloud search head may go by, most likely first, each
    with where it came from: ``acs_stack`` alone when given; else the server's host name
    without ``.splunkcloud.com`` (``sh-i-0abc.acme``), its last part (``acme``), and the
    tenant's ``cloudStack``. ACS refuses (401) a token from another stack, so the build tries
    them in turn with the same token. Empty off Splunk Cloud."""
    forced = (ctx.options.acs_stack or "").strip()
    if forced:
        if not valid_stack(forced):
            raise ValueError(f"acs stack {forced!r} is not a stack name (letters, digits, - and .)")
        return [(forced, "acsstack")]
    out: list[tuple[str, str]] = []

    def add(name: str, source: str) -> None:
        name = name.strip().rstrip(".").lower()
        if valid_stack(name) and name not in [n for n, _ in out]:
            out.append((name, source))

    try:
        host = str(
            _content(ctx.transport.get(SERVER_INFO, {"output_mode": "json"})).get("host") or ""
        )
    except (EndpointNotFound, EndpointForbidden):
        host = ""
    host = host.strip().rstrip(".").lower()
    if host.endswith(_CLOUD):
        rest = host[: -len(_CLOUD)]
        add(rest, f"host {host}")
        add(rest.rsplit(".", 1)[-1], f"host {host}")
    try:
        cloud = _content(ctx.transport.get(TENANT, {"output_mode": "json"})).get("cloudStack")
        if cloud:
            add(str(cloud), "tenant info")
    except (EndpointNotFound, EndpointForbidden):
        pass
    return out


def stack_of(ctx: Ctx) -> str | None:
    """The most likely ACS stack name; None off Splunk Cloud."""
    found = stack_candidates(ctx)
    return found[0][0] if found else None


class EphemeralToken:
    """A token for the person building, deleted when the ``with`` block ends."""

    def __init__(self, transport: Any, user: str) -> None:
        self.transport = transport
        self.user = user
        self.token: str | None = None
        self._id: str | None = None
        self.deleted = False

    def __enter__(self) -> EphemeralToken:
        resp = self.transport.request(
            "POST",
            "/services/authorization/tokens",
            params={"output_mode": "json"},
            data={"name": self.user, "audience": AUDIENCE, "expires_on": TOKEN_TTL},
        )
        if resp.status_code in (401, 403):
            raise EndpointForbidden(
                "Splunk refused to make a token for you (is token authentication on?)"
            )
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"Splunk could not make a token (HTTP {resp.status_code}): {_message(_json(resp))}"
            )
        c = _content(_json(resp))
        self.token, self._id = c.get("token"), c.get("id")
        if not self.token:
            raise RuntimeError("Splunk made no token")
        return self

    def __exit__(self, *exc: Any) -> None:
        if not self._id:
            return
        try:
            resp = self.transport.request(
                "DELETE",
                # The name as it is: the transport encodes the path once.
                f"/services/authorization/tokens/{quote(self.user, safe='@')}",
                params={"id": self._id, "output_mode": "json"},
            )
            self.deleted = resp.status_code in (200, 204)
        except Exception:  # noqa: BLE001 - never hide the error that ended the block
            self.deleted = False
        finally:
            self.token = None
            self._id = None


def _json(resp: Any) -> Any:
    try:
        return resp.json()
    except ValueError:
        return resp.text


def acs_transport(stack: str, token: str) -> HttpTransport:
    """GET-only client for this stack's ACS API on admin.splunk.com (through the machine's
    proxy, as other outbound HTTPS from Splunk)."""
    return HttpTransport(
        f"{ACS_BASE}/{quote(stack, safe='.')}/adminconfig/v2",
        token,
        splunk_json=False,
        timeout=30,
        retries=2,
        trust_env=True,
    )


def _subnets(body: Any) -> list[str]:
    raw = body.get("subnets") if isinstance(body, dict) else None
    out = []
    for s in raw if isinstance(raw, list) else []:
        try:
            out.append(str(ipaddress.ip_network(str(s).strip(), strict=False)))
        except ValueError:
            continue
    return out


def read_feature(acs: Any, feature: str, version: int) -> tuple[str, list[str], str]:
    """(status, subnets, message) for one feature and IP version."""
    path = f"/access/{feature}/ipallowlists{'-v6' if version == 6 else ''}"
    resp = acs.request("GET", path, headers={"Accept": "application/json"})
    body = _json(resp)
    code = resp.status_code
    if code == 200:
        return "ok", _subnets(body), ""
    msg = _message(body)
    if code == 401 or (code == 404 and "stack" in msg.lower()):
        raise AcsStopped(f"ACS refused the token for this stack (HTTP {code}): {msg}")
    if code == 403:
        return "forbidden", [], msg
    if code == 404:
        return "not found", [], msg
    if code == 429:
        return "rate limited", [], msg
    return "error", [], f"HTTP {code}: {msg}"


def _close(client: Any) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        close()


def extract_acs_allowlists(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    user, caps = who(ctx)
    if not user:
        raise EndpointForbidden("could not tell who is building")
    candidates = stack_candidates(ctx)
    if not candidates:
        raise EndpointNotFound("not a Splunk Cloud stack (no ACS stack name)")
    stack = candidates[0][0]
    if missing := [c for c in NEEDED if c not in caps]:
        raise EndpointForbidden(f"{user}'s roles lack {', '.join(missing)}")
    make_acs = ctx.options.acs_transport or acs_transport
    status: dict[str, str] = {}
    counts: dict[str, int] = {}
    rows: list[dict[str, Any]] = []
    read: list[list[Any]] = []  # [feature, IP version] read in full: their subnets replace the last
    problems: list[str] = []
    with EphemeralToken(ctx.transport, user) as token:
        # The stack name ACS takes this token for: the first that is not refused.
        acs: Any = None
        first: tuple[str, list[str], str] | None = None
        refused: list[str] = []
        for name, source in candidates:
            attempt = make_acs(name, token.token or "")
            try:
                first = read_feature(attempt, FEATURES[0], 4)
            except AcsStopped as exc:
                refused.append(f"{name} (from {source}): {exc}")
                _close(attempt)
                continue
            acs, stack = attempt, name
            break
        if acs is None:
            problems.append(
                "ACS refused the token for every stack name tried, "
                + "; ".join(refused)
                + ". Name the stack with acsstack=<stack> (the name in https://<stack>.splunkcloud.com)."
            )
            for f in FEATURES:
                status.setdefault(f, "not read")
        try:
            for feature in FEATURES if acs is not None else ():
                states: list[str] = []
                for version in (4,) if feature in IPV4_ONLY else (4, 6):
                    if first is not None and feature == FEATURES[0] and version == 4:
                        state, subnets, msg = first
                    else:
                        state, subnets, msg = read_feature(acs, feature, version)
                    states.append(state)
                    if state != "ok":
                        why = f" ({msg})" if msg and msg != state else ""
                        problems.append(f"{feature} IPv{version}: {state}{why}")
                        continue
                    room = max(0, MAX_SUBNETS - len(rows))
                    rows += [
                        {"feature": feature, "ipVersion": version, "subnet": x}
                        for x in subnets[:room]
                    ]
                    counts[feature] = counts.get(feature, 0) + len(subnets)
                    read.append([feature, version])
                status[feature] = (
                    "ok" if all(x == "ok" for x in states) else next(x for x in states if x != "ok")
                )
        except AcsStopped as exc:
            problems.append(str(exc))
            for f in FEATURES:
                status.setdefault(f, "not read")
        finally:
            _close(acs)
    props = out.instance_facts.setdefault("properties", {})
    props["ipAllowlistSubnetCounts"] = counts
    props["ipAllowlistStatus"] = status
    props["ipAllowlistReadAt"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    props["acsStack"] = stack
    out.instance_facts["kind"] = "splunkCloud"
    if ctx.options.acs_subnets is not None:
        ctx.options.acs_subnets.append(
            {"stack": stack, "status": dict(status), "read": read, "rows": rows, "by": user}
        )
    if not token.deleted:
        problems.append(
            "the token made for this read could not be deleted; it runs out in 5 minutes"
        )
    n = sum(counts.values())
    return (n, "; ".join(problems)) if problems else n
