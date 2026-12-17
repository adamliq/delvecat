"""The acsAllowlists part: Splunk Cloud IP allow lists read from ACS with a 5-minute token
for the person building, always deleted; the subnets handed to the Splunk app (KV store),
never put in the catalog."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from delvecat_ingest import acs_store
from delvecat_ingest.connectors.splunk import acs_allowlists as acs
from delvecat_ingest.connectors.splunk.common import Ctx, Options
from delvecat_ingest.inapp import build_here
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import (
    EndpointForbidden,
    EndpointNotFound,
    FixtureTransport,
    WriteAttemptError,
    check_read_only,
    publish_allowlist,
    token_allowlist,
)

FIXTURES = Path(__file__).parent / "fixtures"
SECRET = "eyJhbGciOiJIUzUxMiJ9.secret-token-value.signature"
TOKEN_ID = "token-id-1234"


class Resp:
    def __init__(self, status: int, body: Any = None) -> None:
        self.status_code = status
        self._body = body if body is not None else {}
        self.text = json.dumps(self._body)

    def json(self) -> Any:
        return self._body


class Splunk:
    """splunkd as the part sees it: who is building, the stack, and the token endpoints."""

    def __init__(
        self, caps=("acs_list_ip_allow_list", "edit_tokens_own"), stack="acme", user="ana"
    ) -> None:
        self.caps, self.stack, self.user = list(caps), stack, user
        self.writes: list[tuple[str, str, dict[str, Any]]] = []
        self.delete_status = 200

    def get(self, path: str, params: Any = None) -> Any:
        if path.endswith("current-context"):
            return {"entry": [{"content": {"username": self.user, "capabilities": self.caps}}]}
        if path == acs.TENANT:
            if not self.stack:
                raise EndpointNotFound(path)
            return {"entry": [{"content": {"cloudStack": self.stack}}]}
        if path == acs.SERVER_INFO:
            return {"entry": [{"content": {"host": "sh1.example.com"}}]}
        raise EndpointNotFound(path)

    def request(self, method: str, path: str, **kw: Any) -> Resp:
        self.writes.append((method, path, kw))
        if method == "POST":
            return Resp(201, {"entry": [{"content": {"token": SECRET, "id": TOKEN_ID}}]})
        if method == "DELETE":
            return Resp(self.delete_status)
        raise AssertionError(f"unexpected {method} {path}")


class Acs:
    """ACS answers per path; anything not named is a 404 'not found'."""

    def __init__(
        self, answers: dict[str, Resp] | None = None, boom: Exception | None = None
    ) -> None:
        self.answers = answers or {}
        self.boom = boom
        self.seen: list[str] = []
        self.made_with: list[tuple[str, str]] = []
        self.closed = False

    def factory(self, stack: str, token: str) -> Acs:
        self.made_with.append((stack, token))
        return self

    def request(self, method: str, path: str, **kw: Any) -> Resp:
        assert method == "GET"
        self.seen.append(path)
        if self.boom:
            raise self.boom
        return self.answers.get(
            path, Resp(404, {"code": "404-not-found", "message": "no allow list"})
        )

    def close(self) -> None:
        self.closed = True


def run(
    splunk: Splunk, acs_api: Acs, **opts: Any
) -> tuple[Any, ExtractResult, list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    ctx = Ctx(
        splunk,
        "acme-sh",
        Options(acs_allowlists=True, acs_subnets=kept, acs_transport=acs_api.factory, **opts),
    )
    out = ExtractResult()
    result = acs.extract_acs_allowlists(ctx, out)
    return result, out, kept


def methods(splunk: Splunk) -> list[tuple[str, str]]:
    return [(m, p) for m, p, _ in splunk.writes]


def test_reads_every_list_and_deletes_the_token():
    splunk = Splunk()
    api = Acs(
        {
            "/access/hec/ipallowlists": Resp(200, {"subnets": ["0.0.0.0/0"]}),
            "/access/s2s/ipallowlists": Resp(200, {"subnets": ["198.51.100.0/24", "203.0.113.7"]}),
            "/access/s2s/ipallowlists-v6": Resp(200, {"subnets": ["2001:db8::/32"]}),
            **{
                f"/access/{f}/ipallowlists": Resp(200, {"subnets": []})
                for f in ("acs", "search-api", "search-ui", "idm-ui", "idm-api")
            },
            **{
                f"/access/{f}/ipallowlists-v6": Resp(200, {"subnets": []})
                for f in ("search-api", "hec", "search-ui", "idm-ui", "idm-api")
            },
        }
    )
    result, out, kept = run(splunk, api)
    assert result == 4
    # acs is IPv4 only: 13 reads.
    assert len(api.seen) == 13 and "/access/acs/ipallowlists-v6" not in api.seen
    assert api.made_with == [("acme", SECRET)] and api.closed
    assert methods(splunk) == [
        ("POST", "/services/authorization/tokens"),
        ("DELETE", "/services/authorization/tokens/ana"),
    ]
    post, delete = splunk.writes[0][2], splunk.writes[1][2]
    assert post["data"]["name"] == "ana" and post["data"]["expires_on"] == "+5m"
    assert delete["params"]["id"] == TOKEN_ID
    props = out.instance_facts["properties"]
    assert (
        props["ipAllowlistSubnetCounts"]["s2s"] == 3
        and props["ipAllowlistSubnetCounts"]["hec"] == 1
    )
    assert set(props["ipAllowlistStatus"].values()) == {"ok"}
    assert out.instance_facts["kind"] == "splunkCloud" and props["acsStack"] == "acme"
    # The subnets go to the app (KV store), never in the catalog's objects.
    assert not out.entities
    [k] = kept
    assert {(r["feature"], r["ipVersion"], r["subnet"]) for r in k["rows"]} == {
        ("hec", 4, "0.0.0.0/0"),
        ("s2s", 4, "198.51.100.0/24"),
        ("s2s", 4, "203.0.113.7/32"),
        ("s2s", 6, "2001:db8::/32"),
    }
    assert k["by"] == "ana" and len(k["read"]) == 13


def test_the_token_is_never_kept_or_shown():
    splunk = Splunk()
    api = Acs({"/access/acs/ipallowlists": Resp(500, {"message": f"bad token {SECRET}"})})
    result, out, kept = run(splunk, api)
    seen = json.dumps([result, out.instance_facts, kept, [e for e in out.entities]], default=str)
    assert SECRET not in seen and TOKEN_ID not in seen
    assert "[hidden]" in result[1]


def test_deletes_the_token_when_acs_refuses_it():
    splunk = Splunk()
    api = Acs({"/access/acs/ipallowlists": Resp(401, {"message": "invalid token"})})
    n, problems = run(splunk, api)[0]
    assert n == 0 and "refused the token" in problems
    assert api.seen == ["/access/acs/ipallowlists"]  # a 401 stops the reads
    assert methods(splunk)[-1] == ("DELETE", "/services/authorization/tokens/ana")


def test_deletes_the_token_when_a_read_fails():
    splunk = Splunk()
    with pytest.raises(OSError):
        run(splunk, Acs(boom=OSError("network down")))
    assert methods(splunk)[-1] == ("DELETE", "/services/authorization/tokens/ana")


def test_says_when_the_token_could_not_be_deleted():
    splunk = Splunk()
    splunk.delete_status = 500
    n, problems = run(splunk, Acs())[0]
    assert "could not be deleted" in problems


def test_keeps_only_the_versions_read_in_full():
    api = Acs(
        {
            "/access/hec/ipallowlists": Resp(200, {"subnets": ["192.0.2.0/24"]}),
            "/access/hec/ipallowlists-v6": Resp(403, {"message": "forbidden"}),
        }
    )
    (n, problems), out, [k] = run(Splunk(), api)
    assert ["hec", 4] in k["read"] and ["hec", 6] not in k["read"]
    assert out.instance_facts["properties"]["ipAllowlistStatus"]["hec"] == "forbidden"
    assert "hec IPv6: forbidden" in problems


@pytest.mark.parametrize("caps", [(), ("acs_list_ip_allow_list",), ("edit_tokens_own",)])
def test_without_the_capabilities_no_token_is_made(caps):
    splunk = Splunk(caps=caps)
    with pytest.raises(EndpointForbidden):
        run(splunk, Acs())
    assert splunk.writes == []


def test_not_splunk_cloud_is_skipped_without_a_token():
    splunk = Splunk(stack="")
    with pytest.raises(EndpointNotFound):
        run(splunk, Acs())
    assert splunk.writes == []


def test_stack_named_or_from_the_host():
    assert (
        acs.stack_of(Ctx(Splunk(stack=""), "x", Options(acs_stack="other-stack"))) == "other-stack"
    )
    with pytest.raises(ValueError):
        acs.stack_of(Ctx(Splunk(), "x", Options(acs_stack="evil.com/x")))

    class Cloud(Splunk):
        def get(self, path: str, params: Any = None) -> Any:
            if path == acs.SERVER_INFO:
                return {"entry": [{"content": {"host": "acme2.splunkcloud.com"}}]}
            return super().get(path, params)

    assert acs.stack_of(Ctx(Cloud(stack=""), "x", Options())) == "acme2"


def test_only_the_token_writes_are_allowed():
    allowed = publish_allowlist("delvecat", "delvecat_catalog") + token_allowlist()
    check_read_only("POST", "/services/authorization/tokens", allowed)
    check_read_only("DELETE", "/services/authorization/tokens/ana", allowed)
    for method, path in [
        ("POST", "/services/authorization/tokens/ana"),  # changing a token
        ("DELETE", "/services/authorization/tokens"),
        ("DELETE", "/services/authorization/tokens/ana/x"),
        ("POST", "/services/authentication/users/ana"),
        ("GET /services/authorization/tokens", "/x"),
    ]:
        with pytest.raises(WriteAttemptError):
            check_read_only(method, path, allowed)
    # Without the part, no token can be made.
    with pytest.raises(WriteAttemptError):
        check_read_only(
            "POST",
            "/services/authorization/tokens",
            publish_allowlist("delvecat", "delvecat_catalog"),
        )


def test_acs_only_on_admin_splunk_com():
    t = acs.acs_transport("acme", "x")
    try:
        assert str(t._client.base_url).startswith("https://admin.splunk.com/acme/adminconfig/v2")
    finally:
        t.close()


class Kv:
    def __init__(self, status: int = 200) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.status = status

    def request(self, method: str, path: str, **kw: Any) -> Resp:
        self.calls.append((method, path, kw))
        return Resp(self.status)


def test_store_replaces_only_what_was_read_for_this_stack():
    read = {
        "stack": "acme",
        "read": [["hec", 4], ["s2s", 6]],
        "rows": [
            {"feature": "hec", "ipVersion": 4, "subnet": "0.0.0.0/0"},
            {"feature": "hec", "ipVersion": 4, "subnet": "0.0.0.0/0"},  # once
        ],
        "by": "ana",
    }
    kv = Kv()
    assert acs_store.replace(kv, read, "acme-sh", "ana") == 1
    deletes = [c for c in kv.calls if c[0] == "DELETE"]
    assert len(deletes) == 2
    for _, path, kw in deletes:
        assert path == "/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog"
        q = json.loads(kw["params"]["query"])
        # Every delete names the kind, the source, the stack, the feature and the version.
        assert q["kind"] == "cloudIpAllowlist" and q["source"] == "acs" and q["stack"] == "acme-sh"
        assert {"feature", "ipVersion"} <= set(q)
    [(_, path, kw)] = [c for c in kv.calls if c[0] == "POST"]
    assert path.endswith("/batch_save")
    [doc] = json.loads(kw["content"])
    assert (
        doc["_key"] == "ipallow-acs-hec~acme-sh~0.0.0.0_0"
        and doc["source"] == "acs"
        and doc["by"] == "ana"
    )
    # Allowed by the app's own write allow list.
    for m, p, _ in kv.calls:
        check_read_only(m, p, publish_allowlist("delvecat", "delvecat_catalog"))


def test_store_reports_a_refusal():
    with pytest.raises(RuntimeError, match="HTTP 403"):
        acs_store.replace(Kv(403), {"read": [["hec", 4]], "rows": []}, "acme-sh", "ana")
    with pytest.raises(ValueError):
        acs_store.replace(Kv(), {"read": [], "rows": []}, "", "ana")


def test_build_here_hands_the_subnets_over_but_never_bundles_them():
    t = FixtureTransport(FIXTURES / "splunk-9.4-dev")
    kept: list[dict[str, Any]] = []
    api = Acs({"/access/hec/ipallowlists": Resp(200, {"subnets": ["192.0.2.0/24"]})})
    bundle = build_here(
        t,
        instance_id="sh",
        parts={"acsAllowlists"},
        acs_subnets=kept,
        acs_stack="acme",
        acs_transport=api.factory,
    )
    assert kept and kept[0]["rows"] == [
        {"feature": "hec", "ipVersion": 4, "subnet": "192.0.2.0/24"}
    ]
    assert "192.0.2.0" not in json.dumps(bundle)
    assert [m for m, _ in t.writes] == ["POST", "DELETE"]
    # Without the part named: no token, no ACS.
    t2 = FixtureTransport(FIXTURES / "splunk-9.4-dev")
    build_here(t2, instance_id="sh", parts={"apps"}, acs_subnets=[], acs_transport=Acs().factory)
    assert t2.writes == []
    assert not re.search(r"fixture-token-not-a-secret", json.dumps(bundle))


def test_a_missing_ssl_cert_file_is_not_used(monkeypatch, tmp_path):
    """Splunk's Python sets SSL_CERT_FILE to a file it does not ship: the client must
    still be made (with the shipped certificates), and use the file when it is there."""
    import ssl

    import certifi

    from delvecat_ingest.transport import HttpTransport, tls_verify

    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "openssl" / "cert.pem"))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    assert isinstance(tls_verify(True, True), ssl.SSLContext)
    acs.acs_transport("acme", "x").close()  # FileNotFoundError before
    HttpTransport("https://example.invalid", "x").close()
    present = tmp_path / "ca.pem"
    present.write_bytes(Path(certifi.where()).read_bytes())
    monkeypatch.setenv("SSL_CERT_FILE", str(present))
    assert isinstance(tls_verify(True, True), ssl.SSLContext)
    # Not trusting the environment, or verification off or a file named: as given.
    assert tls_verify(True, False) is True
    assert tls_verify(False, True) is False
    assert tls_verify("/x.pem", True) == "/x.pem"


class CloudHost(Splunk):
    def __init__(self, host: str, cloud: str = "", **kw: Any) -> None:
        super().__init__(stack=cloud, **kw)
        self.host = host

    def get(self, path: str, params: Any = None) -> Any:
        if path == acs.SERVER_INFO:
            return {"entry": [{"content": {"host": self.host}}]}
        return super().get(path, params)


UNAUTHENTICATED = (
    "call not properly authenticated. Please refer to https://docs.splunk.com/Documentation/"
    "SplunkCloud/latest/Config/ACSerrormessages?x=1 for general troubleshooting tips."
)


class PerStack(Acs):
    """ACS that takes the token only for one stack name (401 for any other)."""

    def __init__(self, good: str) -> None:
        super().__init__()
        self.good = good
        self.current = ""

    def factory(self, stack: str, token: str) -> PerStack:
        self.made_with.append((stack, token))
        self.current = stack
        return self

    def request(self, method: str, path: str, **kw: Any) -> Resp:
        self.seen.append(f"{self.current}{path}")
        if self.current != self.good:
            return Resp(
                401,
                {
                    "code": "401-unauthorized",
                    "message": UNAUTHENTICATED,
                },
            )
        return Resp(
            200,
            {"subnets": ["192.0.2.0/24"]}
            if path == "/access/hec/ipallowlists"
            else {"subnets": []},
        )


def test_tries_each_stack_name_with_the_same_token():
    splunk = CloudHost("sh-i-0abc123.acme.splunkcloud.com", cloud="acme-tenant")
    assert acs.stack_candidates(Ctx(splunk, "x", Options())) == [
        ("sh-i-0abc123.acme", "host sh-i-0abc123.acme.splunkcloud.com"),
        ("acme", "host sh-i-0abc123.acme.splunkcloud.com"),
        ("acme-tenant", "tenant info"),
    ]
    api = PerStack("acme")
    result, out, [k] = run(splunk, api)
    assert result == 1  # every list read: no problem
    assert [s for s, _ in api.made_with] == ["sh-i-0abc123.acme", "acme"]
    assert len({t for _, t in api.made_with}) == 1  # one token
    assert out.instance_facts["properties"]["acsStack"] == "acme" and k["stack"] == "acme"
    assert len([m for m, _ in methods(splunk)]) == 2  # one POST, one DELETE


def test_says_every_stack_name_tried_and_how_to_name_it():
    splunk = CloudHost("acme.splunkcloud.com", cloud="other")
    n, problems = run(splunk, PerStack("nope"))[0]
    assert n == 0
    assert (
        "acme (from host acme.splunkcloud.com)" in problems
        and "other (from tenant info)" in problems
    )
    assert "acsstack=<stack>" in problems
    # The docs link stays readable (without its query); the token never shows.
    assert (
        "https://docs.splunk.com/Documentation/SplunkCloud/latest/Config/ACSerrormessages for"
        in problems
    )
    assert SECRET not in problems
    assert methods(splunk)[-1] == ("DELETE", "/services/authorization/tokens/ana")
