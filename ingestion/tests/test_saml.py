"""SAML configuration as an object, linked to the SAML groups mapped to roles."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from delvecat_ingest.bundle import assemble
from delvecat_ingest.connectors.splunk import access
from delvecat_ingest.connectors.splunk.common import Ctx
from delvecat_ingest.model import ExtractResult
from delvecat_ingest.transport import EndpointNotFound

NOW = datetime(2026, 11, 30, 2, 0, tzinfo=timezone.utc)
CONF = "/servicesNS/nobody/system/configs/conf-authentication"
SECRETS = ("acme.okta.com", "sso-secret-path", "Key-Pass-1!", "never-store-arg", "/opt/certs/idp")

AUTH = [
    ("authentication", {"authType": "SAML", "authSettings": "saml"}),
    (
        "saml",
        {
            "entityId": "splunk-prod",
            "idpSSOUrl": "https://acme.okta.com/app/sso-secret-path/sso/saml",
            "idpSLOUrl": "https://acme.okta.com/logout",
            "idpCertPath": "/opt/certs/idp",
            "sslPassword": "Key-Pass-1!",
            "scriptPath": "SAML_script_okta.py",
            "scriptSecureArguments": "apiKey:never-store-arg",
            "signAuthnRequest": "true",
            "signedAssertion": "true",
            "signatureAlgorithm": "RSA-SHA256",
            "ssoBinding": "HTTPPost",
            "sloBinding": "HTTPPost",
            "nameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            "defaultRoleIfMissing": "user",
            "lockRoleToFullDN": "true",
        },
    ),
    (
        "authenticationResponseAttrMap_SAML",
        {"role": "groups", "realName": "displayName", "mail": "email"},
    ),
    ("roleMap_SAML", {"admin": "okta-admins", "user": "okta-analysts;okta-viewers"}),
    ("userToRoleMap_SAML", {"jane": "admin::Jane::x"}),
]


class Mem:
    def get(self, path, params=None):
        routes = {
            CONF: AUTH,
            "/services/authorization/roles": [("admin", {}), ("user", {})],
            "/services/admin/SAML-groups": [("okta-admins", {"roles": ["admin"]})],
        }
        if path not in routes:
            raise EndpointNotFound(path)
        return {"entry": [{"name": n, "content": c, "acl": {}} for n, c in routes[path]]}


def build():
    out = ExtractResult()
    ctx = Ctx(Mem(), "sh")
    access.extract_roles(ctx, out)
    access.extract_auth_groups(ctx, out)
    b = assemble([{"id": "sh", "name": "sh", "kind": "splunkEnterprise"}], out, NOW)
    return (
        {e["id"]: e for e in b["entities"]},
        {(x["from"], x["to"], x["type"]) for x in b["edges"]},
        b,
    )


def test_saml_configuration_is_an_object_without_addresses_or_secrets():
    by_id, _, b = build()
    saml = by_id["sh:authStrategy:saml"]
    p = saml["properties"]
    assert (p["provider"], p["active"], p["identityProvider"]) == ("SAML", True, "Okta")
    assert (p["signAuthnRequest"], p["signedAssertion"], p["ssoBinding"]) == (
        True,
        True,
        "HTTPPost",
    )
    assert p["singleLogout"] and p["scriptedLookup"] and p["defaultRoleIfMissing"] == "user"
    assert (p["roleAttribute"], p["realNameAttribute"]) == ("groups", "displayName")
    text = json.dumps(b)
    for secret in SECRETS:
        assert secret not in text
    # Not an LDAP strategy: no LDAP TLS warning.
    assert not (saml.get("health") or {}).get("checks")
    assert "sh:authStrategy:userToRoleMap_SAML" not in by_id
    assert "sh:authStrategy:authenticationResponseAttrMap_SAML" not in by_id


def test_saml_groups_belong_to_the_saml_configuration_and_give_roles():
    by_id, edges, _ = build()
    for group, role in (
        ("okta-admins", "admin"),
        ("okta-analysts", "user"),
        ("okta-viewers", "user"),
    ):
        gid = f"sh:authGroup:saml:{group}"
        assert ("sh:authStrategy:saml", gid, "contains") in edges
        assert (gid, f"sh:role:{role}", "memberOf") in edges
