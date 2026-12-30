"""Apps, users and roles."""

from __future__ import annotations

import contextlib
import dataclasses
import re
from typing import Any

from ...model import ExtractResult, edge, fqn
from ...splunk_rest import as_bool, iter_entries
from ...transport import EndpointForbidden, EndpointNotFound
from .common import Ctx, add_global, content, epoch_to_iso, permissions, ref, split_list

_EMAIL = re.compile(r"<?[^\s<>@,;]+@[^\s<>@,;]+>?")


def _no_email(text: Any) -> str | None:
    """An app's author with any email address left out (names only)."""
    out = _EMAIL.sub("", str(text or "")).strip(" ,;:()[]")
    return out or None


def extract_apps(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, "/services/apps/local"):
        c = content(e)
        add_global(
            ctx,
            out,
            "app",
            e["name"],
            displayName=c.get("label"),
            permissions=permissions(e),
            disabled=as_bool(c.get("disabled", False)),
            description=c.get("description"),
            updatedAt=e.get("updated"),
            properties={
                "version": c.get("version"),
                "author": _no_email(c.get("author")),
                "visible": as_bool(c.get("visible", True)),
                "configured": as_bool(c.get("configured", False)),
            },
        )
        n += 1
    # Objects in etc/system report app "system", which apps/local does not list.
    add_global(
        ctx,
        out,
        "app",
        "system",
        displayName="System (etc/system)",
        description="Splunk's system-level configuration scope.",
        properties={"builtin": True, "visible": False},
    )
    return n + 1


def extract_users(ctx: Ctx, out: ExtractResult) -> int:
    """Users: roles and authentication type. Email addresses are deliberately not collected."""
    n = 0
    for e in iter_entries(ctx.transport, "/services/authentication/users"):
        c = content(e)
        roles = split_list(c.get("roles"))
        ent = add_global(
            ctx,
            out,
            "user",
            e["name"],
            displayName=c.get("realname") or None,
            updatedAt=e.get("updated"),
            properties={
                "roles": roles,
                "authType": c.get("type"),
                "defaultApp": c.get("defaultApp"),
                "locked": as_bool(c.get("locked-out", False)),
            },
        )
        out.refs.extend(ref(ent["id"], "role", r, "memberOf") for r in roles)
        if str(c.get("type") or "").lower() == "splunk":  # a local account
            out.refs.append(ref(ent["id"], "authStrategy", SPLUNK_STRATEGY, "uses"))
        n += 1
    return n


def extract_auth_tokens(ctx: Ctx, out: ExtractResult) -> int:
    """Splunk authentication tokens: who each one is for, when it expires and was last
    used, enabled or not. Splunk never lists a token's value, and neither does Licoryx Delvecat;
    the client address it was last used from is not kept either."""
    n = 0
    for e in iter_entries(ctx.transport, "/services/authorization/tokens"):
        c = content(e)
        claims = c.get("claims") or {}
        user = str(claims.get("sub") or "").strip() or None
        audience = str(claims.get("aud") or "").strip() or None
        roles = claims.get("roles") or []
        issuer = str(claims.get("iss") or "")
        token_id = e["name"]
        ent = add_global(
            ctx,
            out,
            "authToken",
            token_id,
            displayName=f"{audience or 'Token'} ({token_id[:8]})",
            owner=user,
            disabled=str(c.get("status") or "enabled").lower() != "enabled",
            description=audience,
            properties={
                "user": user,
                "audience": audience,
                # "admin from <host id>": who created it.
                "issuedBy": issuer.split(" from ", 1)[0] or None,
                "issuedAt": epoch_to_iso(claims.get("iat")),
                "expiresAt": epoch_to_iso(claims.get("exp")),
                "neverExpires": not epoch_to_iso(claims.get("exp")),
                "notBefore": epoch_to_iso(claims.get("nbr")),
                "lastUsed": epoch_to_iso(c.get("lastUsed")),
                "status": c.get("status") or None,
                "identityProvider": claims.get("idp") or None,
                # ["*"]: the user's own roles; otherwise the token is limited to these.
                "restrictedRoles": None if roles in (["*"], "*", []) else split_list(roles),
            },
        )
        if user:
            out.refs.append(ref(ent["id"], "user", user, "contains", known_is_from=False))
        n += 1
    return n


# authentication.conf stanzas that are not LDAP strategies or role maps.
_AUTH_SPECIAL = {"authentication", "auth-tokens", "cacheTiming", "splunk_auth", "secrets"}


def _is_saml(name: str, c: dict[str, Any]) -> bool:
    return (
        name not in _AUTH_SPECIAL
        and not name.startswith(_MAP_PREFIXES)
        and ("idpSSOUrl" in c or ("entityId" in c and "host" not in c))
    )


# Stanzas mapping groups, users or attributes: not strategies.
_MAP_PREFIXES = ("roleMap_", "userToRoleMap_", "authenticationResponseAttrMap_")

# Splunk's own authentication (local accounts), as a strategy of this name.
SPLUNK_STRATEGY = "Splunk"
# Its password and lockout policy ([splunk_auth] in authentication.conf).
# Property names leave out "password": the catalog drops any property so named.
_PASSWORD_POLICY_INTS = {
    "minPasswordLength": "minLength",
    "minPasswordUppercase": "minUppercase",
    "minPasswordLowercase": "minLowercase",
    "minPasswordDigit": "minDigits",
    "minPasswordSpecial": "minSpecial",
    "expirePasswordDays": "expiryDays",
    "expireAlertDays": "expiryAlertDays",
    "lockoutAttempts": "lockoutAttempts",
    "lockoutThresholdMins": "lockoutThresholdMins",
    "lockoutMins": "lockoutMins",
    "passwordHistoryCount": "historyCount",
}
_PASSWORD_POLICY_BOOLS = {
    "expireUserAccounts": "expireUserAccounts",
    "forceWeakPasswordChange": "forceWeakChange",
    "lockoutUsers": "lockoutUsers",
    "enablePasswordHistory": "historyEnabled",
    "verboseLoginFailMsg": "verboseLoginFailMsg",
}

# Identity providers told by their sign-in address (the address itself is not kept).
_IDP_VENDORS = (
    ("okta.com", "Okta"),
    ("oktapreview.com", "Okta"),
    ("microsoftonline.com", "Microsoft Entra ID"),
    ("windows.net", "Microsoft Entra ID"),
    ("/adfs/", "AD FS"),
    ("pingidentity.com", "Ping Identity"),
    ("pingone.", "Ping Identity"),
    ("onelogin.com", "OneLogin"),
    ("duosecurity.com", "Duo"),
    ("auth0.com", "Auth0"),
    ("google.com", "Google"),
    ("jumpcloud.com", "JumpCloud"),
    ("cyberark", "CyberArk"),
)


def _idp_vendor(*urls: Any) -> str | None:
    for url in urls:
        u = str(url or "").lower()
        for needle, vendor in _IDP_VENDORS:
            if needle in u:
                return vendor
    return None


def _is_ldap(name: str, c: dict[str, Any]) -> bool:
    return (
        name not in _AUTH_SPECIAL
        and not name.startswith(_MAP_PREFIXES)
        and "host" in c
        and any(k in c for k in ("userBaseDN", "groupBaseDN", "userNameAttribute"))
    )


def _int(v: Any) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


_ATTRIBUTE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.;_-]*$")  # "mail", or an OID


def _attribute(v: Any) -> str | None:
    """An LDAP attribute's name; anything else (an address set by mistake) is not kept."""
    name = str(v or "").strip()
    return name if _ATTRIBUTE_NAME.match(name) else None


def _auth_conf(ctx: Ctx) -> dict[str, dict[str, Any]]:
    """authentication.conf by stanza; when the file cannot be listed, its [authentication]
    and [splunk_auth] stanzas. Splunk's list of LDAP strategies adds those the file does not
    give (all of them when it cannot be listed)."""
    base = "/servicesNS/nobody/system/configs/conf-authentication"
    conf: dict[str, dict[str, Any]] = {}
    with contextlib.suppress(EndpointNotFound, EndpointForbidden):
        conf = {e["name"]: content(e) for e in iter_entries(ctx.transport, base)}
    if not conf:
        for stanza in ("authentication", "splunk_auth"):
            with contextlib.suppress(EndpointNotFound, EndpointForbidden):
                for e in iter_entries(ctx.transport, f"{base}/{stanza}"):
                    conf[stanza] = content(e)
    if "splunk_auth" not in conf:
        # The password policy as Settings > Password Policy Management reads it.
        with contextlib.suppress(EndpointNotFound, EndpointForbidden):
            for e in iter_entries(ctx.transport, "/services/admin/Splunk-auth"):
                if e["name"] == "splunk_auth":
                    conf["splunk_auth"] = content(e)
                elif content(e).get("authType") and "authentication" not in conf:
                    conf["authentication"] = {"authType": content(e)["authType"]}
    with contextlib.suppress(EndpointNotFound, EndpointForbidden):
        for e in iter_entries(ctx.transport, "/services/authentication/providers/LDAP"):
            if e["name"] not in conf:
                conf[e["name"]] = {"host": None, "userNameAttribute": None, **content(e)}
    return conf


def _strategies(ctx: Ctx, out: ExtractResult, conf: dict[str, dict[str, Any]]) -> list[str]:
    """How people log in, and each LDAP strategy and SAML configuration as an object. Read
    from authentication.conf, so the LDAP server need not answer. LDAP: kept are port, TLS,
    how users and groups are looked up, limits; never the server's name, bind DN, bind
    password, base DNs, filters. SAML: kept are the bindings, signing, name ID format,
    which attributes give roles and names, the identity provider's vendor; never its
    addresses, certificates, key passwords or script arguments."""
    main = conf.get("authentication") or {}
    active = split_list(main.get("authSettings"))
    info: dict[str, Any] = {}
    if conf:
        info["type"] = main.get("authType") or "Splunk"
        info["providers"] = active
    names = []
    for name, c in conf.items():
        if not _is_ldap(name, c):
            continue
        names.append(name)
        add_global(
            ctx,
            out,
            "authStrategy",
            name,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "provider": "LDAP",
                "active": name in active and str(info.get("type", "")).upper() == "LDAP",
                "order": active.index(name) + 1 if name in active else None,
                "port": _int(c.get("port")),
                "ssl": as_bool(c.get("SSLEnabled", False)),
                "verifyServerCert": as_bool(c.get("sslVerifyServerCert", False)),
                "nestedGroups": as_bool(c.get("nestedGroups", False)),
                "dynamicGroups": bool(c.get("dynamicGroupFilter")) or None,
                "anonymousReferrals": as_bool(c.get("anonymous_referrals", True)),
                "userNameAttribute": c.get("userNameAttribute") or None,
                "realNameAttribute": c.get("realNameAttribute") or None,
                # emailAttribute: the attribute holding addresses, not one. Stored under a
                # key without "email" in it, which redact() drops as personal data.
                "mailAttribute": _attribute(c.get("emailAttribute")),
                "groupNameAttribute": c.get("groupNameAttribute") or None,
                "groupMemberAttribute": c.get("groupMemberAttribute") or None,
                "groupMappingAttribute": c.get("groupMappingAttribute") or None,
                "userFilter": bool(c.get("userBaseFilter")) or None,
                "groupFilter": bool(c.get("groupBaseFilter")) or None,
                "sizeLimit": _int(c.get("sizelimit")),
                "timeLimitSecs": _int(c.get("timelimit")),
                "networkTimeoutSecs": _int(c.get("network_timeout")),
                "pageLimit": _int(c.get("pagelimit")),
                "rangeRetrieval": as_bool(c.get("enableRangeRetrieval", False)),
            },
        )
    for name, c in conf.items():
        if not _is_saml(name, c):
            continue
        names.append(name)
        attrs = (
            conf.get(f"authenticationResponseAttrMap_{name}")
            or conf.get("authenticationResponseAttrMap_SAML")
            or {}
        )
        add_global(
            ctx,
            out,
            "authStrategy",
            name,
            disabled=as_bool(c.get("disabled", False)),
            properties={
                "provider": "SAML",
                "active": name in active and str(info.get("type", "")).upper() == "SAML",
                "order": active.index(name) + 1 if name in active else None,
                # Who signs people in, told by its address; the address is not kept.
                "identityProvider": _idp_vendor(c.get("idpSSOUrl"), c.get("issuerId")),
                "ssoBinding": c.get("ssoBinding") or None,
                "sloBinding": c.get("sloBinding") or None,
                "singleLogout": bool(c.get("idpSLOUrl")) or None,
                "signAuthnRequest": as_bool(c["signAuthnRequest"])
                if "signAuthnRequest" in c
                else None,
                "signedAssertion": as_bool(c["signedAssertion"])
                if "signedAssertion" in c
                else None,
                "signatureAlgorithm": c.get("signatureAlgorithm") or None,
                "nameIdFormat": c.get("nameIdFormat") or None,
                "attributeQuery": bool(c.get("idpAttributeQueryUrl")) or None,
                "scriptedLookup": bool(c.get("scriptPath")) or None,
                "defaultRoleIfMissing": c.get("defaultRoleIfMissing") or None,
                "excludedAutoMappedRoles": split_list(c.get("excludedAutoMappedRoles")) or None,
                "lockRoleToFullDN": as_bool(c["lockRoleToFullDN"])
                if "lockRoleToFullDN" in c
                else None,
                "assertionTimeSkewSecs": _int(c.get("assertionTimeSkew")),
                # Which assertion attributes give the roles, real name and address.
                "roleAttribute": _attribute(attrs.get("role")),
                "realNameAttribute": _attribute(attrs.get("realName")),
                "mailAttribute": _attribute(attrs.get("mail")),
            },
        )
    if conf and SPLUNK_STRATEGY not in names:
        _splunk_strategy(ctx, out, conf, info)
    if names:  # kept on the instance too, for older readers of the catalog
        info["ldapStrategies"] = [
            {
                "name": n,
                "ssl": as_bool(conf[n].get("SSLEnabled", False)),
                "disabled": as_bool(conf[n].get("disabled", False)),
            }
            for n in names
            if _is_ldap(n, conf[n])
        ]
    if info:
        out.instance_facts.setdefault("properties", {})["authentication"] = {
            k: v for k, v in info.items() if v not in (None, [])
        }
    return names


def _splunk_strategy(
    ctx: Ctx, out: ExtractResult, conf: dict[str, dict[str, Any]], info: dict[str, Any]
) -> None:
    """Splunk's own authentication (local accounts) as a strategy: in use when the
    authentication type is Splunk, and always there for local accounts; its password and
    lockout policy ([splunk_auth]). Passwords and their hashes are never read."""
    sp = conf.get("splunk_auth") or {}
    props: dict[str, Any] = {
        "provider": "Splunk",
        "active": str(info.get("type") or "Splunk").lower() == "splunk",
        "localAccounts": True,
    }
    for key, prop in _PASSWORD_POLICY_INTS.items():
        props[prop] = _int(sp.get(key))
    for key, prop in _PASSWORD_POLICY_BOOLS.items():
        props[prop] = as_bool(sp[key]) if key in sp else None
    # Every login takes at least this long (seconds), so its time tells nothing.
    with contextlib.suppress(TypeError, ValueError):
        props["constantLoginTimeSecs"] = (
            float(sp["constantLoginTime"]) if "constantLoginTime" in sp else None
        )
    add_global(
        ctx,
        out,
        "authStrategy",
        SPLUNK_STRATEGY,
        displayName="Splunk authentication",
        disabled=False,
        properties={k: v for k, v in props.items() if v is not None},
    )


def _role_maps(conf: dict[str, dict[str, Any]]) -> dict[tuple[str, str | None, str], list[str]]:
    """(provider, strategy, group) -> roles, from the roleMap_<strategy> stanzas."""
    out: dict[tuple[str, str | None, str], list[str]] = {}
    for name, c in conf.items():
        if not name.startswith("roleMap_"):
            continue
        strategy = name[len("roleMap_") :]
        provider, strat = ("SAML", None) if strategy.upper() == "SAML" else ("LDAP", strategy)
        for role, groups in c.items():
            if role == "disabled" or role.startswith("eai:") or not isinstance(groups, str):
                continue
            for g in (x.strip() for x in groups.split(";")):
                if g:
                    out.setdefault((provider, strat, g), []).append(role)
    return out


def extract_auth_groups(ctx: Ctx, out: ExtractResult) -> int | tuple[int, str]:
    """LDAP strategies and SAML configuration, and identity-provider groups mapped to Splunk
    roles (SAML and LDAP), each linked to the strategy or SAML configuration it comes from:
    whoever is in the group gets the roles. The mapping comes from authentication.conf
    (``roleMap_<strategy>``), so it is complete even when the LDAP server does not answer;
    Splunk's group lists add each group's type and how many members it has (counted, never
    listed: they are people's DNs) and show mapped groups the directory does not have."""
    conf = _auth_conf(ctx)
    strategies = set(_strategies(ctx, out, conf))
    # The SAML configuration its groups belong to: the active one, else the only one.
    saml_names = [n for n in strategies if _is_saml(n, conf.get(n) or {})]
    active = split_list((conf.get("authentication") or {}).get("authSettings"))
    saml = next(
        (n for n in active if n in saml_names), saml_names[0] if len(saml_names) == 1 else None
    )
    strategies -= set(saml_names)
    mapped = _role_maps(conf)
    seen: dict[tuple[str, str | None, str], dict[str, Any]] = {}
    unreachable: list[str] = []
    listed: set[str] = set()  # providers whose group list was read
    for provider, path in (
        ("SAML", "/services/admin/SAML-groups"),
        ("LDAP", "/services/admin/LDAP-groups"),
    ):
        try:
            entries = list(iter_entries(ctx.transport, path))
        except (EndpointNotFound, EndpointForbidden):
            continue  # not configured, or not visible to this account
        except Exception:  # noqa: BLE001 - Splunk answers 500 when LDAP is unreachable
            unreachable.append(provider)
            continue
        listed.add(provider)
        for e in entries:
            c = content(e)
            strategy = c.get("strategy") or None
            seen[(provider, strategy if provider == "LDAP" else None, e["name"])] = c
    # LDAP strategies only the group list names (authentication.conf and the strategy
    # list not readable): known by name, whether in use and in which order.
    main = conf.get("authentication") or {}
    ldap_on = str(main.get("authType") or "").upper() == "LDAP"
    for strat in sorted({s for p, s, _ in seen if p == "LDAP" and s} - strategies):
        add_global(
            ctx,
            out,
            "authStrategy",
            strat,
            properties={
                "provider": "LDAP",
                "active": (strat in active and ldap_on) if main else None,
                "order": active.index(strat) + 1 if strat in active else None,
                "knownFrom": "LDAP groups",
            },
        )
        strategies.add(strat)
    n = 0
    keys = sorted(set(mapped) | set(seen), key=lambda k: (k[0], k[1] or "", k[2]))
    for provider, strategy, name in keys:
        c = seen.get((provider, strategy, name)) or {}
        roles = sorted(
            set(mapped.get((provider, strategy, name), [])) | set(split_list(c.get("roles")))
        )
        members = c.get("users")
        in_directory = None
        if provider == "LDAP" and provider in listed:
            in_directory = (provider, strategy, name) in seen
        ent = add_global(
            ctx,
            out,
            "authGroup",
            f"{provider.lower()}:{strategy + ':' if strategy else ''}{name}",
            displayName=name,
            properties={
                "provider": provider,
                "group": name,
                "strategy": strategy,
                "groupType": c.get("type") or None,
                "roles": roles,
                "memberCount": len(members) if isinstance(members, list) else None,
                "foundInDirectory": in_directory,
            },
        )
        out.refs.extend(ref(ent["id"], "role", r, "memberOf") for r in roles)
        if strategy and strategy in strategies:
            out.edges.append(
                edge(fqn(ctx.instance, "authStrategy", strategy), ent["id"], "contains")
            )
        elif provider == "SAML" and saml:
            out.edges.append(edge(fqn(ctx.instance, "authStrategy", saml), ent["id"], "contains"))
        n += 1
    if unreachable:
        return n, (
            f"{' and '.join(unreachable)} group lists not readable (LDAP server not reachable?): "
            "mappings come from authentication.conf; member counts are missing"
        )
    return n


def extract_roles(ctx: Ctx, out: ExtractResult) -> int:
    n = 0
    for e in iter_entries(ctx.transport, "/services/authorization/roles"):
        c = content(e)
        allowed = split_list(c.get("srchIndexesAllowed"))
        imported = split_list(c.get("imported_roles"))
        capabilities = split_list(c.get("capabilities"))
        ent = add_global(
            ctx,
            out,
            "role",
            e["name"],
            updatedAt=e.get("updated"),
            properties={
                "importedRoles": imported,
                "capabilities": capabilities,
                "importedCapabilities": split_list(c.get("imported_capabilities")),
                "srchIndexesAllowed": allowed,
                "srchIndexesDefault": split_list(c.get("srchIndexesDefault")),
                "importedSrchIndexesAllowed": split_list(c.get("imported_srchIndexesAllowed")),
                # Indexes the role may not search, its own and inherited (Splunk 9.3+):
                # they win over allowed ones (access.drop_disallowed).
                "srchIndexesDisallowed": split_list(c.get("srchIndexesDisallowed")),
                "importedSrchIndexesDisallowed": split_list(
                    c.get("imported_srchIndexesDisallowed")
                ),
                "srchFilter": c.get("srchFilter") or None,
                "srchTimeWin": c.get("srchTimeWin"),
                "srchJobsQuota": c.get("srchJobsQuota"),
                "srchDiskQuota": c.get("srchDiskQuota"),
                "defaultApp": c.get("defaultApp") or None,
                # A workload_pool on the role, read only where the roles endpoint gives
                # one: authorize.conf documents no such setting in 9.x (roles are placed
                # by role= terms in workload rules), so on most stacks this stays unset.
                "workloadPool": str(c.get("workload_pool") or "").strip() or None,
            },
        )
        # Effective access: the role's own patterns, then those only inherited from imported
        # roles (marked "inherited"; an index both reach keeps the role's own grant, which
        # comes first). "federated:..." patterns grant federated indexes, not indexes.
        own = sorted(set(allowed))
        inherited = sorted(set(split_list(c.get("imported_srchIndexesAllowed"))) - set(own))
        for patterns, origin in ((own, "config"), (inherited, "inherited")):
            for p in patterns:
                r = ref(
                    ent["id"],
                    "federatedIndex" if p.startswith("federated:") else "index",
                    p,
                    "grantsAccess",
                    pattern=True,
                )
                out.refs.append(dataclasses.replace(r, origin=origin))
        out.refs.extend(ref(ent["id"], "role", r, "inherits") for r in imported)
        n += 1
    return n


def _denied(role: dict[str, Any]) -> list[str]:
    p = role.get("properties") or {}
    return [
        x.lower()
        for x in [
            *(p.get("srchIndexesDisallowed") or []),
            *(p.get("importedSrchIndexesDisallowed") or []),
        ]
        if isinstance(x, str) and x
    ]


def drop_disallowed(
    entities: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The relationships without a role's grants to indexes it may not search
    (srchIndexesDisallowed, its own or inherited: they win over allowed patterns)."""
    import fnmatch

    denied = {e["id"]: d for e in entities if e["type"] == "role" and (d := _denied(e))}
    if not denied:
        return edges
    names = {
        e["id"]: e["name"].lower() for e in entities if e["type"] in ("index", "federatedIndex")
    }
    return [
        x
        for x in edges
        if not (
            x["type"] == "grantsAccess"
            and x["from"] in denied
            and x["to"] in names
            and any(fnmatch.fnmatchcase(names[x["to"]], p) for p in denied[x["from"]])
        )
    ]
