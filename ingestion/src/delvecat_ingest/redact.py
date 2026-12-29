"""Keep credentials out of what Licoryx Delvecat writes: drop them (and email addresses)
before anything reaches a bundle or fixture, and check tokens before they go into a
request header (an HTTP library refusing a header quotes it, token and all, in its error).
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(
    r"(passw(or)?d|secret|token|api[_-]?key|credential|private[_-]?key|auth[_-]?header|"
    r"clear_password|ph-auth|e-?mail|^username$|pwd|^pass$|pass_?phrase|pass4symmkey)",
    re.IGNORECASE,
)


# scheme://user:password@host → scheme://host
URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@")

# A web URL in a value, and the query parameters that carry a credential or who someone is
# (?api_key=...&username=...): those are left out, the rest of the URL kept as written.
URL = re.compile(r"(?i)\b(?:https?|ftps?|wss?)://[^\s\"'<>]+")
SECRET_PARAM = re.compile(
    r"(?i)^(?:key|sig|signature|auth|authorization|pwd|pass|session(?:id)?|"
    r"user(?:name)?|login|e-?mail|mail|"
    r"[a-z0-9_.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|access[_-]?key|credential|"
    r"private[_-]?key|session[_-]?key))$"
)

# Words that can start a credential in text: a string with none of them is not looked at
# again (redact sees every string of every object; substring tests are much quicker than
# a regex here).
_CREDENTIAL_HINTS = ("bearer", "basic", "splunk", "token", "key", "secret")
# Credential words whose literal values are masked wherever they are written, SPL
# included. Passwords are not: "password=*" and the like filter on the field in many
# detections, so a literal one in a search is reported by the secretInSearch check instead.
MASKED_WORDS = (
    r"(?i)secret|client[_-]?secret|token|auth[_-]?token|access[_-]?token|"
    r"api[_-]?key|apikey|access[_-]?key"
)

# What tokens are made of (JWTs, Splunk session keys, SOAR and UBA keys): visible ASCII.
TOKEN_CHARS = re.compile(r"[!-~]+")


def _addon_settings(value: Any) -> Any:
    """An add-on's kept settings (Options.addon_settings, asked for by name): as anywhere
    else, except that a ``username`` is kept (the build has already left out email
    addresses); every other key named like a secret still goes."""
    if not isinstance(value, dict):
        return redact(value)
    return {
        k: redact(v)
        for k, v in value.items()
        if str(k).lower() == "username" or not SENSITIVE_KEY.search(str(k))
    }


def redact(value: Any) -> Any:
    """Recursively remove keys whose name looks like it holds a secret, and strip
    credentials embedded in URLs (before the host or in the query string)."""
    if isinstance(value, dict):
        return {
            k: (_addon_settings(v) if k == "addOnSettings" else redact(v))
            for k, v in value.items()
            if not SENSITIVE_KEY.search(str(k))
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        if "://" in value:
            if "@" in value:
                value = URL_CREDENTIALS.sub(r"\1", value)
            value = URL.sub(lambda m: _clean_query(m.group(0)), value)
            value = mask_webhooks(value)
        # 14: the shortest text that can hold a masked secret ("token=" and 8 characters).
        if len(value) >= 14 and _hinted(value):
            value = _mask_credentials(value)
    return value


def _hinted(text: str) -> bool:
    low = text.lower()
    return any(w in low for w in _CREDENTIAL_HINTS)


def _mask_credentials(text: str) -> str:
    """``text`` with authorization header values (Bearer, Basic, Splunk) and literal
    tokens, keys and secrets (``token=...``, ``api_key="..."``) replaced by <redacted>;
    filters such as ``token=*`` and ``api_key=$key$`` stay."""
    from .connectors.splunk.security import literal_secret, mask_auth_headers, mask_literal_secrets

    def prefixed(m: re.Match[str]) -> str:
        if not literal_secret(m.group(3)):
            return m.group(0)
        v = m.group(3)
        q = v[0] if v[:1] in "\"'" and v[-1:] == v[:1] and len(v) > 1 else ""
        return f"{m.group(1)}{m.group(2)}{q}<redacted>{q}"

    out = mask_literal_secrets(mask_auth_headers(text), MASKED_WORDS)
    return _PREFIXED_SECRET.sub(prefixed, out) if ("_" in out or "-" in out) else out


# A credential word with a prefix (hec_token=..., X-Splunk-Token: ...), which the plain
# word list does not reach: its literal value is masked the same way.
_PREFIXED_SECRET = re.compile(
    r"(?i)(?<![\w.-])((?:[a-z0-9]+[_-])+(?:token|secret|api[_-]?key|access[_-]?key))"
    r"(\s*(?<![=!<>])[=:](?![=~])\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s\"',;()|\[\]]+)(?!\s*\()"
)


# Hosts of chat and webhook services whose URL is itself the credential.
_WEBHOOK_HINT = re.compile(
    r"(?i)hooks\.slack\.com|webhook\.office\.com|outlook\.office\.com|discord"
)


def mask_webhooks(text: str) -> str:
    """``text`` with each chat webhook URL (Slack, Teams, Discord: anyone holding one can
    post to the channel) replaced by ``<url>``."""
    if not _WEBHOOK_HINT.search(text):
        return text
    from .connectors.soar import webhook_url

    return URL.sub(lambda m: "<url>" if webhook_url(m.group(0)) else m.group(0), text)


def _clean_query(url: str) -> str:
    """``url`` without the query parameters that carry a credential, exactly as written
    otherwise. A regular expression that matches URLs (a field extraction's) is no URL:
    left alone."""
    if "\\" in url or "(?" in url:
        return url
    base, mark, rest = url.partition("?")
    query, hash_, fragment = rest.partition("#")
    params = [p for p in query.split("&") if p]
    kept = [p for p in params if not SECRET_PARAM.match(p.split("=", 1)[0])]
    if not mark or len(kept) == len(params):
        return url
    return base + (f"?{'&'.join(kept)}" if kept else "") + hash_ + fragment


def clean_token(token: str, what: str = "The token") -> str:
    """``token`` without the whitespace around it (a token file saved with Windows line
    endings ends in a carriage return). Raises ValueError if anything else in it cannot be
    part of a token; the message never contains the token."""
    token = token.strip()
    if token and not TOKEN_CHARS.fullmatch(token):
        raise ValueError(
            f"{what} has a character no token has (a line break, a space or a "
            "non-ASCII character inside it): copy it again."
        )
    return token


def hide(text: str, secret: str, mark: str = "***") -> str:
    """``text`` with ``secret`` replaced by ``mark``, also where it is quoted the way
    Python shows strings and bytes (error messages quote header values so)."""
    if not secret:
        return text
    forms = {secret, repr(secret)[1:-1], repr(secret.encode("utf-8", "replace"))[2:-1]}
    for form in sorted(forms, key=len, reverse=True):
        if form:
            text = text.replace(form, mark)
    return text
