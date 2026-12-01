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
    if isinstance(value, str) and "://" in value:
        if "@" in value:
            value = URL_CREDENTIALS.sub(r"\1", value)
        return URL.sub(lambda m: _clean_query(m.group(0)), value)
    return value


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
