"""Keep credentials out of what Licoryx Delvecat writes: drop them (and email addresses)
before anything reaches a bundle or fixture, and check tokens before they go into a
request header (an HTTP library refusing a header quotes it, token and all, in its error).
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(
    r"(passw(or)?d|secret|token|api[_-]?key|credential|private[_-]?key|auth[_-]?header|"
    r"clear_password|ph-auth|e-?mail|^username$)",
    re.IGNORECASE,
)


# scheme://user:password@host → scheme://host
URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@")

# What tokens are made of (JWTs, Splunk session keys, SOAR and UBA keys): visible ASCII.
TOKEN_CHARS = re.compile(r"[!-~]+")


def redact(value: Any) -> Any:
    """Recursively remove keys whose name looks like it holds a secret, and strip
    credentials embedded in URLs."""
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items() if not SENSITIVE_KEY.search(str(k))}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str) and "@" in value and "://" in value:
        return URL_CREDENTIALS.sub(r"\1", value)
    return value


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
