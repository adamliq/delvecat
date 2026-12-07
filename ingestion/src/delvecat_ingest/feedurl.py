"""A threat or identity feed's URL without what it may carry as credentials."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

# A path segment that may be a key: one naming a key or token, a UUID, or a run of 16 or
# more key characters (letters, digits, + = % ~) with a digit in it: an oinkcode, an API
# key, a hash. Words joined by _ or - ("malware_domains_2024") are not runs.
_KEY_WORD = re.compile(
    r"api[_-]?key|access[_-]?key|license[_-]?key|token|secret|passw|oinkcode", re.I
)
_KEY_RUN = re.compile(r"(?=.*\d)[A-Za-z0-9+=%~]{16,}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
KEY_PLACEHOLDER = "…"


def _path_segment(segment: str) -> str:
    if (
        _KEY_WORD.search(segment)
        or _UUID.search(segment)
        or any(_KEY_RUN.fullmatch(p) for p in re.split(r"[_.-]", segment))
    ):
        return KEY_PLACEHOLDER
    return segment


def source_url(url: str | None) -> str | None:
    """A feed's URL as scheme, host and path only. Feeds take their API key, account or
    signature in the query string (``?username=...&api_key=...``), before the host
    (``user:password@``) or in the path (Emerging Threats Pro:
    ``/<oinkcode>/reputation/...``). Neither the query, the user part nor the fragment is
    kept, and a path segment that looks like a key (a key or token word in it, or 16 or
    more key characters with a digit) is replaced by "…"."""
    if not url:
        return None
    try:
        parts = urlsplit(str(url).strip())
    except ValueError:  # e.g. a malformed IPv6 host: keep nothing rather than all of it
        return None
    host = parts.netloc.rpartition("@")[2]
    path = "/".join(_path_segment(s) for s in parts.path.split("/"))
    return urlunsplit((parts.scheme, host, path, "", "")) or None
