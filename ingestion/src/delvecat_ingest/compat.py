"""Python 3.9 compatibility (Splunk 9.x bundles Python 3.9; the app runs on it)."""

import re
from datetime import datetime, timezone

UTC = timezone.utc  # datetime.UTC is new in Python 3.11

_OFFSET = re.compile(r"([+-])(\d{2}):?(\d{2})$")


def parse_iso(text: str) -> datetime:
    """``datetime.fromisoformat``, also reading what Python 3.9 and 3.10 do not: "Z" for
    UTC, and offsets without a colon (Splunk writes times as ``...+0000``)."""
    s = str(text).strip()
    if s[-1:] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    elif "T" in s or " " in s:  # a time, not a date alone ("2026-11-06" has no offset)
        s = _OFFSET.sub(r"\1\2:\3", s)
    return datetime.fromisoformat(s)
