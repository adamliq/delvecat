"""Text with characters a reader cannot see: control characters, format characters
(zero-width spaces and joiners, direction overrides and isolates, the byte order mark)
and line or paragraph separators. Worked out from Unicode's character categories, so
no list of code points has to be kept up to date."""

from __future__ import annotations

import unicodedata

_HIDDEN = frozenset({"Cc", "Cf", "Zl", "Zp"})


def has_hidden_chars(text: str) -> bool:
    """True when ``text`` holds a character a reader cannot see (or that changes how the
    rest is shown)."""
    return any(unicodedata.category(c) in _HIDDEN for c in text)
