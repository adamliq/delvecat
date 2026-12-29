"""Copies to send in the exchange tests: these tests send one catalog several times as
newer copies, as two builds a day apart would; but the main stack no longer reads again a
copy whose content it holds (exchange._unchanged). So each copy here differs a little, by
when it was sent, as two builds that saw some change would."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from delvecat_ingest import exchange
from delvecat_ingest.compat import UTC


def export_rows(bundle: dict[str, Any], instances: Any = None, **kwargs: Any) -> list[dict]:
    """exchange.export_rows, of ``bundle`` with its instances' properties noting ``now``."""
    when = (kwargs.get("now") or datetime.now(UTC)).isoformat()
    changed = {
        **bundle,
        "instances": [
            {**i, "properties": {**(i.get("properties") or {}), "builtForTest": when}}
            for i in bundle.get("instances", [])
        ],
    }
    return exchange.export_rows(changed, instances, **kwargs)
