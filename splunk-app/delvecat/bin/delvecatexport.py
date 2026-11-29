"""| delvecatexport: this stack's published catalog as events, for | collect to write into
an index that this stack's forwarding carries to a main stack (whose Licoryx Delvecat
imports it from there: Build, Export and import, From an index).

    | delvecatexport | collect index=delvecat_exchange

It only reads (the app's published catalog, with the session of whoever runs it) and
returns a manifest and the catalog, compressed, in parts of 64 KB; collect writes them
(sourcetype stash, not counted against the license). By default it sends this stack's
own instances, not the stacks it imported; instances="a,b" sends those instead, imported
ones too, to relay stacks that cannot reach the main stack themselves.
"""

import os
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    GeneratingCommand,
    Option,
    dispatch,
    validators,
)

from delvecat_ingest.exchange import export_rows  # noqa: E402
from delvecat_ingest.publish import Unreadable, read_published  # noqa: E402
from delvecat_ingest.transport import HttpTransport  # noqa: E402

APP = "delvecat"
COLLECTION = "delvecat_catalog"


@Configuration(distributed=False)
class DelveCatExport(GeneratingCommand):
    # Comma-separated instance ids to send (imported ones too); this stack's own by default.
    instances = Option(require=False, validate=validators.Match("instances", r"^[A-Za-z0-9_, -]*$"))

    def generate(self):
        info = self._metadata.searchinfo
        host = urlparse(info.splunkd_uri).hostname or ""
        transport = HttpTransport(
            info.splunkd_uri,
            info.session_key,
            auth_prefix="Splunk ",
            verify=host not in ("127.0.0.1", "localhost", "::1"),
            trust_env=False,
            timeout=600,
        )  # read-only: no writes allowed
        try:
            bundle = read_published(transport, APP, COLLECTION, strict=True)
        except Unreadable as exc:
            raise RuntimeError(
                f"The catalog published here cannot be read whole ({exc.reason}): it may be "
                "being replaced, so try again in a minute."
            ) from None
        if bundle is None:
            raise RuntimeError(
                "No catalog is published here yet: build one first (| delvecatbuild)."
            )
        chosen = (
            {i.strip() for i in self.instances.split(",") if i.strip()} if self.instances else None
        )
        now = time.time()
        for row in export_rows(bundle, chosen):
            yield {"_time": now, **row}


dispatch(DelveCatExport, sys.argv, sys.stdin, sys.stdout, __name__)
