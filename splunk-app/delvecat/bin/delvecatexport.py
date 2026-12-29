"""| delvecatexport: this stack's published catalog as events, for | collect to write into
an index that this stack's forwarding carries to a main stack (whose Licoryx Delvecat
imports it from there: Build, Export and import, From an index).

    | delvecatexport | collect index=delvecat_exchange

It reads the app's published catalog (with the session of whoever runs it) and
returns a manifest and the catalog, compressed, in parts of 64 KB; collect writes them
(sourcetype stash, not counted against the license). By default it sends this stack's
own instances, not the stacks it imported; instances="a,b" sends those instead, imported
ones too, to relay stacks that cannot reach the main stack themselves, and relay="a,b"
sends this stack's own and those (as a scheduled build with relay= does).

It always sends (the Build page's Send now): a build sends only what changed. What it
sent is noted in the app's lastSent document when whoever runs it may write the app's
collection (catalog publishers), for the Schedule panel to show and verify.
"""

import contextlib
import os
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

import delvecat_log  # noqa: E402
from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    GeneratingCommand,
    Option,
    dispatch,
    validators,
)

from delvecat_ingest.exchange import export_copy, own_instances  # noqa: E402
from delvecat_ingest.kvstore import check_kvstore  # noqa: E402
from delvecat_ingest.publish import Unreadable, read_published  # noqa: E402
from delvecat_ingest.sending import collect_index, save_last_sent, sent_record  # noqa: E402
from delvecat_ingest.transport import HttpTransport, publish_allowlist  # noqa: E402

APP = "delvecat"
COLLECTION = "delvecat_catalog"


@Configuration(distributed=False)
class DelveCatExport(GeneratingCommand):
    # Comma-separated instance ids to send (imported ones too); this stack's own by default.
    instances = Option(require=False, validate=validators.Match("instances", r"^[A-Za-z0-9_, -]*$"))
    # Comma-separated imported instance ids to send with this stack's own (to relay them).
    relay = Option(require=False, validate=validators.Match("relay", r"^[A-Za-z0-9_., -]*$"))

    def generate(self):
        """The rows (_rows), with one line in delvecat.log for the run."""
        info = self._metadata.searchinfo
        began = time.monotonic()
        try:
            rows = list(self._rows())
        except Exception as exc:
            delvecat_log.event(
                "export",
                "failed",
                delvecat_log.ERROR,
                sid=getattr(info, "sid", ""),
                user=getattr(info, "username", ""),
                duration=round(time.monotonic() - began, 2),
                message=str(exc)[:300],
            )
            raise
        delvecat_log.event(
            "export",
            "done",
            sid=getattr(info, "sid", ""),
            user=getattr(info, "username", ""),
            duration=round(time.monotonic() - began, 2),
            rows=len(rows),
        )
        yield from rows

    def _rows(self):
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
        check_kvstore(transport, "Nothing was sent.")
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
        relay = sorted({i.strip() for i in (self.relay or "").split(",") if i.strip()})
        if relay and chosen is not None:
            raise ValueError("Give instances or relay, not both.")
        if relay:
            chosen = own_instances(bundle) | set(relay)
        rows, manifest = export_copy(bundle, chosen)
        self._note(info, host, manifest, relay)
        now = time.time()
        for row in rows:
            yield {"_time": now, **row}

    def _note(self, info, host, manifest, relay):
        """What was sent, in the app's lastSent document: only with a session that may write
        the app's collection (a person without it still sends), and only that collection."""
        writer = HttpTransport(
            info.splunkd_uri,
            info.session_key,
            auth_prefix="Splunk ",
            verify=host not in ("127.0.0.1", "localhost", "::1"),
            trust_env=False,
            timeout=60,
            allowed_writes=publish_allowlist(APP, COLLECTION),
        )
        index = collect_index(getattr(info, "search", ""))
        record = sent_record(
            manifest, index, getattr(info, "username", "") or "", relay=relay, how="export"
        )
        with contextlib.suppress(Exception):  # noted for the page only: the rows still go
            save_last_sent(writer, record, APP, COLLECTION)
        with contextlib.suppress(Exception):
            writer.close()


dispatch(DelveCatExport, sys.argv, sys.stdin, sys.stdout, __name__)
