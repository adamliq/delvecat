"""| delvecatimport: check an index for newer catalogs of the stacks imported from it (and,
when asked, for new stacks) and import them into the catalog published here, without
building this Splunk. For a main stack ("This Delvecat: Master") that other stacks send
their catalogs to: the app's scheduled import runs it between builds.

    | delvecatimport index=delvecat_exchange [importnew=true] [importhosts="es-sh01,..."]

It runs as the person (or the scheduled report) that starts it, with their session (no
token), reads the index named and the app's published catalog, and writes nothing but the
app's own collection: the catalog, only when a copy was taken, and the "indexImport"
document the Build page shows the last check from. While a build or an import holds the
catalog it does nothing and says so.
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

from delvecat_ingest.exchange import HOST_LIST, INDEX_NAME, import_updates, parse_hosts  # noqa: E402
from delvecat_ingest.transport import HttpTransport, publish_allowlist  # noqa: E402

APP = "delvecat"
COLLECTION = "delvecat_catalog"


@Configuration(distributed=False)
class DelveCatImport(GeneratingCommand):
    # The index other stacks send their catalogs to: always named, never a default, so
    # nothing is read from an index nobody chose.
    index = Option(require=True, validate=validators.Match("index", INDEX_NAME.pattern))
    # Also import the stacks not in the catalog yet sent there (a person's choice: whatever
    # can forward into the index can then add a stack).
    importnew = Option(require=False, validate=validators.Boolean(), default=False)
    # Only from these hosts (comma-separated, as the copies' host field says them); implies
    # importnew.
    importhosts = Option(require=False, validate=validators.Match("importhosts", HOST_LIST.pattern))
    # Seconds a single search of the index may run before it is cancelled; 0 for no limit.
    searchtimeout = Option(
        require=False, validate=validators.Integer(minimum=0, maximum=86400), default=300
    )

    def generate(self):
        info = self._metadata.searchinfo
        if not self.index:
            raise ValueError("Name the index to check: index=<index>. Nothing was read.")
        # Run by the scheduler (the app's scheduled import report): it runs as Splunk's
        # system user, so say "scheduled import" rather than that account's name.
        scheduled = str(info.sid or "").startswith("scheduler_")
        who = "scheduled import" if scheduled else info.username
        host = urlparse(info.splunkd_uri).hostname or ""
        hosts = parse_hosts(self.importhosts)
        transport = HttpTransport(
            info.splunkd_uri,
            info.session_key,
            auth_prefix="Splunk ",
            # splunkd on this machine: its certificate is not issued for 127.0.0.1.
            verify=host not in ("127.0.0.1", "localhost", "::1"),
            trust_env=False,
            timeout=600,
            allowed_writes=publish_allowlist(APP, COLLECTION),
            search_timeout=self.searchtimeout or None,
        )
        result = import_updates(
            transport,
            self.index,
            who,
            import_new=bool(self.importnew),
            new_hosts=hosts,
            sid=info.sid,
            app=APP,
            collection=COLLECTION,
        )
        yield {
            "_time": time.time(),
            "status": result["state"],
            "message": result["message"],
            "index": self.index,
            "added": len(result.get("added") or []),
            "refreshed": len(result.get("refreshed") or []),
            "generation": result.get("generation") or "",
            "problems": sum(1 for r in result.get("reports") or [] if r["status"] == "failed"),
        }


dispatch(DelveCatImport, sys.argv, sys.stdin, sys.stdout, __name__)
