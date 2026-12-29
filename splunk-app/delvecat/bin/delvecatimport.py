"""| delvecatimport: check an index for newer catalogs of the stacks imported from it (and,
when asked, for new stacks) and import them into the catalog published here, without
building this Splunk. For a main stack ("This Delvecat: Master") that other stacks send
their catalogs to: the app's scheduled import runs it between builds.

    | delvecatimport index=delvecat_exchange [importnew=true] [importhosts="es-sh01,..."]
          [maxparts=8192] [maxsize=1500] [budget=600]

It runs as the person (or the scheduled report) that starts it, with their session (no
token), reads the index named and the app's published catalog, and writes nothing but the
app's own collection: the catalog, only when a copy was taken, and the "indexImport"
document the Build page shows the last check from. While a build or an import holds the
catalog it does nothing and says so.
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

from delvecat_ingest.exchange import (  # noqa: E402
    CHECK_BUDGET,
    HOST_LIST,
    INDEX_NAME,
    MAX_EXPANDED,
    MAX_PARTS,
    Limits,
    import_updates,
    parse_hosts,
)
from delvecat_ingest.kvstore import KVStoreNotReady, check_kvstore  # noqa: E402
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
    # How large a copy may be to be read (parts sent; MB once uncompressed): what forwards
    # into the index cannot make this search hold many GB.
    maxparts = Option(
        require=False, validate=validators.Integer(minimum=1, maximum=1_000_000), default=MAX_PARTS
    )
    maxsize = Option(
        require=False,
        validate=validators.Integer(minimum=1, maximum=100_000),
        default=MAX_EXPANDED // 1_000_000,
    )
    # Seconds a single search of the index may run before it is cancelled; 0 for no limit.
    searchtimeout = Option(
        require=False, validate=validators.Integer(minimum=0, maximum=86400), default=300
    )
    # Seconds the check may spend reading copies (0 for no limit): the copies not read by
    # then are taken by the next check, and what was read is imported, so that a check of
    # many stacks does not run past the next one of the schedule.
    budget = Option(
        require=False, validate=validators.Integer(minimum=0, maximum=86400), default=CHECK_BUDGET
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
        began = time.monotonic()
        try:
            # A KV store turned off or not ready: said plainly (the check's row says so).
            check_kvstore(transport, "Nothing was imported.")
            result = import_updates(
                transport,
                self.index,
                who,
                import_new=bool(self.importnew),
                new_hosts=hosts,
                sid=info.sid,
                app=APP,
                collection=COLLECTION,
                limits=Limits(int(self.maxparts), int(self.maxsize) * 1_000_000),
                budget=int(self.budget) or None,
            )
        except Exception as exc:  # noqa: BLE001 - said in the row and as the search's error
            # Still a row: the scheduled report alerts on failures_in_row, and a check that
            # fails the same way every time (the KV store refusing the catalog, say) would
            # otherwise never reach anyone. The error is shown with the search too.
            message = str(exc)[:2000] or type(exc).__name__
            if not isinstance(exc, KVStoreNotReady):
                delvecat_log.failure("import", exc, sid=info.sid)
            with contextlib.suppress(Exception):
                self.write_error("%s", message)
            result = {
                "state": "failed",
                "message": message,
                "failuresInRow": getattr(exc, "failures_in_row", None) or 1,
                "kvstore": exc.status if isinstance(exc, KVStoreNotReady) else None,
            }
        delvecat_log.event(
            "import",
            result["state"],
            delvecat_log.ERROR if result["state"] == "failed" else delvecat_log.INFO,
            sid=info.sid,
            user=who,
            index=self.index,
            duration=round(time.monotonic() - began, 2),
            added=len(result.get("added") or []),
            refreshed=len(result.get("refreshed") or []),
            failures_in_row=result.get("failuresInRow") or None,
            kvstore=result.get("kvstore"),
            message=result["message"][:300] if result["state"] == "failed" else None,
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
            # Checks in a row that failed (the report alerts on these, not on one failure
            # that the next check may clear), and the new stacks that wait for a person.
            "failures_in_row": result.get("failuresInRow") or 0,
            "skipped_in_row": result.get("skippedInRow") or 0,
            "decide": len(result.get("needsDecision") or []),
            # Set when the KV store stopped the check (the report alerts at once when it is
            # turned off or failed: the streak cannot be read then).
            "kvstore": result.get("kvstore") or "",
        }


dispatch(DelveCatImport, sys.argv, sys.stdin, sys.stdout, __name__)
