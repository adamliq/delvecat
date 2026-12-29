"""| delvecatbuild: build the Licoryx Delvecat catalog of this Splunk, on demand, and publish
it to the app's KV store collection.

It runs on the search head as the person who starts it (their session, no token),
so the catalog shows what they can see. It reads Splunk over the REST API, as the
command-line delvecat-ingest does, and writes nothing but the app's own collection
(the catalog and the "build" status document the app's Build page shows).
"""

import contextlib
import os
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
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

from delvecat_ingest import acs_store, support  # noqa: E402
from delvecat_ingest.connectors.splunk.acs_allowlists import valid_stack  # noqa: E402
from delvecat_ingest.exchange import (  # noqa: E402
    INDEX_NAME,
    MAX_EXPANDED,
    MAX_PARTS,
    ExchangeError,
    Limits,
    export_copy,
    own_instances,
    parse_hosts,
    wait_for_check,
)
from delvecat_ingest.exchange import refresh as refresh_from_index  # noqa: E402
from delvecat_ingest.inapp import PARTS, build_here, resolve_parts  # noqa: E402
from delvecat_ingest.kvstore import KVStoreNotReady, check_kvstore  # noqa: E402
from delvecat_ingest.publish import (  # noqa: E402
    PublishError,
    Unreadable,
    holder,
    publish_bundle,
    read_published,
    read_status,
    save_doc,
)
from delvecat_ingest.rsyslog import RSYSLOG_PATHS  # noqa: E402
from delvecat_ingest.sending import (  # noqa: E402
    KEEP_ALIVE_DAYS,
    MAX_KEEP_ALIVE,
    collect_index,
    read_last_sent,
    save_last_sent,
    sent_arrived,
    sent_record,
    unchanged_since,
)
from delvecat_ingest.transfer import (  # noqa: E402
    check_versions,
    imports_kept,
    imports_refused,
    read_declined,
    rebuild,
    versions_report,
    without_instances,
)
from delvecat_ingest.transport import (  # noqa: E402
    EndpointNotFound,
    HttpTransport,
    publish_allowlist,
    token_allowlist,
)

APP = "delvecat"
COLLECTION = "delvecat_catalog"
DATA = f"/servicesNS/nobody/{APP}/storage/collections/data/{COLLECTION}"
# A part reports progress only when it starts, and one can run for hours (field
# discovery): the status is updated this often meanwhile, so a live build never looks dead.
HEARTBEAT_SECONDS = 60
# A catalog with under 80% of the current one's objects (not counting fields) is not
# published unasked: a builder who sees less of Splunk easily loses 20-40% of them.
SMALLER = 0.8


class MuchSmaller(RuntimeError):
    pass


class Superseded(RuntimeError):
    """A newer build, or an import, took over (this one was cancelled, or taken for dead)."""


class _Held:
    """The build's hold on the status, as publish_bundle checks one before the switch."""

    def __init__(self, check):
        self.confirm = check

    def take(self):
        pass

    def keep_alive(self):
        pass


def _objects(bundle):
    """Objects other than discovered fields, which come and go with fields=true."""
    return sum(1 for e in bundle["entities"] if e["type"] != "field")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@Configuration(distributed=False)
class DelveCatBuild(GeneratingCommand):
    fields = Option(require=False, validate=validators.Boolean(), default=False)
    usage = Option(require=False, validate=validators.Boolean(), default=True)
    redact = Option(require=False, validate=validators.Set("none", "internal"), default="none")
    instance = Option(require=False, validate=validators.Match("instance", r"^[A-Za-z0-9_-]+$"))
    instancename = Option(require=False)
    # This Delvecat's role and the host name shown with it in the top bar (Build page).
    role = Option(require=False, validate=validators.Set("master", "slave"))
    hostname = Option(
        require=False, validate=validators.Match("hostname", r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
    )
    weburl = Option(require=False, validate=validators.Match("weburl", r"^https?://\S+$"))
    dryrun = Option(require=False, validate=validators.Boolean(), default=False)
    # Publish even if the new catalog is much smaller than the current one.
    replacesmaller = Option(require=False, validate=validators.Boolean(), default=False)
    # Comma-separated parts to run (see inapp.PARTS); all of them when not given.
    parts = Option(require=False, validate=validators.Match("parts", r"^[A-Za-z0-9, ]*$"))
    # Field discovery only in these indexes (comma-separated, * wildcards).
    fieldindexes = Option(
        require=False, validate=validators.Match("fieldindexes", r"^[A-Za-z0-9_*, -]*$")
    )
    # The rsyslog files the rsyslog part reads (comma-separated): only /etc/rsyslog.conf and
    # /etc/rsyslog.d/<name>.conf, * allowed in the name; /etc/rsyslog.d/remote.conf when not
    # given. The part runs only when parts names it.
    rsyslogpaths = Option(
        require=False, validate=validators.Match("rsyslogpaths", RSYSLOG_PATHS.pattern)
    )
    # Add-on settings whose values are kept: "app:setting,setting;app:setting" (the built-in
    # list when not given; "" for none). Never secrets, email addresses or masked values.
    addonsettings = Option(
        require=False,
        validate=validators.Match("addonsettings", r"^[A-Za-z0-9_.:;, -]*$"),
    )
    # Keep instances imported from other stacks (replace only this stack's own part).
    keepimported = Option(require=False, validate=validators.Boolean(), default=True)
    # Refresh the stacks imported from this index with their newest copy (same host only).
    # The exchange's own rule for index names, checked before anything runs.
    importindex = Option(
        require=False, validate=validators.Match("importindex", INDEX_NAME.pattern)
    )
    # With importindex: also import the stacks not in the catalog yet sent there (a person's
    # choice: whatever can forward into the index can then add a stack).
    importnew = Option(require=False, validate=validators.Boolean(), default=False)
    # Only from these hosts (comma-separated host names, as the copies' host field says
    # them); implies importnew. Whatever can forward into the index can name itself any host.
    importhosts = Option(
        require=False,
        validate=validators.Match(
            "importhosts", r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,252}\s*(,\s*|$))*$"
        ),
    )
    # How large a copy in that index may be to be read (parts sent; MB once uncompressed):
    # what forwards into the index cannot make this search hold many GB.
    maxparts = Option(
        require=False, validate=validators.Integer(minimum=1, maximum=1_000_000), default=MAX_PARTS
    )
    maxsize = Option(
        require=False,
        validate=validators.Integer(minimum=1, maximum=100_000),
        default=MAX_EXPANDED // 1_000_000,
    )
    # Return this stack's catalog as events for | collect (to send it to a main stack
    # through an index) instead of the one-row summary.
    send = Option(require=False, validate=validators.Boolean(), default=False)
    # With send: imported stacks to send on too (comma-separated ids), for a stack that
    # relays others that cannot reach the main stack themselves.
    relay = Option(require=False, validate=validators.Match("relay", r"^[A-Za-z0-9_., -]*$"))
    # With send: send even when nothing changed since the last copy sent to that index;
    # otherwise an unchanged catalog is sent again only after keepalive days.
    force = Option(require=False, validate=validators.Boolean(), default=False)
    keepalive = Option(
        require=False,
        validate=validators.Integer(minimum=1, maximum=MAX_KEEP_ALIVE),
        default=KEEP_ALIVE_DAYS,
    )
    # Seconds a single search may run before it is cancelled; 0 for no limit.
    # With parts naming acsAllowlists: the Splunk Cloud stack ACS knows this one by, when
    # neither tenantinfo nor the host name gives it.
    acsstack = Option(
        require=False, validate=validators.Match("acsstack", r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    )
    searchtimeout = Option(
        require=False, validate=validators.Integer(minimum=0, maximum=86400), default=300
    )

    def generate(self):
        """The build (_build), and for a scheduled one that fails a row saying so, rather
        than only an error: the scheduled build report alerts on failures_in_row, as the
        scheduled import does, so a nightly build that keeps failing reaches someone who
        does not open the Build page. Each run is also one line in delvecat.log."""
        info = self._metadata.searchinfo
        scheduled = str(info.sid or "").startswith("scheduler_")
        who = "scheduled build" if scheduled else info.username
        began = time.monotonic()
        self._streak = None  # scheduled builds failed in a row, once the status is read
        try:
            rows = list(self._build())
        except Superseded as exc:
            delvecat_log.event("build", "superseded", sid=info.sid, user=who, message=str(exc))
            raise
        except Exception as exc:
            kv = exc.status if isinstance(exc, KVStoreNotReady) else None
            delvecat_log.event(
                "build",
                "failed",
                delvecat_log.ERROR,
                sid=info.sid,
                user=who,
                duration=round(time.monotonic() - began, 2),
                kvstore=kv,
                # The text the Build page shows too (the status keeps it).
                message=str(exc)[:300],
            )
            if not isinstance(exc, (ValueError, KVStoreNotReady, MuchSmaller)):
                delvecat_log.failure("build", exc, sid=info.sid)
            if not scheduled:
                raise
            with contextlib.suppress(Exception):
                self.write_error("%s", str(exc)[:2000] or type(exc).__name__)
            row = {
                "_time": time.time(),
                "status": "failed",
                # Not known when the status could not be read (the KV store down): one.
                "failures_in_row": self._streak or 1,
                "kvstore": kv or "",
            }
            if not self.send:
                # With send=true the row goes on to | collect, into the index other stacks
                # read: the error's text stays here.
                row["message"] = str(exc)[:2000] or type(exc).__name__
            yield row
            return
        delvecat_log.event(
            "build",
            "done",
            sid=info.sid,
            user=who,
            duration=round(time.monotonic() - began, 2),
            dry_run=int(bool(self.dryrun)) if self.dryrun else None,
            send=int(bool(self.send)) if self.send else None,
        )
        yield from rows

    def _build(self):
        info = self._metadata.searchinfo
        # A site's own Splunk support dates (an air-gapped site's, newer than this version's):
        # local/splunk_support.json beside the app's default/ folder, laid over the shipped table.
        own = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "local",
            "splunk_support.json",
        )
        support.configure(own if os.path.isfile(own) else None)
        # Read it now (also a DELVECAT_SUPPORT_TABLE file): a broken one stops the build
        # with its own error before Splunk is read, not late from inside the health checks.
        support.table()
        # Run by the scheduler (the app's scheduled build report): it runs as Splunk's
        # system user, so say "scheduled build" rather than that account's name.
        scheduled = str(info.sid or "").startswith("scheduler_")
        who = "scheduled build" if scheduled else info.username
        host = urlparse(info.splunkd_uri).hostname or ""
        parts = (
            {p.strip() for p in self.parts.split(",") if p.strip()}
            if self.parts is not None
            else None
        )
        # Reading Splunk Cloud IP allow lists (named in parts only): one 5-minute token for
        # this person's own account, made and deleted by the build (nothing else changes).
        acs = parts is not None and "acsAllowlists" in parts
        if self.acsstack and not valid_stack(self.acsstack):
            raise ValueError("acsstack is not a Splunk Cloud stack name. Nothing was built.")
        transport = HttpTransport(
            info.splunkd_uri,
            info.session_key,
            auth_prefix="Splunk ",
            # splunkd on this machine: its certificate is not issued for 127.0.0.1.
            verify=host not in ("127.0.0.1", "localhost", "::1"),
            trust_env=False,
            timeout=600,
            allowed_writes=publish_allowlist(APP, COLLECTION) + (token_allowlist() if acs else ()),
            search_timeout=self.searchtimeout or None,
        )
        if parts is not None and not parts:
            # parts="" would build (and publish) a catalog of next to nothing.
            raise ValueError(
                "parts names no part: name at least one (see the Build page), or leave "
                "parts out for all of them. Nothing was built."
            )
        hosts = parse_hosts(self.importhosts)
        import_new = bool(self.importnew) or bool(hosts)
        if import_new and not self.importindex:
            raise ValueError(
                f"{'importhosts' if hosts else 'importnew'} adds the new stacks sent to an "
                "index: name it with importindex. Nothing was built."
            )
        # A KV store turned off or not ready: said plainly, before anything is read or claimed.
        check_kvstore(transport)
        began = time.monotonic()
        status = {
            "_key": "build",
            "state": "running",
            "sid": info.sid,
            "user": who,
            "startedAt": _now(),
            "updatedAt": _now(),
            "step": "starting",
            "options": {
                "fields": bool(self.fields),
                "usage": bool(self.usage),
                "redact": self.redact,
                "instance": self.instance,
                "role": self.role or None,
                "hostName": self.hostname or None,
                "parts": sorted(parts) if parts is not None else None,
                # The parts this version offers: the Build page ticks a part added later.
                "offered": sorted(PARTS),
                "searchTimeout": self.searchtimeout,
                "fieldIndexes": self.fieldindexes or None,
                "rsyslogPaths": self.rsyslogpaths or None,
                "importIndex": self.importindex or None,
                "importNew": import_new,
                "importHosts": hosts or None,
                "send": bool(self.send),
                "relay": self._relay() or None,
                "force": bool(self.force),
            },
        }
        self._claim(transport, status)
        last = [0.0]
        lock = threading.Lock()  # one status write at a time: this thread's or the heartbeat's
        stop = threading.Event()
        lost = []  # a newer build or an import took over

        def save():
            if lost:
                raise lost[0]
            last[0] = time.time()
            status["updatedAt"] = _now()
            self._save_own(transport, status)

        def progress(step):
            with lock:
                if lost:
                    raise lost[0]
                status["step"] = step
                status["updatedAt"] = _now()
                if time.time() - last[0] > 2:  # at most one status write every 2 seconds
                    save()

        def check():
            """Still this build's turn (an import may have taken it for dead), right before
            the catalog is switched, whenever the status was last written."""
            with lock:
                save()

        def heartbeat():
            while not stop.wait(HEARTBEAT_SECONDS):
                with lock:
                    if stop.is_set():
                        return
                    try:
                        save()
                    except Superseded as exc:
                        lost.append(exc)
                        return
                    except Exception:  # noqa: BLE001 - the next one may get through
                        pass

        threading.Thread(target=heartbeat, name="delvecatbuild-status", daemon=True).start()
        try:
            progress("reading the published catalog")
            try:
                previous = read_published(transport, APP, COLLECTION, strict=True)
            except Unreadable as exc:
                # Not "nothing published": building on nothing would drop the stacks
                # imported into it, unseen, and the safeguard against a smaller catalog.
                if not self.replacesmaller:
                    raise RuntimeError(
                        f"{exc}: it may be being replaced, so try again in a minute. Nothing "
                        "was published. If it stays so, replacesmaller=true replaces it with "
                        "this stack's catalog alone (stacks imported into it must then be "
                        "imported again)."
                    ) from None
                previous = None
            try:
                published_by = transport.get(f"{DATA}/current").get("publishedBy")
            except EndpointNotFound:
                published_by = None
            acs_read = []  # filled by the acsAllowlists part: never in the bundle
            bundle = build_here(
                transport,
                instance_id=self.instance,
                instance_name=self.instancename,
                web_url=self.weburl,
                fields=bool(self.fields),
                usage=bool(self.usage),
                redact=self.redact,
                previous=previous,
                progress=progress,
                parts=parts,
                field_indexes=self.fieldindexes,
                rsyslog_paths=self.rsyslogpaths,
                addon_settings=self.addonsettings,
                delvecat_role=self.role,
                host_name=self.hostname,
                acs_subnets=acs_read,
                acs_stack=self.acsstack,
            )
            # Instances imported from other stacks (Export and import) stay: this build
            # replaces only this stack's own part of the catalog.
            own = {i["id"] for i in bundle["instances"]}
            imported, not_kept = imports_kept(previous, bundle, bool(self.keepimported))
            # Fields left out (fields=false) are not "seeing less": compare everything else.
            mine = without_instances(previous, imported) if previous and imported else previous
            before = _objects(mine) if mine else 0
            after = _objects(bundle)
            if before and after < before * SMALLER and not self.replacesmaller:
                # Usually a selection of parts, or someone who sees less of Splunk than
                # whoever built it last.
                # Field discovery and rsyslog are not selected by default: a build without
                # them is still a full one.
                some = parts is not None and resolve_parts(parts) | {
                    "fields",
                    "rsyslog",
                } != set(PARTS)
                with lock:
                    status.update(entities=after, previousEntities=before, partial=some)
                why = (
                    "only some parts were selected, and the catalog holds only what they read"
                    if some
                    else (
                        "the scheduled build runs as Splunk's system user and saw less "
                        "than " + (published_by or "the last build")
                        if scheduled
                        else "you may see less of this Splunk than "
                        + (published_by or "whoever built it")
                    )
                )
                filtered = [
                    e["name"]
                    for e in bundle["entities"]
                    if e["type"] == "fieldFilter"
                    and (e.get("properties") or {}).get("appliesToBuilder")
                ]
                if filtered:
                    why += (
                        "; field filters apply to your roles ("
                        + ", ".join(sorted(filtered)[:5])
                        + "), which limit what this build's searches see: exempt one of "
                        "your roles from them"
                    )
                raise MuchSmaller(
                    f"the new catalog has {after:,} objects (not counting fields), "
                    f"the current one {before:,}: {why}. Nothing was published. "
                    "Replace it anyway with replacesmaller=true."
                )
            refreshed = []
            # New stacks (from the allowed hosts): not when the build takes none from others.
            if import_new and not not_kept:
                not_kept = imports_refused(previous, bundle, bool(self.keepimported))
            adding = import_new and not not_kept
            limits = Limits(int(self.maxparts), int(self.maxsize) * 1_000_000)
            # The stacks a person removed or ignored: not added again from the index.
            declined = read_declined(transport, APP, COLLECTION) if adding else {}
            if imported or adding:
                progress("adding the instances imported from other stacks")

                def refresh(kept):
                    progress(
                        f"{'refreshing and adding' if adding else 'refreshing'} the stacks "
                        f"imported from index {self.importindex}"
                    )
                    return refresh_from_index(
                        transport,
                        kept,
                        self.importindex,
                        who,
                        sorted(own)[0],
                        new_hosts=hosts,
                        own_ids=own,
                        import_new=import_new,
                        limits=limits,
                        declined=declined,
                    )

                # Compared with the whole previous catalog: this stack's objects keep their
                # versions, first-seen dates and findings, and the history goes on.
                def versions(kept):
                    # The other stacks' apps, with this stack's Splunkbase catalogue.
                    progress("comparing the imported stacks' apps with Splunkbase")
                    return [versions_report(check_versions(transport, kept), sorted(own)[0])]

                bundle, refreshed = rebuild(
                    previous,
                    bundle,
                    imported,
                    refresh if self.importindex else None,
                    adjust=versions,
                )
            elif self.importindex:
                _, refreshed = refresh_from_index(
                    transport,
                    {"instances": []},
                    self.importindex,
                    who,
                    sorted(own)[0],
                    why_not=not_kept,
                    new_hosts=hosts,
                    own_ids=own,
                    import_new=import_new,
                    limits=limits,
                    declined=declined,
                )
            bundle["ingestionReport"] = [*bundle.get("ingestionReport", []), *refreshed]
            # How long this build has taken so far (the Build page's last build shows it).
            bundle["build"] = {"durationSecs": round(time.monotonic() - began, 2)}
            progress("publishing")
            check()  # stop here if an import took over meanwhile
            pointer = publish_bundle(
                bundle,
                transport,
                APP,
                COLLECTION,
                dry_run=bool(self.dryrun),
                force=True,
                extra={
                    "publishedBy": who,
                    "builtBy": "scheduled build" if scheduled else "delvecatbuild",
                    "sid": info.sid,
                },
                log=lambda m: None,
                hold=_Held(check),
            )
            problems = [r for r in bundle["ingestionReport"] if r["status"] not in ("ok",)]
            if acs_read and not self.dryrun:
                # The subnets ACS gave: kept in the KV store only (never in the catalog).
                progress("keeping the IP allow lists read from ACS")
                for read in acs_read:
                    try:
                        acs_store.replace(transport, read, sorted(own)[0], who, APP, COLLECTION)
                    except Exception as exc:  # the catalog is published: say so, go on
                        problems.append(
                            {
                                "connector": "splunk.acsAllowlists",
                                "status": "error",
                                "message": f"IP allow lists read but not kept: {str(exc)[:300]}",
                            }
                        )
            sending, sent = None, None
            if self.send and not self.dryrun:
                progress("sending the catalog")
                sending, sent = self._plan_send(transport, bundle, who, info, problems)
            with lock:
                stop.set()
                if sent is not None:
                    status["sent"] = sent
                if scheduled:
                    status["scheduledFailuresInRow"] = 0
                status.update(
                    state="done",
                    step="done",
                    finishedAt=_now(),
                    updatedAt=_now(),
                    dryRun=bool(self.dryrun),
                    generation=pointer["generation"],
                    entities=pointer["entities"],
                    edges=pointer["edges"],
                    instance=sorted(own)[0],
                    keptInstances=sorted(imported),
                    problems=[
                        {
                            "connector": r["connector"],
                            "status": r["status"],
                            "message": r.get("message", ""),
                        }
                        for r in problems
                    ][:50],
                )
                self._save_own(transport, status)
        except Superseded:
            raise  # the status belongs to the newer build (or the import) now: leave it alone
        except Exception as exc:
            with lock:
                stop.set()
                if scheduled:
                    status["scheduledFailuresInRow"] = self._streak = (
                        int(status.get("scheduledFailuresInRow") or 0) + 1
                    )
                status.update(
                    state="failed",
                    finishedAt=_now(),
                    updatedAt=_now(),
                    message=str(exc)[:2000],
                    reason="smaller" if isinstance(exc, MuchSmaller) else "error",
                )
                with contextlib.suppress(Exception):  # report the original error, not this one
                    self._save_own(transport, status)
            self.logger.error("delvecatbuild failed: %s", traceback.format_exc())
            raise
        finally:
            stop.set()
        if self.send and not self.dryrun:
            # This stack's own part of what was just published (and the stacks it relays),
            # for | collect; nothing when it is the same as the copy sent last (see
            # _plan_send), so collect writes nothing and the main stack reads nothing again.
            now = time.time()
            for row in sending or []:
                yield {"_time": now, **row}
            return
        yield {
            "_time": time.time(),
            "status": status["state"],
            "instance": status["instance"],
            "entities": status["entities"],
            "edges": status["edges"],
            "generation": status["generation"],
            "dry_run": int(bool(self.dryrun)),
            "problems": len(status["problems"]),
            # The scheduled build report alerts on this (see generate).
            "failures_in_row": 0,
        }

    def _relay(self):
        return sorted({i.strip() for i in (self.relay or "").split(",") if i.strip()})

    def _plan_send(self, transport, bundle, who, info, problems):
        """(The rows to send, what to say of it in the build status.) No rows when the copy
        would be the one sent last (unless force, or that one is keepalive days old). What
        is sent is noted in the app's lastSent document. A problem is added to ``problems``,
        not raised: the catalog is published already."""
        relay = self._relay()
        imported = {i["id"] for i in bundle["instances"]} - own_instances(bundle)
        chosen = own_instances(bundle) | set(relay)
        sent = {"index": collect_index(getattr(info, "search", "")), "relay": relay or None}
        try:
            if unknown := set(relay) - imported:
                raise ExchangeError(
                    f"relay names {', '.join(sorted(unknown))}, which is not a stack imported "
                    "here: only imported stacks are relayed"
                )
            rows, manifest = export_copy(bundle, chosen)
            last = None
            with contextlib.suppress(Exception):  # not known: send
                last = read_last_sent(transport, APP, COLLECTION)
            since = (
                None
                if self.force
                else unchanged_since(last, manifest, sent["index"], None, int(self.keepalive))
            )
            # lastSent is noted before | collect writes the rows: a collect that failed
            # would otherwise hold back every send until the keep-alive. Where the index can
            # be searched here, the copy noted must be in it; elsewhere it is trusted.
            if since and sent_arrived(transport, last) is False:
                since = None
                sent["resent"] = (
                    f"the copy sent {last['sentAt']} is not whole in index {sent['index']}: "
                    "sent again"
                )
            if since:
                # Noted only: the copy sent then is the one the main stack holds.
                with contextlib.suppress(Exception):
                    save_last_sent(
                        transport,
                        {
                            **last,
                            "unchangedAt": manifest["sentAt"],
                            "unchangedRuns": int(last.get("unchangedRuns") or 0) + 1,
                        },
                        APP,
                        COLLECTION,
                    )
                return [], {**sent, "unchanged": True, "lastSentAt": since}
            record = sent_record(manifest, sent["index"], who, relay=relay)
            try:
                save_last_sent(transport, record, APP, COLLECTION)
            except Exception as exc:  # noqa: BLE001 - sent all the same; said in the status
                problems.append(
                    {
                        "connector": "exchange.send",
                        "status": "failed",
                        "message": f"sent, but not noted here: {str(exc)[:300]}",
                    }
                )
            return rows, {
                **sent,
                **{k: record[k] for k in ("generation", "parts", "bytes", "sentAt")},
                **({"forced": True} if self.force else {}),
            }
        except Exception as exc:  # noqa: BLE001 - the catalog is published: say so
            message = f"not sent: {str(exc)[:300]}"
            problems.append({"connector": "exchange.send", "status": "failed", "message": message})
            return [], {**sent, "failed": message}

    def _claim(self, transport, status):
        """One at a time: refuse while another build runs, or an import or a publish from
        outside holds the catalog (the scheduled import's is waited for, a few minutes at
        most). One that died is taken over; a build whose search is reported running never
        is, however long since it last wrote its status."""
        try:
            current = read_status(transport, APP, COLLECTION)
        except Exception as exc:  # noqa: BLE001
            raise PublishError(
                f"cannot use the {COLLECTION} collection: "
                f"you need the delvecat_publisher role ({exc})"
            ) from None
        # Scheduled builds failed in a row so far, carried from build to build (a build by
        # hand neither adds to it nor clears it: it runs as someone else, who may see more).
        with contextlib.suppress(TypeError, ValueError):
            status["scheduledFailuresInRow"] = max(
                0, int((current or {}).get("scheduledFailuresInRow") or 0)
            )
        if (current or {}).get("sid") != status["sid"]:
            # The scheduled import holds the catalog only while it writes what it took: wait
            # for it, so that a scheduled build starting then is not lost until its next run.
            current = wait_for_check(transport, current, APP, COLLECTION)
            if who := holder(transport, current):
                raise RuntimeError(who)
        save_doc(transport, status, APP, COLLECTION)

    @staticmethod
    def _save_own(transport, status):
        """Write the status, unless a newer build (or an import) has claimed it: a cancelled
        search keeps running for a few seconds and must not overwrite the one that replaced
        it. Nor one an import took for ended: it gives the status back marked failed."""
        current = read_status(transport, APP, COLLECTION) or {}
        sid = current.get("sid")
        if sid not in (None, status["sid"]):
            raise Superseded(f"build {status['sid']} was replaced by {sid}; stopping")
        if sid is not None and current.get("state") != "running":
            raise Superseded(f"build {status['sid']} was taken for ended meanwhile; stopping")
        save_doc(transport, status, APP, COLLECTION)


dispatch(DelveCatBuild, sys.argv, sys.stdin, sys.stdout, __name__)
