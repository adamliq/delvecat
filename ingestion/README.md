# delvecat-ingest

Read-only extractor that turns Splunk metadata into a Licoryx Delvecat catalog bundle.

```bash
uv sync
uv run delvecat-ingest extractors            # list extractors

# From recorded responses (no Splunk needed)
uv run delvecat-ingest build --fixtures tests/fixtures/splunk-9.4-dev --instance acme --out catalog.json

# From a live Splunk Enterprise or Cloud search head (token in DELVECAT_SPLUNK_TOKEN)
uv run delvecat-ingest build --url https://splunk.example.com:8089 --instance prod \
    --previous catalog/ --shard --out catalog/

# Splunk Cloud: also read the Admin Config Service (token in DELVECAT_ACS_TOKEN)
uv run delvecat-ingest build --url https://acme.splunkcloud.com:8089 --instance acme \
    --acs-stack acme --out catalog.json

uv run delvecat-ingest validate catalog/
```

Useful options:

| Option | Purpose |
|---|---|
| `--previous PATH` | previous bundle; adds per-entity versions and a change summary |
| `--shard` | write a directory: `catalog.json` manifest + per-type shards |
| | Catalog files (single file, shards, published copies, exports) store relationships compactly as an `edgeTable` (schema 0.2.0): each object id once, four numbers per relationship. Every reader expands it back to `edges`; older versions refuse 0.2 files instead of showing a catalog without relationships |
| `--fields` | sample events per sourcetype to discover fields (`--max-field-sourcetypes`) |
| `--inventory-window` | time range for observed sourcetypes/hosts/sources (default `-7d`) |
| `--max-hosts`, `--max-sources` | hosts and sources kept, those with the most events (default 5,000 each; the build says when the limit was reached) |
| `--max-hosts-per-sourcetype` | hosts linked to each sourcetype, those that sent it the most events (default 500; `0` for none) |
| `--only a,b` | run selected platform extractors (product connectors are skipped unless `--products` is given) |
| `--products` | `deploymentServer,dbConnect,stream,enterpriseSecurity,splunkbase`, `all` (default) or `none`; each is skipped when not installed. `splunkbase` reads the Splunkbase Version Catalog app's `splunkbase_catalog` collection and matches it to installed apps by folder name |
| `--deployment-apps-dir` | the Deployment Server's deployment-apps folder, to catalogue the inputs and output groups each app pushes (every input kind, add-on inputs by setting name only with the account they name, never a HEC token; inputs feed the groups their `_TCP_ROUTING` names, else their app's default group). Built in Splunk on a Deployment Server, its own folder is read without this (`repositoryLocation` in serverclass.conf, else `$SPLUNK_HOME/etc/deployment-apps`). The instance records the repository location and the folder read (`deploymentServer`). From each app it also keeps what app.conf says (version, label, description, author with no email, Splunkbase package id, build, whether clients install it enabled, reload triggers), its app.manifest (id, version, license, the Splunk versions, deployments and workloads it is for, the apps it needs), which .conf files it has and which are changed in local/, its scripts and lookup files by name, and from its own configuration a deployment server it sends clients to (deploymentclient.conf), a throughput limit (limits.conf), the sourcetypes it parses on the forwarder (props.conf, event breakers) and its transforms; never the values of other settings. Findings: a scripted input whose script the app lacks, and an app whose manifest is not for forwarders deployed to clients. It is also the only source of the apps' versions (`[launcher]` or `[id]` version in their app.conf): Splunk's REST API gives a checksum and a size, no version. Without the folder the build report says so (`deploymentServer.appVersions`) |
| `--rsyslog` | read this machine's rsyslog configuration, `/etc/rsyslog.d/remote.conf` (off by default; see [rsyslog configuration](#rsyslog-configuration)). With `--fixtures`, the recorded machine's copy (`__files__/etc/rsyslog.d/remote.conf`) |
| `--rsyslog-config PATH[=AS]` | an rsyslog file to read instead, from this machine's disk (repeatable; implies `--rsyslog`). A `*` in the file name reads every match in rsyslog's order. `=AS` records a copied file under the path it has on the syslog server: `remote.conf=/etc/rsyslog.d/remote.conf`. Without `--url` or `--fixtures` the build reads only these files. With them, the files count as that Splunk instance's machine's own: for copies from another syslog server, build from the files alone and combine the two catalogs |
| `--server-name NAME` | in a build with only rsyslog files: the syslog server's name as Splunk and deployment clients know it (default: this machine's host name) |
| `--record DIR` | save every response as replayable fixtures (secrets and emails removed) |
| `--support-table FILE` | Splunk end-of-support dates (JSON, the shape of the shipped `splunk_support.json`: `asOf`, then `enterprise` and `universalForwarder` mapping major.minor to YYYY-MM-DD) laid over the shipped table, version by version; also `DELVECAT_SUPPORT_TABLE`. The `versionEndOfSupport` check warns within 180 days of a release's end of support (`supportEndsWarningDays`) and is critical after it, on the platform object, Splunk servers, forwarders and deployment clients (not Splunk Cloud stacks). The health report carries the table used |
| `--no-usage` | skip the usage and health searches over `_audit` and `_internal` |
| `--usage-window` / `--health-window` | time ranges for usage (default `-30d`) and scheduler/parsing checks (`-7d`) |
| `--search-concurrency N` | usage and health searches run at once (default 2; 1 runs them one after another). The catalog is the same either way; Splunk queues searches past the role's search quota |
| `--strict` | exit 3 if any extractor failed |

## Lineage

Every bundle includes lineage derived from SPL in saved searches, dashboards,
eventtypes, macros, data models and workflow actions (no extra Splunk calls).
Objects that reference something missing or not shared get
`entity.lineage.unresolved`; searches without an index get
`entity.lineage.implicitIndex`.

Names are matched as Splunk matches them: index, sourcetype, source and host
values in any case (`index=Web` reads the index `web`, wildcards too, with `*`
still not reaching `_` indexes); of macros, lookups and eventtypes of one name in
the search's app, the owner's private one before the app's, then a globally
shared one. Eval macros (`iseval = 1`) are read by their result: a quoted string
(or strings joined with `.`), or each string branch of `if()` / `case()` as
alternatives; an eval macro whose result is only known at run time makes the
search dynamic, not `implicitIndex`. `| sendalert <action>` triggers the action
and, for `risk` and `notable`, writes `param.index` (default `risk` / `notable`),
as the configured `action.<name>` does; `| union datamodel:X savedsearch:Y`
reads each dataset as `| from` does; `| mcatalog ... WHERE index=x` reads the
index; `| datamodel M D flat summariesonly=true` counts for `summariesOnly`. A
saved search with `action.summary_index = 1` writes its summary index even when
`actions` does not list it.

A Splunk user `owns` each knowledge object (an object in an app) whose owner it
is, when the catalog has that user on the same stack; objects owned by `nobody`,
`system` or `splunk-system-user` get no such link. A user's page lists what it
owns, and an object's page who owns it (*Owned by*); in Cypher,
`MATCH (u:user)-[:owns]->(s:savedSearch) RETURN u.name, count(s)`.

## Products

| Connector | Source | Notes |
|---|---|---|
| Deployment Server | `deployment/server/{serverclasses,applications,clients}`, `configs/conf-serverclass`, `deployment/client` and `configs/conf-deploymentclient` (second tier), optional deployment-apps folder | verified against Splunk 9.4 with a real universal forwarder |
| DB Connect | `configs/conf-{identities,db_connections,db_inputs,db_outputs,db_lookups}` in `splunk_app_db_connect`; run status from `index=_internal sourcetype=dbx_job_metrics` | identity user names and passwords are never collected; a custom JDBC URL keeps only its server, port and database (the URL itself is never stored); outputs keep their field → column mappings; each database server the connections reach (by host) is a `dbServer` (ports, database types, how many connections), which each connection `uses`; the public profile pseudonymises its name like a host's and drops its host and ports; checks: missing or disabled identity or connection (critical), failed runs, enabled jobs with no run. Tested against DB Connect's configuration format on Splunk 10.4 with real PostgreSQL and MySQL; the job-metrics field names (`input_name`, `output_name`, `status`, `read_count`, `write_count`, `error_count`) follow DB Connect 3's health dashboard and were not checked against a running DB Connect |
| Enterprise Security | saved searches (`action.correlationsearch.*`, `action.escu.*`), `alerts/alert_actions`, `configs/conf-inputs` (`threatlist://`, `identity_manager://`), `configs/conf-analyticstories`; TIM Cloud (ES 8.5+): `| inputlookup tim_iocs | stats count, dc(indicator) by threat_key, indicator_type` | verified against ES-format content in a dev Splunk. TIM Cloud feeds become `threatIntelSource` objects (source TIM Cloud) with indicator counts in total, unique and by type (observed), `feeds` the `tim_iocs` lookup; only counts are read, never an indicator; skipped where the lookup does not exist. TIM subscriptions (`timSubscriptions`): `GET /servicesNS/nobody/DA-ESS-TIM/v1/xapiproxy/sint-station-api/v2/subscriptions` (ES's own proxy to TIM) puts each subscription on the `threatIntelSource` of its source name (so it meets that feed's indicator counts): name, id, status (`SUBSCRIBED`...), enclave ids, TIM tenant, created and updated, and `timSubscribed`; its credentials are never read and who made or changed it (opaque user ids) is not kept; each subscription is also a `timSubscription` of its own (disabled when not subscribed): its source `feeds` it, and it `feeds` the `timEnclave`s its enclave ids name; the public profile drops the tenant, enclave and subscription ids; skipped where ES has no TIM. TIM enclaves (`timEnclaves`): `GET /servicesNS/nobody/DA-ESS-TIM/v1/xapiproxy/sint-station-api/v1alpha1/enclaves` makes a `timEnclave` for each (name; two of one name are told apart by the start of their id): description (email addresses and credential-like values replaced), content type (`INDICATOR`, `PRIORITIZED_INDICATOR`...), enclave type (`MARKETPLACE`, `WORKFLOW_DESTINATION`...), active or not (as `disabled`), enclave id and TIM tenant; its icon is not kept; a `threatIntelSource` whose subscription names the enclave `feeds` it; the public profile drops the tenant and enclave id; only the first page is read; skipped where ES has no TIM. TIM workflows (`timWorkflows`): `GET /servicesNS/nobody/DA-ESS-TIM/v1/xapiproxy/sint-station-api/v1alpha1/workflows/indicator-prioritization` makes a `timWorkflow` for each: workflow type, observable types and priority scores it keeps, how many safelists it applies (their ids are not kept), source enclaves with their weights and destinations with their kind (`SPLUNK_ES`...), created and updated, workflow id; it `reads` its source `timEnclave`s and `feeds` its destination ones; the public profile drops the workflow and enclave ids; only the first page is read; skipped where ES has no TIM. Intelligence Downloads (modular inputs of kind `threatlist`) keep their URL (scheme, host and path only: no query, user part or key-like path segment), `type`, `taxii2_version`, `is_threatintel`, `site_user` (not when it is an email address; pseudonymized by the public profile) and `site_user_realm` under `properties.threatlist`; each `feeds` the `threatIntelSource` of its name and `uses` the stored credential of its realm (an `addOnAccount`, "Stored credential (realm)", names only, never the password), so downloads that share a credential are linked. Written from Splunk's TIM Cloud description and tested with sample results only. The standalone Intelligence Management (SIM) API is not read: it needs its own API key and secret |
| Splunk Cloud ACS (`--acs-stack`, token in `DELVECAT_ACS_TOKEN`) | `adminconfig/v2`: `indexes`, `inputs/http-event-collectors`, `apps/victoria`, `access/<feature>/ipallowlists`, `access/outbound-ports`, `maintenance-windows/{schedules,preferences}` | index retention and archive, HEC tokens (never their values), apps, the number of subnets per allow list (never the subnets), outbound ports (port and description), maintenance schedules and preferences (instance facts). Users, roles and tokens come from the stack's own REST |
| SOAR (`--soar-url`, token in `DELVECAT_SOAR_TOKEN`) | `/rest/{version,app,asset,playbook,custom_function}`, `/rest/playbook/<id>/export` | an asset's configuration is kept as `settings` without its secrets: a setting the app's schema marks as a password, one named like a secret, key, token, credential, certificate or session (unless it is a true/false switch, such as `verify_cert`), a masked value (`****`), a key or certificate (`-----BEGIN`), a run of 32 or more key characters with letters and digits (a GUID is kept), an email address and a `username` are left out, and URLs lose their credentials and query; where it connects (host, URL, account; an email-address account is not kept) is also read on its own; redaction drops the settings, host and URL and pseudonymises the account; a playbook's `metadata` (actions, apps, assets and the playbooks it calls) links it to those assets, apps and playbooks; only when a playbook lacks it is its export read, and then only the action, app and asset names its action blocks name, never its code or block parameters; a playbook keeps its type (`playbook_type`), trigger (`playbook_trigger`), repository by name (`_pretty_scm`), docstring (`_pretty_docstring`) and who committed and last edited it (`scm_user_name`, `_pretty_latest_editor`: user names only, an email address is left out, and redaction pseudonymises them); Search filters by playbook type, trigger and repository, and finds a playbook by any word of its docstring; sample responses only so far |
| UEBA (`--ueba-url`, token in `DELVECAT_UEBA_TOKEN`) | UBA REST, paths overridable with `--ueba-path kind=/path` | **unverified** paths and fields |
| Stream | KV store collections `streams`, `streamforwardergroups` in `splunk_app_stream`; forwarders from `stream:*` data | each stream feeds `stream:<stream id>`; estimate mode (`sendToIndexer` false) and expired ephemeral captures (`expirationDate`) feed nothing; filters and aggregation are kept; checks: group naming a missing stream, expired capture, stream no forwarder sends, sensor not sending the unfiltered streams its groups deploy. Document fields follow the Stream app and should be checked against your version |

Machines are tied to the `host` values in the data by hostname (case-insensitive,
short name against FQDN), so lineage answers "which forwarders, databases and
streams feed index X". Run against each instance that holds a product (for
example the Deployment Server and the DB Connect heavy forwarder); combining
several instances into one bundle is on the roadmap.

## Usage and health

Usage comes from `_audit` and `_internal`, so the service account needs to
search them. Licoryx Delvecat's own searches carry the comment ```` ```delvecat-ingest``` ````
and are excluded. The distinct ad-hoc and dashboard searches of the usage window
(`--usage-window`, default 30 days), up to the most-run 5,000
(`--max-adhoc-searches`; the build says so when there were more), are analyzed for
the objects they use, and the most-run ones (`--adhoc-objects`, default 1000; `0` for none) become **Ad-hoc
Search** objects (`adhocSearch`): the SPL, runs, number of people who ran it,
last run, where it was run from (search bar, REST API...), and `reads` edges to
the indexes, sourcetypes, lookups and macros it uses. Dashboard panel searches
are counted on their dashboards instead, and searches Splunk's own apps run
(Monitoring Console, instrumentation and the like) count for usage but are not
kept as objects unless `--adhoc-splunk-apps` is given. Who ran a search is not kept. Object types collected for the first time (after an upgrade) are not listed as
changes either. The same
text in the same app is one object across builds; they are left out of "changes
since the last build", since they come and go with what people type. The
`public` redaction profile drops the SPL (`adhocSearches: drop`); the objects,
counts and edges stay. With any profile the text loses email addresses and
credential-like values (`password=...`, `token: ...`, `Bearer ...`, `Splunk <key>`,
chat webhook URLs) before it is kept; `password=*` stays.

Credentials written into text are masked in every catalog (`redact.py`): chat
webhook URLs (Slack, Teams, Discord) become `<url>`; authorization header values
(Bearer, Basic, Splunk) and literal values after `token=`, `api_key=`, `secret=` and
the like (eight characters or more with letters and digits, no wildcard, `$token$` or
`%macro%`) become `<redacted>`, in properties and descriptions alike. Passwords in
saved-search SPL are not rewritten (`password=*` is a common detection filter): a
literal one is the `secretInSearch` finding, whose message never quotes the value.

Limits on collecting ad-hoc searches:

- Only what `_audit` holds: searches older than its retention, or run on another
  search head than the one read, are not seen; the account needs to search `_audit`
  (others' searches need a role that may read it, such as admin).
- Distinct texts: the same search with other values (another IP, user or time) is
  another search, so busy environments reach the 5,000 cap; the less-run are not
  counted. In a Splunk build the caps (5,000 searches, 1,000 objects, 30 days) are
  fixed; outside Splunk they are `--max-adhoc-searches`, `--adhoc-objects` and
  `--usage-window`.
- The text is read from the audit event itself, not Splunk's `search` field, which is
  cut at the first quote inside a search (the audit log does not escape them) and is
  only `'search` past 10,240 characters (`limits.conf` `[kv] maxchars`). Searches up to
  100,000 characters are kept whole, longer ones cut and marked `truncated`.
- Delvecat's own work on them (not the search in Splunk): 5,000 searches take about 1 s of build time at
  typical lengths (10 s and 250 MB when a fifth are pasted lists of thousands of
  terms); 50,000 searches with 5,000 objects 28 s and 290 MB; 200,000 with 10,000
  objects 60 s and 610 MB.

A `--record`ing contains every search, so never commit
recordings taken from production.

### Health over time

Each build compares health with the previous catalog (`--previous`, or the
published one when building in Splunk): every finding gets `since` (when it was
first seen), findings that went away are listed in `resolvedFindings` (fixed,
object removed or disabled), and `healthHistory` keeps the critical, warning,
finding and unused counts of the last 60 builds. A build without the usage and
health part keeps the trend and compares nothing. The health report lists the
thresholds it used (`thresholds`). Scheduler outcomes and alert fires are also
kept per day (`usage.scheduler.daily`, `usage.alertDaily`).

### Scheduled search health

From the scheduler log (`index=_internal sourcetype=scheduler`, the health window)
and each search's own settings (`savedsearches.conf`):

| Check | When |
|---|---|
| `skipped` | over 10% of runs skipped (critical over 50%), counted by cause from a second search grouping skips by `reason` (`usage.scheduler.skipReasons`): its previous run still going, the stack's or a role's limit, the disk quota |
| `lagged` | runs start over 60 seconds late on average or one over 5 minutes late (`dispatch_time - scheduled_time`, `avgLagSecs` / `maxLagSecs`); critical when a run started after the next was due |
| `runtime` | the longest run outlasts the time between runs (critical when the average does); a fixed 5 minutes for searches not run on a daily schedule |
| `coverageGap` | the time range (`dispatch.earliest_time` to `latest_time`) is under 90% of the schedule interval |
| `lateData` | events of a sourcetype the search reads (directly or through an index) arrive later than `latest offset + window - interval` allows, by the ingest delay the build measures |
| `busyMinute` | 10 or more scheduled searches, and three times the stack's average, start in that minute of the hour; searches with `schedule_window` or `allow_skew` are left out |
| `deferred` | over 10% of runs put off (`status=continued`) |
| `realtimeScheduled` | a scheduled search over a real-time window |
| `allTime` | no earliest time in the settings or the SPL, on a search that reads events |
| `neverFinds` | an alert or detection with 7 or more successful runs and no results in any (`result_count`) |
| `remoteDispatch` | runs that failed on another search head cluster member (`delegated_remote_error`) |

The schedule window, `allow_skew` and `schedule_priority` are kept as properties
(`scheduleWindow`, `allowSkew`, `schedulePriority`) when set.

From each search's settings, SPL and lineage, and the alert action log:

| Check | On | When |
|---|---|---|
| `alertActionFailed` | scheduled search, detection, alert action | an alert action run ended with an exit code other than 0 (`health_alert_actions`: splunkd's `sendmodalert` lines, the search named in the "Invoking" line carried to the "completed ... with exit code" line of the same thread; email errors from `python.log` `sendemail`, by action only). Counts by action and search only (`usage.alertActionFailures`, `usage.actionFailures`); critical |
| `lookupErrors` | scheduled search, detection, scheduled view | at least one scheduled run logged a lookup error in the health window (`health_lookup_errors`: Splunk's search messages log, `_internal` `splunk_search_messages`, Splunk 9.x and later; message keys `LOOKUP:*`, `LOOKUPS:*`, `INPUT_CSV:*`, `OUTPUT_CSV:*` of runs whose sid starts `scheduler_`). The run's search is its sid's last part: the name, or `RMD5` and the last 16 hex digits of the MD5 of the name, matched to the saved searches of that instance when the catalog is assembled. Kept: the lookup's name, Splunk's error code, how many runs and when last (`observed.lookupErrors`), never the message; critical for a detection |
| `scriptErrors` | input, instance | the input's script logged errors at ERROR level in the health window, or could not be started (critical) (`health_script_errors`: splunkd's log, `_internal` `component=ExecProcessor`; per app and script file name: errors, hosts, last). Matched to the scripted input running that script (by app and file name) or the modular inputs of its scheme (the script named after it); scripts no input matches go on the instance. Only app and script names and counts are kept: never the messages, the command line or its arguments, or the hosts |
| `fileErrors` | input, instance | files under the input's path were left unread because they start like a file already read (crcSalt or initCrcLength), Splunk had no permission to read them (critical), or had other read errors, in the health window (`health_file_errors`: splunkd's log, `_internal` TailReader, WatchedFile, TailingProcessor, FilesystemChangeWatcher). Each file goes to the enabled monitor or batch input with the most specific path covering it (inputs of the same instance first); files no input covers are counted on the instance. File names are dropped once matched: only counts per reason (files, times, hosts, last) are kept |
| `lookupMissingFile` | lookup definition | an enabled definition names a file or KV store collection not found on its instance (checked only where the build listed lookup files, or collections: Splunk always has some); critical when an enabled automatic lookup, saved search, detection or dashboard uses it. The reference is in `lineage.unresolved` |
| `automaticLookupMissing` | automatic lookup | an enabled automatic lookup names a lookup definition not found on its instance (checked only where the build listed definitions): every search of its sourcetype shows an error |
| `windowOverlap` | scheduled search, detection | a regular schedule whose relative time range is more than 3 times the interval (the other side of `coverageGap`) |
| `alertNoAction` | saved search | an enabled scheduled alert with no actions or SOAR target, `alert.track` off (kept as `alertTrack` on alerts) and no dashboard showing it |
| `metricAlertIndexMissing` | metric alert | an enabled streaming metric alert names a metric index not on its stack, disabled, or an event index (critical; only where indexes were collected) |
| `metricAlertNoData` | metric alert | a metric index an enabled metric alert reads counts no data, or its newest data is older than the stale ages (the index's own data age; critical past the critical one) |
| `metricAlertNoAction` | metric alert | an enabled metric alert has no alert action |
| `metricAlertDisabled` | metric alert | the metric alert is disabled (it gets no other check) |
| `duplicateScheduled` | saved search, detection | another enabled scheduled search on the stack with the same SPL (comments and whitespace aside), cron and time range |
| `costlySpl` | scheduled search, detection | a term starting with a wildcard in the base search (quoted text and subsearches aside), `join`/`append`/`appendcols` with a subsearch, `transaction`, `\| search` right after the base search, `dedup` or `sort` before `stats`/`chart`/`timechart`/`top`/`rare` |
| `resultsUnread` | saved search | a scheduled search writes (collect, summary indexing, outputlookup) to an index or lookup nothing else reads (a lookup's definition and file count as one) and no ad-hoc search named; `notable` and `risk` left out; only when ad-hoc searches were counted |
| `usesDisabledSearch` | dashboard, panel, search | it loads a disabled saved search (`\| savedsearch`, `\| loadjob savedsearch=`, a panel's `ref`) |
| `dispatchTtlLong` | scheduled search | `dispatch.ttl` over a day (seconds, or `Np` periods of the schedule; kept as `dispatchTtl` when not the default `2p`) on a search that runs 24 or more times a day |

Truncated subsearches are not checked: no `_internal` or `_audit` record was found that
says a scheduled search's subsearch hit its limit reliably enough to judge from.

### Detections, data, access and platform health

| Check | On | When |
|---|---|---|
| `blindSearch` | scheduled search, detection | it names objects that are not on the stack (`lineage.unresolved`: a data model, macro, index, lookup), sourcetypes with no data (`lineage.noData`) or indexes with no events; critical for a detection. Indexes that may be federated are left out. An index counts as empty only when the sourcetype inventory (`eventsByIndex`, from `tstats` across the search peers) saw no events in it either: a search head's own copy of indexes.conf counts 0 for indexes whose events are on the indexers, and on a search head without that inventory the count alone is not used (the same rule applies to "Empty, never searched" in the cleanup report) |
| `summariesOnlyUnaccelerated` | scheduled search, detection | it reads a data model with `summariesonly=true` (`tstats`, or `\| datamodel ... summariesonly`, macros expanded; kept as `lineage.summariesOnly`) that is not accelerated and has no summary: it finds nothing |
| `python2` | input, alert action, custom command | `python.version = python2` (kept as `pythonVersion`; commands: `pythonRequired`) |
| `indexUnwritten` | index | no events (`totalEventCount` 0), yet inputs send to it or scheduled searches read it |
| `lookbackBeyondData` | scheduled search, detection | its relative earliest time reaches more than a day past what an index it reads keeps (`retentionDays`) or holds (its oldest event): a baseline or first-seen search compares with less history than it assumes |
| `ownerCannotSearch` | scheduled search, detection | none of the owner's roles may search an index it reads (`srchIndexesAllowed` and inherited ones, less `srchIndexesDisallowed`): scheduled runs use the owner's access and silently find nothing there; critical for a detection. Judged only where the owner and all their roles are in the catalog; with a wildcard index (`index=*`, or reads of every ordinary index of the stack, as a macro hiding `index=*` gives) only the indexes the search names |
| `ownerTimeWindowShort` | scheduled search, detection | it looks back further than every role of its owner allows (`srchTimeWin`): Splunk shortens the range |
| `inactivePrivileged` | user | no searches in the usage window, or none for 90 days, and a role with high-risk capabilities beyond what Splunk's own `user` role grants; names the enabled detections the user owns, which stop running if the account is removed |
| `futureEvents` | sourcetype | events stamped more than 5 minutes ahead (`health_future_events`: `tstats` from `+5m` to `+10y`; `futureEvents`, `futureSecs`); critical a day or more ahead |
| `splunkdHealth` | instance | features of splunkd's health report (`server/health/splunkd/details`) red (critical) or yellow; when no feature is named (or the details cannot be read: then `server/health/splunkd`, the overall colour), the report's overall colour; only the feature names and colours are kept, not its messages (they name paths and hosts) |
| `license` | instance | license warnings or errors (`licenser/messages`, counted by category and severity, descriptions not kept), or 90% of the active license's daily quota used (`licenser/groups`, `licenser/pools`); critical for errors or over quota |
| `kvStore` | instance | the KV store (`kvstore/status`) is not ready (critical), or disabled while KV store collections are defined |
| `summaryBehind` | acceleration summary | suspended; its newest data 6 hours or more older than the newest events of what its data model reads; or under 95% built and not building |
| `lookupLarge` | lookup file | over 25 MB (Splunk's default `max_memtable_bytes`), with the automatic lookups that apply it on every search of a sourcetype. Sizes come from Splunk's file browser (`admin/file-explorer`, one request per app's `lookups` folder; `observed.sizeMB`), not offered on Splunk Cloud |

### Data source health

| Check | On | When |
|---|---|---|
| `truncated`, `timestampFallback`, `eventBreaking` | sourcetype | splunkd's parsing warnings by kind, told apart inside the search (`eval kind=case(...)`, counted `by component, kind, data_sourcetype`; `observed.parsingKinds`; never the message): lines cut at `TRUNCATE` (critical), no usable timestamp (`DateParserVerbose`), events cut at the line merge limit (`MAX_EVENTS`). Other warnings stay `parsing`; catalogs without the kinds keep the one `parsing` check on the component counts |
| `parsingSettings` | sourcetype | 1,000 or more events on a usual day (`dailyEvents` median of days with events) and no line breaking (`LINE_BREAKER`, or `SHOULD_LINEMERGE = false`) or no timestamp rule (`TIME_PREFIX`, `TIME_FORMAT`) in its props here; names each of the six settings unset or at Splunk's default. Pretrained, Splunk's own (data only in internal indexes), summary, structured (`INDEXED_EXTRACTIONS`) and made-up names are left out |
| `unconfiguredSourcetype` | sourcetype | data under a name Splunk made up because the input set no sourcetype: `*-too_small` or `<name>-<n>`; Splunk's own (internal indexes only) left out |
| `defaultIndex` | input, index | an enabled input that sets no index (or `default`) while the default index (`defaultDatabase` from `indexes.conf`, kept as `defaultIndex: true` on that index; else `main`) takes events daily; that index names the inputs. Receiving ports and deployment apps' inputs (there an unset index reads as `main`) are left out |
| `duplicateMonitor` | input | two enabled monitor inputs on the same machines whose paths overlap (the same path, a folder holding the other, or a wildcard matching it); deployment apps' inputs count as the same machines when their apps share a server class or client. Inputs with a `whitelist` or `blacklist` (kept as properties) are left out |
| `queueBlocked` | forwarder, host | `health_queue_blocked`: metrics.log `group=queue blocked=true` samples by host and queue over the health window (`usage.queueBlocked`); the share is blocked samples over one sample per 30 seconds. Warning from 1%, critical from 10%. On the forwarder of that host name, else the host |
| `dataGaps` | sourcetype | `health_hourly_gaps`: hourly `tstats` over non-internal indexes, reduced in the search with `streamstats` to hours with data, the span and the number of gaps of each length of 2 hours or more (`observed.hourlyGaps`; no series kept). Data in at least 80% of its hours, and a gap of 3 hours or more that ended |
| `indexUnread` | index | a non-internal index with events yesterday or today that nothing reads (no `reads`/`uses` edge to it or its sourcetypes) and no ad-hoc search named; indexes searches write to are left to `resultsUnread`; only when ad-hoc searches were counted |
| `nullQueued` | sourcetype | every event goes to `nullQueue`: an index-time transform with a catch-all `REGEX` (`.`, `.*`, `^`...) drops, none keeps (`indexQueue`), and none of its events were indexed. There is no info level (findings are warning or critical) and how much a partial drop throws away is not measured, so partial drops are not findings |

Thresholds (also in the health report's `thresholds`): `parsingMinEventsPerDay` 1000,
`queueBlockedWarningRatio` 0.01, `queueBlockedCriticalRatio` 0.1, `dataGapHours` 3,
`dataGapRegularRatio` 0.8, `windowOverlapFactor` 3, `dispatchTtlLongSecs` 86400,
`dispatchTtlMinRunsPerDay` 24. Parts `healthQueues`, `healthDataGaps`,
`healthAlertActions`, `healthLookupErrors`, `healthScriptErrors` and `healthFileErrors` run with the other usage and health searches (not with `--no-usage`).

Part `healthPlatform` (Build page: Usage and health) reads the four platform
endpoints and records them on one `instance` object, "Splunk platform"; an endpoint
Splunk does not offer or the build user may not read is left out, and the part is
skipped when none can be read.

Part `servers` (Build page: Platform) records every Splunk server the stack reaches as a
`splunkServer`: from `| rest splunk_server=* /services/server/info` (roles, version, OS
and architecture, CPU cores, memory, start time, indexer cluster label, splunkd health;
its full name as `hostname`) and `.../resource-usage/hostwide` (CPU and memory in use,
load), then the stack's own lists: search peers (`search/distributed/peers`: status,
disabled), on a cluster manager its peers (`cluster/manager/peers`, or `cluster/master/`
on older Splunk: status, site, searchable, buckets), on a search head cluster member the
members and captain (`shcluster/member/members`, `shcluster/captain/info`) and on a
license manager its peers (`licenser/peers`: warnings). The cluster lists are asked only
where the stack's own server roles have them. No GUIDs, addresses, ports, management URIs
or credentials are kept; the public profile pseudonymises the names like hosts. A server
is one machine with the forwarder, deployment client and host of its name
(`sameMachine`), and the stack's own server gets `splunkServerOf`. The Servers page shows
them all, one row per machine.

| Check | On | When |
|---|---|---|
| `serverDown` | Splunk server | critical: as the stack sees it, a search peer, indexer cluster peer or search head cluster member whose status is not Up (or Healthy), a disabled search peer, or a cluster peer that is not searchable |
| `serverHealth` | Splunk server | splunkd's health report is yellow (warning) or red (critical), naming the features that are not green (`servers_health`: `\| rest splunk_server=* /services/server/health/splunkd/details`, colours and disabled flags only, never the messages; else `health_info` from server info) |

### Modular inputs and identity groups

Inputs that add-ons define (modular inputs: cloud services, APIs, journald...)
are `input` objects like the built-in kinds, with `modular: true`, the input
kind's title and `feeds` edges to their index and sourcetype. Their own settings
are listed by name only (`settingNames`): values can be accounts, queues or keys. The
add-on account an input reads with (`account = Account`, `global_account`,
`<x>_account`) is kept by name (`account`), and the input `uses` that account: an
`addOnAccount` for each stanza of the add-on's `<app>_account.conf` (names only, never
their usernames, passwords or endpoints), or for each account an input names when that
file cannot be read.

The Splunk Add-on for Microsoft Cloud Services' inputs are also read from the add-on's
own handlers, as its Inputs page reads them:
`/servicesNS/nobody/Splunk_TA_microsoft-cloudservices/splunk_ta_mscs_<kind>` for
`mscs_azure_event_hub`, `mscs_storage_table`, `mscs_storage_blob`, `mscs_azure_audit`,
`mscs_azure_resource`, `mscs_azure_metrics`, `mscs_azure_kql` and
`mscs_azure_consumption`. A stanza `data/inputs/<kind>` did not give (a kind
`data/modular-inputs` does not list, or one the account may not read there) is added the
same way; one it gave is not added twice, and a kind read from the add-on does not make
the part partial. A handler that is missing (the add-on is not installed, or is older than
that kind) is skipped.

Each LDAP strategy is an `authStrategy` object, read from `authentication.conf`
(so the LDAP server need not answer): whether it is in use and in which order,
port, SSL and certificate checking, nested and dynamic groups, the attributes
used for users and groups, whether filters are set, and limits. Never kept: the
server's name, bind DN, bind password, base DNs and the filters themselves.
Strategies Splunk lists (`/services/authentication/providers/LDAP`) that the file
does not give are added from that list; when neither can be read, each strategy the
LDAP group list names (a group's `strategy`) is an `authStrategy` known by name, with
`knownFrom: LDAP groups`, whether it is in use and its order (no TLS warning: its
settings are unknown).
Splunk's own authentication is an `authStrategy` named `Splunk` (`provider: Splunk`,
"Splunk authentication"): in use when the authentication type is Splunk, and always
there for local accounts, each of which (a user of type Splunk) `uses` it. It keeps
the password and lockout policy of `[splunk_auth]` (or, when the file cannot be read,
`/services/admin/Splunk-auth`): `minLength`, `minUppercase`, `minLowercase`,
`minDigits`, `minSpecial`, `expiryDays`, `expiryAlertDays`, `expireUserAccounts`,
`forceWeakChange`, `historyEnabled`, `historyCount`, `lockoutUsers`, `lockoutAttempts`,
`lockoutThresholdMins`, `lockoutMins`, `verboseLoginFailMsg` and
`constantLoginTimeSecs`. Passwords and their hashes are never read.
The SAML configuration is an `authStrategy` too (`provider: SAML`): whether it
is in use, SSO and SLO bindings, request and assertion signing, the signature
algorithm, name ID format, attribute query and scripted lookups (whether set),
the default role, which assertion attributes give roles, real names and
addresses, and the identity provider's vendor (Okta, Microsoft Entra ID, AD
FS...), told by its sign-in address. Never kept: the identity provider's
addresses, certificates, key passwords and script arguments.

SAML and LDAP groups mapped to Splunk roles are `authGroup` objects with
`memberOf` edges to those roles, so a group reaches what its roles reach, and a
`contains` edge from their LDAP strategy or SAML configuration. The search page's
*Authentication method* filter (LDAP, SAML, Splunk, Scripted) covers strategies,
groups and users. The mapping comes from the
`roleMap_<strategy>` stanzas, so it is complete even when the LDAP server is
down (the part is then marked partial). When the server answers, Splunk's group
list adds each group's type, how many members it has (never who they are) and
`foundInDirectory`. Checks: a strategy in use without SSL or without checking
the server's certificate (`ldapTls`), a group mapped to a role that does not
exist (`authGroupRole`), and a mapped group LDAP does not have
(`authGroupNotFound`). The instance also records how people log in
(`authentication`: Splunk, LDAP or SAML, and the strategies in order).

### Enterprise Security triage

The `enterpriseSecurity` part also reads how findings are handled:

- `esReviewStatus`: the statuses findings and investigations move through
  (`/services/alerts/reviewstatuses`): type, default, whether it closes them.
- `esSuppression`: finding (notable) suppressions
  (`alerts/suppressions`, eventtypes `notable_suppression-<name>`) with their
  search, the detections they name (`source=`, `uses` edges) and time window,
  and, from ES 8, finding suppression rules. A suppression whose window has ended
  gets `suppressionExpired` and goes to the cleanup report; one that names only a
  detection gets `suppressesWholeDetection` (every finding of it is hidden).
- ES 8 (Mission Control, `/servicesNS/nobody/missioncontrol`):
  `esAggregationRule` (finding aggregation into finding groups),
  `esAutomationRule` (playbooks run on matching findings; Mission Control
  answers them keyed by name, `{"data": {"<rule>": {...}}}`: status `on`/`off`,
  trigger, `detections` by `detection_name`, `playbooks` by `playbook_name` and
  `repo`, aggregation rules and `ingestions.soar_assets`, each linked),
  `esQueue` (with read/write roles) and the `soarApp`s configured for ES
  (version and the newest version SOAR knows, vendor, product, publisher,
  actions and asset count; never the app's settings schema, logos or paths).
  `soarAsset` (`v1/soar/asset`) keeps the app (by name when it is not configured
  for ES), what it runs as, its automation broker, concurrency limit, where it
  connects (host, URL, account) and its webhook (on, authentication, open to every
  address, port; never its URL); `soarWebhookOpen` (warning) when the webhook is
  on, unauthenticated and open to all. Plain settings are kept; anything named
  like a secret, token, password or key is not. ES 7 has no Mission Control: those
  are skipped.
  `soarRole` (`v1/soar_pairing/role-mapping`, the SOAR pairing): each SOAR role a
  Splunk role is paired with, its SOAR role id and whether it is built in; the
  Splunk `role` `mapsTo` each SOAR role it is given (connector `soar.roleMapping`).

- ES threat matching searches (`threatmatch://` inputs of
  DA-ESS-ThreatIntelligence, from the inputs already read) as `threatMatch`:
  interval (seconds or cron), earliest and latest time, read/write roles, and from
  `threat_search_spec` the match source, the most values kept per field, and each
  data model and object searched with the field it matches indicators against, the
  fields it keeps and whether it uses summaries only; it `reads` each data model it
  searches. The host it reports is not kept (connector
  `enterpriseSecurity.threatMatching`).

- UEBA in ES (`DA-ESS-UEBA/v1/udd-classes` and `udd-pipelines`, with each one's
  detail): `uebaDataClass` (platforms; from its schema the OCSF class, id, category
  and version, profiles, and each attribute with its requirement and type) and
  `uebaPipeline` (pipeline id, class, source and pipeline macros, status, whether
  built in and its mapping valid, the searches that materialise it, author (an email
  becomes `<user>`), created and updated; from its detail its SPL, email addresses
  replaced and not kept when it holds a credential-like value, the fields it maps or
  sets to null, and which of its class's required attributes it does not map). A
  pipeline that is not active is disabled. It `mapsTo` its class, `uses` its macros
  and searches and `reads` the data models its SPL names (connectors
  `enterpriseSecurity.uebaClasses` and `uebaPipelines`).

- ES 8 response plans (`missioncontrol/public/v2/responseplans`, the
  organisation's plans; ES 7 called them response templates) as
  `responseTemplate`: name, description, creator, created, updated and by whom,
  status (published or draft) and the template it came from.

The Mission Control responses are read defensively (a list, an object holding
one, or objects keyed by name). Automation rules, SOAR apps and SOAR assets are
tested against responses recorded from a live ES 8; the rest from documented
shapes.

### SPL2 (Splunk 10 and later)

Part `spl2` reads Splunk's Data Orchestrator (`/services/orchestrator/v1`, a
splunkd sidecar; GET requests only):

- `spl2Connection`: the Splunk deployments SPL2 runs against, with name, host,
  port and account only (no secret is returned). Published connections, plus
  drafts not yet published (`status`).
- `spl2Module`: SPL2 code saved in an app: owner, version, description, source
  (`definition`) and permissions (read and write roles, from the module
  permissions API). `from <dataset>` statements become `reads` edges to the
  index, lookup or saved search, as the orchestrator's own dataset list names
  them; `from $statement` references within the module are not datasets.
- `spl2Dataset`: datasets of SPL2-native kinds (anything but indexes, lookups
  and saved searches, which are catalogued as themselves): Federated Analytics
  datastores on AWS (`fa_aws_lake`, `fa_aws_s3`), Azure (`azure_blob`,
  `azure_abs` for Azure Blob Storage / Data Lake Storage, and `dmx_azure_blob`
  export destinations), Snowflake and others. Each records its `dataSource`
  (AWS, Azure, Snowflake, DDSS, Splunk), its `connection` (a `uses` edge to the
  connection) and where the data is: storage account, container, directory, file
  prefix, format and compression (or region and bucket, database and table).
  The dataset's secret (`datasetSecret`) is never read.
- Unified (Federated Analytics) connections are `spl2Connection` objects too,
  listed as Splunk Web lists them (every visibility, e.g. `EXTERNAL`), with
  `dataSource`, connection type, capabilities, access level, id and version,
  and from each auth its method (`ACTIVE_DIRECTORY`, `IAM_ROLE`), category and
  region and, for Azure, the Entra ID tenant and client (app registration) ids
  (`authConfig`). Never kept: client secrets, the vault paths of the secrets
  (`secretReference`), AWS account ids and role ARNs, and who created or
  changed it (email addresses).
- Federated datasets are also asked for by kind, as Splunk Web asks
  (`aws_s3`, `azure_abs`, `glue_catalog`, `iceberg_catalog`,
  `delta_lake_catalog`, `snowflake_db`, `delta_sharing`, `ddss`, `cisco_sal`,
  `cloud_watch_uds`). A dataset names its connection by `connectionId`: it
  `uses` that connection. It records, as metadata catalog datasets do, its
  format, storage type, storage account (and its type), container or bucket
  and folder, partitions, time field, whether it is searchable, its state
  (`_status`), discovery and schema inference; `catalogDatasetUnhealthy`
  (warning) when it is in error, or working out its fields failed.

Azure datastores and unified connections are Splunk Cloud features (behind
Splunk's Federated Analytics flags); Splunk Enterprise 10.4 refuses to create
them, so they are tested against the shapes of Splunk's own request schemas.

Splunk 9.x has no orchestrator: the part is reported as skipped. After a
restart the orchestrator answers 404 for about a minute until it is up. Listing
modules needs `list_spl2_modules`. The public profile drops connection hosts and
pseudonymizes their accounts; it also drops storage accounts, containers,
directories, prefixes, buckets and the Azure tenant and client ids.

Orchestrator listings are read to the end whether they page with a `nextLink` or with
`count`/`offset` and a `totalCount`. A dataset defined in an SPL2 module (a view)
names its module: the module `contains` it.

### Forwarding outputs

Part `outputs` reads `outputs.conf` (`configs/conf-outputs`): each group as
`outputGroup` named `tcpout:<group>`, `syslog:<group>`, `httpout` or
`rfs:<name>` (Ingest Actions destinations, e.g. S3): receiving servers or
indexer discovery (with its cluster manager), acknowledgement, compression,
SSL, protocol, HEC URI, object store; whether it is a default group. The
instance records its default groups and whether it indexes what it forwards
(`properties.forwarding`): `indexAndForward` (`[tcpout]`, the only stanza that may
set it), the `[indexAndForward]` stanza's `index` (as `localIndexing`, which supersedes
it) and `selectiveIndexing` (only events routed with `_INDEX_AND_FORWARD_ROUTING =
local`), and `indexesLocally`, the outcome where either is set. Each Splunk server the
servers part reaches gets the same properties and its `tcpoutDefaultGroups`
(`servers_outputs`: `| rest splunk_server=* /services/configs/conf-outputs` for those two
stanzas, those fields only), and each deployment app with an outputs.conf its
`forwarding` (what its clients do). Index-time transforms that forward (`_TCP_ROUTING`,
`_SYSLOG_ROUTING`, `_HTTP_ROUTING`) `write` to their groups, and HEC tokens with
an `outputgroup` `feed` theirs. SSL passwords, `pass4SymmKey` (which Splunk's
REST API returns in clear) and HEC tokens are never read; the public profile
drops servers, URIs and paths.

### Acceleration summaries

Part `accelerationSummaries` reads `admin/summarization` (data model summaries,
`by_tstats=true`, and report summaries) as `accelerationSummary`: size,
completeness, time range, last use and number of uses, buckets, last build and
its error, `accelerates` edges to the data model or saved searches. Checks:
`summaryError` (last build failed), `summaryBehind` (suspended, behind its data or
not fully built) and `summaryUnused` (no search used it for 30 days, or ever: it costs
disk and CPU), which also lists it as unused.

### Exposure Analytics

Part `exposureAnalytics` (Build page: Products) runs, in the `exposure-analytics`
app's context, the search its Data sources page runs (`inputlookup ea_priority`,
the `ea_source_<id>` eventtype tags from `conf-tags` through `rest`, the
`ea_overwrite` field priorities and `ea_sources_lastseen`; read-only). Each data
source becomes an `ariSource` (product `assetRiskIntelligence`): id, name (the
app's `nickname`, else its `label`; `label` is kept when it differs), source
type (`scheduled`, ...), `category` (`identity_management`, ...), vendor, active or passive, status (an `ea_disabled` tag makes it
inactive and disabled), the inventories it feeds with their priorities
(`inventories`: network, ip, user, mac, software, cloudApp, vulnerability;
`feeds` lists those it feeds; the app writes a tag as `enabled`, older releases
`1`, and when the joined column is empty the `ea_<inventory>` and
`ea_priority_<x>` columns are read instead), how many field priorities overwrite the defaults,
its compliance window, when data last arrived, and the app's verdict
(`healthVerdict`: Pass or Fail), and the app's limit on data sources
(`appMaxSources`, from `max_sources`); it `uses` its eventtype. A source that fails
gets `eaSourceStale` (warning). Without the app the part is skipped.

### Data Management catalog

Part `dataManagementCatalog` reads the Data Management metadata catalog from the
tenant's API host, as Splunk Web asks it:
`https://<tenantHostname>/servicesNS/<build user>/launcher/mdc/v1alpha2/catalog-objects`
(`tenantHostname` from the `splunkCloudTenant` object below; paged by `offset`).
The build's credential is sent there only when the host is a Splunk Cloud API
host (`<name>.api.scs.splunk.com`), whatever the tenant answer says; when it
refuses the credential or cannot be reached, the same path is asked on the
management port, then `-/splunk-data-management` (earlier releases).
each object as `dmCatalogObject` with name, resource name, kind (`aws_s3`,
`azure_abs`...), type (`federated_datasets`...), family, namespace and created
time; one describing an index `mapsTo` it. Each is then read with
`extended=true` (up to 2,000): its fields and their types (`fields`, searchable
with *Has field*), data format and source, connection, storage type, bucket or
container and prefix, partition fields and time partitions, time field, whether
it is searchable, its discovery state, and the roles it is shared with (users:
a count). Never kept: email addresses (creator, owner, updater), app client ids,
AWS account ids, ARNs (key and queue policies) or the users it is shared with.
Health: `catalogDatasetUnhealthy` (warning) when discovery of its files is not
healthy, or it holds no usable data. The Splunk Cloud tenant
(`server/scs/tenantinfo`) is a `splunkCloudTenant` object named by the tenant:
`tenantHostname`, `ecRegion`, `tenant`, `cloudStack`, and the `build` and
`version` of the service that answered; never its account ids. The public
redaction profile drops the dataset bucket and prefix, gives the tenant a
pseudonym and drops its host name and stack (region, build and version stay). Served by a Splunk Cloud service:
Splunk Enterprise 10.4 has the app but not the service, and the part is skipped.

### Edge Processor and Ingest Processor

The build no longer reads Splunk Cloud's Data Management service
(`/servicesNS/<build user>/dmx/v1/data`): the `dataManagement` part was removed in
0.131.0, as the service answered the in-app build with 502 Bad Gateway. A saved or
scheduled build that still names the part runs without it. Ingest Processor pipelines
come from the pipeline overview and detail exports imported on the Build page.

Federated indexes on an AWS Glue table also keep `timeField` and `timeFormat`
(`federated.timefield`, `federated.timeformat`).

### Index-time routing, filtering and masking

Transforms record what they do at index time (`properties.indexTime`): route to
another index (`DEST_KEY = _MetaData:Index`), drop (`queue` = `nullQueue`), keep
only matching events (`indexQueue`), forward (`_TCP_ROUTING`, `_SYSLOG_ROUTING`,
`_HTTP_ROUTING`), rewrite the event (`_raw`), change sourcetype, host or source,
or write indexed fields; `INGEST_EVAL` assignments are read the same way
(string results only; a condition's patterns are not targets). Transforms that
have only an `INGEST_EVAL` are read from `transforms.conf` (Splunk's transform
list leaves them out).

Part `indexTimeRules` reads `props.conf`: each sourcetype's `TRANSFORMS-` rules
link it to its transforms (`uses`), routed data adds `sourcetype feeds index`
and `transform writes index` edges, and the sourcetype records a summary
(`properties.indexTime`) including `SEDCMD-` masking. `source::` and `host::`
rules are recorded on the transform (`appliesTo`). A transform routing to an
index this instance does not have gets a `routeToMissingIndex` warning: where the
data is indexed, events for a missing index are discarded (or go to
`lastChanceIndex`). On a search head, check against the indexers. An instance that
only forwards (an enabled default tcpout group and `indexAndForward` off: a heavy
forwarder) is not judged by its own index list; the targets are looked up on the
other indexing stacks of the catalog, and the warning is given only when none has
them (and not at all when the catalog has no other indexing stack).

### Federated search

`federatedProvider` objects (a remote Splunk deployment, standard or transparent
mode, or Amazon S3 through AWS Glue) and `federatedIndex` objects (the local
name of a remote dataset: an index, saved search, last job, data model or Glue
table) with a `uses` edge to their provider. Searches on
`index=federated:<name>` read the federated index; role patterns
`federated:...` grant access to them. Splunk lists federated indexes among its
indexes too; they are catalogued once. Splunk never lists a provider's
password; the public profile also drops the remote host, AWS account, S3
paths, Glue database and allowed tables, and pseudonymizes the service account.

- **Transparent mode**: searches name remote indexes without the `federated:`
  prefix. On an instance with an enabled transparent provider, an index a search
  names that is not found is noted in `lineage.maybeFederated`, not counted as a
  broken reference.
- **Health**: `federatedUnreachable` (critical) for an enabled provider whose
  `connectivityStatus` is not valid (unknown or untested is not a finding);
  `federatedNoProvider` (warning) for a federated index whose provider is disabled or
  missing.
- **Across stacks**: when the remote deployment is in the catalog too (imported or
  merged), a federated index on a Splunk provider `reads` the object it names there
  (index or metric index, saved search or last job, data model), origin `inferred`.
  The remote instance is the one whose server name, host or web address is the
  provider's host (two full names only when equal; a short name only when one instance
  has it); the index notes it in `remoteInstance`. Worked out again on every build and
  merge.

### Metric indexes

A metric index also lists what Splunk's metrics catalog
(`catalog/metricstore/metrics` and `dimensions`, filtered to the index) saw in the
last 24 hours: `observed.metricNames` (at most 1,000) and `observed.metricDimensions`
(at most 200), with `metricNamesPartial` / `metricDimensionsPartial` when the cap was
reached. Observed, so it never counts as a change to the index; nothing is added where
the catalog is not available.

### Index storage and retention

Each index records its retention (`retentionDays`, from `frozenTimePeriodInSecs`;
Splunk Cloud's "searchable retention") and size limit (`maxTotalDataSizeMB`, or
`maxGlobalDataSizeMB` with SmartStore): data freezes at whichever comes first.
`storage.tiers` lists hot, warm, cold, frozen and thawed with their location,
size limit and, where Splunk reports them (`data/indexes-extended`), actual size
and buckets. SmartStore indexes (`remotePath`) keep warm buckets in the remote
store and have no cold tier. `frozenAction` says what happens to frozen data:
`delete`, `archiveDir`, `archiveScript`, or in Splunk Cloud `activeArchive`
(Dynamic Data Active Archive, with its retention) or `selfStorage` (Dynamic Data
Self Storage, the customer's bucket). The web app names tiers in both
vocabularies (hot/warm/cold = Splunk Cloud's searchable storage, DDAS). An index
at 90% of its size limit gets a `retentionBySize` warning: it freezes data by size
before its retention period. The public profile drops object-store locations.

### Azure

- Storage: a SmartStore index's warm tier names its object store from the
  `[volume:...]` stanza its `remotePath` uses (`indexes.conf`): Azure Blob
  Storage (`azure://<container>/...`, with the storage account from
  `remote.azure.endpoint`), Amazon S3 (`s3://`) or Google Cloud Storage
  (`gs://`), as `provider`, `bucket` (the container on Azure),
  `storageAccount` and `volume`. Splunk Cloud Self Storage gets the same from its
  bucket path. Keys in the volume stanza are never read. The public profile drops
  locations, buckets and accounts.
- Inputs: see "Microsoft add-ons" below.

### Microsoft add-ons

For the Splunk Add-ons for Microsoft Cloud Services
(`Splunk_TA_microsoft-cloudservices`), Microsoft Office 365 (`splunk_ta_o365`),
Microsoft Azure (`TA-MS-AAD`) and Microsoft Security (`Splunk_TA_MS_Security`):

- Their inputs record `properties.microsoft`: the add-on, the Microsoft service
  read (Event Hubs, Azure Storage, Log Analytics, Azure Monitor metrics, activity
  log, cost and usage, Resource Graph and inventory; Office 365 Management
  Activity, service health, message trace, Teams/SharePoint/OneDrive/mailbox/Viva
  Engage usage reports; Entra ID sign-ins, audit logs, users, groups, apps,
  devices, Identity Protection; Defender for Endpoint, Microsoft 365 Defender
  incidents, Defender for Cloud Apps, Defender for Cloud, Defender Threat
  Intelligence, Graph security alerts), the account or tenant used (a `uses` edge
  to it), and the values of settings that only name things (Event Hub namespace
  and name, consumer group, container, tables, content type, subscription, tenant
  and workspace ids). Every other setting stays names only. The public profile drops
  the subscription, tenant and workspace ids, the Event Hub namespace, the storage
  account and custom endpoints (they identify the customer's Azure resources); the
  Event Hub name and consumer group stay.
- An Azure resource input (`mscs_azure_resource`) reads what its `resource_type`
  names; with `resource_graph` it is an *Azure Resource Graph* input, and its
  query (KQL, `resource_graph_query`) is kept as `microsoft.resourceGraphQuery`,
  with the Resource Graph tables it reads (`resourceGraphTables`: the table it
  starts with and those it unions, joins or looks up). In the query, email
  addresses, credential-like values and full Azure resource ids
  (`/subscriptions/...`) are replaced; the public profile also replaces ids
  (GUIDs) and links in it. Who wrote the input (`author`) is a setting name only.
- Each Azure subscription an input names is kept on the input
  (`microsoft.subscriptionIds`, searchable) and is an `azureSubscription` object.
  Read from any setting named for subscriptions (`subscription_id`,
  `subscription_ids`, `subscriptions`...; GUIDs, several separated by commas,
  semicolons or spaces), from resource ids or scopes (`/subscriptions/<id>/...`) in
  its other settings that are no secret, and from its Resource Graph query
  (`/subscriptions/<id>`, or a test on `subscriptionId`). The inputs that name it
  *use* it, and it is a *member of* the Entra ID tenant those inputs use, directly
  or through their account (inferred). The public profile gives it a pseudonym and
  drops its id, as it drops the inputs' `subscription_id` and `subscriptionIds`.
- Where an activity log, metrics or cost input starts reading (`start_time`, a
  date) is kept as `microsoft.startTime`.
- Part `microsoftAccounts` reads their accounts and tenants from the add-ons' own
  configuration endpoints (`splunk_ta_mscs_azureaccount`,
  `splunk_ta_o365_tenants`, `TA_MS_AAD_account`,
  `Splunk_TA_MS_Security_account`) as `addOnAccount`: tenant id, client
  (application) id, cloud environment, tenant subdomain and data center, auth
  type. Client secrets, passwords, certificates and tokens are never read. The
  public profile drops tenant and client ids. Skipped when none of the add-ons is
  installed.

### Other inputs

Besides the inputs Splunk lists over REST (monitor, TCP, UDP, scripted,
splunktcp, HEC, modular), the inputs only `inputs.conf` lists are catalogued too
(part `otherInputs`): `batch` (with `deletesFilesAfterReading` for sinkhole),
Windows (`WinEventLog`, `perfmon`, `WinRegMon`, `admon`, `WinHostMon`,
`WinNetMon`, `WinPrintMon`), PowerShell, SSL TCP and `fschange`.

### rsyslog configuration

When the build runs on a syslog server (a heavy forwarder that rsyslog writes
files for, say), part `rsyslog` reads that machine's rsyslog configuration. It
is off unless asked for: `--rsyslog` reads `/etc/rsyslog.d/remote.conf`, and
`--rsyslog-config PATH` reads any file you name (several times for several
files, `*` for every match). Each file becomes an `rsyslogConfig` object: its
listeners, modules, global settings, templates and rules in the order rsyslog
evaluates them, each rule with its status (`ok`, `shadowed`, `partlyShadowed`,
`disabled`, or `refused` when rsyslog turns it off). Each file, dynamic file template and forward target the rules
write to becomes an `rsyslogDestination` that the configuration `contains`.
`include()` and `$IncludeConfig` are not followed: name those files too.

On a syslog server with no Splunk to ask, build from the files alone and
combine that catalog with the others:

```sh
delvecat-ingest build --instance syslog01 \
  --rsyslog-config /etc/rsyslog.conf --rsyslog-config '/etc/rsyslog.d/*.conf' \
  --out syslog01.json
```

The instance gets this machine's host name as its server name (`--server-name`
gives another), so its files link to inputs of the same machine once merged.

Once the catalog is complete, each destination is matched to the monitor and
batch inputs that read the files it writes (`rsyslogDestination feeds input`,
inferred): a path it could write is matched as Splunk matches files under a
monitor path, whitelist and blacklist included. Inputs of the same machine come
first (its own, and those of deployment apps that reach a client of that name),
then the most specific. A merge links them again across stacks, so a syslog
server's files meet the deployment-app inputs of the Deployment Server.

Health checks: rules a broader rule before them already stops
(`rsyslogRuleShadowed`), regexes that may not do what was meant (`rsyslogRegex`),
folder or file names taken from message text (`rsyslogPathFromMessage`), log
files every local user can read or change (`rsyslogFileMode`), templates no file
read defines, or defines only after they are used (`rsyslogTemplateMissing`),
rules that write to a file with no stop, so a later rule stores the same
messages again (`rsyslogNoStop`), files of other machines' messages no input
reads (`rsyslogNotRead`; not the catch-all, nor the server's own logs such as
`/var/log/messages` when no listener feeds them), rules rsyslog turns off for a
property or compare operation it does not know (`rsyslogFilterInvalid`), and inputs that
give the events the wrong host (`rsyslogHostSegment`): `host_segment` names
another folder, neither `host_segment` nor `host_regex` is set, or `host_regex`
does not capture the sender's name (only `host_regex` can take a name that is
part of a folder or file name, such as `%HOSTNAME%.log`). Sourcetypes that take the host from the event (`syslog`, or an
index-time rule that sets it) are fine either way.

Comments are never kept (they name people), nor any setting that carries a
credential, nor email addresses (`<user>` in values; in names `<user-1>`, `<user-2>`…,
numbered in the order the files name them, so two names stay two and each build
names them alike). A message format (a template no file read writes
files with) has what looks like a key or token masked. A file is read only if it is a regular file
(no pipes or devices). The public redaction profile also drops what rules
compare with (addresses, host name patterns, message text), the examples the
checks give, regexes in templates, listening addresses and forward targets;
paths, rule order, properties, operators and findings stay. In the Splunk app
the part reads only `/etc/rsyslog.conf` and `/etc/rsyslog.d/<name>.conf`, also
once links are followed (see [../splunk-app/README.md](../splunk-app/README.md)).

### Scheduled views and Pivot reports

A scheduled view (a dashboard rendered as a PDF and emailed on a schedule,
*Export > Schedule PDF Delivery*) is a `scheduledView` object with a `reads`
edge to its dashboard: schedule, subject, paper size and orientation, and its
recipients (same rules and redaction as alert recipients). Its scheduler runs
and failures count as for a scheduled search. Splunk also lists it among saved
searches as `_ScheduledView__<dashboard>`; it is catalogued only once.

A report made in Pivot (`| pivot <data model> <dataset> ...`) records which
(`properties.pivot`), besides the `reads` edge to the data model.

### Authentication tokens

Each Splunk authentication token is an `authToken` object: the user it is for
(an edge from that user), audience, who issued it and when, expiry, last use and
whether it is enabled. Splunk never lists a token's value and Licoryx Delvecat never
reads one; the client address it was last used from is not kept either. Health
checks flag tokens that expired (delete them), expire within 14 days, never
expire, have not been used for 90 days, or belong to a user Splunk no longer has
(checked only when users were collected). Expired, stale and orphaned tokens
also appear in the cleanup report. The public redaction profile pseudonymizes
token users like every other user name.

### REST definitions and Splunk Web exposure

The `restExposure` part reads `/servicesNS/-/-/configs/conf-restmap` and
`/servicesNS/-/-/configs/conf-web` (and the responding server's name from
`server/info`), page by page. Each restmap.conf stanza becomes a
`restDefinition` object (its match, members, handler, handler actions,
capability and authentication settings, and its resolved routes); each web.conf
`[expose:*]` stanza a `webExposeRule` (pattern, methods as written and
normalised, disabled). Other web.conf stanzas are dropped as they are read, so
settings such as `sslPassword` are never kept, and owner email addresses read
as `<user>`. A rule that matches a route *grants access* to it (inferred), and
an `admin:` definition *uses* its `admin_external:` handlers. No discovered
route or handler is ever requested.

Coverage is recorded per source on the instance (`restExposure.sources`):
complete, empty, partial (a repeated page, a short page, an error message or a
failure after some pages), denied (403), unavailable (404) or failed, with the
endpoint, scope, rows, pages, warnings and error. A source that is not complete
or empty turns absences into *indeterminate* rather than *no match*. When a
source fails and the previous catalog's snapshot was complete, that snapshot's
objects are kept (`carried`, with the failed attempt under `lastAttempt`).

A package can be previewed without a stack:

```bash
uv run delvecat-ingest rest-exposure-package my_app.spl --out preview.json --csv rows.csv
```

Only regular files at `APP/default/` or `APP/local/` `restmap.conf` and
`web.conf` are read, in memory: nothing is extracted or run, and unsafe paths
and links are skipped with a warning. The layers are kept apart and local is
laid over default for the preview, which is labelled *package-only*: it cannot
establish the deployed configuration.

### Fired alerts

How often each alert or detection actually triggered in the usage window, not
just ran (`usage.alertFires`, `alertsSuppressed`, `lastFired`). Two records are
combined: the scheduler log (every run, with the actions it triggered and
whether throttling suppressed it) and `_audit` `alert_fired` (tracked alerts,
including ones with no actions); per alert the larger count is used, so nothing
is counted twice. An alert with no record reads 0 ("never fired"). An alert
firing more than 24 times a day on average gets an `alertNoisy` warning.
Each alert is also measured against its own usual day (`usage.alertDaily`, at
least 6 complete days): `alertVolumeChange` when yesterday had at least 10
firings and more than 3 times the median day before, and `alertWentSilent` when
an alert that fired on at least 80% of the days before did not fire at all on the
last 2 complete days (its data, a lookup or the search may have changed).

### Custom search commands

Each command an app adds in `commands.conf` is a `searchCommand` object in that
app, with how it runs: script file and type, protocol (`v2` chunked, or legacy
`v1`), generating or streaming, and Splunk's `risky` flag. Every search,
dashboard panel, macro or other SPL that runs a command gets a `uses` edge to
it, resolved with Splunk's sharing rules (an app-only command serves only its
own app). A search that runs a command its app cannot see lists it under
`lineage.unresolved`. Ad-hoc searches in `_audit` count as use, so a command
nothing runs shows under unused objects. Splunk's compiled commands (`stats`,
`eval`...) are not in `commands.conf` and are not catalogued.

### HTTP Event Collector

Each HEC token is an `input` (kind `http`): its default and allowed indexes,
sourcetype, output group and description, with `feeds` edges to its indexes.
The token value is never read into the catalog. HEC's own settings (on or off
for the whole instance, port, SSL) go on the instance as `httpEventCollector`;
while HEC is off, its tokens feed nothing and are flagged critical.

The `usageHec` part reads HEC's metrics (`_introspection`,
`http_event_collector_metrics`) for events, bytes and errors per token, and
`_internal` (`HttpInputDataHandler` errors) for why requests were rejected,
such as an index the token may not write to. Requests with an invalid token are
only counted, on the instance: the token they tried may be someone's real one.
Health then flags rejected requests and requests to a disabled token, and
cleanup lists tokens that received no events in the usage window.

## Several instances

Build each instance with its own `--instance`, then merge (about 6.5 GB of memory per million objects merged; see docs/PERFORMANCE.md):

```bash
uv run delvecat-ingest build --url https://sh:8089   --instance prod-sh  --out sh.json
uv run delvecat-ingest build --url https://idx1:8089 --instance prod-idx --only serverInfo,indexes --out idx.json
uv run delvecat-ingest build --url https://ds:8089   --instance prod-ds  --only serverInfo \
    --products deploymentServer --deployment-apps-dir /opt/splunk/etc/deployment-apps --out ds.json
uv run delvecat-ingest build --instance soar --soar-url https://soar.example.com --out soar.json
uv run delvecat-ingest merge sh.json idx.json ds.json soar.json --annotations ../annotations \
    --previous catalog/ --shard --out catalog/
```

The merge links what crosses instances: search-head searches to indexer
indexes, role patterns to every matching index, Deployment Server inputs to
the indexes they feed, deployment clients and forwarders to the hosts in the
data, ES detections to SOAR labels, UBA data sources to Splunk indexes. Names
of global objects (indexes, sourcetypes, hosts, SOAR labels) are matched
across instances; an index name configured on several indexer clusters links
to all of them. Merge unredacted bundles and redact the result.

### Deployment servers in two tiers

A second-tier deployment server takes apps from an upstream one into its own
`deployment-apps` folder (`repositoryLocation` in its `deploymentclient.conf`) and
passes them on to its forwarders. Build each deployment server as its own instance
and merge them:

```bash
uv run delvecat-ingest build --url https://ds:8089      --instance prod-ds      --only serverInfo \
    --products deploymentServer --deployment-apps-dir /opt/splunk/etc/deployment-apps --out ds.json
uv run delvecat-ingest build --url https://ds-emea:8089 --instance prod-ds-emea --only serverInfo \
    --products deploymentServer --deployment-apps-dir /opt/splunk/etc/deployment-apps --out ds-emea.json
uv run delvecat-ingest merge ds.json ds-emea.json ... --out catalog/
```

Each build records whether the server is itself a deployment client (its upstream,
repository location, and the apps it got from upstream: `origin` `upstream` or
`local` on its apps). The merge recognises the upstream's client record as the
second-tier server (same GUID as its `server/info`, else the same host name) and:

- gives each deployment server a `deploymentTier` (1 = top) and the second tier its
  `upstreamInstance`;
- links each upstream app to the copy it becomes downstream (`deploys`), so lineage
  runs from the top-tier server class to the forwarders of the second tier;
- warns when server classes send the second-tier server apps with `stateOnClient`
  other than `noop`: it cannot enable them, so the install fails at every phone home
  (a `whitelist.0 = *` class often catches it by accident);
- marks a forwarder that moved from one deployment server to the other (`movedTo`):
  its old record no longer counts as not phoning home.

Deployment apps read from the apps folder record their version and label (`app.conf`),
and each app records how many server classes deploy it and how many clients have it; an
app in no server class and on no client is flagged (`deploymentAppUnused`). Each server
class records how many clients it matches (`clientCount`, when the clients were read); one
that matches none is flagged (`serverClassNoClients`).

Every server class also records the settings each of its apps gets (`appSettings`:
`restartSplunkd`, `stateOnClient`, from the class:app stanza, the class, or `[global]`),
and a client's failed apps keep Splunk's reason (`observed.appFailures`).

### From PowerShell

`../scripts/Build-Catalog.ps1 -Config catalog.psd1` builds every instance in a
config file ([example](../scripts/catalog.example.psd1)) and merges them as
above, with annotations, redaction, `--previous` and `--shard` applied to the
merge. Tokens are read from environment variables (or asked for without
echoing) and passed to `delvecat-ingest` only through its environment.

## Which hosts send which sourcetypes

Part `hostSourcetypes` (it needs `inventory` and `hosts`) links each host to the
sourcetypes it sent in the inventory window: `host feeds sourcetype`, from one
search of index metadata (`| tstats count by host, sourcetype`, no events read).
A sourcetype links to the hosts that sent it the most events, up to
`--max-hosts-per-sourcetype` (500), cut in the search itself so a sourcetype
from 40,000 hosts returns 500 rows. How many hosts sent it in all is kept as
`observed.hostCount`, and on each host how many sourcetypes it sent
(`observed.sourcetypeCount`); the build reports the sourcetypes over the limit.
Links go only to hosts the build kept (`--max-hosts`), so the quietest hosts of a
large environment are counted but not linked.

Without this part, hosts and sourcetypes meet only through an index they both
feed, which says nothing about which hosts send what when an index holds several
kinds of data. In Cypher:
`MATCH (h:host)-[:feeds]->(s:sourcetype {name: "pan:traffic"}) RETURN h.name`.

## Field discovery

`--fields` samples up to 1,000 events of each of the 100 busiest observed
sourcetypes (`--max-field-sourcetypes`), searching only the indexes the
sourcetype was seen in. `--field-indexes web,app_*` narrows it to the
sourcetypes in those indexes (`*` wildcards), sampled only there.

### Data models

Each data model lists its datasets with their constraint, every field (inherited
ones included) and, for the fields a dataset defines itself, the type, flags
(required, multivalue, hidden), display name and comment (`fieldInfo`).
Calculated fields count as fields; the calculations are listed with the eval
expression, regular expression or GeoIP input, or the lookup and its input and
output fields (a lookup calculation also links the model to that lookup).
Acceleration settings other than Splunk's defaults (`acceleration`: backfill
time, max summarization time, concurrency, manual rebuilds, shared summaries...),
`acceleration.allowed`, the tags allow-list and strict fields are kept too.

Searches record which datasets they name (`lineage.dataModelDatasets`):
`from datamodel=Model.Dataset`, `where nodename=Root.Child` (as
`Model.Root.Child`), `| datamodel Model Dataset`, `| from datamodel:Model.Dataset`
and `| pivot Model Dataset`.

### Searches Splunk parses for us

Searches the SPL analyser cannot follow (it fails to parse them, or they use
macros the catalog cannot see) are sent, up to `--parser-assist` of them (default
200; `0` for none), to Splunk's `search/parser` in the search's own app. Splunk
parses them there without running them and expands their macros; lineage is
then derived from Splunk's version (`lineage.parsedBySplunk`).

### What changed between builds

`changes.details` lists, for each modified object (up to 2,000), what changed
key by key (`properties.<name>` one level down) with the value before and after,
cut to 300 characters. Redacted catalogs leave the details out: they can hold
anything redaction rewrites elsewhere. `changeHistory` keeps the changes of the
nine builds before (details trimmed to 300 objects each), newest first, so the
Changes page can show earlier builds and each object its own history; redacted
catalogs leave it out.

### Lookups searches create, and sourcetypes with no data

A search may read a lookup another search creates when it runs (`outputlookup` to a
file that does not exist yet). Such a lookup becomes a lookup object of kind
`runtime` (`createdBy` names the searches), linked to the searches that write and
read it, instead of a broken reference. A search naming a sourcetype with no data
seen and no definition records it under `lineage.noData`, not as broken.

### Commands

Every search records the commands it runs after a pipe (`lineage.commands`), built-in
and custom; custom ones are also linked (`uses`). A search running a command that
deletes data, runs a program, runs a search per result or sends data out (`delete`,
`run`, `runshellscript`, `script`, `map`, `sendemail`, `sendalert`, `dump`, `crawl`,
`input`, `outputcsv`), or a custom command marked `is_risky` or `passauth` in
commands.conf, gets a `riskyCommand` health warning. Commands that only write to a
lookup or index (`outputlookup`, `collect`) are shown as writes in lineage instead.

### REST endpoints

A search that calls `| rest <path>` records the endpoint (`lineage.restEndpoints`) and
`reads` a **REST Endpoint** object (`restEndpoint`), one per endpoint and stack. An
endpoint is named by its collection, `/services/<collection>`: the owner and app of
`/servicesNS/<owner>/<app>/...`, the object a path names (a user, a search, a token),
query strings and the host of a full URL are left out, so
`/servicesNS/nobody/search/saved/searches/Web%20-%20Errors` and
`| rest /services/saved/searches` are both `/services/saved/searches`. Collections one
level deeper keep three parts (`data/inputs/monitor`, `deployment/server/clients`,
`storage/collections/data`...). A path made at run time (`$token$`, a macro) is not
followed. Ad-hoc searches that call an endpoint count as its use (`adhocSearches`).

Endpoints that expose credentials, who may do what or server settings carry
`exposes` and `sensitivity`: `storage/passwords` (critical), `authorization/tokens`,
`data/inputs/http` (HEC tokens), `authentication/users`, `authentication/providers`,
`authorization/roles`, `server/settings`, the admin handlers for credentials and
authentication (`admin/passwords`, `admin/LDAP-groups`, `admin/SAML-groups`...), and `configs/conf-<file>` or
`properties/<file>` for authentication, authorize, server, outputs, web, passwords and
alert_actions. A search, dashboard, panel, workflow action or macro reading one gets a
`sensitiveRestEndpoint` finding (critical for stored credentials, else a warning),
except in apps Splunk wrote (the Monitoring Console reads them by design).

Part `usageRestApi` counts calls to splunkd's REST API per endpoint from its access
log (`_internal`, `sourcetype=splunkd_access`, over the usage window): calls, those that
changed something (POST, PUT, DELETE: `apiWrites`), those that failed (status 400 or
more: `apiFailures`), the last call, and calls by kind of client (`apiClients`: scripts
and tools, browsers, Splunk, from the user agent). Splunk's internal callers
(`splunk-system-user`, `sidecar*`, `nobody`, anonymous) and this build's own calls (user
agent `delvecat-ingest`) are left out. Counts and endpoint names only: who called, from
where, the user agent, the query string and the object a call named are never kept.
The 20,000 busiest endpoint and client pairs are read; the part says so when there
were more.

### Capabilities

Every capability (`authorize.conf` `capability::<name>`, built-in or from an app) is
an object; roles are linked to the capabilities they grant (`grantsAccess`). High-risk
capabilities, those that change who may do what, read secrets, run code, delete data
or change the platform (`admin_all_objects`, `edit_roles`, `edit_user`,
`change_authentication`, `list_storage_passwords`, `delete_by_keyword`,
`install_apps`, `edit_scripted`...), are marked `risk: high` with the reason; a custom
role granting one gets a `riskyCapability` warning (Splunk's own roles are left out).

### Orphaned objects

A knowledge object whose owner is not among the instance's users (read in the same
build) gets an `orphaned` check: `critical` for an enabled scheduled search, which
Splunk no longer runs, `warning` for anything else (noting private ones, which nobody
else can see or change). Objects owned by `nobody`, `admin` or Splunk's system user,
and authentication tokens (they have `tokenNoOwner`), are not checked; nothing is
checked when users were not read.

### Other knowledge objects

- Sourcetype renames (props.conf `rename`): the new name becomes a sourcetype
  (`renamedFrom`), linked from the indexed one by `mapsTo` (`renamedTo`).
- Ingest Actions rulesets (`RULESET-` in props.conf) are index-time rules like
  `TRANSFORMS-`, marked `ruleset`.
- Field filters (Splunk 9.4 and later, `authorization/fieldfilters`): the field,
  what is done to it (removed, hashed, replaced, sed), the indexes and the host,
  source or sourcetype limit, and the exempt roles. A field filter that applies
  to the roles of whoever builds the catalog limits what the build sees: such a
  filter gets an `appliesToBuilder` flag and a `fieldFilterOnBuilder` warning, and
  the app's "much smaller" refusal names it. Governance treats a classified column
  a filter removes, hashes or replaces as masked (`maskedBy`); a store whose every
  sensitive column is masked is not counted as exposed (`access.masked`, with the
  exempt roles in `unmaskedRoles`).
- Workload management (Splunk Enterprise, the `workloads` part, GET
  `workloads/pools`, `rules`, `categories`, `config` and `status`; skipped quietly
  where they answer 404 or 403, as on Splunk Cloud): a `workloadPool` per pool (its
  category, CPU and memory weights, default flags, whether workload management is on,
  numbers from the status endpoint) and a `workloadRule` per rule (predicate with
  email addresses as `<user>`, pool, action `move`, `abort` or `alert`, schedule,
  order, and the roles, users, apps, indexes and search types it names; the rule's
  message to users is not kept). Rules `use` the roles, apps, indexes and pool they
  name (not terms they exclude); saved searches, roles and data model accelerations
  whose `workload_pool` names a pool `use` it. The stack's settings are kept as
  `workloadManagement` on the instance. Checks: `workloadPoolMissing`,
  `workloadRulePoolMissing`, `workloadManagementOff` and `workloadAbortsDetections`
  (an abort rule matching the app correlation searches run in). In a public catalog
  the users a predicate names get their pseudonyms.
- Streaming metric alerts (`metricAlerts` part, `alerts/metric_alerts`; `metricAlert`):
  the metric indexes (`metricIndexes`, each `reads` the index), dimension `filter`,
  `groupby`, `condition` and `trigger` settings (`thresholdCount`, `thresholdPeriod`,
  `suppress`, `expires`, ...), and the alert actions by name (`actions`, each
  `triggers` the alert action). An action's own settings (`action.<name>.*`:
  recipients, webhook URLs) are never kept nor hashed. A 404 or 403 skips the part.
  The public redaction profile drops the filter and the condition's quoted values.
- Machine Learning Toolkit models (`mltkModels` part; `mltkModel`): one per model, from
  the model lookup files MLTK saves (`__mlspl_<model>.mlmodel`, `.onnx.mlmodel` or an older `.csv`, which the `lookupFiles`
  part leaves out of the lookups and shares through the build's cache) and MLTK's REST
  endpoint `/servicesNS/<user>/Splunk_ML_Toolkit/mltk/list_models` (asked as the build
  account) where it answers (only name, app, owner, sharing and
  algorithm; never a model file's contents, path or settings). A 404 or 403 on both
  skips the part. SPL links searches, dashboards and ad-hoc searches to models:
  `fit <Algorithm> ... into [app:]<model>` `writes` it, `apply` `reads` it and
  `summary` `uses` it. A model a search trains with no file yet is an object of
  `source: trainingSearch` (mltk.py), with the algorithm its `fit` names. Checks:
  `mltkModelMissing` (a search applies a model nothing trains and no file is there
  for; judged only where the part ran) and `mltkModelStale` (every training search is
  disabled while an enabled search applies the model); a model no search applies is
  unused.
- `fields.conf` (`fieldDefinition`): indexed fields, `INDEXED_VALUE` and tokenizers.
- App navigation menus (`navMenu`): the dashboards and reports each menu links to.
  An unused dashboard's reason says whether a menu still links it.
- Time range presets (`timeRange`), prebuilt panels (`panel`, their searches
  analysed like a dashboard's; dashboards that include one are linked to it),
  visualizations (dashboards using a custom one are linked to it), multikv tables
  and segmenters (their settings).

### Lookup fields

Every lookup lists its fields (`properties.fields`): lookup definitions as
Splunk reports them (`fields_list`), KV Store collections from their field
types, and lookup table files from the definition that reads them. A CSV file no
definition describes gets its fields from its header row: a read-only
`| inputlookup "<file>" max=20 | fieldsummary | fields field`, run in the file's
own app, for at most `--lookup-headers` files (default 300; `0` for none), four at a time
and within two minutes overall (files not reached are left without fields).
Only field names come back, never values; files shared privately with one user
are skipped. A definition without a field list takes its file's or
collection's (`fieldsFrom` names where they came from), and an automatic lookup
with no `OUTPUT` list adds every lookup field other than the ones it matches on
to the sourcetype.

## Search time limit

Every search a build runs (inventory, hosts, sources, forwarders, field
sampling, usage and health) is cancelled if it runs longer than
`--search-timeout` seconds (default 300; 0 for no limit). Its part is reported
as `failed` with the reason in the bundle's `ingestionReport`, and the build
goes on with the other parts. With a limit, searches run as ordinary search
jobs that Licoryx Delvecat polls and, past the limit, cancels: the one `control` request
it sends, to its own job.

## Publishing to the Splunk app

```bash
export DELVECAT_PUBLISH_TOKEN=...   # account with the delvecat_publisher role
uv run delvecat-ingest publish catalog/ --url https://sh.example.com:8089
```

Stores the catalog in the Licoryx Delvecat Splunk app's KV store collection (see
[../splunk-app/README.md](../splunk-app/README.md)). This is the only command
that writes to Splunk, and it can write only that collection. `--dry-run`
checks access and size; an unchanged catalog is not rewritten.

## Publishing safely

Bundles can be redacted before they go anywhere public:

```bash
export DELVECAT_REDACT_SALT=...   # keep secret; stable pseudonyms across builds
uv run delvecat-ingest build ... --redact-profile public --out catalog/
uv run delvecat-ingest redact catalog/ --redact-profile public --out public/   # after the fact
```

| Setting | `internal` | `public` |
|---|---|---|
| real names | drop | drop |
| user names, owners | keep | pseudonymize |
| hosts, forwarders, clients | keep | pseudonymize |
| source paths | keep | pseudonymize |
| IP addresses | keep | mask |
| internal URLs, DB hosts | keep | drop |
| email alert addresses | domain only (`*@corp.example`) | drop |
| rsyslog filter values, examples, listening addresses, forward targets | keep | drop |

A YAML file (`--redact-profile-file`) can `extends: public` and change any
setting. Names inside SPL text are not rewritten.

## Safety

The HTTP client refuses any request that could change Splunk: only `GET` is
allowed (minus endpoints that act on GET, such as `_reload`), plus `POST` to
an allow-list of search endpoints (running a search, and cancelling Licoryx Delvecat's
own search job when it exceeds the search time limit). The one exception is `publish`, which may
also write the Licoryx Delvecat Splunk app's own catalog collection, and nothing else.
Keys that look like credentials are dropped before anything is written.
Email addresses are collected in one place only: who email alert actions write
to and from (`alertRecipients` on searches; `defaultRecipients` and `sender` on
the email action), as configured, with `$tokens$` kept as written. Users' own
email addresses are not collected, and `--record`ings still drop every email
key. The `internal` redaction profile keeps only the domains, `public` drops them.

The service account needs read access to configuration endpoints, and to
`_internal` for forwarder discovery. Endpoints it cannot read are reported as
`skipped` in the bundle's `ingestionReport` rather than failing the run.

## Tests

```bash
uv run pytest                       # offline, from recorded fixtures
uv run pytest -n auto               # the same, one worker per CPU (pytest-xdist), as CI runs it
uv run --python 3.9 pytest -n auto  # on Splunk 9.x's Python (CI runs 3.9 and 3.13)
uv run mypy                         # type check (Python 3.10 and later); see the baseline below
# against the dev container (see ../deploy):
DELVECAT_LIVE_URL=https://localhost:8089 DELVECAT_SPLUNK_TOKEN=$(cat ../deploy/.dev-token) uv run pytest -k live
```

The type check skips the modules listed as its baseline in `pyproject.toml` (those that
had type errors when checking began). Every other module, and every new one, must check
clean. Fix a listed module's errors, then remove it from the list:
`tests/test_type_baseline.py` fails while a listed module already checks clean.
