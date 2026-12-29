# Licoryx Delvecat Splunk app

The Licoryx Delvecat web app as a Splunk app: the catalog opens inside Splunk Web, for
the people you choose, with no separate web server. Works on Splunk Enterprise
and Splunk Cloud.

There are two ways to get a catalog into it:

- **Build it in Splunk, on demand**: the app's *Build* page (or the search
  command `| delvecatbuild`) reads this Splunk and publishes the catalog. No
  token, no machine outside Splunk. [Details](#build-in-splunk).
- **Build it outside and publish it**: `delvecat-ingest` (or
  `scripts/Build-Catalog.ps1`) then `delvecat-ingest publish`. Needed for a
  catalog of several instances (indexers, Deployment Server, SOAR...),
  annotations from a repository, or the public redaction profile.

## Packages

```sh
make splunk-app
```

| Package | For |
|---|---|
| `dist/delvecat-<version>.tgz` | Splunk Enterprise 10.4 and later, and Splunk Cloud. Splunk's own page template; the build command runs on Python 3.13 with Splunk SDK 3. |
| `dist/delvecat-<version>-legacy.tgz` | Splunk Enterprise 9.x to 10.3. Its own page template (Splunk 10.4 deprecates these); the build command runs on Python 3.9 with Splunk SDK 2. |

Each package also comes as a `.spl` file (`delvecat-<version>.spl`,
`delvecat-<version>-legacy.spl`): the same archive with Splunk's own
extension, which *Install app from file*, `acs apps install private` and
Splunkbase all accept. Use whichever your process expects.

Ready-built packages (`.tgz` and `.spl`) are also committed in [`packages/`](packages/)
(rebuild and replace them with `make splunk-app` after changing the app).

Or download them: the *Splunk app* workflow builds both on every push and
attaches them to the run (Actions > Splunk app > the run > Artifacts), with
their AppInspect reports. Pushing a tag `v<version>` that matches `app.conf`
publishes them as a GitHub release, with a `SHA256SUMS` file and a build
provenance attestation for each package. To check a download:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify delvecat-<version>.tgz --repo <owner>/<repo>
```

The main package passes Splunk AppInspect's Splunk Cloud checks with no
failures. The legacy package fails one, by design: AppInspect no longer
accepts Python 3.9, the only Python Splunk 9.x has; it is not meant for Splunk
Cloud. Tested on Splunk 9.4 (legacy) and 10.4.

## Install

1. **Install the app.** Enterprise: *Apps > Manage apps > Install app from
   file*. Splunk Cloud: upload it as a private app (*Apps > Manage apps >
   Upload app*, or `acs apps install private`). Cloud vets it on upload.
2. **Restart Splunk** (Enterprise; Splunk Cloud restarts when it needs to), after
   installing and after every upgrade: the app's REST endpoints (`restmap.conf`,
   `web.conf`) and its capability (`authorize.conf`) are read only at a start, and
   until then the Build page's imports, tests and schedule answer "not found". The
   app also needs the KV store (on by default; often turned off on heavy forwarders,
   see [below](#without-the-web-interface-heavy-forwarders)): it keeps the catalog there.
3. **Create two roles** (*Settings > Roles*). They need no capabilities; the
   app's permissions refer to them by name:
   - `delvecat_user`: may open the app and read the catalog. Add it to the
     people who should see the catalog.
   - `delvecat_publisher`: may replace the catalog, from the Build page or
     with `delvecat-ingest publish`. Give it to the people who build (with
     their usual roles: building runs a search, and reads what they can see),
     or to one service account with a token for publishing from outside.

   The app creates `delvecat_publisher` itself when it is not there (`authorize.conf`),
   with only the app's own capability `delvecat_publish`; you choose who has it.
   Admins hold that capability too. A role that imports `delvecat_publisher` or
   `admin` (say `soc_lead`, importing `delvecat_publisher`) inherits both what the
   app's permissions allow the role and the capability, so the Build page's
   imports, connection tests and schedule (which check it) work for it as
   building does. `sc_admin` counts only when given to the person directly.

   Until the roles exist, only admins see the app. Someone without
   `delvecat_user` does not see the app at all (Splunk answers "app not found").
4. **Build or publish a catalog** (next sections). Then open *Licoryx Delvecat* from
   Splunk's app menu.

### Search head clusters

Install the app from the cluster's deployer, not on a member: copy the package's
`delvecat` folder into `$SPLUNK_HOME/etc/shcluster/apps/` on the deployer and run
`splunk apply shcluster-bundle -target https://<member>:8089` (the members restart
when the bundle asks it). Keep your own changes (an alert action on the scheduled
reports, say) in that copy's `local/`: what is set on a member's own Splunk Web stays
on that member. Create the roles once, on any member (roles are replicated). The KV
store replicates the catalog between members, so build or publish on one of them;
the scheduled build and import run on whichever member the captain picks, once.

## Build in Splunk

Open *Licoryx Delvecat > Build* (shown to admins and `delvecat_publisher`) and press
*Build now* at the top, or first change the parts to read and the options below it. The page follows the build and shows the new
catalog when it is done: about 10 seconds on a small Splunk, minutes on a large
one. The same from a search:

```
| delvecatbuild [fields=<bool>] [usage=<bool>] [redact=none|internal]
                [instance=<id>] [instancename=<name>] [role=master|slave] [hostname=<name>]
                [dryrun=<bool>] [replacesmaller=<bool>]
                [parts="<part>,<part>,..."] [searchtimeout=<seconds>]
                [fieldindexes="<index>,<index>,..."]
                [rsyslogpaths="/etc/rsyslog.d/<name>.conf,..."]
                [acsstack=<stack>]
```

- **What it reads**: this Splunk (the search head the app is on) and the
  products installed on it (Enterprise Security, DB Connect, Stream, Deployment
  Server, and the Splunkbase Version Catalog app's catalogue of Splunkbase
  releases), over its REST API and with read-only searches of `_internal` and
  `_audit`, exactly as `delvecat-ingest build --url` does. It runs as the
  person who starts it, with their session: **the catalog shows what they can
  see**, so build as an admin for a complete one.
- **Options**: `fields=true` samples events to discover fields (slower; feeds
  schemas, field lineage and quality checks); `usage=false` skips usage and
  health; `redact=internal` drops personal names; `instance` is the id objects
  get (keep it the same between builds, so versions and "first seen" dates
  carry over; the page fills in the current one); `dryrun=true` builds without
  publishing.
- **Parts**: the page lists the 87 parts of a build, in groups (platform, data,
  knowledge objects, usage and health, products), with *Select all* and a box
  per group. Parts marked *search* run Splunk searches; *slow* ones can take a
  while on a large Splunk. Everything but field discovery and the rsyslog
  configuration is selected by default. A part's prerequisite comes with it (field discovery needs the data
  inventory). From a search: `parts="indexes,inventory,savedSearches"` (names
  as in `inapp.PARTS`). **Only the selected parts are read, so the published
  catalog holds only what they find**: use it to try a slow part, or on a Splunk
  where some parts are not wanted.
- **Email alert recipients**: each alert with the email action lists who it
  writes to (To, Cc, Bcc) and from, and the email action its defaults. An
  address is searchable, and the SQL console has "Who alert emails go to".
  `redact=internal` keeps only the domains (`*@corp.example`).
- **Modular inputs and identity groups**: *Modular inputs (add-ons)* lists the
  inputs add-ons define, feeding their indexes; *LDAP strategies, SAML configuration, and their group mappings to roles*
  lists the LDAP strategies and SAML configuration (never server or identity
  provider addresses, bind credentials or certificates) and the identity groups
  that grant roles (member counts only), linked strategy → group → role; Search
  filters them by *Authentication method*.
- **Forwarding outputs**: where this Splunk sends data (indexer groups, indexer
  discovery, syslog, HTTP, Ingest Actions destinations), linked to the transforms
  and HEC tokens that use them; never passwords, keys or tokens. SQL: "Where data
  is forwarded".
- **Acceleration summaries**: data model and report acceleration with size,
  completeness and last use; summaries no search uses (30 days) and failed builds
  are flagged. SQL: "Acceleration summaries by size and last use".
- **Enterprise Security triage**: review statuses, finding suppressions (with
  the detections they mute; ended ones and ones hiding a whole detection are
  flagged), and on ES 8 finding aggregation and suppression rules, automation
  rules, the SOAR apps, assets and playbooks Mission Control shows (an asset's
  name, product, app, whether it is configured, and its host, URL and account,
  never passwords, keys or other settings; with
  them, automation rules and response plans link to the playbooks they run without
  reading SOAR itself, and each playbook to the assets, apps and playbooks its
  metadata says it uses), queues (with the roles that may read or change them, whether active, their
  priority and auto-assignment rules), response
  plans (version, phases, whether active or used, the plan each was made from, and
  the SOAR playbooks, saved searches and SOAR actions their tasks suggest, linked to
  those objects; never a task's notes, files or summaries) and the response plans
  Splunk publishes for ES (each organisation plan linked to the one it came from). Read
  as the ES 8.7 API reference documents them, falling back on earlier ES 8 releases.
  SQL: "Detections muted, grouped or automated in ES".
- **Data Management catalog (Splunk Cloud)**: the objects the Data Management
  metadata catalog lists (datasets, pipelines, destinations...) with kind, type,
  namespace and creator. Skipped on Splunk Enterprise, which lacks the service.
- **Edge and Ingest Processor (Splunk Cloud)**: destinations (kind, runtimes, whether
  data leaves Splunk), Edge Processors (default destination, HEC on, S2S TLS mode) and
  pipelines (runtime, source filter, SPL2 body, destination, status on each processor),
  linked to the sourcetypes they read; a pipeline not applied, or not running on a
  processor, is a finding. Names, kinds and status only: no certificate, key or token.
  Skipped on Splunk Enterprise. Not yet tried against a live Splunk Cloud stack.
- **Azure**: SmartStore volumes and Self Storage on Azure Blob Storage (also S3
  and Google Cloud Storage) are named on an index's storage tiers (provider,
  container, storage account); inputs of the Microsoft Azure and Microsoft Cloud
  Services add-ons say which Azure service they read (Event Hubs, Storage, Entra
  ID, ...) and from where, never keys or secrets.
- **Microsoft add-ons**: inputs of the Microsoft Cloud Services, Office 365,
  Azure and Security add-ons name the Microsoft service they read and the account
  or tenant they use; *Microsoft add-on accounts and tenants* lists those
  accounts (tenant id, client id, cloud), never secrets. An Azure Resource Graph
  input shows its query (KQL) and the Resource Graph tables it reads, and Search
  finds it by words in the query. SQL: "Microsoft add-on
  inputs, the service they read and their account".
- **SPL2 (Splunk 10 and later)**: *SPL2 modules, datasets and connections*
  lists SPL2 modules (owner, permissions, source, the datasets they read),
  SPL2-native datastores (Azure Blob / Data Lake Storage, AWS, Snowflake: data
  source, connection, storage account, container, directory, format), and
  connections (Splunk: name, host, port, account; Azure and other external
  stores: data source, auth method, tenant), never credentials. SQL: "External
  datastores (Azure, AWS, Snowflake) and their connections". Skipped on Splunk 9.x. SQL: "SPL2 modules, who can read them and
  what they read".
- **Index-time routing, filtering and masking**: a sourcetype's page lists what
  its `props.conf` rules do to its events before they are indexed: routed to
  another index, dropped (`nullQueue`), forwarded, rewritten or masked (`SEDCMD`),
  with links to the transforms; `INGEST_EVAL` included. A transform routing to an
  index that does not exist is flagged. SQL: "Data dropped, rerouted or forwarded
  at index time".
- **Federated search**: federated providers (remote Splunk or Amazon S3) and
  federated indexes, linked to the searches that use `index=federated:<name>`.
  SQL: "Federated indexes and where their data lives".
- **Index storage and retention**: each index page shows its retention (days or
  size, whichever comes first), how full it is, its oldest data, and its tiers
  with location, size and buckets, named both ways: hot/warm/cold/frozen/thawed
  and Splunk Cloud's searchable storage (DDAS), Active Archive (DDAA) and Self
  Storage (DDSS). An index near its size limit is flagged: it loses data by size
  before its retention period. SQL: "Index retention and storage".
- **Other inputs**: *Batch, Windows and other inputs* adds the inputs only
  `inputs.conf` lists: batch, Windows event logs, perfmon, registry, AD, host,
  network and print monitoring, PowerShell, SSL and file-change inputs.
- **Scheduled views and Pivot reports**: *Scheduled views* lists dashboards
  emailed as PDFs on a schedule (schedule, recipients, failed runs), linked to
  their dashboard; a report made in Pivot names its data model and dataset.
- **Authentication tokens**: *Authentication tokens* lists each token's user,
  audience, expiry and last use (never its value) and flags expired, expiring,
  never-expiring, unused (90 days) and orphaned tokens. Reading tokens needs the
  `list_tokens_all` capability (admins have it); without it the part is
  reported as skipped (permission denied).
- **REST definitions and Web exposure**: reads only `configs/conf-restmap` and
  `configs/conf-web` (paged, `output_mode=json`), keeps of web.conf only the
  `[expose:*]` stanzas (pattern, methods, disabled; every other stanza is dropped
  as it is read), and never calls a route or handler it finds. The *REST exposure*
  page then shows which REST routes each stack defines, which Splunk Web rules
  match them and with which methods (see *Using the catalog*). Each source is
  recorded as complete, empty, partial, denied, unavailable or failed, with the
  rows, pages, warnings and responding search head; when a refresh fails, the
  previous successful snapshot is kept and shown with its age.
- **Fired alerts**: *Fired alerts* counts how often each alert and detection
  actually triggered (and how often throttling suppressed it), not just ran:
  "Never" marks alerts that may not be needed, and one firing more than 24
  times a day is flagged as noisy. SQL: "Alerts by how often they fire".
- **Custom search commands**: *Custom search commands* lists the commands
  each app adds (script, protocol, risky or not), linked to the searches,
  dashboards and macros that run them. The SQL console has "Custom search
  commands and the searches that run them".
- **HTTP Event Collector**: *Inputs* lists each HEC token (never its value)
  and HEC's own on/off state; *HTTP Event Collector token use* adds events,
  volume and rejected requests per token, with the reason (for example an index
  the token may not write to). An idle token shows under unused objects, and
  the instance card counts requests made with an invalid token.
- **Field discovery in chosen indexes**: with field discovery selected, the page
  offers *Discover fields only in indexes* (comma-separated, `*` wildcards,
  suggestions from the current catalog; `fieldindexes="web,app_*"` in a
  search). Only sourcetypes seen in those indexes are sampled, and only there.
  Without it, each sourcetype is still sampled only in the indexes it was seen
  in, never across all indexes.
- **rsyslog configuration** (part `rsyslog`, off by default): on a Splunk that
  is also a syslog server, the rsyslog configuration of the machine the app runs
  on: its rules, templates and listeners, the files and forward targets the
  rules write to, and which monitor inputs read those files, with checks such as
  a `host_segment` that names the wrong folder or files no input reads (see
  [../ingestion/README.md](../ingestion/README.md#rsyslog-configuration)). It
  reads `/etc/rsyslog.d/remote.conf`, or the files a search names with
  `rsyslogpaths="/etc/rsyslog.conf,/etc/rsyslog.d/*.conf"`. Only `/etc/rsyslog.conf` and `/etc/rsyslog.d/<name>.conf` are
  accepted, also once links are followed, and only regular files of at most
  2 MB, 50 files in all; the account Splunk runs as must be able to read them
  (a file it may not read is reported as permission denied). Comments,
  credentials and email addresses are never kept.
- **Splunk Cloud IP allow lists** (part `acsAllowlists`, off by default): on
  Splunk Cloud (commercial), the subnets on each of the stack's IP allow lists
  (acs, search-api, hec, s2s, search-ui, idm-ui, idm-api; IPv4 and IPv6), read
  from the Admin Config Service at `https://admin.splunk.com` as the person
  building. The build makes **one token for that person's own account, valid
  for 5 minutes**, uses it only for these reads, and deletes it straight after
  (it is never stored, logged or shown; a token it could not delete is
  reported). It needs the `acs_list_ip_allow_list` and `edit_tokens_own`
  capabilities (without them the part is skipped and no token is made), and
  this search head's outbound address on the stack's `acs` allow list. The
  stack comes from Splunk Cloud's tenant info or the host name, or
  `acsstack=<stack>`. The subnets are kept in the app's KV store (kind
  `cloudIpAllowlist`, source `acs`) next to the ones imported on the Build page,
  never in the catalog; each list read in full replaces the ones read before,
  and a list ACS did not answer keeps them. Nothing in Splunk Cloud is changed.
  A scheduled build runs as Splunk's system user, which usually cannot make
  the token: the part is then reported as skipped.
- **Search time limit**: any single search running longer than this (300
  seconds by default; `searchtimeout=0` for none) is cancelled, and its part
  is reported as timed out while the rest of the build goes on. In field
  discovery, a sourcetype whose sample times out is skipped. The same limit
  applies on the command line (`delvecat-ingest build --search-timeout`).
- **Safeguard**: a catalog with more than 20% fewer objects than the current one
  (not counting fields) is not published, because the builder probably sees
  less of Splunk than whoever built the current one (in testing, an account
  with the plain `user` role saw 40% fewer objects than an admin). The page says so and
  offers *Build and replace anyway* (`replacesmaller=true`). With only some parts
  selected, that is the expected outcome, and the page says so.
- **One build at a time**: a second build is refused while one runs. *Cancel*
  stops it (it is an ordinary search job, also in *Activity > Jobs*). Imports,
  removals and `delvecat-ingest publish` take turns with builds the same way: each is
  refused while another holds the catalog (the Build page says which), and one with no
  news for 15 minutes is taken for dead.
- **Replaces** the whole catalog with this Splunk's: a catalog of several
  instances published from outside is replaced (the page warns first).
- **On a schedule**: the Build page's **Schedule** panel turns on the app's own
  report "Licoryx Delvecat - scheduled build" (shipped off), daily, weekly or on a
  cron expression of your choice, with the parts and options selected on the
  page. It is owned by `nobody`, so Splunk runs it as its system user, and it
  publishes like a build started from the page (not if the catalog would be much
  smaller), as "scheduled build". Turn off sets it back to disabled (its search
  and time stay). Because the report runs as the system user, publishers cannot
  write it directly (`metadata/default.meta`): the panel sends the options to the
  app's endpoint `/services/delvecat/schedule` (publishers and admins), which
  checks each one and writes the search itself (`| delvecatbuild ...`, with
  `send=true | collect index=...` for *Then send*), to this report and the
  scheduled import only, with Splunk's system session. Text options may not hold
  `$` (Splunk fills `$name$` tokens in when a report is dispatched), backticks or
  control characters, and both reports set `dispatchAs = user`, so a report
  started by hand (publishers can read it) runs as that person; only the scheduler
  runs it as the system user. With a refresh from an index, *Size limits for
  copies* writes `maxparts=` and `maxsize=` (only when not the defaults); limits
  already in the saved search are kept. The panel flags a saved
  search it did not write. On a *Slave* it ticks *Then send* when the schedule is
  first turned on and says when the master will not hear from it; on a *Master*
  it warns when *Then send* is ticked. A cron expression typed by hand is checked
  before it is saved. Once on, the report is also an alert (`alert.track = 1`, no
  actions): a scheduled build that fails still returns a row, with the scheduled
  builds failed in a row (`failures_in_row`, kept in the `build` document), and two in
  a row, or a KV store that is turned off or failed (`kvstore=`), list it in
  Triggered Alerts; add an action to the stanza (in `local/`) to be told another way.
  With *Then send*, that row carries no error text (it goes on to `| collect`).
- **KV store first**: a build (and an export or import) asks splunkd for the KV
  store's status first and stops at once, saying so, when it is turned off or not
  ready, rather than failing later with a generic HTTP error.
- **Not in Splunk**: annotations from a repository, the public redaction
  profile (it needs a secret salt), other instances. Use the command line for
  those.

## Using the catalog

- **Findings** (header, with a count): every warning and critical check in one
  list, most severe first (data and scheduler problems, tokens, noisy alerts,
  suppressions, routing to missing indexes, retention by size, acceleration),
  filterable by severity, finding, area, app and text, with links and CSV. Each
  says how to fix it; new findings are marked and acknowledged ones hidden.
- **Home** starts with an at-a-glance row (health with its trend, unused, at
  risk, detections that can fire, sensitive data, broken references...), each a
  link, and groups object types by area.
- **Browse** says why each result matched (words highlighted; the property value
  or the part of the SPL that matched) and names the instance when there are
  several; *Table* shows results as a sortable table.
- **Object pages** have an "On this page" menu; SPL is highlighted, with the
  indexes, sourcetypes, macros, lookups and saved searches it names linked; ages
  ("6 hours ago") count from when the catalog was measured, not from today.
- **Coverage** opens on a summary by tactic (the full ATT&CK matrix is one click
  away) and says what would let each detection that cannot fire work.
- **Insights**: each target opens a worklist of what is missing (CSV), and
  descriptions and ownership show their trend over builds. **Domains** and data
  products show described and owned shares and their problems. **Glossary** can be
  searched and sorted, shows unused terms and the sourcetypes each term comes
  from. **Properties** flags dates over a year old and lists who holds each value.
  **Compare** can put up to six sourcetypes and data models side by side.
  **Governance** lists sensitive-data readers as a table and filters the role
  matrix to one user's roles.
- **Testing** (menu): *Test connectivity to another stack* that has the app
  installed. Give its management address (`https://sh.example.com:8089`) and,
  optionally, an authentication token of an account there. This Splunk then checks,
  step by step: the name resolves, the port answers, TLS is trusted (or not checked,
  for a test), the token is accepted, the app is installed and its version matches
  this one, and a catalog is published there. Each failure says the likely cause
  (a firewall, Splunk Cloud's search-api allow list, an untrusted certificate, an
  expired token, a missing role). Only catalog publishers and admins can run it. The
  requests are GETs to fixed Splunk REST paths; the token is sent once for the test
  and is neither stored nor logged. It runs in the app's REST endpoint
  `/services/delvecat/connectivity` (`restmap.conf`), so restart Splunk after
  installing or upgrading to 0.21.0. A name that resolves to this server itself
  (loopback), a link-local address (such as the cloud metadata service
  169.254.169.254), or an unspecified, multicast or reserved address is refused before
  anything connects; private ranges stay allowed. The test, imports from another
  stack and *Check the main stack* connect to the address checked, and trust the same
  certificate authorities: the public ones (certifi), the operating system's, and the
  CA file `server.conf` names in `[sslConfig] sslRootCAPath` (read only; Splunk's
  default SplunkCommonCA is never trusted). The TLS step says which one trusted it.

  ![Testing](../docs/screenshots/testing-connectivity.png)

- **Export and import** (Build page): move a catalog between stacks, for example
  to see the Enterprise Security search head's objects on the ad hoc search head.
  *Download this catalog* saves it as `.json.gz`. *Import* (publishers and admins)
  takes such a file, or reads the catalog straight from another stack that has the
  app (its management address and a token of an account with `delvecat_user`
  there; read-only, the token is used once and not stored). *Combine* keeps this
  stack's catalog and adds the other stack's; importing the same stack again
  replaces its earlier copy, so a regular import keeps it current. *Replace*
  publishes the imported catalog alone. Imported instances are marked, and a build
  here keeps them, replacing only this stack's own part (`| delvecatbuild
  keepimported=false` builds this stack alone). The Build page lists imported stacks
  with where they came from and when, flags any not refreshed for over 7 days, and
  *Remove* publishes the catalog without one. An imported instance's web address that
  is not an `http` or `https` URL is left out (the import says so): it is where every
  *Open in Splunk search* link of that stack goes.
- **Azure diagnostic settings** (Build page): check that Azure resources send their
  logs to an event hub the Splunk Add-on for Microsoft Cloud Services reads. Paste or
  choose the JSON of diagnostic settings (`az monitor diagnostic-settings list
  --resource <id>`, or *JSON view* in the portal) and *Import* (publishers and
  admins). Each is matched with the add-on's Event Hub inputs in the catalog by
  namespace and event hub name: *Read by Splunk* (with the input, index and consumer
  group), *No input reads it*, *Input disabled*, *Other namespace*, *Not sent to an
  event hub* or *No category enabled* (every category switched off). Each setting
  keeps which log and metric categories are switched on and which off (category
  groups such as `allLogs` marked); only those switched on are checked. A setting with no hub name is checked against the per-category hubs
  Azure creates. The inputs list shows what feeds each input and warns when two
  share a hub and consumer group. Kept in `delvecat_catalog` (kind
  `azureDiagnosticSetting`): resource type, name and group, setting name,
  categories, namespace, hub and rule names, who imported it and when; never
  subscription ids, full resource ids or keys (text with a key or connection string
  is refused). Builds keep them; *Remove* deletes one. They also join the catalog as
  it loads, as *Azure Diagnostic Setting* objects linked to the inputs that read
  them (feeds, inferred), each fed by an *Azure Diagnostic Category* object for
  every category it has switched on (category → setting → input → index). Each
  setting also feeds an *Azure Event Hub* object (namespace/name, with its own
  status: which inputs read it, linked to them as *reads*, inferred) and is a member
  of an *Azure Resource Group* and an *Azure Resource Type* object (resource groups
  by name only: the subscription is not kept, so groups of the same name in two
  subscriptions are one object). A setting with every category off only *uses* its
  hub, as it sends nothing. Search
  finds them by resource, setting, category or event hub
  name (filters *Azure event hub status* and *Azure resource*); the input's
  relationships and lineage, the Object graph and the Data flow graph show them;
  and a setting no enabled input reads is a finding (*Azure logs no Event Hub input
  reads*). They are not part of the published catalog, so *Download this catalog*
  leaves them out.

  ![Azure diagnostic settings](../docs/screenshots/azure-diagnostic-settings.png)
- **REST exposure** (Quality and risk): the REST routes each search-head stack
  defines (restmap.conf), the Splunk Web rules that match them (web.conf
  `[expose:*]`) and the HTTP methods each matching rule allows. A *Collection
  result* table gives each stack's and source's coverage and snapshot age; the
  *Combined* view has one row per relationship and one per unmatched record
  (stack, REST app, route, handler, Web app, pattern, methods, match, reason,
  coverage), and the *REST definitions* and *Web rules* views list the records
  themselves. Filter by stack, either app, method and match; *Download CSV* gives
  the filtered rows and *Download evidence (JSON)* their source records and
  coverage. Definitions, rules and relationship rows are counted apart.

  Matching: routes are relative to `/services` (a `/servicesNS/<owner>/<app>/`
  prefix is stripped and kept as evidence), case is kept. `script:` stanzas give
  their `match`; `admin:` stanzas give one route per member under their `match`,
  linked to the `admin_external:` handler of that name (a member with no handler
  is kept and flagged unresolved); other stanza types stay unclassified. In a Web
  pattern `*` is one path segment, `**` zero or more, and a trailing `*` on a
  segment a prefix; a leading or trailing slash is flagged and makes the rule
  indeterminate. Methods are split, trimmed, upper-cased and deduplicated (GET,
  marked *default*, when none is set). Rules from every app of the same stack and
  snapshot are compared; a match across apps is flagged for review. The match is
  *Exact*, *Wildcard*, *No observed Web match*, *Web rule without observed REST
  definition* or *Indeterminate* (an unclassified stanza, a dynamic route, an
  invalid pattern, or a source whose coverage is not complete). A match documents
  configured proxy access only: actual access also depends on the running handler,
  authentication and authorisation, and no route is called inaccessible because no
  rule was seen for it.

  Differences in scope from the files on disk: REST returns each stanza under the
  app its ACL names (which can differ from the folder of the file), adds default
  settings such as `disabled = 0`, and normalises booleans (`true` reads as `1`);
  it shows only what the build account can see, and Splunk Cloud may restrict
  these endpoints (the source then shows as denied or unavailable). Checked against
  `splunk-rolling-upgrade` on Splunk 10.4: all 13 restmap.conf and 10 `[expose:*]`
  stanzas of its `default` files matched, differing only in those added defaults
  and normalised booleans.

  Without REST access, `delvecat-ingest rest-exposure-package APP.spl` gives a
  *package-only* preview from an app package (see the ingestion README); it is
  never mixed with a stack's observations.
- **Azure tenant names** (Build page): the Microsoft add-on inputs and accounts name
  their Azure (Entra ID) tenant by id only. Paste or choose a CSV of tenant id and
  tenant name (header optional, such as `tenant_id,tenant_name`; columns found by
  name in any order, other columns not read) and *Import* (publishers and admins).
  Each *Azure Tenant* object then shows as `<name> (Azure tenant)`, with the
  property *Tenant name*, so Search, the inputs' and accounts' relationships and the
  graphs show and find it by name. An imported diagnostic setting uses the tenant of
  the inputs that read it (setting → tenant, inferred), so its relationships show
  the tenant, and searching a tenant name finds its settings. The panel lists which tenants in the catalog have
  no name yet and which imported names match no tenant. Kept in `delvecat_catalog`
  (kind `azureTenantName`): the tenant id and name, who imported it and when; a
  name holding an email address is not imported, and text with a key, secret or
  password is refused. Importing a tenant again replaces its name; *Remove* deletes
  one. Like the diagnostic settings they are added as the catalog loads, so
  *Download this catalog* leaves them out.
- **Azure subscription names** (Build page): the same for the Azure subscriptions
  the Microsoft add-on inputs name by id. Import a CSV of subscription id and
  subscription name (header optional, such as `subscription_id,subscription_name`;
  the Azure portal's subscription list export reads as it is); each *Azure
  Subscription* object then shows as `<name> (Azure subscription)`, with the
  property *Subscription name*, on Search, Microsoft coverage and the inputs'
  relationships. Kept in `delvecat_catalog` (kind `azureSubscriptionName`): the
  subscription id and name, who imported it and when, with the same refusals as
  tenant names. Added as the catalog loads, so *Download this catalog* leaves them out.
- **Ingest Processor pipelines** (Build page): paste or choose the Ingest Processor
  pipeline overview from Splunk Cloud (JSON: `{"items": [...], "nextLink": ...}`;
  import each page; a list or a single pipeline is read too) and *Import*
  (publishers and admins). Each pipeline shows as a *Pipeline* object (`dmPipeline`)
  named by its title, with its description, runtime (`runtime=cloud` is Ingest
  Processor), created, changed and published dates, *Created by* and *Changed
  by*, and *Changed after it was
  published* when it was saved after its last publish. A pipeline the build found
  through the Data Management API (matched by pipeline id, else by name) gets these
  facts added and keeps its relationships. Kept in `delvecat_catalog` (kind
  `ingestPipelineOverview`): the pipeline id, title, name, description, runtime and
  dates, who created and last changed it (`createdBy`, `updatedBy`, as Splunk
  gives them, often an email address), who imported it and when. Not read:
  `parent` and `permissions`; an email address in a title or
  description becomes `<user>`, and a description with a key, secret or password
  is not kept. Importing a pipeline again replaces it; *Remove* deletes one. Added
  as the catalog loads, so *Download this catalog* leaves them out.
- **Catalogs from other stacks through an index**: other stacks send their catalog
  into an index their forwarding carries here, and this stack imports it from there
  (*Import*, *From an index*), on a schedule if wanted, with no token anywhere. See
  [Catalogs from other stacks through an index](#catalogs-from-other-stacks-through-an-index).
- **Several stacks in one catalog**: Home has a card per stack (objects, findings,
  built here or imported, when and by whom); Health and Findings filter by stack
  (Health's tiles, at-risk and cleanup follow the filter); Insights groups by stack;
  object pages show their stack next to the type; the SQL `instances` table has each
  stack's web address and import details. Runs in the app's endpoint
  `/services/delvecat/transfer`; restart Splunk after installing or upgrading to
  0.23.0 (Splunk keeps REST handlers loaded).
- **Stacks** (Explore): which knowledge objects of two stacks have the same settings,
  which differ, and which are on one only; an object's page says the same under *On
  other stacks*. Each build makes a fingerprint of every knowledge object's settings
  as Splunk reports them over REST (also those the catalog does not keep, such as a
  search's alert threshold, throttling or display settings) and stores only the hash;
  saved searches also get one per part (search and schedule, alert, actions,
  dispatch, summaries, display), to say which part differs. Left out: Splunk's
  bookkeeping, values that change by themselves (next run, a script input's last
  run, the IDs Splunk makes for a data model on each install), an input's host name
  (inherited from each server's own `[default] host`), secrets (never hashed, as never
  stored; an alert's or scheduled view's email settings are compared, not the mail
  server's account); a modular input's own settings count by name only, as the
  catalog lists them. Enabled or not, sharing and roles are compared apart. Objects
  match by type, app and name (private ones by owner too). Not compared: lookup
  files' rows, KV Store records, SOAR and UBA (no knowledge objects), catalogs built
  before 0.51.0; fingerprints are compared only when made by the same rules (they
  changed after 0.51.0: build both stacks with the same version). The public
  redaction profile drops fingerprints. SQL: `entities.fingerprint`.
  Between two Splunk 10.4 stacks, 1,263 of the 1,265 objects on both had the same
  fingerprint; the two that differed had been changed on one.

- **Help** (menu): what each page does, object pages, health and acknowledging,
  building and publishing, roles, what is and is never collected, annotations, the
  SQL console, connection tests, sharing a view, and troubleshooting; searchable.

- **Small things**: a theme choice at the bottom of every page (automatic follows
  your Splunk theme, or light, or dark); *Recently viewed* objects on Home and
  *Back to results* on an object opened from a search; *Copy id* and *Copy link* on
  object pages and *Copy* on SPL; long tables keep their header row in view;
  *Print report* on Health and Findings prints (or saves as PDF) every row with each
  finding's advice, without the menus.

- **Filters stay in the address**, so a filtered view can be shared or bookmarked.
- **Tables** on Findings, Health, Coverage and Governance sort by any column
  (click its header) and download as CSV.
- **Browse** groups its type filter by area (Data, Inputs and forwarding,
  Searches, Knowledge objects, Platform and access, Enterprise Security, SOAR,
  ...) when expanded, and search also finds objects by the values they hold
  (tenant ids, buckets, servers, Event Hub names, containers...).
- **Home** says what the catalog covers: each part of the build, read, skipped
  (and why) or failed, with objects found and time taken; the **Build** page
  shows the same for the last build and has *Reset to defaults* for the parts
  (it otherwise starts from the last build's selection).

- **Health**: every finding by area (data sources, scheduled searches and
  alerts, forwarders, HEC, storage and routing, tokens, Enterprise Security),
  with tiles that filter the list (critical, warnings, new and fixed since the
  last build, acknowledged, at risk, unused) and a bar per check that filters to
  it. Each finding says why it matters and what to do, with a ready search
  (*Open in Splunk search*, *Copy search*). *By owner* and *By app* show who
  needs to act, with CSV. A trend of critical and warning objects per build, the
  findings fixed since the last build, when each finding was first seen, and
  daily skipped/failed runs and alert fires next to searches. Thresholds come
  from the build. **Accept** a finding (known, not fixing) or **snooze** it for
  7, 30 or 90 days with a note: catalog publishers and admins can, everyone sees
  who did and why, and a finding that gets worse shows again. Cleanup lists
  owner, last used, last changed, size an unused index would free and how many
  objects refer to it ("safe to remove" when none), and can include disabled
  objects.

  ![Health](../docs/screenshots/health-overview.png)

- **SQL console**: highlighted editor with table and column suggestions as you
  type (Tab or Enter), *Format*, and errors that say where they are and suggest a
  close name ("Did you mean `last_used`?"); a note when a JSON path in the query is
  in no object's settings. Results sort, filter, collapse long JSON and download as
  CSV; a label-and-number result can be drawn as bars (dates as a line). Examples
  are grouped and searchable; history (last 50) and saved queries stay in your
  browser; *Copy link* shares a query. The database is built once per catalog and
  reused when you come back to the page.

## Catalogs from other stacks through an index

Other stacks with the app send their catalog as events into an index that their
normal forwarding carries to the master stack; the master imports it from there. Unlike
reading another stack directly (which needs its management port and a token each time),
this needs no inbound access to the other stacks and stores no credential, so it can
run on a schedule.

1. **The index**: create `delvecat_exchange` (or another name) on the master's
   indexers, and on each sending stack's search head too (`collect` writes only to an
   index it knows). Keep it short-lived (14 to 30 days: the import looks back 30), and
   let only `delvecat_publisher` and admins search it: it holds catalog metadata, and
   anyone who can search it can read every catalog sent there, whatever the app's own
   permissions. The import panels (*From an index*, *Scheduled import*) list the roles
   whose indexes cover it, as the last build read them (*Check the roles now* reads them
   again with your session, read only), and warn of any beyond admin, sc_admin,
   `delvecat_publisher` and splunk-system-role. Another way to keep roles granted `*` out:
   name it with a leading underscore (`_delvecat_exchange`, in indexes.conf), which `*`
   does not cover. The list is of the roles on the search head you look from: another
   search head that searches the same indexers applies its own roles, so check those
   there too.
2. **Forwarding**: each sending stack's forwarding must carry that index to the
   master's indexers (for separate stacks, route this index there in its outputs).
   Search heads that share indexers with the master need nothing more.
3. **Sending** (on each other stack, as a catalog publisher):
   `| delvecatexport | collect index=delvecat_exchange` sends the published catalog
   now (`collect` needs the `run_collect` capability, which Splunk's `user` role has
   unless your stack removed it); *Schedule*, *Then send this stack's catalog to
   index*, sends it after each scheduled build (`| delvecatbuild ... send=true |
   collect index=delvecat_exchange`, run like the build as Splunk's system user;
   between two Splunk 10.4 stacks, one forwarding to the other, the copy was on the
   master 20 s after the scheduled run). A scheduled build sends only when its
   catalog changed (the manifest's `contentSha`, which leaves out build times), and
   at least every 3 days (`keepalive=1..29`) so the master sees the stack is alive;
   `force=true` sends every time. What changed includes when data last arrived and the
   health checks' ages ("last data 3 hours ago"), so a stack whose data keeps arriving
   usually still sends after each build: it is quiet stacks (test, lab, a stack whose
   apps and data seldom change) that send less. Where the index can be searched on the
   sending stack, a build that would send nothing first checks that the copy noted last
   is in it whole, and sends again when it is not (the `collect` after it failed or was
   cancelled); where the index is only forwarded, the send noted is trusted, so use
   *Check with the master* after changing the forwarding. Each send is noted in the app's KV store
   (`lastSent`): the Build page's *Sent last* shows it, *Verify it is in the index*
   counts its parts there (read-only), *Check with the master* reads the master's
   last scheduled import with a token used for that request only (never stored),
   and *Send now* runs `| delvecatexport | collect index=...` as you. Sent: the
   stack's own part, not the stacks it imported (`relay="a,b"` adds imported stacks,
   with where each came from, so the master judges their age by when their own
   stack sent them; `instances="a,b"` on `delvecatexport` names others),
   compressed, in parts of 64 KB with a manifest, as sourcetype `stash`: not counted
   against the license. About 120 bytes per object: 10 MB for 89,000 objects, 37 MB
   for 300,000.
   Each copy says which Licoryx Delvecat sent it; the master reports copies from a
   version 10 or more releases apart. A copy with the same content as the one it
   holds is not read again: the master notes it, and publishes that the stack is
   alive about every two days.
4. **Importing** (on the master): Build, *Export and import*, *Import*, *From an
   index*, *Look for catalogs* lists the newest complete copy of each stack from each
   host that sent one, with when it was built and sent; *Import* takes it and records
   that host. Then *Refresh stacks imported from index* (Options) makes every build,
   scheduled ones too, take newer copies of those stacks, from the same host only.
   To have builds import new stacks too, turn on *Also import new stacks* (Options;
   `importnew=true` with `importindex`), and optionally name the hosts they may come
   from in *Only from hosts* (`importhosts="es-sh01,idx-cm01"`; empty: any host): each
   build then imports the stacks not in the catalog yet from their newest complete
   copy, recording the host that sent it, and refreshes them from it afterwards. Never
   this stack's own, nor a stack imported already (from any host: another host cannot
   replace one imported from elsewhere); a new stack that two hosts send is left for a
   person to import. Not with
   `keepimported=false` or redaction. The build report says what it added and why not.

5. **Importing between builds** (on the master, *This Delvecat: Master*): the Build
   tab's *Scheduled import* panel turns on the app's own report "Licoryx Delvecat -
   scheduled import" (shipped off), every 15 minutes, hour, 4 hours, day or on a cron
   expression of your choice. It runs `| delvecatimport index=delvecat_exchange`
   (`importnew=true` to add new stacks, `importhosts="es-sh01,idx-cm01"` for only
   those hosts), as Splunk's system user, which must be able to search the index. It
   does not build this Splunk: it reads the published catalog, takes the newest
   complete copy of each stack imported from that index (same host only) and, when
   asked, the new stacks, as a build with `importindex` does, and imports them with
   this stack's own part left as it is (versions, first-seen dates and the history of
   changes carry on, as after an import). The catalog is published only when a copy
   was taken; otherwise the run says "nothing new". While a build or an import holds
   the catalog the run is skipped and says so; the index is read and the new catalog
   made before the catalog is held, and it is not published if someone published
   meanwhile (it is then made again once from the catalog published now, with the
   copies read already), so it holds builds up only while it writes: a build that
   starts then waits for it instead of failing, as long as the check goes on (its
   progress or update time changes; an hour at most), and 10 minutes after it last
   moved. Copies are read several per search (about 1,024 parts at most each), within
   a time budget (`budget=600` seconds by default, `0` for none): the copies not read
   by then are reported `pending: next check`, and what was read is imported; the
   report has `dispatch.max_time = 3600` only to stop one that hangs. Each run keeps its result in
   the `indexImport` document of the app's collection (the panel's *Last check*), with
   what it saw of the catalog (this stack's ids and the imported stacks' marks): while
   that catalog is still the one published, the next run looks in the index only and
   reads the whole catalog only when there is something to take, so frequent checks
   of a large catalog stay cheap. After a check that found nothing new (or took all
   there was), the next one first searches only for manifests indexed since the newest
   it saw (`watermark`, put a minute before that check started at the latest); when
   there are none it says "nothing new" without searching the index whole. It searches
   it whole at least every 6 hours, when its options change, and while a copy is
   pending, still arriving, refused or waiting for a person. It returns one row: status (`imported`, `nothing`,
   `skipped` or `failed`), message, how many stacks it added and refreshed, the failed
   (`failures_in_row`) and skipped (`skipped_in_row`) checks in a row, and the new
   stacks that wait for a person (`decide`). *Check now* runs it once as you. Keep its
   minute away from the scheduled build's (both schedule panels warn when they meet).
   Home (*At a glance*) says when the last check failed (critical from 3 in a row) or
   the report has not run for 3 of its intervals, and when an imported stack's copy is
   older than the Imports tab's days (7 by default); builds and scheduled imports that
   publish put an *Imported stack not refreshed* finding on such a stack (copy sent over
   7 days ago), naming the host and index.
   Until it is first saved the panel starts from the index named in *Refresh stacks
   imported from index* (Options), or else the one most stacks were imported from;
   *From an index* starts from the one the scheduled import checks, and the Build page
   says when Options and the scheduled import name different indexes. The app's Help
   has the same setup as a checklist (*Setting up a master and slaves*).

   The document also keeps, from one check to the next: the last import
   (`lastImported`: when, the stacks added and refreshed, the catalog published), the
   last check that worked (`lastOkAt`), the failed and skipped checks in a row and since
   when, the last 20 runs (`runs`), the new stacks no check adds because several hosts
   send them or they come from a newer version (`needsDecision`: the panel says they
   wait for you; the reports name them `decide`), and the senders (`senders`: of each
   stack and host, the newest copy sent, the copy taken here, a newer copy not complete
   yet with when a check first saw it, or none left in the index). The panel shows them,
   and says when the schedule is on but no check has run for three of its intervals.
   The report is shipped as an alert as well (`alert.track = 1`, `alert_condition =
   search failures_in_row>=3 OR kvstore="disabled" OR kvstore="failed"`, no actions):
   once turned on, three failed checks in a row (or a KV store turned off or failed,
   when the streak kept there cannot be read) list it in Triggered Alerts; add an action to the stanza (in `local/`) to be
   told another way. A check that stops with an error (the KV store refusing the
   catalog, say) still returns its row, with the error also shown with the search,
   so that the alert sees it. A check that cannot read the last check's document
   (read twice) does not write over it.

Checks: every part must be there and the sha256 must match, or the copy is passed
over (a copy still arriving waits for the next build); a stack's own catalog is never
imported over itself; a newer copy of an imported stack sent from another host is not
taken by builds (the build report says so) but is listed, for a person to judge.
Copies, and their parts, are told apart by host: the same copy sent again from another
host is listed as that host's and neither hides nor spoils the first, and an import
names the host it takes. A host name is whatever the sender says, though: these checks
keep mistakes apart, they do not stop a forwarder set up to pretend, so let only the
stacks meant to send forward to the master's indexers (forwarder certificates or
tokens on the receiving port). *Also import new stacks* trusts whatever forwards into
the index (with *Only from hosts*, whatever forwards under those names), so turn it on
only where the forwarding into it is controlled.

Each copy is checked on its own before a build or a check takes it, so one bad copy
cannot fail every build until it ages out of the index: its size must be what its
manifest says, every object must be of the instance it says (its id starts with that
instance), none may be of this stack, and it must not be redacted. A copy that fails
is reported for its stacks and the last good copy kept; a stack kept from before that
cannot be combined with this stack's new build is left out of that build and reported
(`imports.kept`). A copy brings only what is of its own stacks: report lines of other
instances, data product assets that are not its objects and open references from
objects not its own are left out (the report says how many), and its stacks must have
the names and kinds its manifest lists (the names the Build page shows before the
first import). When a stack has no copy in the index, or only an incomplete one, the
report says how old the copy kept is (a long-kept copy may mean the index's retention
is shorter than how often that stack sends: the *Scheduled import* panel reads the
index's `frozenTimePeriodInSecs`, read only, and warns when it is shorter than twice
the time between a sender's copies, or longer than the 30 days imports look back). A held copy is never replaced by an older one: when the newest copy
loses parts after it was taken, the run says "the newest copy is not complete here"
and keeps it. When the newest copy is from a newer Licoryx Delvecat, the newest one
this version reads is used and the report says to upgrade. Copies are ordered by
when they were sent, but never later than when they were indexed here (a copy dated
in the future does not stay the newest). A copy over 8,192 parts (512 MB sent) or
1,500 MB uncompressed is listed as too large and not read; `maxparts=<n>` and
`maxsize=<MB>` on `| delvecatbuild` and `| delvecatimport` raise the limits. The
manifests search keeps, of each stack, the newest four copies per host (the most
ever counted), and search jobs keep up to a million events instead of Splunk's
default 10,000. A copy the scheduled import could not take is noted in its
`indexImport` document (`refused`: copy, host and why) and not read again while it is
that host's newest.

*Remove* (Imported stacks) and *Ignore* (a new stack listed from the index) keep a
stack out of builds and checks that add new stacks; otherwise the next one would bring
a removed stack straight back from its next copy. They are listed in the `declined`
document of the app's collection (id, host, who, when); importing the stack, or *Stop
ignoring*, takes it off the list.

## Without the web interface (heavy forwarders)

Every build is a search command, so an instance whose web interface is off or out
of reach (a heavy forwarder, say) is built from its command line; its catalog is then
seen on a master, sent there through an index (above) or as a file.

The app keeps the catalog in the KV store, which many heavy forwarders turn off
(`[kvstore] disabled = true` in server.conf): turn it on there first. A build on an
instance without it stops at once and says so.

1. **Install** the app and restart:

   ```
   /opt/splunk/bin/splunk install app /tmp/delvecat-<version>.tgz -auth admin:<password>
   /opt/splunk/bin/splunk restart
   ```

2. **Build** once, to check (the one-row result says how many objects, which parts
   ran and any problems):

   ```
   /opt/splunk/bin/splunk search '| delvecatbuild instance=hf01 instancename="Heavy Forwarder 01"' -app delvecat -auth admin:<password>
   ```

   On a Deployment Server this also reads its deployment apps folder
   (`repositoryLocation` in serverclass.conf, else `$SPLUNK_HOME/etc/deployment-apps`;
   only read): each app's inputs (every kind; add-on inputs by setting name only, with
   the account they name; never a HEC token) and output groups (never passwords or
   certificates), linked app → input → index and sourcetype, and input → the output
   group its `_TCP_ROUTING` names (else its app's default group). The instance card
   shows the repository location and the folder read (*Deployment server*), and
   for deployment servers in tiers the upstream server it takes apps from and the
   downstream ones that take apps from it (joined when their catalogs are combined;
   otherwise the upstream by the address it phones home to). Search filters objects
   by the *Server role* of their instance (deployment_server, indexer, search_head...).

   `instance` is the short id in every object's id (letters, digits, `-`, `_`; this
   Splunk's server name when left out): keep it the same on every build, or the next
   one lists everything as removed and added again. `instancename` is the name shown
   (the id when left out) and can change at any time. `role=master` or `role=slave`
   and `hostname=` set what the top bar shows for this Delvecat (the Build page's
   *This Delvecat* tick boxes and *Host name*). Without `parts=` every part
   runs, the inputs among them (`inputs`, `otherInputs`, `modularInputs`, `outputs`),
   as on the Build page; field discovery only with `fields=true`, and the rsyslog
   configuration only when `parts=` names `rsyslog` (on a heavy forwarder that is
   also the syslog server, say). A heavy forwarder
   usually forwards its own logs rather than keeping them, so the searched parts find
   little there: `usage=false` skips the usage searches.

3. **Send** the catalog to the master through the exchange index (create it on
   the master's indexers, and on this instance so `collect` knows it; its events
   are forwarded like any other data, so the forwarder's outputs must carry that
   index):

   ```
   /opt/splunk/bin/splunk search '| delvecatbuild instance=hf01 instancename="Heavy Forwarder 01" send=true | collect index=delvecat_exchange' -app delvecat -auth admin:<password>
   ```

   On the master: Build, *Export and import*, *Import*, *From an index*; with
   *Refresh stacks imported from index* its builds then take newer copies of hf01.

4. **Schedule** it: turn on the app's scheduled build in
   `$SPLUNK_HOME/etc/apps/delvecat/local/savedsearches.conf`, then restart:

   ```
   [Licoryx Delvecat - scheduled build]
   search = | delvecatbuild instance=hf01 instancename="Heavy Forwarder 01" send=true | collect index=delvecat_exchange
   enableSched = 1
   disabled = 0
   cron_schedule = 17 2 * * *
   ```

Without installing the app on it, the instance can also be read from any machine
that reaches its management port, with the command line of `ingestion/` and a token
of an account there; the file is then imported on the master (Build, *Export
and import*, *Import*, from a file):

```
export DELVECAT_SPLUNK_TOKEN=<token>
uv run delvecat-ingest build --url https://hf01:8089 --instance hf01 --instance-name "Heavy Forwarder 01" --out hf01.json
```

## Publish a catalog

```sh
export DELVECAT_PUBLISH_TOKEN=...   # token of the account with delvecat_publisher
cd ingestion
uv run delvecat-ingest publish ../catalog --url https://sh.example.com:8089
```

or, from PowerShell, add `-PublishUrl https://sh.example.com:8089` to
`Build-Catalog.ps1`. `--dry-run` checks access and prints the size without
writing; an unchanged catalog is not rewritten (`--force` does).

Splunk Cloud: the management port (8089) must allow your build machine's IP
address (ACS `search-api` allowlist), as for reading Splunk.

Publish to one search head of a search head cluster: the KV store replicates
the catalog to the others.

## What the app stores, and who can see it

The catalog lives in the app's KV store collection `delvecat_catalog`:
gzip-compressed JSON, base64-encoded, in parts of 4 MB (a KV store document is
limited in size), plus a pointer document `current`. A new catalog is written as
a new generation; the pointer switches to it in one write, then older
generations are deleted, so a page loading meanwhile never mixes two catalogs
(the pointer's sha256 checks it).

| | Read | Write |
|---|---|---|
| The app | `admin`, `sc_admin`, `delvecat_user`, `delvecat_publisher` | `admin`, `sc_admin` |
| `delvecat_catalog` | the same | `admin`, `sc_admin`, `delvecat_publisher` |
| `delvecat_acks` (accepted and snoozed findings) | the same | `admin`, `sc_admin`, `delvecat_publisher` |
| `delvecat_queries` (the SQL console's shared queries) | the same | `admin`, `sc_admin`, `delvecat_publisher` |
| `delvecatbuild` command (Build page) | run: `admin`, `sc_admin`, `delvecat_publisher` | `admin`, `sc_admin` |
| "Licoryx Delvecat - scheduled build" report | `admin`, `sc_admin`, `delvecat_publisher` | `admin`, `sc_admin`; publishers through `/delvecat/schedule` (the Schedule panel), which writes the search |
| `delvecatexport` command (send to a main stack) | run: `admin`, `sc_admin`, `delvecat_publisher` | `admin`, `sc_admin` |
| `delvecatimport` command (scheduled import) | run: `admin`, `sc_admin`, `delvecat_publisher` | `admin`, `sc_admin` |
| "Licoryx Delvecat - scheduled import" report | `admin`, `sc_admin`, `delvecat_publisher` | `admin`, `sc_admin`; publishers through `/delvecat/schedule` (the Scheduled import panel), which writes the search |

| `/delvecat/connectivity`, `/delvecat/transfer`, `/delvecat/schedule` (REST) | call: `admin`, `sc_admin` or the `delvecat_publish` capability (`delvecat_publisher`, `admin`, and roles importing them) | |
| `/delvecat/catalog` (REST) | call: whoever may read `delvecat_catalog` | |

(`metadata/default.meta`, `default/authorize.conf`.) The page reads the catalog with the viewer's own
Splunk session, so these permissions decide who sees it. The catalog is
deliberately not a file in the app's static folder: Splunk serves those to any
logged-in user.

Building in Splunk also keeps a `build` document there: who started the
last build, its progress and result, which the Build page shows. The scheduled
import keeps an `indexImport` document: when it last checked, who ran it and what
it found, its last import, streaks and recent runs, the new stacks that wait for a
person, and what each host last sent.

**Writing to Splunk.** Licoryx Delvecat writes nothing outside its own app, and
inside it only these, each by someone who may (publishers and admins, unless said):

- **The catalog**: publishing (`delvecat-ingest publish`, a build in Splunk, an
  import or a removal on the Build page, the scheduled import) writes only the
  `delvecat_catalog` collection: `POST` to its `batch_save` and `DELETE` of its older
  documents (`transport.publish_allowlist`).
- **The app's other documents in that collection**: `build` (the last build's
  progress and result), `indexImport` (the scheduled import's last checks),
  `lastSent` (what this stack last sent through an index), `declined` (stacks kept
  out of builds), and what the Build page's imports keep: IP allow lists and their
  descriptions (`cloudIpAllowlist`), Azure subscription and tenant names, Azure
  diagnostic settings and Ingest Processor pipelines (each removed again from the
  same panel).
- **`delvecat_acks`**: one document per finding a publisher accepts or snoozes on
  the Health or Findings page (removed on *Undo*).
- **`delvecat_queries`**: one document per query a publisher shares from the SQL
  console's *Saved* tab (removed when unshared).
- **The two scheduled reports**: `/delvecat/schedule` writes only their search,
  schedule and on/off (`schedule.schedule_allowlist`: a `POST` to each, by name),
  composing the search itself from checked options.
- **One ACS token**, only when a build's `parts=` names `acsAllowlists`: a 5-minute
  token for the person building, deleted by id straight after
  (`transport.token_allowlist`). Never stored or logged.
- **`delvecat.log`**, the app's own log file (below).

Every other request is read-only. The connection test (Testing page) writes nothing:
it only reads the other stack. An import reads the other stack the same way and writes
only this stack's catalog collection, as a build does. Sending a catalog to another
stack through an index is opt-in and done by `| collect`, which whoever runs or
schedules it adds after `| delvecatexport` or `| delvecatbuild send=true` (those only
return the events), into the index they name.

**Log.** The app's REST endpoints and commands write one line per call or run to
`$SPLUNK_HOME/var/log/splunk/delvecat.log` (rotated at 5 MB, five files), which Splunk
indexes into `_internal` like its own logs: what (`action=build`, `import`,
`export`, `transfer`, `schedule`, `connectivity`; `catalog` only for errors), who
(`user=`, or "scheduled build"), the outcome, the HTTP status of an endpoint, how
long it took and the search id; on an unexpected error, the error's type and where
it happened (`where=`, files and lines). The only error text logged is what the
person is shown anyway: an endpoint's reason for refusing a request, and the message of
a failed build, import or export (the Build page shows it); an endpoint's unexpected
error is logged by its type and place alone, as its text may quote what was sent.
Never a token, a session key or a request's body. To find the failures:

```
index=_internal source=*delvecat.log (outcome=failed OR outcome=error OR outcome=refused)
```

Everyone with `delvecat_user` sees the whole catalog: every index, search,
role and user it describes, including objects their own Splunk permissions
hide. Give the role accordingly, or publish a redacted catalog
(`--redact-profile internal` or `public` when building).

## Size

A catalog of 88,000 objects and 292,000 relationships is 6.6 MB compressed:
it publishes in about 6 seconds and opens in Splunk in about 4.

## Notes

- The page has Licoryx Delvecat's own header (not Splunk's bar); its *Splunk* button
  goes back to Splunk's home page.
- **After an upgrade the page looks old (for example, no Build button)?** The
  browser is showing the previous version from its cache. Reload with
  Ctrl+Shift+R (Cmd+Shift+R on a Mac), or have an admin open `/en-US/_bump` and
  press *Bump version*, which makes every browser fetch the app's files again.
  From 0.2.1 on, each package has its own `build` number in `app.conf`, which
  Splunk Web puts in the files' URLs, so upgrades from 0.2.1 onwards show the new
  page without this. (0.1.0 and 0.2.0 had no build number.)
- The SQL console (SQLite as WebAssembly) works inside Splunk Web.
- **Content-Security-Policy.** Splunk 10.4 sets none on the app's page (only on
  Dashboard Studio pages), but a proxy or a hardened setup may add one. The app
  needs `script-src 'self'` (its pages load as further scripts), `worker-src 'self'`,
  `connect-src 'self'` and `img-src 'self' data:`; the SQL console also needs
  `'wasm-unsafe-eval'` in `script-src`, and without it says so while the rest of the
  app works. Splunk's own page needs more than the app (an inline script, and `eval`
  in its theme loader), so add these to what your Splunk already allows. Tested with
  the policy enforced (`test/e2e.cjs`, section `csp`).

## Testing

`test/e2e.cjs` drives the app in a disposable Splunk (for example
`splunk/splunk:10.4` or `9.4` in Docker, with the package mounted in
`etc/apps`) through Splunk Web and the REST API. It checks access by role, the
empty state, builds from the page, every page of the catalog as a viewer, field
discovery in chosen indexes, partial builds and the size safeguard, cancel,
two builds at once, a publisher who sees less, dry runs, acknowledging findings (Health
and Findings), what uses an object and its impact, keyboard use of the menus and
the Go to dialog, and, when the Splunkbase Version Catalog app is installed (its input
can stay disabled), Splunkbase versions of the installed apps from test records it
adds to that app's catalogue and removes again, and catalogs through an index (in an
index it creates and deletes again): sending with `| collect`, listing, checking and
importing a copy, and builds refreshing it from the same host only, with a second
stack simulated by copies sent under other host names. The header of the script
lists the users it expects. Last run: Splunk 10.4, all passing (earlier versions on
9.4 too). Two real stacks, one forwarding to the other, were also tried for the
index exchange: import, refresh and the scheduled send. The `csp` section runs the
app under an enforced Content-Security-Policy (see Notes).

## Layout

```
splunk-app/
  delvecat/                 the app (built page goes to appserver/static/build/)
    default/app.conf, collections.conf, commands.conf, searchbnf.conf, data/ui/{nav,views}
    default/authorize.conf  the delvecat_publish capability the REST handlers check
    metadata/default.meta   permissions
    appserver/static/pages/catalog.js   loads the page (Splunk's templates load pages/<view>.js)
    bin/delvecatbuild.py    the build command; bin/lib/ is filled by make (packages below)
    bin/delvecat_log.py     the app's log (delvecat.log, indexed into _internal)
  legacy/                   overlay for Splunk 9.x to 10.3: the view, its template, Python 3.9
  requirements.txt          pure-Python packages bundled in bin/lib (plus delvecat_ingest
                            and the Splunk SDK: 3.x, or 2.x in the legacy package)
```
