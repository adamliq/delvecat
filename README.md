# Licoryx Delvecat

A metadata catalog for the Splunk ecosystem: Splunk Enterprise & Cloud,
Enterprise Security, SOAR, UEBA, Asset and Risk Intelligence, Stream,
Deployment Server and DB Connect. It is inspired by OpenMetadata, but runs
as a **static web app** (GitHub Pages friendly) or as a **Splunk app**, and
**never changes Splunk**: it only reads, and the Splunk app's catalog is the
one thing it stores (in that app's own KV store collection).

See [docs/PLAN.md](docs/PLAN.md) for the architecture and roadmap.

## Screenshots

From the demo catalog (`make dev`): four instances, merged.

<img src="docs/screenshots/readme/home.png" alt="Catalog overview: instances, findings at a glance and documentation coverage" width="100%">

<table>
<tr>
<td width="50%" valign="top">

**Search**<br>Every object of every stack, with facets by type, product, app, domain and owner.

<a href="docs/screenshots/readme/search.png"><img src="docs/screenshots/readme/search.png" alt="Search" width="100%"></a>

</td>
<td width="50%" valign="top">

**Lineage**<br>Sources on the left, consumers on the right, badged with health, risk and sensitive data.

<a href="docs/screenshots/readme/lineage.png"><img src="docs/screenshots/readme/lineage.png" alt="Lineage" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Detection coverage**<br>MITRE ATT&amp;CK and CIM coverage, and the detections that cannot fire.

<a href="docs/screenshots/readme/coverage.png"><img src="docs/screenshots/readme/coverage.png" alt="Detection coverage" width="100%"></a>

</td>
<td width="50%" valign="top">

**Health**<br>Stale data, ingestion and scheduler problems, with a fix for each finding.

<a href="docs/screenshots/readme/health.png"><img src="docs/screenshots/readme/health.png" alt="Health" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Governance**<br>Where sensitive data lives, how it spreads, and who can reach it.

<a href="docs/screenshots/readme/governance.png"><img src="docs/screenshots/readme/governance.png" alt="Governance" width="100%"></a>

</td>
<td width="50%" valign="top">

**Object graph**<br>Every link one hop out, expandable, with Cypher-style queries.

<a href="docs/screenshots/readme/graph.png"><img src="docs/screenshots/readme/graph.png" alt="Object graph" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Data flow**<br>From inputs through forwarding and routing to indexes and what reads them.

<a href="docs/screenshots/readme/dataflow.png"><img src="docs/screenshots/readme/dataflow.png" alt="Data flow" width="100%"></a>

</td>
<td width="50%" valign="top">

**Data size**<br>Disk, license and events by stack, index and sourcetype.

<a href="docs/screenshots/readme/datasize.png"><img src="docs/screenshots/readme/datasize.png" alt="Data size" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Deployment topology**<br>Deployment servers by tier, apps by server with versions and drift.

<a href="docs/screenshots/readme/deployment.png"><img src="docs/screenshots/readme/deployment.png" alt="Deployment topology" width="100%"></a>

</td>
<td width="50%" valign="top">

**Schemas**<br>Field schemas per sourcetype, lookup and KV store collection, with CIM mapping.

<a href="docs/screenshots/readme/schemas.png"><img src="docs/screenshots/readme/schemas.png" alt="Schemas" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Insights**<br>Documentation, ownership and classification coverage against targets.

<a href="docs/screenshots/readme/insights.png"><img src="docs/screenshots/readme/insights.png" alt="Insights" width="100%"></a>

</td>
<td width="50%" valign="top">

**SQL console**<br>Read-only SQLite over the whole catalog, in the browser.

<a href="docs/screenshots/readme/sql.png"><img src="docs/screenshots/readme/sql.png" alt="SQL console" width="100%"></a>

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Getting started**<br>Max, the lilac Burmese, shows newcomers what Delvecat does, how to get a catalog and, once there is one, where to look and what to try first.

<a href="docs/screenshots/readme/welcome.png"><img src="docs/screenshots/readme/welcome.png" alt="Getting started page with Max climbing down into a cave of green crystals, the catalog in numbers, and where to look" width="100%"></a>

</td>
<td width="50%" valign="top">

**Loading**<br>While the catalog loads, Max walks through the cave and lights each crystal he finds.

<a href="docs/screenshots/readme/loading.png"><img src="docs/screenshots/readme/loading.png" alt="Loading screen: Max walks through a cave finding crystals" width="100%"></a>

</td>
</tr>
</table>

## How it works

![How Licoryx Delvecat collects its catalog: a read-only build of one stack, and catalogs from slave stacks imported into the master stack](docs/collection-topology.svg)

Online and offline, each side with several stacks, linked only by a file carried by hand:

![Online and offline Delvecat, each with a master stack, slave stacks and the Splunkbase Version Catalog app; the version catalogue file is exported online and imported offline](docs/online-offline-topology.svg)

What a build reads, part by part, and what it never keeps:

![What a Delvecat build collects: 87 parts in five groups (platform, data, knowledge objects, usage and health, products) feeding one catalog, and what is never collected](docs/components-collected.svg)

1. `delvecat-ingest` (Python, `ingestion/`) reads metadata from Splunk with a
   read-only client and writes a JSON **catalog bundle** that conforms to
   [`schemas/catalog.schema.json`](schemas/catalog.schema.json).
2. The web app (`web/`) loads `catalog/catalog.json` (single file or sharded)
   and provides search, browsing, entity pages and relationships entirely in
   the browser. **Open file** / **Open folder** load a local bundle without
   uploading it; `?bundle=<path>` loads another bundle from the same site (links to other sites are ignored, and inside Splunk a banner says the catalog is not the published one).
3. A **Health** page shows stale or anomalous data, ingestion and scheduler
   problems, and a cleanup report of objects nobody uses.
4. A **Governance** page answers "who can see PII?": classifications spread
   through lineage to derived data, and roles and users are traced to the
   sensitive data they can search or read. Bundles can be redacted
   (`--redact-profile public`) before publishing.
5. **Domains** and **data products** group objects by business area, with
   roll-ups of health, sensitivity and documentation per domain and product.
   Upstream and impact lists, and any search result set, can be exported to CSV.
   **Structured properties** add typed, validated fields (retention tier,
   compliance scope, review date...) with search filters and coverage.
   **Field-level lineage** shows which fields each search reads and how
   (filter, group by, aggregate, eval, lookup...), where each result column
   comes from, which configuration defines a field, and what breaks if a
   field changes or disappears.
   Classifications follow the data **column by column**: a summary built from
   counts is not PII, and a search only reads PII when it uses a PII field.
   `stopsClassifications` stops a classification at a masking search.
   **Schemas** (from a sourcetype schema catalog prototype): typed field
   schemas with null rates, CIM data model mapping and coverage, most similar
   schemas, a side-by-side compare view, a shared-field network, field
   lineage from sourcetype through data model to the searches that read it,
   glossary terms linked to field names with inconsistent-type warnings, and
   data quality checks (built in and as code).
   **Visualizations**: lineage graphs badge health, risk and sensitive data;
   a column lineage diagram traces result columns to source fields; a
   relationship graph shows every link one hop out; an Insights page charts
   documentation and ownership coverage and the most used objects.
   **At-risk alerts** flag objects that depend, directly or through other
   objects, on something unhealthy, broken or disabled, and show what each
   problem puts at risk.
   An in-browser **SQL console** (SQLite, read-only) queries the whole catalog:
   objects, relationships, settings, access, health and annotations.
6. Descriptions, owners, tags, classifications, domains and the glossary live in
   [`annotations/`](annotations/README.md) as YAML and change through pull
   requests. Each entity page links to "suggest an edit" on GitHub.

Tested at the size of a large estate (88,000 objects, 292,000 relationships):
first load in about 3 seconds, every page under a second except the SQL
console. See [docs/PERFORMANCE.md](docs/PERFORMANCE.md) and `make perf`.

## Detection coverage, risk and ES

A **Coverage** page grades your detections against MITRE ATT&CK and the
CIM data models, and lists detections that cannot fire.

**Risk-based alerting** is read from every search with the risk action (risk objects with type and
score, threat objects, the risk message) and ES risk factors
(`risk_factors.conf`: add or multiply, the factor, the object type and the
fields the conditions test; email addresses in conditions are left out). A
risk action with no risk object, or a risk object with no score, is a finding.
Each search gets an RBA role: a risk rule (risk only, or risk and findings) or
an incident rule (it reads the risk index or the Risk data model and makes
findings; its thresholds and window are shown). Each risk rule links to the
incident rules its risk reaches. The Build page part *Risk events per search*
counts risk events and total score by search name only (never risk or threat
object values). Checks: risk fields the search does not output, risk no
enabled incident rule reads, the Risk data model not accelerated, the risk
index kept less than incident rules look back, silent and noisy risk rules,
and risk factors with no asset or identity source, for an object type no
search makes, or overlapping another.

**Drilldowns**: ES drilldown searches are read from searches that make findings (the ES 7.3+
list and the older single drilldown): name, SPL and time offsets, with the
adaptive response actions named in next steps, the next-step text (email
addresses and credential-like values such as `password=...` or `Bearer ...`
replaced; links dropped by the public redaction profile) and the number of
investigation profiles. Search finds a detection by its drilldown names and SPL
and its next-step text. What a drilldown's SPL
reads is linked as *drills into*, kept apart from what the search reads.
Checks: drilldown tokens the search does not output, drilldowns using
something missing or disabled, and drilldowns with no time range. A drilldown
marked `disabled` in the list is shown as such and left out of lineage and checks.
The fields ES extracts as artifacts (`extract_artifacts`: asset, identity and
other kinds; field names only) are kept, and a kind none of whose fields the
search outputs is flagged (ES extracts the listed fields a finding has).

**ES 8**: each detection's type (event-based or finding-based, from
`action.correlationsearch.detection_type`), what an event-based one makes
(findings or intermediate findings) and, with detection versioning on, its
version and parent version (from `action.correlationsearch.metadata`; hashes
are not kept). Finding-based detections are linked to the detections whose
risk events or findings they read. App menus and workflow actions that link
to pages no app has (such as the retired ES 7 investigation pages) are a
finding. The Splunk MCP Server app is marked, with whether ES (8.7+, with
MCP Server 1.3+) registers its read-only `es_` tools there.

**Splunk 10.6**: a KV store still on MongoDB after the move to PostgreSQL is a
finding, and the Build page part *Hosts on Splunk's default certificate*
lists Splunk instances that logged a certificate from Splunk's default
certificate authority (host names and counts only), to replace by 1 March
2027. Versions with four parts (10.6.0.5) are compared correctly.

## Quick start

Requires [uv](https://docs.astral.sh/uv/) and Node 22+.

```bash
make install
make dev      # builds the demo catalog (four instances, merged) and starts Vite
make test     # lint + tests for both packages
```

Against a live Splunk (management port, token auth):

```bash
export DELVECAT_SPLUNK_TOKEN=...
cd ingestion && uv run delvecat-ingest build --url https://splunk.example.com:8089 \
  --instance prod --out catalog.json
```

Splunk Cloud: add `--acs-stack <stack>` (ACS token in `DELVECAT_ACS_TOKEN`).
Several instances (search heads, indexers, Deployment Server, SOAR, ...): build
each with its own `--instance` and combine them with `delvecat-ingest merge`. In the
Splunk app, stacks can also send their catalog through an index their forwarding
carries to the master stack, which imports and refreshes it from there on a schedule,
with its builds or between them (the scheduled import, `| delvecatimport`, which
publishes only when a newer copy came), with no token stored (see the app's README).
Each copy is checked on its own (size, ids, redaction) so one bad copy cannot fail a
build, a held copy is never replaced by an older one, and a stack removed on the master
is not added back by builds that add new stacks. The master's Build page shows the last
import, failed checks in a row, recent checks, new stacks that wait for a decision and
what each sender last sent, and flags a schedule that has stopped running; the
scheduled import report also alerts (Triggered Alerts) after three failed checks.
The knowledge objects of stacks in one catalog are compared by a fingerprint of their
settings (the Stacks page): the same, different, or on one only.
With the [Splunkbase Version Catalog](https://github.com/adamliq/App_Splunkbase-catalog)
app installed, a build also reads its catalogue (a KV store collection) and shows, on
each installed app it lists, the latest Splunkbase release, the Splunk versions it
supports and whether it is archived; apps with a newer version or archived on
Splunkbase are findings. Deployment apps whose version the build reads (on the
deployment server, from its deployment apps folder) are compared too, and so are the
apps of every stack imported into a stack that has the catalogue: when they are
imported, and when its builds keep or refresh them (each judged against its own
Splunk version). Deployment clients running an older copy of an app than the
deployment server has (another checksum) are a finding.
See [ingestion/README.md](ingestion/README.md) for all options.

On Windows, `scripts/Build-Catalog.ps1` does the same from PowerShell (5.1 or
7): one instance from parameters, or several from a config file
([example](scripts/catalog.example.psd1)), merged, with the previous catalog
reused and replaced only when the build succeeds:

```powershell
$env:DELVECAT_SPLUNK_TOKEN = '...'   # or leave unset to be asked
.\scripts\Build-Catalog.ps1 -Url https://splunk.example.com:8089 -Instance prod -Fields
.\scripts\Build-Catalog.ps1 -Config .\catalog.psd1 -Strict
Get-Help .\scripts\Build-Catalog.ps1 -Full
```

### As a Splunk app

`make splunk-app` packages Licoryx Delvecat as a Splunk app for Splunk Enterprise and
Splunk Cloud. The catalog opens inside Splunk Web for a `delvecat_user` role.
Build it there on demand (the app's *Build* page, or `| delvecatbuild`), or
publish one built outside with `delvecat-ingest publish`. Either writes only
the app's own KV store collection. See [splunk-app/README.md](splunk-app/README.md).

### Local Splunk for development

```bash
export SPLUNK_PASSWORD='choose-a-dev-password'
docker compose -f deploy/docker-compose.yml up -d        # wait until healthy
uv run --project ingestion python deploy/seed_dev_splunk.py   # sample content + API token (uses docker exec for ES stand-in files)
DELVECAT_SPLUNK_TOKEN=$(cat deploy/.dev-token) uv run --project ingestion \
  delvecat-ingest build --url https://localhost:8089 --insecure --instance dev \
  --deployment-apps-dir deploy/deployment-apps --out catalog.json
```

Optional universal forwarder managed by the dev Splunk acting as Deployment Server
(after seeding, so the server classes exist):

```bash
docker compose -f deploy/docker-compose.yml --profile forwarder up -d forwarder
docker cp deploy/forwarder/deploymentclient.conf \
  deploy-forwarder-1:/opt/splunkforwarder/etc/system/local/deploymentclient.conf
docker exec -u root deploy-forwarder-1 chown splunk:splunk \
  /opt/splunkforwarder/etc/system/local/deploymentclient.conf
docker exec -u splunk deploy-forwarder-1 /opt/splunkforwarder/bin/splunk restart
```

Within about a minute it phones home, receives `acme_all_outputs` and
`acme_linux_inputs`, and forwards its `splunkd.log` into the `os` index.

## Hosting on GitHub Pages

`.github/workflows/pages.yml` publishes the app with the **demo** bundle,
redacted with the `public` profile.
Enable it under *Settings → Pages → Source: GitHub Actions*. Public Pages
sites are visible to anyone, so do not publish real bundles there unless
access is restricted; load them with **Open file** / **Open folder** instead.
