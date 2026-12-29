# Performance at scale

Licoryx Delvecat is measured against a synthetic catalog the size of a large Splunk
estate, built through the real ingestion pipeline (`delvecat-ingest synth`).
At scale 1.0 it has 88,300 objects and 292,000 relationships: 200 apps, 600
indexes, 1,500 sourcetypes with about 25 fields each (37,000 fields), 20,000
hosts, 12,000 saved searches, 2,000 detections, 3,000 dashboards, 300 roles
and 5,000 users. The output is deterministic for a given seed and scale.

```sh
make perf               # generate, build, serve and time every page (needs Playwright)
make perf SCALE=0.25    # a smaller run
cd ingestion && uv run delvecat-ingest synth --scale 2 --out /tmp/big --shard --validate
```

## 0.106.0: measured again at 300k, 600k and 1M

Same commands as below (`synth --scale 3.4 / 6.8 / 11.4 --host-indexes 16`); hosts are now
also linked to the sourcetypes they send, so the catalogs have more relationships than in
0.44.0. Built with `delvecat-ingest` in Python 3.13 on this machine (4 cores, 15 GB) and
served directly to headless Chromium; Splunk was not running, so building in Splunk,
publishing and opening in Splunk Web keep their earlier figures (Help says which version).

| Step | 301,405 / 2.16 M | 603,037 / 4.32 M | 1,008,734 / 7.23 M |
|---|---:|---:|---:|
| Build (generate, assemble, governance, quality, write) | 48 s, 1.7 GB | 106 s, 3.3 GB | 186 s, 5.5 GB |
| Schema validation | 18 s, 1.6 GB | 32 s, 3.1 GB | 53 s, 5.3 GB |
| Size; compressed | 229 MB; 29 MB | 461 MB; 59 MB | 774 MB; 101 MB |
| Opening (load + Home); longest task | 7.3 s; 115 ms | 14.8 s; 190 ms | 23.1 s; 301 ms |
| Heap after opening; after every page | 561 MB; 728 MB | 854 MB; 1.45 GB | 1.57 GB; 2.38 GB |
| Search page with a query right after opening | 1.8 s | 5.2 s | 8.7 s |
| Object pages | 0.12–0.57 s | 0.07–0.9 s | 0.1–1.1 s |
| Governance; Schemas; Insights | 0.22; 0.11; 0.48 s | 0.24; 0.24; 1.0 s | 0.42; 0.32; 1.4 s |
| Data size | 1.4 s | 1.9 s | 4.8 s |
| Longest task on any page after opening | 131 ms | 236 ms | 324 ms |
| SQL: ready; first on objects; first on relationships; first join | 1.0; 3.8; 8.7; 0.3 s | 1.5; 6.2; 18.4; 0.86 s | 1.2; 10.6; 31.8; 0.83 s |
| SQL later visit: first join; storage | 0.66 s; 0.63 GB | 1.1 s; 1.26 GB | 1.3 s; 2.1 GB |

What the run found, and was fixed:

- **A join through `to_id` took 7 minutes at 600k in the browser** (30 s at 300k), on a
  later visit too. The plan finds an index's relationships through `edges(to_id)` and then
  read every row to check its type; an index has hundreds of thousands of hosts sending to
  it, and those rows were read in no order through the 128 MB cache from browser storage.
  Node, all in memory, showed the same plan at 2.9 s. The relationship indexes now hold the
  type and the other end (`edges(to_id, type, from_id)`, `edges(from_id, type, to_id)`), and
  the objects' hold type and id together: the join reads only indexes, 0.8 s at 600k and
  1M. Index building costs about a second more at 300k.
- A query filled the objects table before running even when it used only relationships
  (for its JSON-path hints); objects are now filled only when the query reads JSON paths.
- **Build memory**: edges' ends now share their objects' id strings (connectors made a new
  string per edge), the duplicate check's 7 million keys are freed once done, and edges
  are sorted in place in three stable passes instead of with a key tuple each (2 s and
  32 MB against 5 s and 176 MB for 2 million edges). Output byte-identical at 89k, 301k,
  603k and 1M; peak 1.86 → 1.69 GB, 3.65 → 3.32 GB and 6.05 → 5.48 GB, same time.

Measured, not changed:

- `synth` runs the quality checks a second time after governance, and that changes the
  output (sourcetype quality reads governance); a real build runs them once, before
  governance. Left as it is here; whether real builds should check quality after
  governance is a separate question.
- The SQL timings need a normal browser profile: a throwaway context (as a private
  window) has too small a quota for 1 GB of tables, and the console then fills them again
  on each visit, as it says on the page.

Then done in the same release (measured again, same machine):

| Step | 301,405 / 2.16 M | 603,037 / 4.32 M | 1,008,734 / 7.23 M |
|---|---:|---:|---:|
| Build | 46 s, 1.41 GB | 107 s, 3.10 GB | 196 s, 5.12 GB |
| Opening (load + Home); longest task | 7.2 s; 92 ms | 13.5 s; 213 ms | 21.6 s; 273 ms |
| Heap after opening; after every page | 432 MB; 598 MB | 826 MB; 1.02 GB | 1.01 GB; 1.72 GB |
| Search page with a query right after opening | 1.8 s | 3.3 s | 5.3 s |
| Data size | 0.9 s | 2.0 s | 3.7 s |
| Longest task on any page after opening | 156 ms | 210 ms | 291 ms |

- **Relationships as numbers in the browser** (`web/src/lib/edgeStore.ts`): each id once,
  and per relationship its ends, type and origin in typed arrays (10 bytes) instead of an
  object of about 40 bytes plus its own id strings; an `Edge` object is made only when one
  is asked for. The lineage flow (`lineage.ts`, `FlowSide`) is a CSR over the same
  numbers. At 500k: heap after a GC 649 → 443 MB, after every page 1,068 → 862 MB, opening
  about 1 s faster. The relationship-list cache is bounded (50,000 lists, 300,000
  relationships), and loops that only need the other end use `Catalog.eachLink`, which
  makes no objects.
- **Build edges in key-sharing dicts** (`model.edge()` returns an instance's `__dict__`:
  CPython keeps one key table for all of them, 112–120 bytes instead of 184; still a plain
  `dict` to everything that reads, writes or serialises it), and catalog shards streamed
  and hashed as written instead of dumped whole. Output byte-identical at 1.0, 3.4, 6.8
  and 11.4. A `__slots__` class was smaller still (64 bytes) but 10% slower and not JSON
  serialisable as it is. The peak is now in governance (per-edge tuples and sets).

Tried and not adopted:

- **SQL relationship ends as integers** (with a view giving the text ids). In Node at
  600k, all in memory: fill 9.1 → 8.2 s, indexes 11.7 → 8.2 s and the database 1,128 →
  490 MB, but a count over relationships 1.5 → 3.0 s and joins 0.38 → 0.6–1.0 s, since
  every query through the view joins the ids back (SQLite does not drop an unused LEFT
  JOIN there). Queries are what people wait on, so the text ends stay.

## Up to 1,000,000 objects: the supported maximum

The Help page ("Tested size and limits") states **1,000,000 objects and 7 million
relationships** (6.8 million tested) as the supported maximum, from runs at three sizes (0.44.0):

```sh
cd ingestion && uv run delvecat-ingest synth --scale 6.8 --host-indexes 16 --out ../web/.x600 --shard
cd ingestion && uv run delvecat-ingest synth --scale 11.4 --host-indexes 16 --out ../web/.x1m --shard
```

| Step | 301,405 / 2.0 M | 603,037 / 4.0 M | 1,008,734 / 6.8 M |
|---|---:|---:|---:|
| Build in Splunk's Python 3.13 (generate, assemble, governance, quality) | 62 s, 1.6 GB | 109 s, 3.2 GB | 190 s, 5.4 GB |
| of which governance | | 51 s | 88 s |
| Schema validation | 29 s | 52 s, 3.3 GB | 95 s, 5.6 GB |
| Size; compressed in Splunk | 211 MB; 26 MB | 425 MB; 55 MB (18 parts) | 714 MB; 93 MB (30 parts) |
| Publish | 26 s | 37 s | 60 s |
| Splunk Web, first opening; again | 5 s; 4.5 s | 12 s; 10.6 s | 24 s; 20 s |
| Tab heap after opening; after every page | 580 MB; 800 MB | 1.1 GB; 1.6 GB | 1.9 GB; 2.5 GB |
| Search right after opening (first results) | 0.4 s | 3.4 s | 7.3 s |
| Browse with facets | 0.5 s | 0.7 s | 1.2 s |
| Object pages | 0.1–0.5 s | 0.1–1.6 s | 0.6–1.8 s |
| Health, Coverage, Domains, Glossary | 0.08–0.17 s | 0.07–0.35 s | 0.1–0.25 s |
| Governance; Schemas; Insights | 0.4; 1.0; 2.2 s | 0.7; 1.7; 4.5 s | 1.5; 3.3; 9.1 s |
| SQL: ready; first on entities; first on edges; first join | 1.1; 2.6; 5.6; 5.0 s | 1.2; 6.0; 13.6; 10.7 s | 1.1; 10.9; 33.6; 28.7 s |

Every step grows roughly in proportion to the catalog. What broke on the way, and was
fixed:

- **Splunk Web could not open a million objects.** The catalog is 714 MB of JSON,
  more than the roughly 512 million characters a browser string can hold, so reading
  it as text failed and the page said "File is not valid JSON" (the sharded files
  served directly were not affected). Catalogs are now read from their bytes
  (`web/src/lib/bigJson.ts`): under 256 MB in one go, above that member by member and
  lists 8 MB at a time. The copy kept in the browser holds the JSON bytes instead of
  text.
- **Governance page: 1.9 s at 300k, 8 s at 600k, 21 s at a million.** The store
  matrix sort counted each store's roles inside the comparator; counted once, it is
  1.5 s at a million.
- `scripts/perf.cjs` waited for an element the SQL console no longer has, so it
  reported the console as failing; it now waits for Run to be usable.

What sets the maximum: the browser tab holds the whole catalog (2 to 2.5 GB at a
million objects; browsers stop a tab at about 4 GB), and a build needs about 5.3 KB
per object. Tried and not kept: maintaining the relationship indexes while the SQL
console fills edges in the background avoids the one pause on the first join (29 s
at a million), but made the fill take 170 s instead of 34 s.

## Stress iterations after 0.83.0 (300,000 and 600,000 objects)

Five rounds of measure, profile, fix and measure again, on synthetic catalogs of
301,000 objects (scale 3.4) and 603,000 objects (scale 6.8, 4 million relationships).
Every change keeps the output the same: build output hashes were compared before and
after, and new tests check the web results against the old way of working them out.

**Ingestion**

| | Before | After |
|---|---:|---:|
| Build, 300k (synth: assemble, governance, write) | 84.3 s | 61.8 s (same 2.1 GB peak) |
| Redaction (public profile) of the 300k catalog | 24.8 s | 18.5 s |
| Build, 600k | — | 135 s, 4.2 GB peak |

- The garbage collector is paused during the bulk steps (assemble, validate, write, load,
  governance, quality, merge, redact, combine, publish): they make millions of objects
  that live to the end, and the collector kept scanning them for nothing.
- Health checks read the relationships in one pass instead of one per check.
- Redaction caches which keys it keeps and runs the IP address patterns only on text that
  can hold one.

**Web app at 600k objects** (time until the page shows; longest task the page was frozen)

| Page | Before | After |
|---|---:|---:|
| Object graph | 0.81 s (task 585 ms) | 0.25 s (no long task) |
| Governance | 0.81 s (task 626 ms) | 0.34 s (task 180 ms) |
| Data flow | 1.4 s task | 0.36 s (task 78 ms) |
| Data size | frozen while working out flows | 2.5 s (task 55 ms) |
| Index lineage (190,000 objects upstream, 137,000 downstream) | 2.2 s (task 1.27 s) | 1.7 s (task 0.5 s) |
| Sourcetype lineage (137,000 objects downstream) | 0.7–1.1 s (task 0.5–0.9 s) | 0.4–0.7 s (task 0.25 s) |
| Browse with a filter | 0.66–0.95 s (task 0.5–0.74 s) | 0.5 s (task 0.4 s) |
| Health, after Findings (or the other way round) | 0.8 s (task 0.5 s) | 0.33 s (task 0.26 s) |

At 300k, the object graph went from 1.86 s to 0.4 s and the longest Search task from
1.16 s to 0.39 s.

- Object graph: the first object shown is the most connected index. Each index's
  relationship count bounds how many objects it links, so indexes are taken in that order
  and counting stops once none left can do better (the same object is chosen, ties
  included).
- Data flow and Data size: on catalogs over 50,000 objects the flow model is built in
  30 ms slices ("Working out how data flows through N indexes…") instead of in one go.
- Governance: users and identity groups are checked through their roles without building
  each user's list of reachable data; lists are sorted with a collator (the same order as
  `localeCompare`, many times faster).
- Lineage lists: objects are grouped by hops and type as the walk meets them, and only the
  rows shown are put in name order (a few of a large group are picked out in one pass);
  the whole list is sorted when it is downloaded or shown in full.
- Browse with filters, by name: the list counted for "everything" is already in name
  order, so it is filtered instead of sorted again.
- Health and Findings read and sort the catalog's findings once between them; Findings
  then only groups them by severity and title.
- Sorts of long lists use one shared collator instead of `localeCompare` (the same
  order).
- Search: Browse counts for the filters are finished in 40 ms slices when the page needs
  them ("Counting N objects for the filters…").

Left as they are: loading 600k objects takes 15–18 s (reading 460 MB of JSON; the parse
already runs in slices), and the first text search finishes the word index at once
(0.6–0.8 s) so its results are never partial.

## 0.48.2: object pages and search as you type

Measured in headless Chromium at 301,405 objects and 2 million relationships, 0.48.1 and
0.48.2 run one after the other on the same machine (three runs each where shown).

| | 0.48.1 | 0.48.2 |
|---|---:|---:|
| Overview of an index 68,000 objects depend on (*Used by*) | 0.51–0.76 s | 0.30–0.44 s |
| Its Lineage tab, opened again | 0.62–0.78 s | 0.10–0.21 s |
| Its Lineage tab, opened directly | 0.59–0.73 s | 0.59–0.68 s |
| Typing "index" in the header search: page blocked | 1.25 s (4 tasks, longest 0.41 s) | 0.19 s (one task) |
| Typing "index": until suggestions show | 1.57 s | 0.61 s |
| Typing "src_ip": page blocked | 0.62 s | none |
| Browse "index", then a filter | 0.59 s | 0.23 s |

- *Used by* counts what depends on an object instead of listing and sorting it, and
  stops counting at 10,000 beyond the direct users ("10,000+ more through them").
- The last eight upstream and downstream lists are kept, so going back to a Lineage tab
  does not work them out again.
- Suggestions (header search and Go to) wait for typing to pause (150 ms, only on
  catalogs over 20,000 objects) and skip the filter counts only Browse shows.
- Browse matches a query once for all filters and sorts, and counts the hidden built-in
  settings in the same pass (it ran the whole search twice).

CI's large-catalog check now also times typing in the header search and the Findings
page.

## 0.47.0: risk in the build, faster writing, measured dead ends

- **Risk is worked out when a catalog is written** (`riskTable`, compact integers):
  the web app reads it instead of working risk out in every browser. At 301,405 objects
  64,812 objects are at risk, identical both ways; reading it 0.96 s against 2.2 s;
  4.5 s in the build; +6.4 MB uncompressed (about 3%).
- **Writing JSON through the C encoder** a thousand items at a time (identical bytes):
  JSON 11 → 2.7 s at 300k; encoding for publish 27 → 18 s including the risk table;
  publishing 300k into Splunk 26 → 17.5 s. Uploading the parts is a small share, so
  parts stay one at a time.
- **Relationships indexed compactly** in the web app (integer arrays, lists made on
  first use): 754 → 307 ms at 300k.
- **Opening at 300k in Splunk Web**: first time 6.8 → 5.1 s, again (saved copy) 4.6 →
  3.9 s. Before: downloading 1.1 s, reading 3.4 s (mostly JSON parsing), preparing
  objects and drawing Home 2.0 s (1.3 s now). JSON parsing is the fixed cost of the
  format; the 0.44 benchmark showed other formats read slower into the app's objects.

Measured and not done:

- **Saving the search index with the catalog**: at 300k, restoring it (3.8 s to read
  back, 1.7 s to load) against 7.1 s to rebuild, for 78 MB more browser storage. The
  index is built while the browser is idle, and search answers from names meanwhile.
- **Assemble**: profiled at 300k; SPL analysis (already in parallel processes) is two
  thirds; no other large step. The macro scanner was made faster (identical output),
  with little effect on a normal build.
- **Incremental builds**: designed in `docs/INCREMENTAL_BUILDS.md`; needs a large real
  stack to measure first.

CI now runs a large-catalog check (about 89,000 objects) with time budgets per page
(`web/scripts/perf-budget.json`) and for the build.

Since 0.181.0 every step in `scripts/perf.cjs` must have a budget (a step without one, or a
budget naming no step, fails the check), the check covers Servers, Scheduler, Acceleration,
Microsoft coverage, Dependencies, REST exposure, Test library, Build parts and Connectivity,
plus choosing a filter on Findings and the Test library, and no single task may hold the page
more than 900 ms at scale 1.0 (it was 1,500 ms; the slowest pages, Governance and Servers,
take about 330 ms). At scale 3.0 the Servers page's first visit is allowed 2,500 ms
(`_longestTaskFor`): it puts the whole server list together in one task.

## 0.46.0: governance, Insights and Schemas at scale

| | 300k | 600k | 1M |
|---|---:|---:|---:|
| Governance step of the build (this machine) | 23.5 → 17 s | 51.6 → 42 s | 101 → 75 s |
| Governance step in Splunk's Python 3.13 | | | 88 → 72 s |
| Insights page | 2.2 → 1.7 s | 4.5 → 3.6 s | 9.2 → 7.5 s |
| Schemas page | 1.0 → 0.3 s | 1.7 → 0.4 s | 3.3 → 0.5 s |

- **Governance**: propagation keeps a running union of what each object's inputs
  pass on (columns only grow), updated when an input changes, instead of reading
  every input again at each evaluation (an index can have thousands of hosts), and
  skips objects whose inputs did not change. One pass over the relationships instead
  of six. Output identical (all objects' governance hashed) at 88k and 300k.
- **Insights / Schemas**: `Catalog.find` indexes only the type asked for (it indexed
  every object to look up custom commands); sourcetype fields are sorted once with a
  shared collator and kept per catalog; data models per sourcetype come from one pass
  over the relationships instead of each sourcetype's incoming relationships (every
  host sending to it); the most-used lists keep their top ten while scanning.
- Page timings in `scripts/perf.cjs` are taken seconds after opening, while the search
  index is still built in the background: an index's relationships tab measured 3.5 s
  at a million there, 1 s when opened on its own.

SQL console additions: Stop (restarts the worker; saved tables reopen), results cut
to 100,000 rows with "Download all" (CSV built in the worker in pieces: 2 million
rows, 149 MB), saved databases per catalog and scope (the two most recently used),
fills that start again if the database restarts meanwhile, and a failed start (another
tab) that no longer deletes the saved tables (SQLite's default removes them).

## SQL console in a worker, kept in the browser (0.45.0)

The console moved from sql.js on the page to SQLite's official WebAssembly build in
a Web Worker, with the database kept in OPFS (the sahpool VFS) where the browser
allows. Chosen after benchmarking sql.js, SQLite in a worker, DuckDB-WASM and
Parquet/Arrow at 300k and 1M objects; DuckDB had the fastest aggregates but needed
3.5–9 GB loaded from rows and a 33 MB download.

Headless Chromium with a normal profile: open the console, run queries, reload:

| | 300k (before → now) | 600k | 1M (before → now) |
|---|---:|---:|---:|
| Longest the page did not respond | 5 s → 0.07 s | 0.16 s | 16 s → 1 s |
| First query on objects | 2.6 → 3.7 s | 6.7 s | 11 → 12.5 s |
| First query on relationships | 5.6 → 6.9 s | 18 s | 34 → 28 s |
| First join on relationships | 5 s frozen → 0.6 s | 1.4 s | 29 s frozen → 1.4 s |
| Later visit: first join (tables kept) | refilled → 0.7 s | 1.9 s | refilled → 1.9 s |
| Browser storage used | | 1 GB | 1.6 GB |

How it is filled: rows are still built on the page from the catalog, 20,000 at a
time, and sent as one JSON string per batch (two in flight), unpacked inside SQLite
with `json_each` and JSONB (parsing each row once: 2.6× faster than `->>` on the
text). Settings that mattered on OPFS: 64 KB pages, a 128 MB cache, temporary data in
memory, no journal or syncing (indexing objects went from 7.8 s to 0.5 s and a batch
of relationships from 200–380 ms to 20–80 ms). Without a journal, a write left
unfinished (page closed) marks the file, which is then discarded and filled again.

The saved database is keyed by the app build, the catalog's generation time, stacks
and counts; another catalog replaces it, and it is deleted with the saved catalog
when access is lost. Private windows (a small, in-memory quota), a full disk or a
second tab holding it fall back to memory, and the console says which. Queries run
with `query_only` and an authorizer that refuses ATTACH and pragmas that set values.
Every example query returns the same rows as sql.js did (tested on the demo
catalog).

## 300,000 objects and 2 million relationships

The size first tested in detail:

```sh
cd ingestion && uv run delvecat-ingest synth --scale 3.4 --host-indexes 16 --out ../web/.large --shard
```

301,405 objects and 2,025,265 relationships: 68,000 hosts each sending to about 16
indexes, 40,800 saved searches, 6,800 detections, 10,200 dashboards, 17,000 users,
122,861 fields. Measured on 4 cores and 15 GB, headless Chromium, Splunk 10.4.

| Step | 0.41.0 | 0.42.0 |
|---|---:|---:|
| Build (generate, assemble, governance, quality, write) | 75 s, 2.2 GB peak | 75 s, 1.8 GB peak |
| Schema validation (`delvecat-ingest validate`, part of every `build`) | 167 s | **29 s** |
| Size on disk | 383 MB (edges 216 MB) | **211 MB (edges 44 MB)** |
| Published into Splunk (`delvecat-ingest publish`) | 32 s, 2.8 GB peak, 27.1 MB | 42 s, **1.7 GB peak**, 26.0 MB |
| First load, served directly | 12.8 s, 990 MB heap | **6.2 s, 590 MB** |
| Opening in Splunk Web, first time | 16.7 s, about 1 GB | **6.8 s, 630 MB** |
| Opening in Splunk Web again | 16.7 s | **5.7 s** (copy kept in the browser) |
| Search right after opening | 2 s (after the 13 s load) | **0.4 s** quick results; full text about 8 s later |
| Browse with facets | 0.9–1.5 s | about 1 s |
| Object pages | 0.01–0.6 s | 0.1–0.6 s |
| Health, Findings, Coverage, Changes, Domains, Glossary | 0.03–0.14 s | 0.1–0.3 s |
| Schemas, Governance, Insights | 0.8–1.9 s | 1.1–2.0 s |
| SQL console ready (Run usable) | 30 s, page frozen 29 s | **0.8 s** |
| SQL: first query on entities / using edges / later | (all loaded up front) | 1.9 s / 9.7 s / 0.2–1 s |

What changed:

- **SQL console**: tables are created empty and each is filled the first time a query
  names it, in batches of 20,000 with the page responding in between (longest pause
  while indexing edges: 2 s). Before, every table (2.3 million rows) was copied in
  before Run could be used. (The 0.41.0 report said the console did not open at this
  size; that was the test waiting for an element the page no longer has. It did open,
  after 30 frozen seconds.)
- **First load**: the full-text index (5 s of the 12.5 s load) is built after the page
  appears, in small batches while the browser is idle. A search typed before it is
  complete answers at once from names, apps and descriptions, says so, and updates
  when the index is ready. The loading screen names each step.
- **Kept in the browser** (Splunk app): the compressed catalog is stored in IndexedDB,
  keyed by generation and checksum. Splunk is asked for the current pointer first
  (access is checked as before); the copy is used only while it is that generation,
  and is removed when no catalog is published or access is refused. On a Splunk on the
  same machine the gain is small (1 s); it saves the download on slower links.
- **Compact relationships** (schema 0.2.0 on disk): ids once, four integers per edge.
  Readers expand them to the usual form; older readers refuse 0.2 files with
  "Unsupported schema version" instead of showing a catalog without relationships.
- **Validation**: edges are checked directly against the schema's own rules (types and
  origins read from it); entities are validated in jobs of 20,000, in parallel
  processes above 40,000. Same messages and positions as before.
- **Publishing and writing** stream the JSON into gzip or the file a piece at a time
  (byte-identical output), so the whole text is never held at once. Generating it in
  pieces is slower (42 s against 32 s).

### 0.43.0: further improvements at the same size

| Step | 0.42.0 | 0.43.0 |
|---|---:|---:|
| Build | 75 s, 1.8 GB | 69 s, 1.8 GB |
| Build in Splunk 10.4's own Python (pipeline / publish) | not measured | 62 s / 27 s, 1.6 GB |
| Publish (`delvecat-ingest publish`) | 42 s | **26 s** (gzip level 6, 26.8 MB) |
| Opening in Splunk Web, first time / again | 6.8 s / 5.7 s | **5.1 s / 4.4 s**, 540 MB |
| Browse, no filter / one filter | 1.0 s / 0.6 s | **0.5 s / 0.1 s** |
| SQL: query on loaded tables while edges load | waited for them (12.8 s) | **0.4 s** |
| SQL: first edges query after 25 s on the page | 9.7 s | **1.2 s** (loaded in the background) |
| Redact (public profile) | **failed** (duplicate pseudonym) | 56 s, 2.0 GB |
| Merge two 300k catalogs | 160 s, 3.8 GB | 149 s, 3.8 GB |
| Export from the browser | one string (fails beyond ~512 M characters) | 6.8 s, 25 MB, written in pieces |

- **Build**: the SPL tokenizer works on runs of text and caches per clause (identical
  tokens on 300,000 random cases and all 56,435 SPL texts); classification works out
  each object's column behaviour once, and keeps each object's classified inputs as they
  appear instead of scanning all inputs. Output identical byte for byte at 88,903
  objects. Analysing identical SPL once was tried and dropped: no repeats here, and
  copying cost more than it saved.
- **In Splunk**: a build stops with a clear message before the memory-heavy part when
  the search head (or its container) has less than about 5.3 KB per object available.
- **Redaction**: pseudonyms were 8 hex characters; among 68,000 hosts two collided, so
  the public catalog had a duplicate id. Values whose short names would collide now all
  get 16 characters (decided from the full list, order-independent); others keep theirs.
- **Opening**: the risk analysis (1.4 s) runs when the browser is idle after the page
  appears. Opening from the copy kept in the browser was measured (decompress 1 s,
  parse 0.8 s in Chromium) and left as is: nothing cheap remains there.
- **Browse**: each object is checked against each active filter once (same counts).
- **SQL console**: entities and edges load in the background once the console is idle,
  giving way to queries; the database is read-only again after every batch.

## Web app (headless Chromium, 1280×900)

Time from navigation until the page has rendered. Before = the code before
this work (with the loading fix below, without which nothing loaded at all).

| Page | Before | After |
|---|---:|---:|
| First load (download, verify, parse, index) + Home | 13.6 s | **3.0 s** |
| Search, browse with facets | 0.2–0.3 s | 0.1–0.3 s |
| Object pages (overview, lineage, relationships, schema, fields used) | 0.01–0.25 s | 0.01–0.15 s |
| Schemas | 9.5 s | **0.1 s** |
| Coverage | 11.4 s | **0.5 s** |
| Governance | 13.7 s (883 MB heap) | **0.3 s** |
| Insights | 7.1 s | **0.4 s** |
| SQL console (builds an in-memory SQLite database) | 8.8 s | 7.8 s |

Catalog size on disk: 105 MB → 82 MB (7.7 MB → 6 MB gzipped).

### A troubled estate (Health, Findings)

The synthetic catalog is healthy (36 findings). `ingestion/tools/stress_catalog.py`
gives it the problems of a large estate in trouble: 16,800 findings, 12,300 unused
objects, daily series on every problem search and data source, a 60-build trend and
3,000 resolved findings. Before 0.22.1 the Health page took 31 s and built 188,000
elements, enough to crash a browser tab in Splunk Web.

| Page | Before | After |
|---|---:|---:|
| Health | 31.4 s, 188,000 elements | **1.3 s**, 5,200 elements |
| Findings | (500 rows with every remedy built) | **1.1 s**, 1,800 elements |
| Governance | 4.4 s, 41,000 elements | **1.5 s**, 16,500 elements |

Fixes: tables show a first page (100 rows; 25 per Health area) with *Show more*,
instead of up to 500 rows each; "How to fix" and "Acknowledge" build their contents
when opened, not for every finding up front; sparklines have one hover area instead
of one per day.

## Ingestion (scale 1.0)

| Step | Before | After |
|---|---:|---:|
| assemble (SPL lineage, resolver, field links, health) | 10.8 s | 7.7 s |
| governance (classifications, access) | 9.6 s | 4.2 s |
| quality checks | 0.2 s | 0.2 s |
| schema validation (`--validate`) | 29 s | 28 s |

## What was wrong, and the fixes

- **Large catalogs did not load at all.** Sharded loading appended each
  shard with `push(...items)`; 292,000 edges exceed the browser's argument
  limit ("Maximum call stack size exceeded"), so the app showed "No catalog
  loaded". Now a plain loop, with a regression test at 300,000 edges.
- **Home and Coverage** worked out each detection's data by building its whole
  upstream set (up to 10 hops, which reaches much of the graph). Now a search
  that stops at the first index or sourcetype with events, cached per catalog.
- **Governance** rendered every user of every sensitive store and a full
  role × store matrix (180,000 cells). Lists now show the first names and
  "and N more", tables page by 100, and the matrix keeps the 40 most-reached
  stores and the 60 widest-reaching roles, saying so.
- **Schemas** drew a network of every sourcetype and every shared field and
  compared all pairs. It now draws the 60 sourcetypes with most fields and
  the 40 most shared fields (overlap mode keeps each sourcetype's strongest
  three links), with a note and the filters to narrow it.
- **Usage percentiles** compared every object with every other of its type
  (144 million comparisons for 12,000 searches); now sorted once.
- **Users duplicated their roles' access**: each user carried a copy of what
  its roles can reach (26 MB of 105). The web app now derives it from the
  roles; older catalogs that include it still work.
- **SPL scanning** walked every character twice per search; it now jumps
  between quotes, brackets and separators and skips searches with no
  subsearch or quoting.
- **Governance in ingestion** looped over every object once per role,
  re-resolved the classification taxonomy hundreds of thousands of times, and
  re-evaluated an object every time one of its inputs changed. Now the
  lookups are found once, the taxonomy is cached, and classifications spread
  level by level (each object evaluated once per level). This gives the same
  results as before; the only difference is at the 8-hop limit, where the
  level-based version uses true shortest distances (identical with no limit).
- **Determinism:** a user's roles were listed in Python set order, which
  changes between runs; now sorted. Classification `via` is chosen
  deterministically.

## Known limits

- **SQL console:** filling SQLite with ~900,000 rows takes about 8 seconds on
  the main thread, and the page is unresponsive meanwhile. Batching inserts
  gained only 10–15% (SQLite's own work dominates); moving the build into a
  Web Worker would keep the page responsive.
- **Schema validation** with `jsonschema` takes about 28 s at this size. It is
  optional for `synth` and runs in `build`; a compiled validator would cut it.
- **First load** is about 3 seconds, mostly parsing JSON and building the
  search index. Gzip or Brotli on the web server matters more than anything
  in the app: 82 MB of JSON is about 6 MB compressed.
