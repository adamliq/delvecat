import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { useUrlText } from "../lib/urlText";
import { useCatalog } from "../lib/CatalogContext";
import { IN_SPLUNK } from "../lib/splunkSource";
import { jumpTo } from "../lib/motion";
import collectionTopology from "../../../docs/collection-topology.svg";
import onlineOfflineTopology from "../../../docs/online-offline-topology.svg";
import componentsCollected from "../../../docs/components-collected.svg";
import { BROWSER_USAGE_NOTE, BrowserUsagePanel } from "../components/BrowserUsagePanel";
import "./HelpPage.css";

interface Section {
  id: string;
  title: string;
  /** Extra words to find the section by (synonyms people might search for). */
  keywords?: string;
  body: ReactNode;
}

const L = ({ to, children }: { to: string; children: ReactNode }) => <Link to={to}>{children}</Link>;

const SECTIONS: Section[] = [
  {
    id: "start",
    title: "Getting started",
    keywords: "overview introduction what is",
    body: (
      <>
        <p>
          Licoryx Delvecat is a read-only catalog of a Splunk deployment: its indexes, sourcetypes, fields, searches,
          detections, dashboards, inputs, roles, apps and more, with how they connect (lineage), how they are used, and
          what is wrong with them (health). It never changes Splunk.
        </p>
        <ul>
          <li>Find anything with the search box at the top, or <L to="/search">Browse</L> by type, app, owner and more.</li>
          <li>Open an object to see its properties, lineage (what feeds it, what it feeds), relationships and usage.</li>
          <li>Start the day on <L to="/">Home</L>: its "At a glance" tiles link to what needs attention.</li>
        </ul>
      </>
    ),
  },
  {
    id: "pages",
    title: "The pages",
    keywords: "mltk machine learning toolkit model fit apply summary mlmodel menu navigation data flow forwarding tier heavy forwarder splunk cloud routing deployment topology cluster drift browse domains schemas glossary coverage findings health governance insights sql testing palette keyboard shortcut stack stacks fingerprint drift differ same settings changes platform version upgrade change window report schema drift field removed breaks searches metric alerts metric_alerts streaming workload management pool rule workload_pool cgroups",
    body: (
      <>
      <p>
        The menu bar groups the pages into <strong>Explore</strong> (including SQL), <strong>Platform</strong>, <strong>Health</strong> (findings, the health report, changes, insights and the test library), <strong>Security</strong> (coverage, Microsoft cloud logs, governance, REST exposure) and <strong>Help</strong>.
        Press <kbd>/</kbd> to jump to the search box (it suggests objects as you type) and <kbd>Ctrl</kbd> <kbd>K</kbd> (<kbd>⌘</kbd> <kbd>K</kbd> on a Mac)
        to go to any page or object by name. <em>Built … ago</em> links to what changed, with a dot when a build has
        been published since you last looked. With several stacks, the stack picker limits every page to one of them;
        the choice is remembered in this browser, and while it holds every page says <em>Showing only the stack …</em> with <em>Show all stacks</em> beside it.
        A link to another page opens at its top; Back returns to where you were.
        In Splunk, <em>Admin</em> (catalog publishers and admins) holds Build and Connectivity; elsewhere, <em>Load catalog</em> opens a file or folder.
      </p>
      <div className="help-defs">
        <h3 className="help-term"><L to="/">Home</L></h3><div className="help-def">Instances, at-a-glance tiles, documentation coverage and every object type by area.</div>
        <h3 className="help-term"><L to="/search">Browse</L></h3><div className="help-def">Search and filter everything, including lookups and data models by the fields they hold (<em>Has field</em> filters lookups, collections, data models and sourcetypes by field name; <em>Runs command</em> filters searches by the commands they run; <em>Input type</em>, <em>Microsoft service</em> and <em>Microsoft add-on</em> filter inputs, for example every Event Hub input, and <em>Azure subscription</em> filters the Microsoft add-on inputs by the subscriptions they name (in a subscription setting, a resource id or their Resource Graph query; searching a subscription id finds them too); built-in time ranges, chart types and settings are left out unless you ask for them). Type, product, instance, app, domain, owner, health and description filters are at the top; the rest are under <em>More filters</em> (open while one is in use), a filter that cannot narrow the results (every result has its one value) is left out, and a long one, opened with <em>Show all</em>, has a box to find a value and lists 200 values at a time (<em>Show 200 more</em>; the box finds any); with many more filters a box finds one by name. Ticked values are highlighted, stay listed when their filter is folded, and <em>Clear</em> beside a filter&apos;s name unticks all of its values. The search shows as a chip to remove, beside the filters. By name, objects whose names start with neither a letter nor a digit (Splunk&apos;s <code>_internal</code>, file paths) come last; <em>Sort</em> also offers <em>Problems first</em> (critical, then warnings) and <em>Most used</em> (runs, then ad-hoc searches naming it, then users). The list says how many it shows of how many, with <em>Show all</em> up to 2,000 results (steps of 1,000 beyond). Results say why they matched, and one with health problems shows Warning or Critical and its first problem; the Health filter lists its values by severity. When nothing matches, each filter in use is offered for removal with the number of results it would give; <em>Table</em> shows them as a sortable table with the search words marked and, when searching, where each matched; <em>Download CSV</em> exports them.</div>
        <h3 className="help-term"><L to="/domains">Domains</L></h3><div className="help-def">Business areas and the data products they deliver, with how well each is documented and its problems. A domain&apos;s page (with its sub-domains) and a data product&apos;s page total the license a day, disk and events of their indexes and of the sourcetypes they hold in other indexes (showback); <L to="/datasize?group=domain">Data size, grouped by domain</L>, compares them all.</div>
        <h3 className="help-term"><L to="/schemas">Schemas</L></h3><div className="help-def">Field schemas of sampled sourcetypes, lookups and KV Store collections (a data model's own page lists its datasets, field types, calculations and the searches naming each dataset), their CIM data model coverage, and fields shared across them. <L to="/compare">Compare</L> puts sourcetypes, lookups and data models side by side.</div>
        <h3 className="help-term"><L to="/glossary">Glossary</L></h3><div className="help-def">Business terms, the objects and fields they describe, and unused terms.</div>
        <h3 className="help-term"><L to="/stacks">Stacks</L></h3><div className="help-def">With several stacks in the catalog: the knowledge objects of two of them (same type, app and name)
          that have the same settings, different settings (for saved searches, which part: search and schedule, alert, actions,
          dispatch, summaries, display), or are on one only. Each build makes a fingerprint of every knowledge object&apos;s full
          settings as Splunk reports them, also those the catalog does not keep, and stores only that; values that change by
          themselves, an input&apos;s host name (each server&apos;s own by default) and secrets are left out, a modular input&apos;s own
          settings count by name only (as the catalog lists them), and enabled or not, sharing and roles are compared apart. An
          alert&apos;s email settings (recipients, subject, format) are compared. An object&apos;s page says the same in On other
          stacks. Lookup files&apos; rows are not compared, nor SOAR or UBA (no knowledge objects); fingerprints are compared
          only when made by the same rules (build both stacks with the same version; the rules changed after 0.51.0), and a
          catalog redacted for sharing outside (public profile) has no fingerprints. The <em>Apps</em> tab shows which version of
          each app runs where: one row per app (matched across stacks by its Splunkbase id where the Splunkbase Version Catalog knows it,
          else by folder name), one column per stack (its installed apps) and per deployment server or tier (the deployment apps it
          serves, as on Deployment&apos;s <em>Apps by server</em>). A cell is amber when its version differs from the row&apos;s most common one
          or is behind Splunkbase&apos;s latest, red when Splunkbase does not list the stack&apos;s Splunk version for it (or it failed to
          install on clients), grey for a deployment app no class deploys, and marked + when two folders on one stack are the same app
          (same Splunkbase id: both are kept, the second in the cell&apos;s title and the CSV). A deployment server&apos;s or heavy
          forwarder&apos;s own installed apps are a column marked as such: not counted towards the most common version (its deployment
          apps have their own column) and not listed as another stack on app pages. Filter to differences, Splunkbase or private apps (Splunk&apos;s own
          apps, such as search and launcher, are hidden unless asked for), and download it as CSV. An app&apos;s page lists its version on
          each other stack in <em>On other stacks</em>.</div>
        <h3 className="help-term"><L to="/dependencies">Dependency analysis</L></h3><div className="help-def">Questions about the whole catalog's dependencies (what searches read, use and write; what feeds what; role inheritance; drilldowns left out), in six tabs. <em>Loops</em>: objects that depend on each other in a circle. Macros or event types calling each other, and roles inheriting from each other, are critical (Splunk cannot expand or resolve them); several searches fed by their own results are a warning; one search reading the lookup or summary index it writes is usually on purpose, so hidden until asked. An object in a loop says so on its page. <em>Most relied on</em>: objects ranked by PageRank over the dependencies (weight passes on to what is depended on, so the input feeding an index every search reads ranks high) and by betweenness (how often an object lies on the shortest chain between two others), with how many depend on each directly; filter by type. Betweenness is exact on smaller catalogs and estimated from a spread of starting objects on large ones. <em>Near-duplicate searches</em>: saved searches and detections on one stack whose SPL is at least 80% alike (Jaccard similarity of word pairs, spacing and case aside), grouped; each says so on its page. <em>What two share</em>: pick two objects to see what both depend on and what depends on both, nearest first, within six links; busy objects are listed but not gone through unless asked. <em>Chains</em>: chains of a given shape (indexed data to detections, inputs to indexes, detections to responses, lookups to dashboards), followed through the kinds of object allowed on the way, with the starts that never get to the end listed first. <em>Islands</em>: groups of objects linked to each other but to no index, input, sourcetype or host. Worked out in the browser, a part at a time: on 500,000 objects and 3 million links each tab takes from under a second to about six.</div>
        <h3 className="help-term"><L to="/graph">Object graph</L></h3><div className="help-def">Every object and every relationship, explored one hop at a time from any starting object (search for it, or use <em>Open in: Object graph</em> on any object page): what an app contains, what a role grants and inherits, what uses a lookup, what a correlation search reads. Objects are placed by area, left to right (platform and access, inputs and forwarding, data, knowledge objects, searches and dashboards, security, the rest) and drawn by how many links they have; many neighbours of one type come as one bundle to open 25 at a time. The graph draws up to 400 objects (a group counts once) and holds up to 1,000, groups included; past either, an expansion says so and adds nothing until some are hidden or folded. A bundle holds objects not in the graph yet ("+263 more sources"); a group holds objects that are, drawn as one ("175 sources"). Both are drawn larger the more they hold, a group sits clear of the objects around it and always keeps its label, and the type key counts the objects in groups and bundles too. Deployment servers are included (their classes, the apps they hold, the tier they pass apps to). A host, its forwarder, its deployment client and its Stream forwarder are linked as the same machine (dashed, <code>sameMachine</code> in Cypher): the build matches their names across the whole catalog (an imported part of the deployment included), regardless of case, on the full name or a short name only one full name has. Different domains are different machines, a short name several could have is linked to none, and IP addresses are left out. <em>Group machines</em> draws a machine's roles as one object (M) and lists them in its panel; a name several machines have is marked with ?, and objects imported from another catalog get a ring. Each object carries its type's initials (DC, SC, H…; <em>Types</em> lists them), objects of one name are told apart by their type, labels go where they have room (the rest show on hover), and a key under the graph says what each mark means. <em>How is it connected to…</em> in an object's panel finds the shortest chain of links to another object (up to 6) and draws it; when there are several of that length, the first five are listed to draw instead. Busy objects (over 2,000 links, such as an index every search reads, or an app holding thousands of objects) are not gone through, since a path through them says little: the panel says which were left out, and <em>Go through busy objects</em> searches again with them. The page address keeps the graph as it is: its settings (filters, hidden types and links, Group machines, layout, arrows) and what was explored (the objects expanded, groups opened, paths found, objects hidden or folded, pins and the selected object), so <em>Copy link</em> gives a link that opens the same graph. Changing the layout asks first when objects are pinned. <em>Download</em> saves a PNG or SVG of what is in view or of the whole graph, with a title (where it started, how many objects, the catalog's date) and the key under it. A path found also shows as a strip of its objects in order over the foot of the graph (select one to see it). The graph is one stop for the Tab key (the selected object): arrow keys move between objects, <kbd>Enter</kbd> selects, <kbd>+</kbd> and <kbd>−</kbd> expand and fold, <kbd>Delete</kbd> hides (<em>Show hidden</em> brings them back; a relationship already drawn says <em>shown</em> rather than <em>Expand</em>). In <em>Start from</em> and <em>How is it connected to…</em>, <kbd>Down</kbd> moves into the matches, <kbd>Enter</kbd> takes the first, <kbd>Escape</kbd> closes them, and a search with no match says so. The <em>Types</em>, <em>Links</em> and <em>Download</em> menus close with <kbd>Escape</kbd> or a click elsewhere. The same filters as the data flow graph (areas, types, stack, app, health problems, highlight) and <em>Links</em>: hide a kind of relationship, and what is reached only through it goes too. Filters never leave objects floating: an object a filter hides but that joins shown objects to the start stays, greyed, and bundles say how many of their members pass ("+1 of 22 sourcetype"). In the object graph, as in Neo4j Browser, each arrow points the way its relationship is stored, as Cypher matches it (a search <code>reads</code> an index, an app <code>contains</code>, a role <code>grantsAccess</code>), and its type is written on it: on every link when 15 or fewer are drawn or when zoomed in, else on the selected object&apos;s links (hover a link for it in words). <em>Arrows the way data flows</em> turns data relationships round (an index to the search that reads it, as on the Lineage tab), animated. <em>Layout</em>: <em>Areas</em> (each area its column: a hub&apos;s many neighbours stack up and down their own column rather than spill into the next), <em>Force</em> (free), or <em>Data flow</em> (left to right by hops from the start, each hop its column). <em>Role × index access</em>, beside <em>Graph</em>, shows which roles can search which indexes as a matrix: ● the role grants it itself, ○ it gets it from a role it imports (hover or tap the cell for which), × denied; select a role to start the graph from it (the matrix&apos;s stack, search and <em>Internal indexes</em> stay in the page address, so Back returns to the same matrix). <em>Users</em> makes the rows users, through the roles they hold, for an access review: ● a role the user holds lets it search the index (the cell says which), × a role it holds denies it: as in Splunk, a denial (srchIndexesDisallowed) in any of a user&apos;s roles wins over a grant in another, and the index page&apos;s <em>Access</em> block names the users shut out that way. <em>Download CSV</em> saves every role (or user) and index it can search or is denied, one line each with the roles it comes through, whatever the search shows. Each type has one mark everywhere: its area&apos;s shape (a different shape for each area) in its own shade of the area&apos;s colour, the same in the object, data flow and deployment graphs and beside each object in an object&apos;s relationship graph. Every shade reads against the graph&apos;s background (at least 3:1, in light and dark) and the type&apos;s letters against the shade (at least 4.5:1). The type chips under the graph show and hide a type. Selecting an object marks its links; hovering or focusing one dims the rest; a dot on an object not yet expanded shows on hover. An object&apos;s panel lists its relationships by type and direction (<code>→ reads</code>, <code>← memberOf</code>) and expands one at a time. The toolbar floats over the graph; the filters, stages and <em>Release pins</em> are under <em>Filters and tools</em>. The layout is the same on every visit, each area keeps its column (faint bands behind the objects), and an object's size follows a fixed log scale the key explains. Above 150 objects, objects of one type in one area are grouped ("275 hosts"): select a group and choose <em>Show all</em>. Zoomed out, labels keep their size on screen and fewer are shown; hover an object for its name. A long path keeps its end (<code>…/introspection/disk_objects.log</code>), where sources differ. A link that stands for several relationships lists them all ("reads, writes"). The Cypher bar above the graph asks it a question: objects are nodes labelled with their type (<code>:index</code>, <code>:role</code>, <code>:deploymentServer</code>), relationships are typed (<code>reads</code>, <code>grantsAccess</code>, <code>memberOf</code>, <code>has</code>, <code>clientOf</code>); MATCH, WHERE (comparisons, CONTAINS, STARTS WITH, =~, IN, IS NULL, pattern tests such as <code>NOT (i)&lt;-[:reads]-()</code>), RETURN with count, collect, min, max, sum and avg, DISTINCT, ORDER BY, SKIP and LIMIT, and paths of up to 10 hops (<code>-[:inherits*1..5]-&gt;</code>). Read-only. Pick an example to start; objects a query finds are drawn in the graph at once (<em>Graph</em>), its rows are under <em>Table</em> and download as CSV, and the page address keeps the query to share. A query that would look at too much of the catalog stops and says how to narrow it.</div>
        <h3 className="help-term"><L to="/dataflow">Data flow</L></h3><div className="help-def">How data is collected (by kind of input), forwarded and routed, stored and read. <em>Indexes</em> lists each index&apos;s daily events, sourcetypes, hosts, inputs and readers, marking indexes nobody reads and indexes read but empty; <em>Flows</em> shows events a day from input to sourcetype, index and reader (what nobody reads ends in Not read); <em>Graph</em> blooms out from one object (expand a node to bring in what it connects to, open bundles such as +44 hosts, select a node for its properties; objects carry the same marks as in the object graph, and a link above it goes to the volumes as a Sankey); any index, sourcetype, host, forwarder, input or search page has <em>Open in: Data flow graph</em> to start there; <em>Forwarding tiers</em> shows the hops from forwarders through heavy forwarders to the indexers or Splunk Cloud, from what the receivers and forwarders logged in the last day and from outputs.conf (build where the forwarders&apos; _internal data can be searched: the indexers or Splunk Cloud); <em>Routing</em> lists transforms that change the index, the output group or drop events, and the output groups; a transform that gives events another sourcetype at index time (<code>DEST_KEY = MetaData:Sourcetype</code>) links the sourcetype it applies to with each sourcetype it can give, and when <code>FORMAT</code> takes a group of the <code>REGEX</code> that is a plain list of choices (<code>type=(traffic|utm|event)</code> with <code>sourcetype::fortigate_$1</code>) every value is listed, so a split such as FortiGate&apos;s shows in full; a group that can match other text is shown as <em>from the event</em>; <em>Trace</em> shows what feeds an index, sourcetype or host and what reads it. A sourcetype&apos;s page lists the hosts sending it, and a host&apos;s page the sourcetypes it sends (the build part <em>Which hosts send which sourcetypes</em>): every host is counted, and the busiest, up to 500 per sourcetype, are linked.</div>
        <h3 className="help-term"><L to="/datasize">Data size</L></h3><div className="help-def">A map of stacks, indexes and sourcetypes by disk size, license a day, events a day or events stored, coloured by how much of its size cap each index uses; select a tile to open its parts (a sourcetype&apos;s part of an index is estimated from its share of the index&apos;s events), and the panel gives the cap, retention (for a SmartStore index also its raw data cap, <code>maxGlobalRawDataSizeMB</code>, which freezes the oldest buckets like the size cap does), data held and, while an index is still filling, roughly when it will be full. Above the map are totals (on disk, license and events a day, indexes nearly full, data held that nobody reads); colour by cap used or by whether anyone reads an index, and highlight by name. When one part holds more than four fifths of the total, ranked bars on a log scale show instead of the map (which would be one block); <em>Show the map</em> brings it back. Under it: events a day for the largest parts, stacked; the indexes closest to their size cap; and indexes whose cap freezes data before their retention would. The find box jumps to any stack, index or sourcetype and highlights the tiles holding it; the table under the map lists every part of where you are, fifty at a time. Built for large environments: tested with 50,000 indexes on 20 stacks. Index pages have <em>Open in: Data size</em>. <em>Detections fed</em> colours indexes and sourcetypes by whether a detection that can fire reads their data, and the panel says how many do: weigh a cut to costly data against what security would lose (the index or sourcetype page&apos;s <em>Detection value</em> says which techniques). <em>Group by</em> turns the map into a showback table of license a day, disk and events by domain, owner team or data product, with an <em>Unassigned</em> row and a CSV: an index&apos;s own annotation decides; an index without one is split among its sourcetypes by their share of its events (≈ marks those estimates), and an index with several owners or products is split evenly among them; a <em>Search hours a day</em> column adds the saved searches&apos; search time charged to each. The <L to="/datasize?tab=cost">Search cost</L> tab shows who pays for reading: search time a day (the run time the audit log records, averaged over the window the build read) by owner team, app, data product or domain. A saved search goes to the owner team, domain or data product its annotation names; with no owner team, to its app; with no domain or product, it is split evenly among the indexes it reads (≈ marks those estimates). By app, ad-hoc and dashboard search time is added: it is known by app only, never by user. Under it are the 25 costliest scheduled searches with their runs, time a run, the indexes they read and the findings (costly SPL, duplicate searches, run time, overlapping windows) that say how to make them cheaper, and the workload pools set on them. Each index page has a <em>read cost a day</em>: the search time of the searches reading it, each split evenly among the indexes it reads, marked ≈. A saved search with a wildcard (<code>index=*</code>, <code>index=web*</code>), or reading every ordinary index of its stack (a macro can hide <code>index=*</code>), counts only toward the indexes it names, as the look-back check reads it: with none named, its time goes to no index, and by domain or data product to Unassigned. The window is read as Splunk writes it (<code>-30d</code>, <code>-24h</code>, <code>-1y</code>, <code>-3600s</code>; an unknown unit counts as 30 days). The <em>Search hours a day</em> column grouped by owner team, domain or data product puts a search with no owner team under Unassigned (that view has no app rows), so the column adds up to all saved-search time. Domain and data product pages give their search time a day too, also when they own no measured index. An Ad-hoc Search page gives its search time a day, a dashboard&apos;s its panels&apos; and an app&apos;s its ad-hoc and panel searches&apos;. On the <L to="/checks">Test library</L>, the run time, costly SPL and duplicate search checks link here.</div>
        <h3 className="help-term"><L to="/servers">Servers</L></h3><div className="help-def">Every Splunk server the catalog knows of, one row per machine with all its roles: the stacks built (their server roles, version and OS from Splunk&apos;s server info), forwarders seen sending (universal, heavy or light, version, OS, data received in the last 24 hours), deployment clients (server classes, apps, IP address, last phone home), Stream forwarders (hosts that sent <code>stream:*</code> data in the inventory window, the last 24 hours by default: the streams and events they sent; a Stream forwarder that sent nothing in that time is not listed), the stack where the Stream app is configured (role <em>Stream app</em>), stacks whose build read an rsyslog configuration (role <em>Syslog server</em>), hosts that are one of these machines (the indexes they send to), Edge Processors and Splunk Cloud stacks. Roles of one machine are joined by name, as the build links them (<em>same machine</em>); stacks built on one machine share a row. Filter by role, version, stack or findings; the versions table shows the spread. Select a server for everything known of it, its objects in the catalog and its findings. The <em>Splunk servers</em> build part adds every server a stack reaches: from <code>| rest splunk_server=*</code> on server info and host-wide resource use (roles, version, OS, CPU cores, memory and its use, start time, indexer cluster label, splunkd health) and from the stack&apos;s own lists of search peers, indexer cluster peers (on a cluster manager: site, searchable, buckets), search head cluster members and captain (on a member) and license peers (on a license manager: warnings). No GUIDs, addresses, ports or credentials are kept; a public catalog pseudonymises the names like hosts. A server down or not searchable as a peer or member, or whose health report is red or yellow, is a finding. The <em>Support ends</em> column, the <em>out of support</em> tile (and how many more end within the warning time) and the colours of the versions chart give Splunk&apos;s end of support for each server&apos;s release (see <a href="#support-lifecycle">Splunk support lifecycle</a>); filter by it with <em>Support</em>. The <em>fleet hygiene flags</em> tile counts what Deployment&apos;s <em>Fleet</em> tab lists.</div>
        <h3 className="help-term" id="support-lifecycle">Splunk support lifecycle</h3><div className="help-def">A table shipped with Licoryx Delvecat (<code>splunk_support.json</code> in the ingestion package, read with no network) gives the end-of-support date of each Splunk Enterprise and Universal Forwarder release (major.minor), from Splunk&apos;s published support policy (a Universal Forwarder&apos;s date is the end of its full support, 24 months; Splunk answers at P3 level only for 36 months more, which the table does not track), with the date it was last checked (shown on Servers as <em>support table as of</em>). The check <em>versionEndOfSupport</em> puts a warning on a stack&apos;s platform object, its Splunk servers, forwarders seen sending and deployment clients whose release&apos;s support ends within 180 days (the health threshold <em>Support ending within</em>), and makes it critical once the date has passed. A release older than the oldest one the table lists (a 5.x forwarder, say) is out of support too; one the table does not list between two it does (a release Splunk shipped to Splunk Cloud only) is not flagged. Days are whole calendar days from the build&apos;s date to the end date, the same on Servers as in the findings: on the end date itself it is still a warning (in 0 days). Splunk Cloud stacks and their servers are left out (Splunk upgrades them); forwarders sending to them are not. The dates must follow Splunk&apos;s releases: a site (an air-gapped one, say) can lay its own file of the same shape over the shipped one without upgrading: <code>--support-table FILE</code> or the <code>DELVECAT_SUPPORT_TABLE</code> environment variable on the command line, or <code>local/splunk_support.json</code> in the Licoryx Delvecat app. Its entries win version by version and its <code>asOf</code> is shown; the catalog records that a site table was used, not where the file is. Findings are judged as of the build&apos;s health date (a replayed recording&apos;s recording time), and so is the Servers page.</div>
        <h3 className="help-term"><L to="/deployment">Deployment</L></h3><div className="help-def">Deployment servers by tier, with arrows where apps pass to a lower tier; select one for its server classes, apps, clients and where the data goes. <em>Apps by server</em> shows the version each server serves and on how many clients, marking versions other than the top tier&apos;s, failed installs and apps no class deploys. Versions come from each app&apos;s <code>app.conf</code> in the deployment apps folder (Splunk&apos;s REST API does not give them): build in the app on the deployment server, or with <code>--deployment-apps-dir</code>; otherwise the version shows as ? and the build report says why. The same build keeps more from each app&apos;s folder: its description and author (no email), Splunkbase package id (used to match Splunkbase when the folder is named otherwise), whether clients install it enabled, its app.manifest (license, workloads and Splunk versions it is for, apps it needs), its .conf files and which are changed in <code>local/</code>, scripts and lookup files, a deployment server it sends clients to, a throughput limit and the sourcetypes it parses on the forwarder. A scripted input whose script the app lacks, and an app not meant for forwarders sent to clients, are findings. <em>Flows</em> shows hosts from server to server class, app and index (for every server at once, without classes); <em>Tree</em> browses and searches; <em>Host</em> shows one forwarder&apos;s path. <em>Graph</em> blooms out from a deployment server, server class, app or client one hop at a time (a server&apos;s classes and the next tier, a class&apos;s apps and member clients), apps drawn by how many clients they reach; server class, app and client pages have <em>Open in: Deployment graph</em>. Each server stands alone in the graph, not merged into its cluster. Servers of one tier serving the same classes and app versions are shown as one cluster: Splunk does not record clusters, so this is inferred. <em>Fleet</em> lists what drifts in a forwarder fleet: server classes that match no client (a warning, <em>serverClassNoClients</em>, only where the build counted the clients; the finding says how many allow-list rules the class has, never the host names in them), clients in no server class, machines two deployment servers built here list as their client (usually an entry left from before a move; nodes of one cluster count as one server), forwarders seen sending that no deployment server built here lists (only to a stack that a deployment server built here serves: the stack knows of its machine, or its clients send there; they may be managed by a deployment server not built here, or by another tool), and each deployment server&apos;s clients against the health threshold <em>Clients on one deployment server over</em> (25,000 by default). The phone-home interval is set on each client and not readable, so the load is a count; the tab gives a search to run on the deployment server for its real phone-home rate (counts only). The last four are for information, not findings. Each list downloads as CSV.</div>
        <h3 className="help-term"><L to="/coverage">Coverage</L></h3><div className="help-def">MITRE ATT&amp;CK and CIM coverage of your detections, and what would let detections that cannot fire work. Select a technique in the matrix or the summary to open it in a side panel: its mapped detections, whether each can fire and what stops it, its sub-techniques and stacks, and its page on attack.mitre.org (<kbd>Escape</kbd> closes it; the address keeps it, to share). <em>Download Navigator layer</em> saves a layer to open in MITRE&apos;s ATT&amp;CK Navigator (green: a detection that can fire maps to it, scored by how many; amber: detections, none can fire); <em>Download all detections (CSV)</em> lists every detection with its state, blockers, techniques and data models, and a <em>Tuned</em> column (whether its ESCU filter macro was changed). Both follow the stack chosen.</div>
        <h3 className="help-term">Enable next</h3><div className="help-def">On the <L to="/coverage">Coverage</L> page, the disabled detections that nothing else stops: the data they read has events, what they refer to resolves, a data model they read summaries of (<code>summariesonly=true</code>) is accelerated (its setting, or an acceleration summary Splunk keeps for it, as the health check counts it), and their owner has a role that may search the indexes they read (a disabled detection gets no health checks, so the page checks these two itself, as the <em>summariesOnlyUnaccelerated</em> and <em>ownerCannotSearch</em> checks would; with an index wildcard only the indexes it names count, and an owner whose roles the catalog lacks is not judged). They are ranked by the ATT&amp;CK techniques they would cover that no working detection covers, then the tactics with no working detection they would give one, then the analytic stories they would complete, and listed with the data models and sourcetypes that already feed them, those sourcetypes&apos; events a day, and ESCU&apos;s <em>how to implement</em> and <em>known false positives</em> notes (from <code>action.escu.*</code> or the ES annotations; email addresses and credential-like values are replaced, and the public redaction profile drops URLs). <em>Show what enabling the ready ones would cover</em> marks those techniques in blue, with a <strong>+</strong>, on the matrix; <em>Download Navigator layer with these</em> saves the coverage layer with them in blue; the table downloads as CSV. The <em>ready once enabled</em> tile counts them.</div>
        <h3 className="help-term">By analytic story</h3><div className="help-def">On the <L to="/coverage">Coverage</L> page, one row per Enterprise Security analytic story (per stack), those that no catalogued detection names included, last: how many of its detections can fire, would once enabled (Enable next), or have something else to fix, a readiness bar, its category, the data models, sourcetypes and indexes its blocked detections read that have no data (through macros, event types and data models too; a sourcetype or index with no observed counts is not listed), and the data models they read only accelerated summaries of that are not accelerated, and the techniques its working detections cover. Sort by <em>Readiness</em> or <em>Gap</em>, or download it as CSV. An analytic story&apos;s own page shows each of its detections with its state and what stops it, <em>Enable the ready ones</em> (a CSV of the enable-ready names) and a Navigator layer of the story alone. In Search, filter by <em>Analytic story</em>.</div>
        <h3 className="help-term">Automation gap</h3><div className="help-def">On the <L to="/coverage">Coverage</L> page (and as a tile on Home): enabled detections (correlation searches, and saved searches with ATT&amp;CK annotations, as ESCU runs on a stack without ES) that reach no SOAR playbook, Send to SOAR or other response action, or ES automation rule, found with the Dependency page&apos;s <em>Detections to responses</em> chain (notable, risk, email, chat and webhook actions record or notify, so they do not count as a response; a response plan does not either, as it is linked only to the searches it suggests running). They are ranked by findings a day (their firings) or, for risk rules, risk events a day, over the usage window; with no usage recorded the counts read <em>not recorded</em> and the order is by name. Home works it out itself on catalogs of up to 1,500 detections; on larger ones its tile links here. Each has a suggested playbook: one already started by detections of the same analytic story, or one running on a SOAR label whose words are in the detection&apos;s name or stories. A SOAR playbook&apos;s page lists the same suggestions the other way round, as <em>Detections that could route here</em>. They are suggestions to check, not matches. Downloads as CSV.</div>
        <h3 className="help-term">Tuning</h3><div className="help-def">A detection&apos;s page has a <em>Tuning</em> section with every way it is tuned: its ESCU filter macro (the <code>&lt;detection name in snake case&gt;_filter</code> macro its search calls) as <em>Default</em> (still <code>search *</code> as ESCU ships it), <em>Tuned</em> (with its definition and the lookups it reads), <em>Excludes everything</em> (<code>search NOT *</code>, <code>where false()</code>, <code>search 1=0</code> and the like) or <em>Missing</em> (called, but not in the catalog: the broken reference check covers it); the Enterprise Security suppressions in force on it; its alert throttling (<code>alert.suppress</code>: how long, and per which fields); and the risk factors that can adjust its risk scores. In Search, filter by <em>Filter macro</em> (default, tuned, excludes everything, missing, no filter macro). The <L to="/health">Health</L> page&apos;s <em>Enterprise Security</em> group flags <em>Noisy and never tuned</em> (an alert that fires too often or spiked, or a risk rule with too many risk events, whose filter is still the default) and <em>Filter macro drops everything</em> (critical for an enabled detection; Coverage then counts it as one that cannot fire).</div>
        <h3 className="help-term"><L to="/microsoft-coverage">Microsoft cloud logs</L> (Security menu)</h3><div className="help-def">Which key Entra ID, Microsoft 365, Defender and Azure resource logs reach Splunk, whether they work, and which detections need the ones that do not, from the catalog only. A log counts as collected through an input of a Microsoft add-on, or through an Azure diagnostic category sent to an event hub an Event Hub input reads (import the diagnostic settings on the Build page). The tiles count the key logs (collected, partly, not reaching Splunk, not collected, collected with problems) and filter the table; the score weighs logs by priority. Tabs: <em>Key logs</em> by group, <em>Tenants</em> (with more than one tenant), <em>Event hubs</em> (who sends to each hub and which inputs read it), <em>Azure subscriptions</em> and <em>Add-ons</em> (versions, retired APIs). A fix several logs share is said once above the table and each row points to it. The page address keeps the stack, tenant, filter and tab (<code>?stack=</code>, <code>?tenant=</code>, <code>?state=</code>, <code>?view=</code>); <em>Download audit report</em> saves every tenant and log as CSV, and a printed report has every tab. Tenant and Microsoft input pages have <em>Open in: Microsoft cloud logs</em>.</div>
        <h3 className="help-term">Risk-based alerting</h3><div className="help-def">A search or detection whose risk action is on shows a <em>Risk-based alerting</em> section: its risk objects (field, type and score), its threat objects (field and type), its risk message, and the Enterprise Security risk factors on the stack that can raise or lower those scores (each a <em>Risk Factor</em> object: add or multiply, by how much, for which object type, and the fields its conditions test). In Search, filter by <em>Risk object type</em> (including <em>no risk object</em>), <em>Threat object type</em>, <em>Risk score</em> and <em>RBA role</em>. Each search has a role: a <em>risk rule</em> (risk only, or risk and findings) or an <em>incident rule</em> (it reads the risk index or the Risk data model and makes findings: its thresholds, window and the risk rules feeding it are shown). A risk rule lists the incident rules its risk reaches and, with the Build page part <em>Risk events per search</em>, how many risk events it made and their total score (counted by search name only; risk and threat object values are never kept). The Coverage page counts risk-only searches and incident rules (on the stack chosen), each linking to them in Search. The <L to="/health">Health</L> page has a <em>Risk-based alerting</em> group: risk fields the search does not output (from the field analyser), risk that no enabled incident rule reads, the Risk data model not accelerated, the risk index kept less than incident rules look back, silent and noisy (over 1,000 risk events a day) risk rules, and risk factors testing asset or identity fields no source provides, for an object type no search makes, or overlapping another factor.</div>
        <h3 className="help-term">Splunk AI Assistant</h3><div className="help-def">The <em>Splunk AI Assistant settings</em> build part reads the assistant app&apos;s own settings (<code>/servicesNS/-/Splunk_AI_Assistant_Cloud/config</code>, read-only) into one <em>AI Assistant</em> object per stack: the service and app versions, whether customization, the external LLM, the orchestrator and the MCP tool are on, when the settings last changed, and its context sources (the modular inputs and saved searches it learns from, each on or off) with their schedules. It <em>uses</em> the saved searches and inputs it names, so they show in its relationships and lineage. Nothing else the endpoint returns is kept, nor a name or schedule that looks like an email, a URL or a credential. On a stack without the app the part is skipped.</div>
        <h3 className="help-term">MLTK models</h3><div className="help-def">The <em>MLTK models</em> build part makes one <em>MLTK Model</em> object per Machine Learning Toolkit model: from the model lookup files MLTK saves (<code>__mlspl_&lt;model&gt;.mlmodel</code>, <code>.onnx.mlmodel</code> for an ONNX model, <code>.csv</code> in older versions; already listed by the lookup files part, which leaves them out of the lookups) and, where it answers, MLTK&apos;s own REST endpoint for models (<code>/servicesNS/&lt;user&gt;/Splunk_ML_Toolkit/mltk/list_models</code>, read-only, asked as the account running the build, so it lists the models that account can see). Only the name, app, owner, sharing, algorithm and kind (MLTK, trained with <code>fit</code>, or ONNX, uploaded) are kept: never a model file&apos;s contents, path, settings, features or target. The app, owner and sharing are the model file&apos;s; the REST endpoint only adds the algorithm (or a model it lists with no file). Searches, dashboards and ad-hoc searches are linked to models through their SPL: <code>fit &lt;Algorithm&gt; ... into [app:]&lt;model&gt;</code> trains it, <code>apply [app:]&lt;model&gt;</code> applies it and <code>summary [app:]&lt;model&gt;</code> shows it. Models are found as MLTK finds them: without <code>app:</code> the private model of the user the search runs as (in the search&apos;s app) first, then the one the app shares, then a globally shared one; with <code>app:</code> only the shared ones. Another user&apos;s private model, or one shared only in another app, is not linked. A model an enabled search trains that has no file yet is an object too (found from its training search, macros expanded, with the algorithm its <code>fit</code> names), private to that search&apos;s owner unless it trains <code>into app:</code>; a disabled search trains nothing, so a search that applies a model only it would train gets <em>MLTK model missing</em>. A model&apos;s page shows who trains it and who applies it, and a search&apos;s page the models it trains and applies. Health: <em>MLTK model missing</em> (a search applies a model no search trains and no file is there for: it fails), <em>MLTK model no longer retrained</em> (every search that trains the model is disabled while an enabled search applies it); a model no saved search, dashboard or ad-hoc search applies is listed as unused (only when the usage searches ran, as ad-hoc searches count). On a stack without MLTK (or where Splunk Cloud refuses the endpoints) the part is skipped, and references to models are not judged.</div>
        <h3 className="help-term">Workload management</h3><div className="help-def">The <em>Workload management</em> build part (Splunk Enterprise) reads <code>/services/workloads/pools</code>, <code>rules</code>, <code>categories</code>, <code>config</code> and <code>status</code> (GET only; on Splunk Cloud, or where the feature is not there, they answer 404 or 403 and the part is skipped). Each pool is a <em>Workload Pool</em> object: its category (search, ingest or misc), CPU and memory weights, whether it is the default search or ingest pool, and numbers from the status endpoint. Each rule is a <em>Workload Rule</em>: its predicate (email addresses in it become <code>&lt;user&gt;</code>; in a public catalog the users it names get their pseudonyms), the pool it places or moves searches into, its action (move, abort or alert), schedule and order; the rule&apos;s message to users is not kept. A rule <em>uses</em> the roles, apps, indexes and pool it names (not the terms it excludes with <code>NOT</code>, <code>NOT ( ... )</code> or <code>!=</code>), and saved searches, roles and data model accelerations whose <code>workload_pool</code> names a pool <em>use</em> it, so they show in relationships, the graphs, SQL and Cypher (<code>(:workloadRule)-[:uses]-&gt;(:workloadPool)</code>). A server&apos;s <em>Workload</em> section on <L to="/servers">Servers</L> lists the pools and rules, whether workload management is on and the categories&apos; weights; a role, saved search or data model shows the pool it runs in and the rules that name it. The <em>Workload management</em> group on <L to="/health">Health</L> flags a <code>workload_pool</code> that names no pool on the stack, a rule moving searches into a missing pool, workload management turned off while pools are named, and an abort rule that can stop correlation searches: it names their app (a wildcard such as <code>app=DA-ESS-*</code> counts) or no app, and its <code>search_type</code> terms, if any, include scheduled. A role&apos;s pool is shown only where the roles endpoint gives a <code>workload_pool</code>; Splunk documents no such role setting in 9.x (roles are placed by <code>role=</code> terms in rules), so it is usually unset.</div>
        <h3 className="help-term">ES drilldown searches</h3><div className="help-def">A search that makes findings (notables) shows a <em>Drilldown searches</em> section: each drilldown&apos;s name, SPL and time offsets (from the ES 7.3+ list of drilldowns or the older single one), what the drilldowns read (linked as <em>drills into</em>, kept apart from what the search itself reads, so a drilldown never makes a detection look like it needs that data, but an index only a drilldown reads is not reported unused), its next steps (the text the analyst sees, with the adaptive response actions it names linked; email addresses and credential-like values such as <code>password=…</code> are replaced), how many investigation profiles it has, and the fields ES extracts as artifacts (asset, identity). A drilldown marked disabled is shown as such and left out of what the drilldowns read and the checks. The <L to="/health">Health</L> page&apos;s <em>Enterprise Security</em> group flags drilldown <code>$tokens$</code> the search does not output, drilldowns that use a missing or disabled index, macro, lookup or data model, drilldowns with no time range, and artifact kinds (asset, identity) none of whose fields the search outputs. Search finds a detection by its drilldown names and SPL and by its next-step text. Each drilldown is also an object of its own, a <em>Drilldown Search</em> (its name, SPL, time offsets, the result fields its tokens take, and the detection that contains it, linked as <em>drills into</em> to what its own SPL reads): choose it in the Type filter, find it in Search, draw it in the graphs and match it in Cypher (<code>(:correlationSearch)-[:contains]-&gt;(d:drilldownSearch)</code>). In Search, filter by <em>Drilldown</em> (has drilldown, no drilldown), by <em>Drilldown name</em> (<code>action.notable.param.drilldown_searches</code>), and by <em>Next steps contain</em> (text in <code>action.notable.param.next_steps</code>, in any case; a chip removes it); the Coverage page counts findings with no drilldown.</div>
        <h3 className="help-term">Enterprise Security 8 and Splunk 10.6</h3><div className="help-def">A detection shows its type (event-based or finding-based) and, for an event-based one, whether it makes findings or intermediate findings (risk events an analyst sees through finding-based detections). With ES detection versioning on, its version and the version it came from are shown, and a new version shows in the changes between builds. Finding-based detections (incident rules) link to the detections whose risk events or findings they read; filter by <em>Detection type</em> in Search. App menus and workflow actions that link to a page no app here has are a finding (after an ES 8 upgrade, often the retired Investigation Workbench or investigation dashboards). The Splunk MCP Server app is marked, with whether ES registers its read-only <code>es_</code> tools there (ES 8.7 or later with MCP Server 1.3 or later). For Splunk 10.6, the <em>Splunk platform</em> group flags a KV store still on MongoDB (its move to PostgreSQL postponed or failed) and, with the Build page part <em>Hosts on Splunk&apos;s default certificate</em>, Splunk instances using a certificate from Splunk&apos;s default certificate authority, which Splunk asks to be replaced by 1 March 2027 (host names and counts only).</div>
        <h3 className="help-term"><L to="/findings">Findings</L></h3><div className="help-def">Every warning and critical check in one list, with how to fix each: filter by finding, object type, owner, app or stack, sort by when each was first seen, and open one object's findings on Health. A filter with more than 300 choices (thousands of owners) is a box: type part of a name and pick one of the first 50 matches; empty it to clear the filter. Compare picks its schemas the same way when there are that many.</div>
        <h3 className="help-term"><L to="/test-library">Test library</L> (Health menu)</h3><div className="help-def">Every check a build runs against Splunk, numbered, in one table: what it applies to, when it warns and when it is critical, its thresholds as this build set them, what data it needs, how to fix it, and how many objects it flags now.</div>
        <h3 className="help-term">Streaming metric alerts</h3><div className="help-def">The <em>Streaming metric alerts</em> build part reads <code>metric_alerts.conf</code> (<code>/servicesNS/-/-/alerts/metric_alerts</code>, read-only) into one <em>Metric Alert</em> object per alert: its app, owner, sharing and whether it is enabled, the metric indexes it watches (wildcards such as <code>metrics_*</code> kept as written, and a count of any value that is not an index name), its dimension filter and group-by fields, its condition (an eval expression), and its trigger settings (how many times the condition must be met and in what period, how long it is quiet after firing, expiry and per-group settings). Its alert actions are kept <em>by name only</em>: an action&apos;s settings (recipients, webhook URLs, keys) are never read into the catalog. Each alert <em>reads</em> its metric indexes and <em>triggers</em> its actions, linked to the index and alert action objects where the catalog has them, so an index page lists <em>Metric alerts on this index</em> and Browse has them under <em>Searches, alerts and dashboards</em>. Health flags an enabled alert that names no metric index it can read, or whose metric index is missing (compared without case, as lineage links it; a wildcard that matches no index), disabled or an event index (critical), one whose index has no data or none recently (the index&apos;s own data age), one with no action, and a disabled alert. The public redaction profile drops an alert&apos;s filter and the quoted values of its condition (they can name hosts or people). Where the endpoint is not there or may not be read (no metric alerts, some Splunk Cloud stacks) the part is skipped quietly and says so in its status.</div>
        <h3 className="help-term"><L to="/build-parts">Build parts</L> (Help menu)</h3><div className="help-def">Every part the Build page can collect, numbered in the Build page's order, step by step: each REST endpoint it reads (all reads, except the steps marked POST and DELETE that make and remove the IP allow list part's short-lived token) and each search it runs (with the SPL and time range), numbered 12.1, 12.2… within part 12, and how each went in this catalog's build (read, partly read, skipped or failed, with the reason). Each part shows the objects, relationships and usage measurements it makes from them, what it needs, and whether it is selected by default. The steps are worked out from the ingestion itself (a test keeps them current).</div>
        <h3 className="help-term"><L to="/health">Health report</L></h3><div className="help-def">Findings by area, the trend over builds, who needs to act, what was fixed, and the cleanup report of unused objects. Accept or snooze findings here or on Findings.</div>
        <h3 className="help-term"><L to="/governance">Governance</L></h3><div className="help-def">Where sensitive data lives, how it spreads through lineage, and which roles, users and groups can reach it; and the high-risk capabilities with the roles and users holding them. Role and user pages list their capabilities; each capability page says who holds it.</div>
        <h3 className="help-term"><L to="/changes">Changes</L></h3><div className="help-def">What changed in Splunk between two builds: by default the previous build and this one; pick <em>From</em> and <em>To</em> (or <em>the oldest kept</em>) to compare any two of the last builds kept (ten). Over several builds it is one difference: an object added and removed again in between is left out, and a setting changed more than once shows its first value and its last. <em>By type</em> counts what was added, modified and removed per type; select a type to list only those. <em>Capabilities</em> lists each capability granted to or taken from a role (its own, or inherited from a role it imports), and capabilities newly defined or no longer defined, marking high-risk ones; a changed list (capabilities, imported roles, indexes) shows the items added and removed rather than the whole list. With a stack picked at the top, only that stack&apos;s changes. Added, modified (each changed setting before and after) and removed objects, each list downloadable as CSV. These are on the <em>Objects</em> tab; two more tabs sum up the same range of builds.
          <em>Platform</em> is a change window report: version moves (from and to, with how many servers, forwarders and deployment clients; open one for the machines), Splunk servers added and removed by role, servers that gained or lost roles (say joining an indexer cluster), forwarders and deployment clients new and gone, and deployment clients that joined or left a server class. <em>Print change window report</em> prints it (or saves it as PDF) with every machine of each line (on screen each list stops at 200), and <em>Download CSV</em> has every line. A removed deployment client is named by its host name (by its GUID in a public catalog). For a range that ends before the latest build, the roles and server classes of machines added are those of the latest build. Data volumes and licence use are measurements, not kept per build, so they are not compared.
          <em>Schemas</em> lists the fields sourcetypes (from configuration and from sampled events), lookups, KV store collections and data model datasets gained and lost, and fields whose type changed (number or text, or a collection field&apos;s type); <em>By object</em> counts them and picks one. A removed field that searches or other objects (dashboards, macros) of the latest build still read is marked <em>breaks N searches</em> (or <em>breaks N readers</em> when not all are searches; they use the field and read its sourcetype, or an index it feeds), with them listed. A field from a sample of events is only sure to be gone when its sourcetype was sampled in both builds or was removed too; otherwise it is marked <em>not seen in this sample</em>, and a field removed by an older build that did not say where it came from <em>origin not known</em>. A field classified as sensitive that appears in an object none of whose other fields was, counting fields removed from it in the range (a sensitive field renamed is no spread), is marked <em>sensitive field spread</em>. For a range ending before the latest build, readers, samples and classifications are the latest build&apos;s. Each list stops at 500 (<em>By object</em> counts every change) and downloads as CSV. A public (redacted) catalog lists what changed, not how, so version moves, role changes and type changes need a catalog that is not redacted.</div>
        <h3 className="help-term"><L to="/insights">Insights</L></h3><div className="help-def">Documentation and ownership targets with worklists, distributions, what is used most, and every command searches run (risky ones marked; each command has a page listing the searches that run it). The <L to="/commands/rest">rest</L> command&apos;s page also lists every REST endpoint: the searches that read it, the ad-hoc runs, and calls to splunkd&apos;s REST API (counts only, never who called); endpoints exposing credentials, tokens, users and roles or server settings are marked, and searches reading them are findings.</div>
        <h3 className="help-term"><L to="/sql">SQL</L></h3><div className="help-def">Query the catalog with SQLite in your browser (read-only), with examples, history and charts.</div>
        <h3 className="help-term"><L to="/testing">Connectivity</L></h3><div className="help-def">Check that this Splunk can reach another stack that has the app installed.</div>
        <h3 className="help-term"><L to="/properties">Properties</L></h3><div className="help-def">Structured properties your team defines (retention tier, compliance scope...) and how much of the catalog has them.</div>
      </div>
      </>
    ),
  },
  {
    id: "objects",
    title: "Object pages",
    keywords: "entity lineage relationships tabs spl fields annotations raw",
    body: (
      <ul>
        <li><strong>Overview</strong>: product, instance, app, owner and status; <em>Used by</em> (what depends on it, by type: what its data flows into, and also the roles that import a role, the users that hold it and the searches that read a field) with <em>Show impact</em> and <em>Show relationships</em> for the full lists; for an app, its latest <em>Splunkbase</em> release, the Splunk versions it lists and whether it is archived (with the Splunkbase Version Catalog app installed); health and usage; storage (for indexes); the SPL with the objects it names linked; every property in plain words. "On this page" jumps to a section.</li>
        <li><strong>Lineage</strong>: what feeds the object and what it feeds, as a graph; broken references are marked. Lineage from SPL follows Splunk&apos;s own rules: index, sourcetype, source and host names match in any case (<code>index=Web</code> reads <code>web</code>); a private macro or lookup of the search&apos;s owner is used before the app&apos;s one of the same name; an eval macro (<code>iseval = 1</code>) counts by its result (a quoted string, or each string branch of <code>if()</code> or <code>case()</code>), and one whose result is only known when it runs makes the search dynamic rather than one with no index; <code>| sendalert</code> triggers its action (and writes the risk or notable index for those two), <code>| union</code> reads the datasets it names, and <code>| mcatalog</code> reads its metric index.</li>
        <li><strong>Fields</strong>: for sourcetypes, the field schema; for searches, the fields they use.</li>
        <li><strong>Detections</strong>: <em>Fields it needs</em> checks each field the search uses against the sourcetypes that feed it (for a data model search, those feeding the model): <em>provided by</em>, <em>lacking in</em> (fields were sampled from its events and this one was not among them) or <em>not sampled</em>. A detection can have data and still find nothing when a field it filters on is never extracted.</li>
        <li><strong>Indexes, sourcetypes and hosts</strong>: <em>Detection value</em> lists the detections that read the data (through risk and notable indexes too), the ATT&amp;CK techniques they cover, and those no other working detection on the stack covers: what cutting the data would leave undetected. Index pages also have <em>Access</em>: every role that can search the index (itself, or through a role it imports), whether a search filter narrows it, the users holding those roles, and the roles denied it, with a CSV.</li>
        <li><strong>Users</strong>: <em>Owns</em> lists what the user owns, detections, scheduled searches and tokens first, and what stops if the account is removed (scheduled searches are orphaned and stop running, tokens stop working, private objects go with it), with a CSV. The idle-user finding names the enabled detections the user owns.</li>
        <li><strong>Relationships</strong>: every connection, as a graph or a list.</li>
        <li><strong>Annotations</strong>: descriptions, owners, tags, classifications and terms added by your team, and how to add them.</li>
        <li><strong>Raw</strong>: the object exactly as the catalog stores it.</li>
        <li>An "At risk" banner means something the object depends on has a problem, so it may be missing data or failing.</li>
      </ul>
    ),
  },
  {
    id: "health",
    title: "Health, findings and acknowledging",
    keywords: "stale skipped failed noisy alert spike went silent owner access srchIndexesAllowed srchTimeWin look back lookback token retention acknowledge accept snooze trend fixed splunkbase app update archived lag lagged late scheduler skew window real-time all time gap busy minute deferred remote blind detection summariesonly accelerated python2 empty index inactive idle user future license license kv store splunkd health report lookup size truncated timestamp line breaking line merge props parsing settings too_small sourcetype default index main duplicate monitor blocked queue gap unread null queue alert action failed sendmodalert lookup error missing lookup file automatic lookup definition time range overlap duplicate costly spl wildcard join transaction collect outputlookup disabled saved search dispatch ttl risk object threat object risk score risk factor rba risk message incident rule risk rule risk events silent noisy risk index retention risk data model drilldown next steps investigation profile finding-based event-based intermediate findings detection version mcp kv store postgresql certificate default ca imported stack checksum client outdated deployment app version",
    body: (
      <>
        <p>
          Each build checks data freshness and volume, ingestion delay, parsing, skipped and failed scheduled searches, objects whose owner no longer exists,
          noisy alerts, alerts that spike or go silent against their usual day, owners who may not search what their searches read, forwarders and deployment servers (including second-tier ones), DB Connect inputs and outputs, Stream groups, streams and sensors, HTTP Event Collector, retention by size, routing (to an index that is missing; for a heavy forwarder, which only forwards, looked up on the indexing stacks in the catalog), acceleration, ES suppressions,
          authentication tokens and, with the Splunkbase Version Catalog app installed, apps with a newer version on Splunkbase or archived there: the apps installed here, deployment apps whose version was read, and the apps of every stack imported here (matched by folder name or Splunkbase package id, else by their label against the Splunkbase title) (compared with this stack's catalogue when they are imported or refreshed). Deployment clients running an older copy of an app than the deployment server has are findings too. The thresholds used are listed at the top of the <L to="/health">Health</L> page.
        </p>
        <p>For scheduled searches, from the scheduler log and each search&apos;s own settings:</p>
        <ul>
          <li><strong>Skipped runs</strong>, counted by cause: its previous run still going, the stack&apos;s limit on scheduled searches, the owner&apos;s role limit or quota, or the disk quota. Each cause has its own fix.</li>
          <li><strong>Runs start late</strong> (lag): how long after its scheduled time each run started, on average and at worst; critical when a run started after the next was due.</li>
          <li><strong>Long run time</strong>: against the time between its runs (a run that outlasts it makes the next wait or be skipped); a fixed 5 minutes for searches without a daily schedule.</li>
          <li><strong>Gaps between what runs search</strong>: a search that runs every 15 minutes but looks back only 5 never searches 10 minutes in every 15.</li>
          <li><strong>Late events never searched</strong>: a search reading up to now, on sourcetypes whose events arrive later than its time range allows for.</li>
          <li><strong>Starts in a crowded minute</strong>: 10 or more scheduled searches (and three times the stack&apos;s average) due in the same minute of the hour; searches with a schedule window or skew are not counted.</li>
          <li><strong>Time range many times the schedule</strong>: a search that runs every 30 minutes over the last 24 hours searches each event 48 times, and an alert can fire again for the same events (more than 3 times the interval).</li>
          <li><strong>Alerts with no action</strong> (no email, webhook or other action, not tracked in Triggered Alerts and on no dashboard: nobody learns they fired) and <strong>alert actions that failed</strong> (critical: an action ended with an error code in splunkd&apos;s log, on the search the log names and on the action).</li>
          <li><strong>Duplicate scheduled searches</strong> (the same SPL, schedule and time range), <strong>costly SPL</strong> (a term starting with a wildcard, join or append with a subsearch, transaction, a <code>| search</code> right after the base search, dedup or sort before stats), <strong>results nothing reads</strong> (collect, summary indexing or outputlookup into an index or lookup no search, dashboard or person reads), <strong>dashboards and searches that load a disabled saved search</strong>, and <strong>results kept long</strong> (dispatch.ttl over a day on a search that runs 24 or more times a day).</li>
          <li><strong>Runs put off</strong> by the scheduler, <strong>real-time scheduled searches</strong>, <strong>searches over all time</strong>, <strong>runs that failed on another cluster member</strong>, and <strong>alerts and detections that never find anything</strong> (7 or more runs with no results: maybe broken, maybe nothing to find).</li>
        </ul>
        <p>Also checked:</p>
        <ul>
          <li><strong>Searches that can&apos;t see their data</strong>: a scheduled search or detection naming a data model, macro, index or lookup the stack does not have, a sourcetype with no data, or an empty index (critical for a detection: it stays quiet when it should fire). An index is called empty only when the sourcetype counts (which search the indexers) found nothing in it either: a search head&apos;s own index list counts 0 for indexes whose events are on the indexers. And <strong>summariesonly on an unaccelerated data model</strong>: it finds nothing, every time.</li>
          <li><strong>Owner may not search what it reads</strong>: scheduled runs use the owner&apos;s access, so an index none of the owner&apos;s roles may search (allowed indexes less disallowed ones) is left out without an error (critical for a detection; Coverage counts it as a blocker); and a <strong>time range longer than the owner&apos;s roles allow</strong> (srchTimeWin), which Splunk shortens. Judged only where the owner and all their roles are in the catalog.</li>
          <li><strong>Looks back further than its data is kept</strong>: a search whose time range reaches more than a day past an index&apos;s retention, or past its oldest event, compares with less history than it assumes (baselines, first-seen searches). A search with a wildcard (<code>index=*</code>) is judged only on the indexes it names.</li>
          <li><strong>Alerts against their own usual day</strong>: <strong>fired far more than usual</strong> (yesterday at least 10 firings and over 3 times the usual day, counted from its first firing or its last change, so a new or edited alert is not flagged for its new level) and <strong>steady alert stopped firing</strong> (fired on at least 80% of earlier days, then not on the last 2 complete days).</li>
          <li><strong>Data sources</strong>: parsing warnings by kind (<strong>events truncated</strong>, critical: their ends are lost; <strong>timestamps not found</strong>; <strong>events cut at the line merge limit</strong>; others stay <em>Parsing warnings</em>), told apart inside the search so only counts leave Splunk; <strong>busy sourcetypes without parsing rules</strong> (1,000 or more events a day and no line breaking or timestamp settings in their props here; Splunk&apos;s pretrained and own sourcetypes are left out); <strong>sourcetype names Splunk made up</strong> (<code>-too_small</code>, <code>-2</code>: the input sets no sourcetype); <strong>data in the default index</strong> from inputs that set no index; <strong>monitor inputs reading the same files</strong> on the same machines (including deployment apps sent to the same server class or client); <strong>blocked queues</strong> on forwarders and indexers (critical when blocked 10% of the time or more); <strong>gaps in hourly data</strong> (3 hours or more without events in a sourcetype that sends nearly every hour, that then came back); <strong>indexes nothing reads</strong> (daily data no search, dashboard, detection, data model or person reads); and sourcetypes whose <strong>every event is thrown away</strong> at index time (a catch-all nullQueue transform; partial drops are not judged, since how much they drop is not measured).</li>
          <li><strong>Risk that adds up to nothing</strong>: a scheduled search or detection whose risk action names <strong>no risk object</strong> (its risk events belong to nobody), or a risk object with <strong>no score or a score of 0</strong>.</li>
          <li><strong>Empty indexes</strong> that inputs send to or scheduled searches read, and <strong>events stamped in the future</strong> (a wrong time zone or clock: searches of recent time miss them).</li>
          <li><strong>Idle users with high-risk capabilities</strong>: no searches in the usage window, or none for 90 days, with a role that can do more than Splunk&apos;s own <em>user</em> role.</li>
          <li><strong>Splunk platform</strong> (Build page part <em>Platform health</em>): features splunkd&apos;s health report marks red or yellow (names and colours only), license warnings and errors and use near the daily quota, the KV store not ready, and scripts that ask for <strong>Python 2</strong>. These show on the <em>Splunk platform</em> object; Splunk Cloud keeps the license to itself, so that part is left out there.</li>
          <li><strong>Acceleration behind its data</strong> (suspended, hours behind the newest events, or not fully built) and <strong>lookup files over 25 MB</strong>, with the automatic lookups that apply them to every search of a sourcetype. Lookup sizes come from Splunk&apos;s file browser, which Splunk Cloud does not offer.</li>
          <li><strong>Lookups</strong>: scheduled runs that failed on a lookup (a missing or unavailable lookup table, one that could not be set up), from Splunk&apos;s search messages log in <code>_internal</code> (Splunk 9.x and later), which the scheduler often counts as successes: the lookup&apos;s name, the error and how many runs, never the message (critical for a detection); lookup definitions whose file or KV store collection is not there (critical when an automatic lookup or a search uses it); and automatic lookups whose lookup definition is not there.</li>
        </ul>
        <ul>
          <li><strong>How to fix</strong> under a finding says why it matters, what to do, and gives a search to investigate (<em>Open in Splunk search</em> or <em>Copy search</em>).</li>
          <li><strong>Acknowledge</strong>: <em>Accept finding</em> (known, not fixing) or <em>Snooze 7 days</em> / <em>30 days</em>, with an optional note (<em>Add note…</em>), on the Health page or under <em>Acknowledge</em> on a Findings row. It is hidden until the snooze ends or it gets worse. In Splunk, catalog publishers and admins can acknowledge, and everyone sees who did and why; elsewhere it is kept in your browser.</li>
          <li><strong>New and fixed</strong>: each build is compared with the previous one, so findings show when they were first seen, and those that went away are listed as fixed.</li>
          <li>Ages ("6 hours ago") count from when the catalog was measured, not from today.</li>
        </ul>
      </>
    ),
  },
  {
    id: "build",
    title: "Building and publishing the catalog",
    keywords: "build publish delvecatbuild parts refresh update schedule cli delvecat-ingest powershell",
    body: (
      <>
        <p>The catalog is a snapshot: it changes only when someone builds it again.</p>
        <ul>
          <li><strong>In Splunk</strong>: the <em>Build</em> button (catalog publishers and admins) reads this Splunk with your permissions and publishes the result. Choose the parts to read, field discovery, the rsyslog files to read (for the optional <em>rsyslog configuration</em> part) and a search time limit. A build that would replace the catalog with a much smaller one asks first. To refresh it regularly, turn on the <em>Schedule</em> on the Build page (daily, weekly or a cron expression, which is checked before it is saved); it builds with the parts and options chosen there, and the panel says when the scheduled import can start in the same minute. With <em>Then send</em> it also sends this stack&apos;s catalog to an index for the master to import: a <em>Slave</em> has it ticked when its schedule is first turned on and is told when the master will not hear from it (the schedule off, or not sending); a <em>Master</em> is warned when it would send its own. The scheduled reports run as Splunk&apos;s system user, so the page never writes their search: it sends the options to the app&apos;s own endpoint, which checks them and writes <code>| delvecatbuild ...</code> or <code>| delvecatimport ...</code> itself. Text options (names, hosts, the web address) may not hold <code>$</code>, backticks or control characters, and a report started by hand runs as the person who starts it, not as the system user. A saved search changed outside the app is flagged in the panel. When the build refreshes from an index, and in the Scheduled import, <em>Size limits for copies</em> sets the largest copy read from the index (parts, and MB uncompressed); limits set by hand in the report are kept when the schedule is saved again.</li>
          <li><strong>Outside Splunk</strong>: <code>delvecat-ingest build</code> (or <code>scripts/Build-Catalog.ps1</code>) then <code>delvecat-ingest publish</code>. Use it to combine several instances (indexers, Deployment Servers, including two tiers of them, SOAR, UBA), apply annotations from a repository, or redact a catalog for public use.</li>
          <li><strong>This Delvecat</strong> (Build page): tick <em>Master</em> for the Delvecat other stacks send their catalogs to, or <em>Slave</em> for one that sends its catalog to a master, and enter a host name. After the next build both show in the top bar for everyone; a public (redacted) catalog shows the host name as a pseudonym. Outside Splunk: <code>delvecat-ingest build --delvecat-role master --host-name &lt;name&gt;</code>.</li>
          <li>Outside Splunk you can also open a catalog with <em>Open file</em> or <em>Open folder</em>.</li>
          <li><strong>A scheduled build that keeps failing</strong>: the report is also an alert, listed in Splunk&apos;s Triggered Alerts after two failed scheduled builds in a row, or at once when the KV store is turned off or failed (a failed scheduled build still returns a row with the count for that); it sends nothing unless an admin adds an action. A build first asks whether the KV store is ready, and stops at once, saying so, when it is not.</li>
          <li><strong>Setup</strong> (Build tab, at the end): <em>Check what the app needs on this Splunk</em> reads, with your session and changing nothing, whether the two roles exist, the KV store is ready, the app&apos;s endpoints are loaded (they are after a restart that follows an install or upgrade) and let you in, and the exchange index is defined here.</li>
          <li><strong>When something fails</strong>: the app&apos;s endpoints and commands write one line per call or run to <code>delvecat.log</code>, which Splunk indexes into <code>_internal</code> (<code>index=_internal source=*delvecat.log</code>): what, who, the outcome, how long and the search id, and for an unexpected error where it happened; never a token or what was sent.</li>
        </ul>
      </>
    ),
  },
  {
    id: "transfer",
    title: "Moving a catalog between stacks",
    keywords: "export import download upload combine replace es enterprise security ad hoc search head another stack index collect forwarding delvecatexport delvecatimport scheduled import master periodic",
    body: (
      <>
        <p>
          On the Build page, <em>Export and import</em>: <em>Download this catalog</em> saves it as a <code>.json.gz</code>
          file. <em>Import</em> (catalog publishers and admins) takes such a file, or reads the catalog straight from
          another stack that has the app, with its management address and a token of an account with
          <code> delvecat_user</code> there (read-only; the token is used once and not stored).
        </p>
        <ul>
          <li><strong>Combine</strong> keeps this stack&apos;s catalog and adds the other one, e.g. the ES search head&apos;s objects on the ad hoc search head. Importing the same stack again replaces its earlier copy.</li>
          <li><strong>Replace</strong> publishes the imported catalog alone.</li>
          <li>A build here keeps imported stacks and replaces only this stack&apos;s own part; import again to refresh them. The Build page lists them, flags any whose copy was sent over a week ago (counted from when its stack sent it, not when it was imported; the number of days can be changed there, in this browser), and can remove one. For a stack the scheduled import or builds refresh from an index, the flag says that its host has sent no newer copy there.</li>
          <li><strong>From an index</strong>: other stacks send their catalog into an index their forwarding carries here (<code>| delvecatexport | collect index=delvecat_exchange</code>, or <em>Then send</em> in their schedule); the page looks as soon as you open it (<em>Look for catalogs</em> looks again) and lists the newest complete copy of each from each host, and <em>Import</em> takes one and records that host; <em>Import all new</em> takes every stack not imported yet, or newer than its copy from the same host, one after the other. A copy from a newer Licoryx Delvecat is listed but cannot be imported until the app here is upgraded, and with no copy there the page says whether the index is empty or not there (or not searchable by you). With <em>Refresh stacks imported from index</em> (Options), every build takes newer copies of them, from that host only; with <em>Also import new stacks</em> as well, it also imports the stacks not in the catalog yet, from any host or only those named in <em>Only from hosts</em> (exactly, comma-separated; never this stack's own, nor one imported already from any host, and a stack two hosts send waits for you), and its report says what it added or why not; the list of imported stacks says whether the schedule does, and when a newer copy is waiting. Only the newest copies' parts are counted, and an import reads that copy alone. No token is needed or stored; a host name is what the sender says, so let only the stacks meant to send forward here.</li>
          <li>Each copy is checked on its own before it is taken, so one bad copy never fails a build: every part there, the checksum and size its manifest gives, every object of the instance it says (by its id too), none of this stack&apos;s own, and not redacted. A copy that fails is reported for that stack and the last good copy kept; a stack kept from before that cannot be combined with this stack is left out of that build and reported, not the build. A copy is never replaced by an older one: when the newest copy loses parts after it was taken (a forwarder down, or parts aged out), the build says <em>the newest copy is not complete here</em> and keeps it. When the newest copy is from a newer Licoryx Delvecat, the one before it is used and the report says to upgrade. Copies are ordered by when they were sent, but never later than when they were indexed here, so a copy dated in the future does not stay the newest. A copy larger than 8,192 parts (512 MB sent) or 1,500 MB uncompressed is listed as <em>Too large to read here</em> and not taken; the <code>maxparts</code> and <code>maxsize</code> options of <code>| delvecatbuild</code> and <code>| delvecatimport</code> raise the limits. Of each stack the search returns the newest four copies per host (the most that are ever counted), however often it is sent.</li>
          <li><em>Remove</em> on an imported stack also keeps it out of builds and checks that add new stacks, which would otherwise bring it back from its next copy; <em>Ignore</em> does the same for a new stack listed from the index. The list shows them as <em>removed or ignored here</em>, with who did it and when; importing one, or <em>Stop ignoring</em>, lets them take it again. The list is kept in the app&apos;s own collection.</li>
          <li><strong>Scheduled import</strong> (Build tab, shown when <em>This Delvecat</em> is <em>Master</em>): checks the index between builds, every 15 minutes, hour, 4 hours, day or on a cron expression of your choice, without building this Splunk. It runs <code>| delvecatimport index=delvecat_exchange</code> as the app&apos;s own report &quot;Licoryx Delvecat - scheduled import&quot; (off until turned on): stacks imported from that index take their newest complete copy from the same host, and with <em>Also import new stacks</em> it adds the stacks not in the catalog yet (from any host, or only those named; never this stack&apos;s own, nor one imported already). This stack&apos;s own part stays as it is, and the catalog is published only when a copy was taken; otherwise the panel says <em>Nothing new</em>. While a build or an import runs the check is skipped and says so; a build that starts while the check writes waits for it, and the check never publishes over a catalog published while it looked. Between publishes a check looks in the index only and reads the catalog only when there is something to take, so checking often stays cheap on a large catalog. <em>Check now</em> runs it once as you; the panel shows the last check, who ran it and any copy it could not take. A copy it could not take (damaged, too large, or one that cannot be combined) is not read again while it is that host&apos;s newest: each check reports it without reading it, until the host sends another copy. Turned on while This Delvecat is not Master, the panel says so and offers to turn it off. Until it is first saved, its index starts as the one named in Options (<em>Refresh stacks imported from index</em>), or else the one most stacks here were imported from; <em>From an index</em> starts from the index the scheduled import checks, and each says when another of the three names a different index.</li>
          <li><strong>Who can search the exchange index</strong>: anyone who can search it can read every catalog sent there, whatever the app&apos;s own permissions. <em>From an index</em> and the <em>Scheduled import</em> panel list the roles whose <em>Indexes</em> (srchIndexesAllowed, their own or an imported role&apos;s, less any disallowed) cover it, as the last build read the roles, and warn of any beyond admin, sc_admin, delvecat_publisher and splunk-system-role; <em>Check the roles now</em> reads them again with your own session (read only: it changes nothing). To keep it to publishers, take the index out of the other roles, or name it with a leading underscore (say <code>_delvecat_exchange</code>, defined in indexes.conf): a role granted <code>*</code> does not cover indexes starting with <code>_</code>. The list is of this search head&apos;s roles only: another search head that searches the same indexers applies its own roles, so check those there too.</li>
          <li><strong>Old imported stacks and a failing import, at a glance</strong>: Home (<em>At a glance</em>) says when an imported stack has not been refreshed for longer than the Imports tab&apos;s days (7 by default), and on a master, when the scheduled import&apos;s last check failed (critical from 3 in a row) or has not run for 3 of its intervals, each with a link to where to act. Each build, and each scheduled import that takes a copy, also puts an <em>Imported stack not refreshed</em> finding (Health, Imported stacks) on the Splunk platform object of a stack whose copy was sent (or imported) more than 7 days ago, naming the host and index it came from.</li>
          <li>The <em>Scheduled import</em> panel keeps more than the last check: when a check last imported and what (<em>Last import</em>), a red line when several checks in a row failed (and since when) and a note when several were skipped, and the recent checks (up to 20) under <em>Recent checks</em>. When the schedule is on but no check has run for three of its intervals (the scheduler skipped it, Splunk was down, or the report was turned off elsewhere), and it was not saved in that time, it says <em>No check has run since</em>, with the scheduler search to look at; the Schedule panel does the same for scheduled builds. The report is also an alert, listed in Splunk&apos;s Triggered Alerts after three failed checks in a row (a check that stops with an error still returns its row for that); it sends nothing unless an admin adds an action. When the last check&apos;s record cannot be read, the check does not write over it.</li>
          <li>A new stack that two hosts send, or one sent from a newer Licoryx Delvecat, is not added by any check: the panel says how many <em>wait for you</em> and links to the Imports tab, where you import it from the right host or ignore it, and the Imports overview counts them (only while the scheduled import is on and This Delvecat is the master, and less those imported since); the last check does not read just <em>Nothing new</em> while they wait.</li>
          <li><strong>How a check reads the index</strong>: copies are read several per search (about 1,024 parts at most each, so no search holds more), within a time budget (600 seconds by default; <code>budget=</code> on <code>| delvecatimport</code>, 0 for none): copies not read by then are reported <em>pending: next check</em>, and what was read is imported. When the catalog is published again while a check makes its own, the check makes it again once from the new catalog with the copies it read (the index is not read again). A check after one that found nothing new, or took everything there was, first looks only for manifests indexed since (by index time); when there are none it says <em>Nothing new</em> without reading the index whole. It looks at it whole at least every 6 hours, when its options change, and while a copy is pending, still arriving, refused or waiting for you. A copy brings only its own stacks&apos; report lines, data product assets and references (the rest is left out, and the report says how many), and its stacks must have the names and kinds its manifest lists. A build that starts while a check writes waits as long as the check goes on (up to an hour in all), and gives up 10 minutes after the check last moved. When a stack has no copy in the index, or only an incomplete one, the report says how old the copy kept is. The panel reads the index&apos;s retention (frozenTimePeriodInSecs, with your session, read only; not shown when the index is defined on the indexers only) and warns when it is shorter than twice the time between a sender&apos;s copies, or notes when it is longer than the 30 days imports look back.</li>
          <li><em>Senders</em> (under the last check) lists each stack and host sending to the index: the newest copy it sent, the copy taken here, and its state: current, a newer copy arriving, a newer copy incomplete for over an hour (parts cut or lost on the way: look at TRUNCATE or the forwarding), no copy for as many days as the Imports tab&apos;s stale badge (7 unless set there; its scheduled build or sending stopped), or no copy in the index any more.</li>
          <li>While an import runs, a bar under the form says how far it has got and the step it is on: sending the file (the first fifth of the bar for a file), reading the copy from the index or the other stack, reading this stack&apos;s catalog, comparing app versions, combining, and writing the result part by part. The import writes its progress into the app&apos;s status about once a second, so the Build page shows it to anyone who opens it meanwhile too.</li>
          <li>With several stacks, Health and Findings filter by stack, Insights groups by stack, each object page shows its stack and how its copies on the others compare, and <L to="/stacks">Stacks</L> lists what differs between two of them.</li>
        </ul>
      </>
    ),
  },
  {
    id: "master-slave",
    title: "Setting up a master and slaves",
    keywords: "master slave exchange index delvecat_exchange forwarding outputs send scheduled import then send step by step checklist setup verify",
    body: (
      <>
        <p>
          A <em>master</em> is the Delvecat other stacks send their catalogs to; each <em>slave</em> sends its own. They meet in one
          exchange index (<code>delvecat_exchange</code> unless you choose another): the slaves write their catalog there with
          <code> | collect</code>, their forwarding carries it to the master&apos;s indexers, and the master imports it. Nothing is
          sent unless you set it up; no token is needed or stored.
        </p>
        <h3>On the master</h3>
        <ol>
          <li>Create the exchange index on the master&apos;s indexers (Splunk Cloud: <em>Indexes</em> in Splunk Web, or ACS).</li>
          <li>Let the people who import search it, and Splunk&apos;s system user, which the scheduled reports run as (the index in the roles&apos; <em>Indexes</em> searched).</li>
          <li>Build page, Options: <em>This Delvecat</em> set to <em>Master</em>, and a host name; then <strong>Build now</strong>, so the top bar shows the role.</li>
          <li>Build page, <em>Scheduled import</em>: the exchange index, how often, and <em>Also import new stacks sent there</em> for slaves not imported yet (with <em>Only from hosts</em> to name the senders you expect); then <strong>Turn on</strong>.</li>
          <li>If builds refresh imported stacks too (Options: <em>Refresh stacks imported from index</em>), name the same index there: the page says when the two differ.</li>
        </ol>
        <h3>On each slave</h3>
        <ol>
          <li>Create the same index on the slave&apos;s own indexers too: <code>| collect</code> writes into an index that exists where it runs.</li>
          <li>Forward that index to the master&apos;s indexers (its <code>outputs.conf</code>, and any filter of the indexes forwarded or any intermediate tier must pass it). A sender can claim any host name, so forward only from the stacks meant to send.</li>
          <li>Build page, Options: <em>This Delvecat</em> set to <em>Slave</em>, and a host name the master will know it by.</li>
          <li>Build page, <em>Schedule</em>: tick <em>Then send this stack&apos;s catalog to index</em> with the exchange index, and <strong>Turn on</strong>. To send once by hand instead: <code>| delvecatexport | collect index=delvecat_exchange</code>, or <strong>Send now</strong> under <em>Sent last</em> (it runs that search as you, and always sends).</li>
          <li><em>How it sends</em>: a scheduled build sends only when the catalog changed, and at least every 3 days (1 to 29) so the master sees the stack is alive; untick <em>Only when the catalog changed</em> to send after every build. When data last arrived and the health checks&apos; ages count as changes, so a stack whose data keeps arriving usually sends after each build all the same; quiet stacks send less. Where the index can be searched on this stack, a build that would send nothing first checks that the copy sent last is there whole, and sends again when it is not; where the index is only forwarded, use <em>Check with the master</em>. A build that sends nothing says so (<em>nothing changed</em>) and notes it. To pass on stacks imported here that cannot reach the master themselves, tick them under <em>Relay too</em>: the master is told which stack relayed each, and judges its age by when its own stack sent it.</li>
        </ol>
        <h3>Checking it works</h3>
        <ol>
          <li>On the master, Imports tab, <em>Export and import</em>, <em>From an index</em>: each slave is listed with its host once its first copy has arrived. With none, the page says whether the index is empty, not there, or not searchable by you.</li>
          <li>On the slave, Build page, <em>Sent last</em>: the copy sent last (when, to which index, its parts and size). <strong>Verify it is in the index</strong> counts its parts there, read-only; <strong>Check with the master</strong> asks the master&apos;s scheduled import what it holds of this stack, with an address and a token of a master user that you enter each time (used for that one request, never stored).</li>
          <li><em>Scheduled import</em>, <strong>Check now</strong>: the last check says <em>Imported</em> (or <em>Nothing new</em> once it has them), and <em>Senders</em> lists each slave as current.</li>
          <li>Later, the panels say when something stops: <em>No check has run since</em> (the scheduler skipped the import), a sender with no copy for days (its schedule or forwarding stopped), or a copy incomplete for over an hour (parts cut on the way: look at TRUNCATE or the forwarding). A copy sent again with the same content (the same catalog, built again) is not read or published again: the master notes it (<em>unchanged</em>) and, every two days or so, publishes that the stack is still alive, so its badge does not age. A copy sent by a Licoryx Delvecat 10 or more releases apart from the master&apos;s is imported, with a line in the report saying to upgrade the older one; the Senders and From an index lists show which version sent each copy.</li>
        </ol>
        <p>More on each step: <em>Moving a catalog between stacks</em> and <em>Building and publishing the catalog</em> above.</p>
      </>
    ),
  },
  {
    id: "azure",
    title: "Azure diagnostic settings and Event Hub inputs",
    keywords: "azure diagnostic settings event hub eventhub namespace microsoft cloud services add-on mscs input json import key vault entra consumer group lineage relationships finding microsoft cloud logs coverage tenant",
    body: (
      <>
        <p>
          What reaches Splunk from them, log by log and event hub by event hub, is on <L to="/microsoft-coverage">Microsoft cloud logs</L>.
        </p>
        <p>
          On the Build page, <em>Azure diagnostic settings</em> checks that each Azure resource sends its logs to an event
          hub that an Event Hub input of the Splunk Add-on for Microsoft Cloud Services reads. Paste or choose the JSON of
          one or more diagnostic settings (<code>az monitor diagnostic-settings list --resource &lt;id&gt;</code>, or the
          resource&apos;s <em>Diagnostic settings</em>, <em>JSON view</em>, in the Azure portal) and <em>Import</em>
          (catalog publishers and admins). Each is compared with the catalog&apos;s inputs by event hub namespace and name:
        </p>
        <ul>
          <li><strong>Read by Splunk</strong>: an enabled input reads that hub; its index and consumer group are shown.</li>
          <li><strong>No input reads it</strong>, <strong>Input disabled</strong> or <strong>Other namespace</strong>: add or enable an input for it, or point the setting at a hub an input reads.</li>
          <li><strong>Not sent to an event hub</strong>: the setting goes only to Log Analytics, storage or a partner.</li>
          <li><strong>No category enabled</strong>: every log and metric category of the setting is switched off, so it sends nothing. Each setting lists the categories switched on (sent) and off, as Azure has them; category groups (<code>allLogs</code>, <code>audit</code>) are marked.</li>
          <li>A setting with no event hub name sends each category to its own hub (<code>insights-logs-&lt;category&gt;</code>, <code>insights-metrics-pt1m</code>); each is checked.</li>
          <li>The inputs list shows the settings feeding each input, and warns when two inputs share a hub and consumer group (each would get only part of the events).</li>
          <li>
            They are in the catalog too, as <em>Azure Diagnostic Setting</em> objects, each fed by an <em>Azure
            Diagnostic Category</em> object for every log and metric category it has switched on: Search finds them by
            resource, setting, category, namespace or event hub name (with <em>Azure event hub status</em> and <em>Azure
            resource</em> filters); categories feed their setting, and the setting feeds the inputs that read its hub and
            its <em>Azure Event Hub</em> (which those inputs read), and is a member of its <em>Azure Resource Group</em> and
            <em> Azure Resource Type</em> (each an object of its own, found by Search), so the input&apos;s Relationships, Lineage, the Object graph and the Data flow
            graph show it upstream of the input and its index; and one no enabled input reads is a finding (<em>Azure logs no
            Event Hub input reads</em>) on Findings and Health.
          </li>
        </ul>
        <p>
          Kept, in the app&apos;s own KV store: the resource type, name and group, the setting&apos;s name, its log and metric
          categories, the namespace, hub and authorisation rule names, who imported it and when. Not kept: subscription ids,
          full resource ids, workspace or storage ids. Text with a key or a connection string is refused. A build keeps
          the imported settings; <em>Remove</em> deletes one.
        </p>
        <p>
          <strong>Azure tenant names.</strong> The Microsoft add-on inputs and accounts name their tenant by id. Under
          <em> Azure tenant names</em>, import a CSV of tenant id and tenant name (a header row is optional): each
          <em> Azure Tenant</em> object then shows, and is found, by its name, in the relationships of the inputs and
          accounts that use it. An imported diagnostic setting uses the tenant of the inputs that read it, so its
          relationships show the tenant too, and searching a tenant name finds its settings. Only the id and the name are kept (with who
          imported it and when); a name with an email address is not imported, and text with a key, secret or password is
          refused.
        </p>
        <p>
          <strong>Azure subscription names.</strong> The Microsoft add-on inputs name the subscriptions they read by id.
          Under <em>Azure subscription names</em>, import a CSV of subscription id and subscription name (a header row is
          optional; the Azure portal&apos;s subscription list export reads as it is): each <em>Azure Subscription</em> object
          then shows, and is found, by its name, on Microsoft coverage and in the relationships of the inputs that read it.
          As with tenant names, only the id and the name are kept (with who imported it and when); a name with an email
          address is not imported, and text with a key, secret or password is refused.
        </p>
        <p>
          <strong>Splunk Cloud IP allowlists.</strong> A build in the Splunk app with the part <em>Splunk Cloud IP allow
          lists</em> ticked (off by default) reads every feature&apos;s subnets from ACS (<code>admin.splunk.com</code>, commercial
          Splunk Cloud) as the person building: it needs the capabilities <code>acs_list_ip_allow_list</code> and{" "}
          <code>edit_tokens_own</code>, and the search head&apos;s outbound address on the stack&apos;s <code>acs</code> allow list.
          It makes one token for that person&apos;s own account, valid for 5 minutes, uses it only for these reads and deletes it
          straight after; the token is never kept, logged or shown. The subnets are kept in the app (never in the catalog) next to
          imported ones and replaced by the next build; a list ACS did not answer keeps what was read before and is pointed out.
          A scheduled build runs as Splunk&apos;s system user, which usually cannot make the token. A command-line build
          with ACS access (<code>delvecat-ingest</code>) reads only how many subnets each feature has.
          Under <em>Splunk Cloud IP allowlists</em>, you can also import the subnets yourself: the output of <code>acs ip-allowlist list</code>
          (JSON), or CSV of feature and subnet (a header is optional; a column of subnets alone takes the feature you choose).
          Each subnet shows with its feature&apos;s use case, port and description (<code>acs</code>, <code>search-api</code>,
          <code>hec</code>, <code>s2s</code>, <code>search-ui</code>, <code>idm-ui</code>, <code>idm-api</code> and
          <code>federated-search</code>), and is flagged when the feature does not take its address family, or it is open to
          every address. Subnets are also counted per IP allow list group (Search head: <code>search-api</code> and
          <code>search-ui</code>; Indexer: <code>hec</code> and <code>s2s</code>; IDM: <code>idm-api</code> and <code>idm-ui</code>;
          Single Instance, on a single-instance stack: all four of Search head and Indexer), each allowed 230 subnets across its
          features together, with a warning from 184 (80%) and above 230; a stack with nothing imported is counted from what
          ACS gave the last build. When the last build read the stack&apos;s counts, a feature whose imported subnets differ in number is
          pointed out. Text with a key, secret, token or password is refused; nothing is changed in Splunk Cloud.
        </p>
        <p>
          Every entry, read from ACS or imported, is also an object of the catalog: an <em>IP Allow List Entry</em> (one per
          stack, feature and subnet) that Browse finds by subnet, feature or description, with the filters <em>IP allow list
          feature</em> and <em>IP allow list entry from</em>. To say what each entry is for, import a CSV of descriptions under{" "}
          <em>Descriptions for the entries</em>: three headings, the third <code>description</code>, the other two the feature
          and the subnet (<code>feature,subnet,description</code>). Each row is matched to the entries by its subnet and feature,
          on every stack that has them (a single address matches its /32 or /128); a row that matches no entry is reported and
          not kept. Email addresses become <code>&lt;user&gt;</code>, and text with a key, secret, token or password is refused.
          The descriptions are kept in the app, never in the catalog file, and show on the entries&apos; pages and in the table.
        </p>
        <p>
          <strong>Ingest Processor pipelines.</strong> Under <em>Ingest Processor pipelines</em>, import the pipeline
          overview from Splunk Cloud (the JSON list with <code>items</code>; import each page if there are several). Each
          pipeline shows as a <em>Pipeline</em> object, found by its title, with its description, runtime
          (<code>runtime=cloud</code> is Ingest Processor), when it was created, changed and published, who created and last
          changed it (as Splunk gives them, often an email address), and whether it was changed after it was published. A pipeline the build already found (by its id, else by its name) gets these facts
          added and keeps its relationships. Its folder and your permissions are not read; an email address in a title or description is replaced with <code>&lt;user&gt;</code>, and a description
          with a key, secret or password is not kept. Importing a pipeline again replaces it; <em>Remove</em> deletes one. Each value a pipeline's SPL2 gives the
          <code>ip_pipelines</code> field (<code>eval ip_pipelines = "…"</code>) becomes an <em>ip_pipelines</em> object
          the pipeline writes, so Browse can filter by it.
          For an Ingest Processor pipeline (not Edge Processor), the sourcetypes, indexes and hosts its SPL2 sets
          (<code>eval sourcetype = "cisco:asa"</code>, <code>eval index = "firewall"</code>, <code>eval host = "fw01"</code>,
          or a name inside <code>if</code> or <code>case</code>) are listed under <em>Sets sourcetype</em>, <em>Sets index</em>
          and <em>Sets host</em>, and the pipeline <em>writes</em> each one the catalog has, so lineage goes on from what it
          reads to what it makes. Strings a condition compares against or matches are not names it sets. When some events
          keep what they had (<code>if(…, "firewall", index)</code>) the page says so, and a name built from the event
          (<code>"net_" + region</code>, <code>lower(device)</code>, <code>rename … AS host</code>) cannot be listed; the
          page says that too.
          A pipeline's detail evaluates its preview
          <em>partition</em> (such as <code>match(sourcetype, /^f5:.+:irule$/)</code>, with <code>AND</code>, <code>OR</code>,
          <code>NOT</code>, <code>==</code>, <code>!=</code>, <code>IN</code>, <code>like</code> and <code>/regex/i</code>) against the
          catalog: the hosts, sourcetypes, sources and indexes each test matches, and the combinations (a sourcetype with the
          indexes it is in and the hosts that send it; a host with its observed indexes and those of the sourcetypes it sends)
          on which the whole expression holds. The pipeline <em>reads</em> every object in those combinations. Only a pipeline
          without a partition the catalog can match (none, one not read, or one testing none of those fields) reads what its
          production source rules match instead.
          A file saved from Windows PowerShell needs <code>ConvertTo-Json -Depth 10</code>: the default depth cuts the
          pipeline details short (they show as <code>{"@{…}"}</code>).
        </p>
      </>
    ),
  },
  {
    id: "rsyslog",
    title: "rsyslog configuration",
    keywords: "rsyslog syslog server rsyslog.conf rsyslog.d remote.conf template dynafile ruleset filter regex stop catch-all host_segment host_regex heavy forwarder monitor try a message tester rsyslogpaths",
    body: (
      <>
        <p>
          On a syslog server, rsyslog writes what devices send into files, and a Splunk forwarder there reads them with monitor
          inputs. The build part <em>rsyslog configuration</em> (off unless ticked) reads rsyslog&apos;s configuration files: their
          listeners, settings, templates and rules in the order rsyslog runs them. Each file becomes an <em>rsyslog
          configuration</em> object, and each file, file template and forward target its rules write to an <em>rsyslog
          destination</em>, linked to the monitor inputs that read those files.
        </p>
        <ul>
          <li><strong>Where it runs</strong>: a build in Splunk reads the files of the machine it runs on, <code>/etc/rsyslog.d/remote.conf</code> unless
            the Build page names others, and only <code>/etc/rsyslog.conf</code> and <code>/etc/rsyslog.d/&lt;name&gt;.conf</code> (a <code>*</code> in the
            name reads every match; at most 50 files of 2 MB each, readable by the account Splunk runs as). For a syslog server elsewhere, run{" "}
            <code>delvecat-ingest build --instance syslog01 --rsyslog-config /etc/rsyslog.d/remote.conf --out syslog01.json</code> there
            (it reads only those files, and records the machine&apos;s host name; on a copy of its files elsewhere, add{" "}
            <code>--server-name</code> and write <code>--rsyslog-config remote.conf=/etc/rsyslog.d/remote.conf</code>) and import that
            catalog here with Combine. Files a configuration includes are not followed: name them too.</li>
          <li><strong>The pages</strong>: a configuration&apos;s page lists its listeners, its rules in order (filter, the file each writes
            to, stop, and whether it is shadowed, partly shadowed or commented out), templates, settings, and what the build found.
            A destination&apos;s page shows its path with the folder named after the sender marked, the rules that write there, and
            the Splunk inputs that read the files, with the host each gives their events.</li>
          <li><strong>Try a message</strong>, on a configuration&apos;s page: type a host name, the sender&apos;s address or name, a program
            or message text to see which rules take the message, the files it would be written to today, and the rule that stops it.
            Rules the tester cannot tell about (an expression it does not work out, or a value this catalog leaves out) are listed
            and taken as not matching. The text is tested as rsyslog takes it in (a tab as <code>#011</code>, a line break as{" "}
            <code>#012</code>), and regexes and cuts work on its bytes, as rsyslog&apos;s do; a value taken by a group in a repeat is
            marked approximate.</li>
          <li><strong>Checks</strong> (Health, <em>Syslog (rsyslog)</em>): rules an earlier rule already stops, regexes that match more
            than meant (an unescaped dot, or <code>abc*</code> written as if it were a file name pattern), file names taken from the
            message text, log files every local user can read, templates not defined before a rule uses them, rules with no stop
            whose messages a later rule stores again, rules rsyslog turns off because their filter tests a property or uses a
            compare operation it does not know, files no input reads (not a catch-all, which often stays on the server on purpose,
            nor the server&apos;s own logs such as <code>/var/log/messages</code> when no listener feeds them), and inputs that give the
            events the wrong host (<code>host_segment</code> names another folder, <code>host_regex</code> does not capture the
            sender&apos;s name, or neither is set; only <code>host_regex</code> can take a name that is part of a file name, such as{" "}
            <code>%HOSTNAME%.log</code>).</li>
          <li><strong>Never kept</strong>: comments (they name people), any setting that carries a credential, and email addresses.
            The public redaction profile also drops what the rules compare with (addresses, host name patterns, message text), the
            examples the checks give, regexes in templates, listening addresses and forward targets; paths, rule order and findings
            stay.</li>
        </ul>
      </>
    ),
  },
  {
    id: "rest-exposure",
    title: "REST definitions and Splunk Web exposure",
    keywords: "rest restmap restmap.conf web.conf expose pattern methods splunk web proxy endpoint route handler admin_external script match wildcard package spl",
    body: (
      <>
        <p>
          <Link to="/rest-exposure">REST exposure</Link> (under Health) shows, per search-head stack, the REST
          routes restmap.conf defines, the Splunk Web rules (web.conf <code>[expose:*]</code>) that match them, and the HTTP
          methods each matching rule allows. The build part <em>REST definitions and Splunk Web exposure rules</em> reads
          only those two configuration endpoints, keeps only the pattern, methods and disabled setting of the expose
          stanzas, and never calls a route or handler it finds.
        </p>
        <ul>
          <li><strong>Collection result</strong>: each stack&apos;s and source&apos;s result (complete, empty, partial, denied, unavailable or failed), rows, snapshot age and responding search head. When a refresh fails the previous snapshot stays, with its age.</li>
          <li><strong>Combined</strong>: one row per relationship and one per unmatched record. <em>Exact</em> and <em>Wildcard</em> are matches; <em>Indeterminate</em> means the stanza type is not classified, the route is dynamic, the pattern is invalid (for example a leading slash), or a source was not read completely.</li>
          <li>In a pattern <code>*</code> is one path segment, <code>**</code> zero or more, and a trailing <code>*</code> a prefix. Methods default to GET. A rule in another app than the route is flagged for review.</li>
          <li>Filter by stack, app, method and match; download the filtered rows as CSV, or their source records as JSON.</li>
        </ul>
        <p>
          A match documents configured proxy access only: actual access also depends on the running handler,
          authentication and authorisation. A route with no matching rule is not called inaccessible.
        </p>
      </>
    ),
  },
  {
    id: "topology",
    title: "How the catalog is collected (diagrams)",
    keywords: "topology diagram collection architecture master slave online offline air gap splunkbase version catalog catalogue file transfer stacks",
    body: (
      <>
        <p>
          What a build reads (read-only), where the catalog is kept and seen, how slave stacks send their catalogs to the
          master, and how Splunkbase versions reach an offline Delvecat. Select a diagram to open it full size.
        </p>
        <figure className="help-figure">
          <a href={collectionTopology} target="_blank" rel="noreferrer">
            <img src={collectionTopology} loading="lazy" width={1280} height={1076}
              alt="How Licoryx Delvecat collects its catalog: one stack is read, built, published and viewed; slave stacks send their catalogs to the master through an index, by a direct read or as a file; the Splunkbase version catalogue is exported online and imported offline." />
          </a>
          <figcaption>How Delvecat collects its catalog.</figcaption>
        </figure>
        <figure className="help-figure">
          <a href={onlineOfflineTopology} target="_blank" rel="noreferrer">
            <img src={onlineOfflineTopology} loading="lazy" width={1280} height={750}
              alt="Online and offline Delvecat, each a master stack with slave stacks and the Splunkbase Version Catalog app; the version catalogue file is exported online, carried by hand across the air gap and imported offline." />
          </a>
          <figcaption>Online and offline Delvecat, each with several stacks, linked by a file carried by hand.</figcaption>
        </figure>
        <figure className="help-figure">
          <a href={componentsCollected} target="_blank" rel="noreferrer">
            <img src={componentsCollected} loading="lazy" width={1280} height={780}
              alt="The 87 parts a build reads, in five groups: platform, data, knowledge objects, usage and health, and products. They make one catalog. Secret values, email addresses and who called what are never collected." />
          </a>
          <figcaption>What a build collects, and what it never keeps.</figcaption>
        </figure>
      </>
    ),
  },
  {
    id: "roles",
    title: "Roles and who sees what",
    keywords: "permissions access delvecat_user delvecat_publisher admin sc_admin",
    body: (
      <>
        <div className="table-wrap">
        <table className="mini-table"><caption className="visually-hidden">Roles and what they can do</caption>
          <thead><tr><th>Role</th><th>Can</th></tr></thead>
          <tbody>
            <tr><td><code>delvecat_user</code></td><td>Open the app and read the catalog.</td></tr>
            <tr><td><code>delvecat_publisher</code></td><td>Also build, import and publish the catalog, accept or snooze findings, run connection tests, and turn the scheduled build and import on or off with their time and options (not their search text: they run as Splunk&apos;s system user, so the app writes it).</td></tr>
            <tr><td><code>admin</code>, <code>sc_admin</code></td><td>Everything.</td></tr>
          </tbody>
        </table>
        </div>
        <p>
          A role that imports <code>delvecat_publisher</code> or <code>admin</code> can do what they can: the app&apos;s imports, connection
          tests and schedule check the app&apos;s <code>delvecat_publish</code> capability, which such a role inherits.
        </p>
        <p>
          Everyone who can open the app sees the whole catalog, including objects their own Splunk permissions hide.
          Give the role accordingly, or publish a redacted catalog.
        </p>
      </>
    ),
  },
  {
    id: "privacy",
    title: "What is collected, and what never is",
    keywords: "privacy secrets passwords tokens security read-only redaction pii webhook bearer credential masked imported",
    body: (
      <>
        <p>
          Licoryx Delvecat reads configuration and usage over Splunk's REST API and searches, read-only. The only things it
          writes are inside its own app: the published catalog, the build status, and accepted or snoozed findings. Its own
          searches are marked so usage reports leave them out.
        </p>
        <p><strong>Never collected:</strong> passwords, token values, HEC token values, client secrets, certificates and keys,
          <code>pass4SymmKey</code>, LDAP bind credentials and member names, connection credentials, and the values of add-on
          and modular input settings (their names only; a Stream forwarder's <code>splunk_stream_app_location</code>, from the stack's inputs or the <code>[streamfwd://streamfwd]</code> stanza of a deployment app's <code>inputs.conf</code>, is kept without credentials or query, and dropped by the public profile). The most-run ad-hoc searches (up to 1,000, typed at the search bar or sent over the REST API) are kept as Ad-hoc Search objects with their SPL, run and user counts, and the objects they read; who ran them is not kept. Building with the public redaction profile drops the SPL. For lookup files no definition describes, only the field names of the header row are read, never values. From rsyslog configuration files (an optional part), comments, settings that carry a credential and email addresses are never kept.</p>
        <p>The <em>internal</em> redaction profile drops real names; the <em>public</em> one also pseudonymises users and hosts and drops URLs, IP addresses and customer identifiers, including who imported a stack, the host that sent it, the stacks it was relayed through and where it was imported from.</p>
        <p><strong>Credentials written into text</strong> are masked in every catalog, whatever the profile: chat webhook URLs (Slack, Teams, Discord: the address is the secret) become <code>&lt;url&gt;</code>, and authorization header values (<code>Bearer</code>, <code>Basic</code>, <code>Splunk</code> session keys) and literal values after <code>token=</code>, <code>api_key=</code>, <code>secret=</code> and the like become <code>&lt;redacted&gt;</code>, in SPL, descriptions and alert settings. Filters stay as written (<code>token=*</code>, <code>api_key=$key$</code>, <code>token=md5(x)</code>). What people typed in ad-hoc searches also loses passwords, email addresses and other credential-like values; its macros, subsearches, functions and <code>$tok$</code> tokens stay as typed, and the objects it uses are found from the text before masking (never stored). Prefixed names count too (<code>hec_token=</code>, <code>X-Splunk-Token:</code>), and the word <code>Splunk</code> before a product name or version is left alone: only a HEC token, a session key or a web token after it is masked. A literal password in a saved search or macro is not rewritten (<code>password=*</code> is a common detection filter) but is a finding, <em>Credential written in the search</em>, that never shows the value.</p>
      </>
    ),
  },
  {
    id: "annotations",
    title: "Adding descriptions, owners and terms",
    keywords: "annotations yaml owners tags classifications glossary domains data products structured properties",
    body: (
      <p>
        Business metadata lives in YAML files in an <code>annotations/</code> folder (usually a Git repository): descriptions,
        owning teams, tags, classifications, glossary terms, domains, data products and structured properties. Builds and
        merges outside Splunk apply them with <code>--annotations</code>. An object's <em>Annotations</em> tab shows the
        snippet to add and, when the folder is in a repository, a link to suggest the edit.
      </p>
    ),
  },
  {
    id: "sql",
    title: "SQL console",
    keywords: "query sqlite tables json_extract examples chart export",
    body: (
      <ul>
        <li>Tables include <code>entities</code>, <code>edges</code>, <code>settings</code>, <code>health_checks</code>, <code>labels</code>, <code>access</code> and more; the <em>Tables</em> tab lists them with their columns.</li>
        <li>Ctrl+Enter runs the query; Tab completes table and column names; <em>Format</em> lays it out.</li>
        <li>A result of a label and a number can be shown as a chart. Results download as CSV; <em>Copy link</em> shares the query.</li>
        <li>It runs in your browser on the loaded catalog and cannot change anything. SQLite works in the background, so the page keeps responding while tables load and queries run.</li>
        <li>Tables load the first time a query uses them; objects and relationships also load in the background once the console is open.</li>
        <li>The <code>depends</code> view puts every dependency one way round (<code>object_id</code> depends on <code>on_id</code>: a search on the index it reads, an index on the sourcetype feeding it). The <em>Lineage and dependencies</em> examples use it to list everything upstream or downstream of an object.</li>
        <li><em>Stop</em> ends a query that runs too long; the tables already loaded stay.</li>
        <li>A result shows its first 100,000 rows and says how many there are; <em>Download all</em> saves every row as CSV.</li>
        <li>Where the browser allows, the loaded tables are kept in its private storage (about 0.5 GB at 300,000 objects, 1.6 GB at a million), so your next visit opens them at once until a new catalog is published (for the whole catalog and for the last single stack you chose). The console says when they are kept for the visit only (private windows, a full disk, or the console open in another tab). They are removed with the saved catalog when you lose access. The console shows how much space they take; <em>Clear saved tables</em> removes them, and unticking <em>Keep tables in this browser</em> stops keeping them.</li>
        <li><em>Saved</em> lists queries shared with everyone in the app above your own. Catalog publishers and admins share a saved query (<em>share</em>) or remove a shared one; everyone else runs them.</li>
      </ul>
    ),
  },
  {
    id: "api",
    title: "Reading the catalog from scripts (REST)",
    keywords: "api rest endpoint script automation curl json query upstream downstream changes findings builds cli ci fail-on gate",
    body: (
      <>
        <p>
          <code>GET /services/delvecat/catalog</code> on Splunk's management port (8089) returns the published catalog as JSON,
          with your own Splunk account: you need the same access as for this page (the <code>delvecat_user</code> role).
          It never changes anything.
        </p>
        <ul>
          <li><code>?type=index,sourcetype&amp;app=search&amp;name=web&amp;limit=100&amp;offset=0</code>: objects a page at a time (at most 1,000), filtered by type, stack (<code>instance</code>), app or part of the name; <code>fields=full</code> for whole objects.</li>
          <li><code>?id=&lt;object id&gt;</code>: one object with its incoming and outgoing relationships.</li>
          <li><code>?upstream=&lt;id&gt;&amp;depth=3</code>: what it depends on; <code>?downstream=&lt;id&gt;&amp;depth=3</code>: what depends on it (up to 10 steps), each with how many steps away.</li>
          <li><code>?builds=1</code>: the builds kept with the catalog, newest first, each with when it was made (<code>generatedAt</code>) and how many objects it added, changed and removed.</li>
          <li><code>?changes=1&amp;from=3&amp;to=0</code>: what changed between two kept builds as one difference, as on the <L to="/changes">Changes</L> page: one row per object added, modified (with the settings that changed, before and after) or removed, and the relationship counts. <code>from</code> and <code>to</code> are builds back from the latest (<code>from=1</code>, the default, is the latest build&apos;s changes) or a <code>generatedAt</code> from <code>?builds=1</code>; <code>change=added,modified,removed</code> and <code>type=</code> narrow it.</li>
          <li><code>?findings=1&amp;severity=critical&amp;owner=&amp;app=&amp;instance=&amp;check=&amp;type=&amp;since=2026-12-01</code>: open findings, each with its check id, object, severity, first seen (<code>since</code>), the advice key (the check id the Health page explains it and its fix under) and its acknowledgement (accepted, snoozed, snooze ended, or worse since acknowledged) from the app&apos;s shared acknowledgements; <code>severity</code> is at least (warning includes critical), <code>owner</code> matches the Splunk owner or an owner team. <code>acknowledged=0</code> leaves out findings an acknowledgement handles (accepted, or snoozed and not ended). The findings the latest build resolved come with them, filtered the same way: their instance and owner are those of the object in this build, so with <code>owner</code> a resolved finding on an object the build no longer has is left out (its owner is not known). Who acknowledged a finding, and their note, are not returned.</li>
        </ul>
        <p>Lists come a page at a time: <code>limit</code> (1 to 1,000, default 100) and <code>offset</code>, with the <code>total</code>.
          For example: <code>curl -u me https://splunk:8089/services/delvecat/catalog?type=index&amp;output_mode=json</code>. Object ids are on each object's page (<em>Copy: Id</em>).</p>
        <p>The same, offline, on a catalog file (<code>catalog.json</code>, <code>catalog.json.gz</code> or a folder):
          <code>delvecat-ingest changes catalog.json.gz --from 3 --format json|csv|md</code> and
          <code>delvecat-ingest findings catalog.json.gz --severity critical --format csv --fail-on critical</code>.
          <code>--fail-on</code> makes the command exit with 1 when an open finding (not accepted or snoozed) is at that severity or worse, so a CI pipeline can stop on it;
          <code>--acks</code> takes an export of the app&apos;s <code>delvecat_acks</code> collection for the acknowledgements, and <code>--hide-handled</code> leaves out the findings they handle. Both read only the file; a missing or unreadable file, like a bad argument, exits with 2.</p>
      </>
    ),
  },
  {
    id: "testing",
    title: "Testing connectivity to another stack",
    keywords: "connection network firewall tls certificate token allow list acs ca sslrootcapath loopback metadata trusted store",
    body: (
      <>
        <p>
          On the <L to="/testing">Connectivity</L> page, give another stack's management address (<code>https://host:8089</code>)
          and, optionally, a token of an account there. This Splunk checks the name, the port, TLS, the token, that the app is
          installed (and its version), and that a catalog is published. Each failure names the likely cause. The token is used
          once and not stored. Catalog publishers and admins only.
        </p>
        <p>A name that resolves to an address no stack is at is refused before anything connects: this server itself (loopback),
          link-local addresses such as the cloud metadata service 169.254.169.254, unspecified, multicast and reserved
          addresses. Private ranges (10/8, 172.16/12, 192.168/16) are allowed. The test, imports from another stack and the
          main stack check connect to the address that was checked, so a name that resolves elsewhere the second time is not followed.</p>
        <p>Certificates are trusted the same way by the test and by imports: the public certificate authorities, this server&apos;s
          operating system store, and the CA file this Splunk&apos;s <code>server.conf</code> names in <code>[sslConfig] sslRootCAPath</code>
          (read, never changed), so stacks signed by your internal CA can be imported with verification on. Splunk&apos;s default CA
          (SplunkCommonCA) is never trusted: every Splunk has its key. The TLS step says which store trusted the certificate.</p>
        <p>An imported catalog whose instance web address is not an <code>http</code> or <code>https</code> URL loses it, and the
          import says so: that address is where every <em>Open in Splunk search</em> link of the stack goes, and the button
          names the host it opens.</p>
        <p>On Splunk Cloud, the other stack's search-api allow list (ACS) must include this stack's outbound IP addresses.</p>
      </>
    ),
  },
  {
    id: "urls",
    title: "Sharing a view",
    keywords: "link url bookmark filters share",
    body: (
      <p>
        Filters are kept in the address on Browse, Findings, Health, Insights, Schemas, Coverage, Governance, Glossary,
        Compare and SQL, so copying the address shares exactly what you see. Tables sort by any column (click its header)
        and download as CSV; on Findings, Servers, Data model acceleration and the Test library the sort is kept in the address too,
        as are the text filters of Data size, the deployment views and this guide&apos;s search. A filtered list that matches
        nothing says so, with <em>Clear filters</em>; <em>Clear all</em> beside the filter chips clears every filter at once.
        If a page cannot be shown because its code did not download (a dropped connection, or an upgrade since the window
        was opened), reload the window; opening the page again also tries again.
      </p>
    ),
  },
  {
    id: "handy",
    title: "Handy things",
    keywords: "follow followed watch since you looked export import theme dark light print pdf copy recent back keyboard motion phone mobile accessibility screen reader high contrast forced colors",
    body: (
      <ul>
        <li><strong>Theme</strong>: at the bottom of every page, or in <em>Go to</em> (Ctrl+K): type <em>theme</em>, <em>dark</em> or <em>light</em>. Automatic follows your Splunk theme (or your system outside Splunk).</li>
        <li><strong>Reduced motion</strong>: with your system&apos;s reduce-motion setting on, graphs appear where they settle instead of moving into place, and jumps within a page do not scroll smoothly.</li>
        <li><strong>Phones</strong>: on graph pages the graph comes first, with only the search and <em>Fit</em> above it (pinch to zoom); <em>Filters and tools</em> opens the layout, <em>Copy link</em>, downloads, filters and areas shown; the Object graph&apos;s Cypher box folds under <em>Query in Cypher</em>, and Data flow&apos;s totals and overview fold under <em>Totals and overview</em>. Tabs are one row that scrolls sideways, and wide tables can be scrolled from the keyboard.</li>
        <li><strong>Keyboard and screen readers</strong>: each diagram (data flow, deployment tiers, the schema network, the object graph) is one stop for the Tab key: arrow keys move between its boxes, <kbd>Home</kbd> and <kbd>End</kbd> go to the first and last, and each box is named by what it shows (its counts and volume). The <em>Role × index access</em> matrix is one stop too: arrow keys move between cells and the line under it says what the cell means. The Data size trend takes the arrow keys to step through the days (<kbd>Escape</kbd> leaves), and <em>As a table</em> under it lists every day. Small daily charts are read as a summary (latest, average, range, trend). Every table has a name, and a column&apos;s explanation, a stack&apos;s full name and the exact time behind &quot;3 days ago&quot; are read out as well as shown on hover.</li>
        <li><strong>High contrast</strong>: with Windows high contrast (forced colours) on, bars, meters and legend keys keep an outline and fill so they stay visible.</li>
        <li><strong>Recently viewed</strong> objects are on Home; an object opened from a search has <em>Back to results</em>.</li>
        <li><strong>Follow</strong>: the <em>Follow</em> button on an object, domain or data product page adds it to Home&apos;s <em>Followed</em> panel, which shows for each what changed since you last looked: settings before and after, objects added and removed, relationships gained and lost, findings first seen since then, findings gone since (worked out from the findings it had when you last looked, kept in this browser), and an <em>At risk</em> flag when something upstream has a problem. A domain or data product covers its indexes and sourcetypes, including ones removed from it since (an index or sourcetype keeps its domain and data products in the list of removed objects). A newly followed item starts from the build before this one, and its findings gone are those the latest build fixed; <em>Mark as seen</em> (or <em>Mark all as seen</em>) starts again from this build. Changes count over the builds kept (ten): a last look older than those says so. The list (ids only) is kept in this browser; <em>Export follow list</em> saves it as JSON for a team to share and <em>Import follow list</em> adds one. <em>Go to</em> (Ctrl+K) lists what you follow (and is still in this catalog) before the objects you viewed last.</li>
        <li><strong>Copy</strong>: object pages copy their id or link; SPL has a <em>Copy</em> button.</li>
        <li><strong>Print report</strong> on Health and Findings prints, or saves as PDF, every row with each finding&apos;s advice.</li>
      </ul>
    ),
  },
  {
    id: "limits",
    title: "Tested size and limits",
    keywords: "size limit maximum supported scale performance large objects relationships memory slow capacity million benchmark version",
    body: (
      <>
        <p>
          <strong>Supported up to 1,000,000 objects and about 7 million relationships.</strong> Licoryx Delvecat is tested at three
          sizes with synthetic catalogs built through the real pipeline: hosts each sending to about 16 indexes and 1 to 3
          sourcetypes, saved searches, detections, dashboards, users and fields in the proportions of a large estate (at 300,000
          objects: 68,000 hosts, 40,800 saved searches, 6,800 detections, 10,200 dashboards, 17,000 users and 123,000 fields).
          Up to about 300,000 objects every page answers within about 2 seconds; at a million, everything works but opening
          takes about 22 seconds and the heaviest page (Data size) about 4.
        </p>
        <p>
          Each figure says the version it was measured on. <strong>0.106.0</strong>: everything in the first table, measured again
          for this release on the same machine.
        </p>
        <div className="table-wrap">
          <table className="mini-table">
            <caption>Measured on 0.106.0 (the app served directly, not through Splunk)</caption>
            <thead>
              <tr><th>Objects / relationships</th><th>301,405 / 2.2 million</th><th>603,037 / 4.3 million</th><th>1,008,734 / 7.2 million</th></tr>
            </thead>
            <tbody>
              <tr><td>Building the catalog (<code>delvecat-ingest</code>, Python 3.13: lineage, health, governance, quality)</td><td>46 s, 1.4 GB</td><td>107 s, 3.1 GB</td><td>196 s, 5.1 GB</td></tr>
              <tr><td>Checking it against the catalog schema (part of every build outside Splunk)</td><td>18 s</td><td>32 s</td><td>53 s</td></tr>
              <tr><td>Size; compressed</td><td>229 MB; 29 MB</td><td>461 MB; 59 MB</td><td>774 MB; 101 MB</td></tr>
              <tr><td>Opening it (download, read, prepare, Home)</td><td>7 s</td><td>14 s</td><td>22 s</td></tr>
              <tr><td>Memory used by the browser tab: after opening; after visiting every page</td><td>430 MB; 600 MB</td><td>830 MB; 1 GB</td><td>1 GB; 1.7 GB</td></tr>
              <tr><td>The Search page with a query, right after opening</td><td>1.8 s</td><td>3.3 s</td><td>5.3 s</td></tr>
              <tr><td>Browse and its filters</td><td>0.09 s</td><td>0.17 s</td><td>0.3 s</td></tr>
              <tr><td>Object pages (overview, lineage, relationships, schema, fields)</td><td>0.05–0.6 s</td><td>0.1–1 s</td><td>0.1–1 s</td></tr>
              <tr><td>Health, Findings, Coverage, Changes, Domains, Glossary</td><td>under 0.4 s</td><td>under 0.5 s</td><td>under 0.6 s</td></tr>
              <tr><td>Governance; Schemas; Insights</td><td>under 0.1 s; 0.1 s; 0.5 s</td><td>0.2 s; 0.3 s; 1.1 s</td><td>0.7 s; 0.3 s; 1.4 s</td></tr>
              <tr><td>Data size; Data flow; Object graph</td><td>0.9 s; 0.3 s; 0.1 s</td><td>2 s; 0.4 s; 0.1 s</td><td>3.7 s; 0.4 s; 0.2 s</td></tr>
              <tr><td>Longest the page stopped responding on any page after opening</td><td>0.16 s</td><td>0.21 s</td><td>0.29 s</td></tr>
              <tr><td>SQL console: ready; first query on objects; first on relationships; first join on them (the page keeps responding throughout)</td><td>1 s; 3.8 s; 8.7 s; 0.3 s</td><td>1.5 s; 6.2 s; 18 s; 0.9 s</td><td>1.2 s; 11 s; 32 s; 0.8 s</td></tr>
              <tr><td>SQL console on a later visit (tables kept in the browser): first join; storage used</td><td>0.7 s; 0.6 GB</td><td>1.1 s; 1.3 GB</td><td>1.3 s; 2.1 GB</td></tr>
            </tbody>
          </table>
        </div>
        <p>
          <strong>0.181.0</strong>, the pages added since (measured on the nightly check&apos;s catalog: 338,416 objects and 1.4 million
          relationships, served directly): Servers 1.9 s on its first visit, while it puts the server list together, and 0.4 s after
          that; Scheduler 0.8 s; Deployment, Stacks 0.4–0.5 s; REST exposure, Dependencies, Microsoft coverage, Acceleration,
          Test library, Build parts, Connectivity, Help 0.2–0.3 s; choosing a health area on Findings 0.7 s. Opening 9 s, the Search
          page 3.8 s. Every one of these pages is timed in each CI run, and a page that becomes much slower fails it.
        </p>
        <div className="table-wrap">
          <table className="mini-table">
            <caption>Measured in Splunk 10.4 on earlier versions (not measured again)</caption>
            <thead>
              <tr><th>Objects / relationships</th><th>301,405 / 2.2 million (0.75.0)</th><th>603,037 / 4.0 million (0.44.0)</th><th>1,008,734 / 6.8 million (0.44.0)</th></tr>
            </thead>
            <tbody>
              <tr><td>Building the catalog in Splunk&apos;s own Python</td><td>54 s, 1.7 GB</td><td>109 s, 3.2 GB</td><td>186 s, 5.4 GB</td></tr>
              <tr><td>Publishing into Splunk</td><td>13 s</td><td>37 s</td><td>60 s</td></tr>
              <tr><td>Opening it in Splunk Web: first time; again (copy saved in the browser)</td><td>7 s; 6 s</td><td>12 s; 11 s</td><td>24 s; 20 s</td></tr>
            </tbody>
          </table>
        </div>
        <p>
          What changed in 0.106.0: the SQL console&apos;s relationship indexes hold the type and the other end, so a join that filters
          on the type no longer reads every relationship row (at 600,000 objects such a join took 7 minutes, now under a
          second). The browser holds relationships as numbers rather than one object each: at a million objects the tab uses
          1.7 GB after visiting every page instead of 2.4, and Search right after opening takes 5 seconds instead of 9. A build
          needs 1.4 GB at 300,000 objects instead of 1.7, and 5.1 GB at a million instead of 5.5 (the same catalog, byte for
          byte). The SQL console&apos;s figures were measured earlier in this release, before these two changes. The 600,000 and million columns have more relationships than in
          0.44.0 (each host is also linked to the sourcetypes it sends), so they are not directly comparable with it.
        </p>
        <p>Also at 300,000 objects (0.75.0): combining two such catalogs (<code>delvecat-ingest merge</code>) 2.5 min and 3.8 GB; redacting it for public use 56 s and 2 GB; exporting it from the browser 7 s.</p>
        <ul>
          <li><strong>Why a million is the maximum</strong>: the browser tab holds the whole catalog, about 1 to 1.7 GB at a million objects, and browsers stop a tab at about 4 GB; building needs about 5 KB of memory per object (5.1 GB at a million). Larger catalogs are not supported: split them by stack, or leave out what you do not need (for example hosts, which are most of the objects in these tests).</li>
          <li><strong>Opening</strong>: the loading screen says what it is doing. The catalog is kept in your browser, so opening it again does not download it again until a new build is published (Splunk is still asked which build is current, and whether you may read it).</li>
          <li><strong>This browser, now</strong> (also on Home): <BrowserUsagePanel /> {BROWSER_USAGE_NOTE} Browsers stop a tab at about 4 GB.</li>
          <li><strong>Browser</strong>: a desktop browser with 8 GB of memory is comfortable up to 300,000 objects; allow 16 GB for a million.</li>
          <li><strong>SQL console</strong>: tables load the first time a query uses them, and objects and relationships load (and are indexed for joins) in the background once the console is open. SQLite runs off the page, which keeps responding. The tables are kept in the browser (0.6 GB at 300,000 objects, 1.3 GB at 600,000, 2.1 GB at a million) and reused on later visits until a new catalog is published; in a private window, or when the browser&apos;s storage is full, they are kept for the visit only and filled again on the next.</li>
          <li><strong>Ad-hoc searches</strong>: a build reads the 5,000 most-run distinct ad-hoc and dashboard searches of the last 30 days from <code>_audit</code> and keeps the 1,000 most-run ad-hoc ones as objects; Home says when there were more. The same search with other values is another search, so busy stacks reach the cap. The text is taken from the audit event itself, so searches with quotes or longer than 10,240 characters are kept whole (up to 100,000). Searches older than <code>_audit</code>&apos;s retention, or run on another search head, are not seen. Outside Splunk, <code>--max-adhoc-searches</code>, <code>--adhoc-objects</code> and <code>--usage-window</code> change these.</li>
          <li><strong>Building in Splunk</strong>: the <em>Build</em> button reads a real Splunk, so its time depends on that Splunk (searches, permissions, the search time limit) more than on the catalog&apos;s size. The usage and health searches run two at a time (outside Splunk, <code>--search-concurrency</code> changes it; 1 runs them one after another), and HTTP Event Collector use is read in one pass over its metrics. A build stops with a message saying so, before the memory-heavy part, when the search head has less free memory than it needs. Build outside Splunk with <code>delvecat-ingest</code> and publish the result instead.</li>
          <li>Measured on 4 CPU cores and 15 GB of memory, headless Chromium with a normal browser profile (Splunk 10.4 on the same machine for the earlier figures; a slower network adds download time to the first opening). Re-run it with <code>delvecat-ingest synth --scale 3.4 --host-indexes 16</code> (6.8 for 600,000 objects, 11.4 for a million) and <code>web/scripts/perf.cjs</code>.</li>
        </ul>
      </>
    ),
  },
  {
    id: "troubleshooting",
    title: "Troubleshooting",
    keywords: "error problem missing empty not found access denied stale csp content security policy wasm webassembly",
    body: (
      <div className="help-defs">
        <h3 className="help-term">"You do not have access to the catalog"</h3>
        <div className="help-def">Ask a Splunk admin for the <code>delvecat_user</code> role.</div>
        <h3 className="help-term">The catalog is empty or out of date</h3>
        <div className="help-def">Someone with <code>delvecat_publisher</code> builds it with <em>Build</em>; the footer says when it was generated.</div>
        <h3 className="help-term">Something you expect is missing</h3>
        <div className="help-def">The catalog holds what the builder could see. Check the parts that were read on <L to="/">Home</L> ("Last catalog build"), and whether the builder's roles see that app or index.</div>
        <h3 className="help-term">A part was skipped or failed</h3>
        <div className="help-def">Home lists each part with why. Products that are not installed are skipped; a failed part is usually a permission or a timeout (raise the search time limit).</div>
        <h3 className="help-term">The page is from an older version after an upgrade</h3>
        <div className="help-def">Reload the page; if it persists, an admin opens <code>/en-US/_bump</code> in Splunk Web once.</div>
        <h3 className="help-term">The connection test endpoint is not available</h3>
        <div className="help-def">Restart Splunk after installing or upgrading the app.</div>
        <h3 className="help-term" id="csp">Running under a Content-Security-Policy</h3>
        <div className="help-def">
          Splunk 10.4 sets no Content-Security-Policy on the app&apos;s page (only on Dashboard Studio), but a proxy or a hardened
          setup may add one. The app itself needs only <code>script-src &apos;self&apos;</code> (its pages load as further scripts from the
          app), <code>worker-src &apos;self&apos;</code>, <code>connect-src &apos;self&apos;</code> and <code>img-src &apos;self&apos; data:</code>; inline styles are
          set from scripts. The <L to="/sql">SQL console</L> also needs <code>&apos;wasm-unsafe-eval&apos;</code> in <code>script-src</code> (SQLite is
          WebAssembly); without it the console says so and the rest of the app works. Splunk&apos;s own page needs more than the app
          (an inline script and <code>eval</code> in its theme loader), so start from what your Splunk serves and add these. Tested on
          Splunk 10.4 with the policy enforced.
        </div>
      </div>
    ),
  },
];

/** Help: what each page does, roles, building, privacy and troubleshooting, searchable. */
export function HelpPage() {
  const { catalog } = useCatalog();
  const { hash } = useLocation();
  const [q, setQ] = useUrlText("q"); // in the address: Back and a shared link keep the search
  const refs = useRef(new Map<string, HTMLElement>());
  const [texts, setTexts] = useState<Map<string, string>>(new Map());

  // Section text for the search box, read once from what is rendered.
  useEffect(() => {
    setTexts(new Map(SECTIONS.map((s) => [s.id, `${s.title} ${s.keywords ?? ""} ${refs.current.get(s.id)?.textContent ?? ""}`.toLowerCase()])));
  }, []);
  // Links like #/help#health (or /help?section=health) open at that section.
  useEffect(() => {
    const id = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("section") ?? hash.replace(/^#/, "");
    if (id) refs.current.get(id)?.scrollIntoView({ block: "start" });
  }, [hash]);

  const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const shown = useMemo(
    () => new Set(SECTIONS.filter((s) => !words.length || words.every((w) => (texts.get(s.id) ?? s.title.toLowerCase()).includes(w))).map((s) => s.id)),
    [words.join(" "), texts], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const go = (id: string) => jumpTo(refs.current.get(id));
  const gen = catalog.bundle.generator;

  return (
    <div className="stack">
      <div>
        <h1>User guide</h1>
        <p className="lede">How to use Licoryx Delvecat: the pages, roles, building the catalog, privacy and troubleshooting. New here? <Link to="/welcome">Getting started</Link> shows where to look and what to try first.</p>
      </div>
      <div className="help-layout">
        <nav className="help-toc" aria-label="Help topics">
          <input type="search" placeholder="Search help" aria-label="Search help" value={q} onChange={(e) => setQ(e.target.value)} />
          <ul className="plain-list">
            {SECTIONS.map((s) => (
              <li key={s.id} hidden={!shown.has(s.id)}>
                <button type="button" className="link-btn" onClick={() => go(s.id)}>{s.title}</button>
              </li>
            ))}
          </ul>
          <p className="muted small" role="status">{words.length === 0 ? "" : shown.size === 0 ? `Nothing matches "${q}".` : `${shown.size} of ${SECTIONS.length} topics match.`}</p>
        </nav>
        <div className="help-body">
          {SECTIONS.map((s) => (
            <section key={s.id} id={`help-${s.id}`} ref={(el) => { if (el) refs.current.set(s.id, el); }} hidden={!shown.has(s.id)} className="help-section">
              <h2>{s.title}</h2>
              {s.body}
            </section>
          ))}
          <section className="help-section">
            <h2>About this catalog</h2>
            <p className="small">
              Built {new Date(catalog.bundle.generatedAt).toLocaleString()} by {gen?.name ?? "delvecat-ingest"} {gen?.version ?? ""}
              {" · "}{catalog.bundle.entities.length.toLocaleString()} objects from {catalog.bundle.instances.length} instance{catalog.bundle.instances.length === 1 ? "" : "s"}
              {IN_SPLUNK ? " · shown in the Splunk app" : ""}.
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
