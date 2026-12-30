/**
 * The Health page's logic: sections, the checks in them, what to do about each, the
 * per-owner and per-app summaries, changes since the last build and daily series.
 * Pure functions (the page and the tests share them).
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { isHandled, type Ack } from "./acks";
import type { Catalog } from "./catalog";
import { runSliced, sortSteps } from "./sliced";
import { checkTitle } from "./findings";
import { daysAgo } from "./healthSeries";
import { stackOf, wholeCatalog } from "./stacks";
import { inOrder, sortedBy } from "./order";
import { tenantIdOf } from "./azureTenants";

export type Severity = "warning" | "critical";

export interface Section {
  id: string;
  title: string;
  checks: string[];
  empty: string;
}

/** Every check belongs to one section; a check not listed goes to "Other". */
export const SECTIONS: Section[] = [
  { id: "data", title: "Data sources", checks: ["freshness", "volume", "ingestDelay", "futureEvents", "truncated", "timestampFallback", "eventBreaking", "parsing", "parsingSettings", "unconfiguredSourcetype", "sourcetypeUnmapped", "nullQueued", "queueBlocked", "dataGaps", "defaultIndex", "duplicateMonitor", "scriptErrors", "fileErrors", "indexUnwritten", "indexUnread", "eaSourceStale", "azureEventHub", "azureToMain", "msLogGap", "addOnErrors"], empty: "Every index, sourcetype and input looks healthy." },
  { id: "searches", title: "Scheduled searches and alerts", checks: ["blindSearch", "summariesOnlyUnaccelerated", "alertActionFailed", "skipped", "lagged", "failed", "runtime", "notRunning", "fewerRuns", "coverageGap", "lateData", "windowOverlap", "busyMinute", "deferred", "realtimeScheduled", "allTime", "neverFinds", "remoteDispatch", "alertNoisy", "alertVolumeChange", "alertWentSilent", "lookbackBeyondData", "ownerCannotSearch", "ownerTimeWindowShort", "alertNoAction", "duplicateScheduled", "costlySpl", "resultsUnread", "usesDisabledSearch", "dispatchTtlLong", "metricAlertIndexMissing", "metricAlertNoData", "metricAlertNoAction", "metricAlertDisabled"], empty: "No blind, skipped, late, failing, missing, gapped, noisy, duplicate or costly scheduled searches." },
  { id: "lookups", title: "Lookups", checks: ["lookupErrors", "lookupMissingFile", "automaticLookupMissing"], empty: "No scheduled run failed on a lookup, and every lookup's file, collection and definition is there." },
  { id: "mltk", title: "Machine Learning Toolkit", checks: ["mltkModelMissing", "mltkModelStale"], empty: "Every MLTK model a search applies is there or trained by a search, and every model applied is still retrained." },
  { id: "platform", title: "Splunk platform", checks: ["splunkdHealth", "license", "kvStore", "kvStoreNotMigrated", "defaultCertificate", "python2", "serverDown", "clusterFactorsNotMet", "peerVersionSkew", "serverHealth", "searchHeadIndexes", "versionEndOfSupport"], empty: "splunkd reports itself healthy, the license and KV store are fine, and nothing asks for Python 2." },
  { id: "forwarders", title: "Forwarders and deployment", checks: ["outputInsecure", "inputSslWeak", "outputDropsEvents", "inputSkipsData", "winEventAdLookup", "silent", "phoneHome", "deployment", "clientAppOutdated", "relay", "deploymentAppUnused", "deploymentAppWorkload", "serverClassNoClients", "scriptMissing"], empty: "Every forwarder and client reported recently." },
  { id: "db", title: "DB Connect", checks: ["dbMissing", "dbFailed", "dbNotRunning"], empty: "Every DB Connect input and output has what it needs and runs." },
  { id: "federated", title: "Federated search", checks: ["federatedUnreachable", "federatedNoProvider", "catalogDatasetUnhealthy"], empty: "Every federated provider is reachable, every federated index has one, and every catalogued dataset is found." },
  { id: "pipelines", title: "Edge and Ingest Processor", checks: ["pipelineNotApplied", "pipelineNotRunning"], empty: "Every pipeline is applied and running." },
  { id: "stream", title: "Stream", checks: ["streamMissing", "streamExpired", "streamNoData", "streamsNotArriving"], empty: "Every Stream group, stream and sensor looks right." },
  { id: "hec", title: "HTTP Event Collector", checks: ["hecOff", "hecRejected", "hecErrors", "hecIndexMissing", "hecDisabledInUse"], empty: "No HEC problems." },
  { id: "storage", title: "Storage, routing and acceleration", checks: ["diskIngestMismatch", "retentionBySize", "routeToMissingIndex", "summaryError", "summaryBehind", "summaryUnused", "summaryLeftBehind", "lookupLarge"], empty: "No storage, routing, acceleration or lookup size problems." },
  { id: "access", title: "Access: tokens, LDAP, field filters, capabilities", checks: ["tokenExpired", "tokenExpiring", "tokenNoExpiry", "tokenStale", "tokenNoOwner", "fieldFilterOnBuilder", "riskyCapability", "inactivePrivileged", "ldapTls", "authGroupRole", "authGroupNotFound", "soarWebhookOpen"], empty: "No token, LDAP, field filter, capability or SOAR webhook problems." },
  { id: "ownership", title: "Owners no longer here", checks: ["orphaned"], empty: "Every object's owner still exists." },
  { id: "commands", title: "Risky commands and REST endpoints", checks: ["riskyCommand", "sensitiveRestEndpoint", "secretInSearch"], empty: "No search runs a command that deletes data, runs programs or sends data out, or reads a sensitive REST endpoint." },
  { id: "rba", title: "Risk-based alerting", checks: ["riskNoObject", "riskNoScore", "riskFieldNotOutput", "riskNotSurfaced", "riskModelUnaccelerated", "riskRetentionShort", "riskRuleSilent", "riskRuleNoisy", "riskFactorNoSource", "riskFactorTypeUnused", "riskFactorOverlap"], empty: "Every risk rule names objects it outputs, makes risk at a sensible rate and reaches an incident rule; the risk data and risk factors fit." },
  { id: "es", title: "Enterprise Security", checks: ["notableTitleOther", "descriptionCopied", "filterDropsAll", "noisyUntuned", "suppressionExpired", "suppressesWholeDetection", "linksToMissingPage", "drilldownTokenNotOutput", "drilldownBroken", "drilldownNoTime", "artifactFieldNotOutput"], empty: "No suppression or drilldown problems." },
  { id: "soar", title: "SOAR automation", checks: ["soarLabelNoPlaybook", "soarMissingRef", "soarAssetDisabled", "soarAppMissing", "soarPlaybookFailing", "soarPlaybookIdle", "soarLabelIdle", "soarAssetUnused", "soarPython2", "soarPlaybookContradiction"], empty: "Every label detections send to has an active playbook, every playbook finds the assets, apps, sub-playbooks and custom functions it names, and playbooks run without failing." },
  { id: "imports", title: "Imported stacks", checks: ["importStale"], empty: "Every imported stack's copy is recent." },
  { id: "apps", title: "Apps and Splunkbase", checks: ["appUpdate", "appArchived", "splunkbaseStale"], empty: "Every app found on Splunkbase is current and maintained." },
  { id: "rsyslog", title: "Syslog (rsyslog)", checks: ["rsyslogNotRead", "rsyslogHostSegment", "rsyslogRuleShadowed", "rsyslogNoStop", "rsyslogRegex", "rsyslogTemplateMissing", "rsyslogFilterInvalid", "rsyslogPathFromMessage", "rsyslogFileMode"], empty: "Every rsyslog file is read by an input with the right host, and no rule, regex, template or file mode looks wrong (only when the optional rsyslog part read a configuration)." },
  { id: "workload", title: "Workload management", checks: ["workloadPoolMissing", "workloadRulePoolMissing", "workloadManagementOff", "workloadAbortsDetections"], empty: "Every workload pool named exists, and no abort rule stops detections." },
  { id: "other", title: "Other", checks: [], empty: "Nothing else." },
];

const SECTION_OF = new Map(SECTIONS.flatMap((s) => s.checks.map((c) => [c, s.id] as const)));
export const sectionOf = (check: string): string => SECTION_OF.get(check) ?? "other";

/** The Area filter's options: the sections that appear in the list, in SECTIONS order.
 * One pass over the list, so a big catalog is not scanned once per section on each filter change. */
export function presentSections<T>(list: readonly T[], areaOf: (x: T) => string): [string, string][] {
  const present = new Set<string>();
  for (const x of list) present.add(areaOf(x));
  return SECTIONS.filter((s) => present.has(s.id)).map((s): [string, string] => [s.id, s.title]);
}

// --- what to do --------------------------------------------------------------------------

export interface Remedy {
  /** Why it matters. */
  why: string;
  /** What to do. */
  fix: string;
  /** What to do for this object, where it differs from ``fix`` (a SOAR action, say). */
  fixFor?: (e: Entity) => string | undefined;
  /** A search to look into it, for this object. */
  spl?: (e: Entity) => string;
  /** A page of this app that shows it, for this object: [path, link text]. */
  page?: (e: Entity) => [string, string];
}

// Quote a value for SPL: escape backslashes and quotes so the value cannot end the string,
// and drop backticks because Splunk expands `macros` even inside a quoted string.
const q = (v: string) => `"${v.replace(/`/g, "").replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const searchName = (e: Entity) => q(e.name);
const app = (e: Entity) => (e.app ? ` app=${q(e.app)}` : "");
const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;

export const REMEDIES: Record<string, Remedy> = {
  freshness: {
    why: "Searches, dashboards and detections that read this data see nothing new: alerts stay quiet because there is nothing to alert on.",
    fix: "Check the forwarders and inputs that send it (Lineage tab), their connection to the indexers, and whether the source itself stopped writing.",
    spl: (e) => `| tstats latest(_time) as latest count where ${e.type === "index" ? `index=${q(e.name)}` : `index=* sourcetype=${q(e.name)}`} by host | eval age_hours=round((now()-latest)/3600,1) | sort - age_hours`,
  },
  volume: {
    why: "A sudden drop usually means a source stopped sending; a spike can be a loop, a debug log left on, or an attack, and it costs license.",
    fix: "Compare today with the usual day by host and source; look for one host or source that changed.",
    spl: (e) => `| tstats count where ${e.type === "index" ? `index=${q(e.name)}` : `index=* sourcetype=${q(e.name)}`} by host, _time span=1h | timechart span=1h sum(count) by host limit=10`,
  },
  ingestDelay: {
    why: "Events arrive late, so real-time and scheduled searches miss them, and detections fire late or never.",
    fix: "Look for blocked queues on forwarders and indexers, a time zone or timestamp problem (events far in the future or past), or a forwarder sending a backlog.",
    spl: (e) => `index=* ${e.type === "index" ? `index=${q(e.name)}` : `sourcetype=${q(e.name)}`} earliest=-1h | eval lag=_indextime-_time | stats avg(lag) as avg_lag max(lag) as max_lag by host | sort - max_lag`,
  },
  parsing: {
    why: "Line breaking or timestamp warnings mean events may be merged, split or given the wrong time.",
    fix: "Fix the sourcetype's props.conf: LINE_BREAKER, SHOULD_LINEMERGE, TIME_PREFIX, TIME_FORMAT, MAX_TIMESTAMP_LOOKAHEAD.",
    spl: (e) => `index=_internal sourcetype=splunkd (component=LineBreakingProcessor OR component=DateParserVerbose OR component=AggregatorMiningProcessor) data_sourcetype=${q(e.name)} | stats count by component, log_level, message | sort - count`,
  },
  skipped: {
    why: "Skipped runs leave gaps: an alert or summary that should have covered that time did not.",
    fix: "It depends on the cause the finding names. Its previous run still going: make it faster, or run it less often. The stack's limit on scheduled searches: spread schedules (avoid everything at :00), add schedule windows, lower the priority of less important searches, or raise the limit (max_searches_perc in limits.conf). The owner's role limit or quota: raise the role's srchJobsQuota / cumulativeSrchJobsQuota, or move the search to an owner whose role allows it. Disk quota: lower the results' lifetime (dispatch.ttl) or raise srchDiskQuota.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} status=skipped | stats count by reason | sort - count`,
  },
  failed: {
    why: "Failed runs produce no results: an alert that fails silently looks the same as one with nothing to say.",
    fix: "Open the run's job log; fix the search, or the lookups, macros and permissions it depends on.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} (status=*fail* OR status=abandoned) | table _time status reason result_count run_time | sort - _time`,
  },
  runtime: {
    why: "A run that lasts longer than the time between runs makes the next one wait or be skipped, and long runs hold search slots other searches need.",
    fix: "Narrow the time range and indexes, use tstats or an accelerated data model, or schedule it less often.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} | timechart span=1h max(run_time) as max_run_time avg(run_time) as avg_run_time`,
  },
  lagged: {
    why: "A run that starts late searches late: an alert fires late, and if the time range ends at now, events from the start of the window can be missed or searched twice.",
    fix: "The scheduler is busy when it is due: spread schedules away from :00, give less urgent searches a schedule window, raise this search's schedule_priority if it matters most, or reduce the number of searches running at once.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} | eval lag=dispatch_time-scheduled_time | timechart span=1h avg(lag) as avg_lag max(lag) as max_lag`,
  },
  coverageGap: {
    why: "Each run searches a shorter time than the gap to the next run, so events in between are never searched: an alert never sees them.",
    fix: "Make the time range at least as long as the schedule interval (for example every 15 minutes, earliest=-15m@m latest=@m), or run it more often.",
    spl: (e) => `| rest /servicesNS/-/-/saved/searches splunk_server=local search=${q(`title=${e.name}`)} | table title cron_schedule dispatch.earliest_time dispatch.latest_time`,
  },
  lateData: {
    why: "Events reach the index later than this search's time range allows for: when it runs, they are not there yet, and the next run looks at a later window, so they are never searched.",
    fix: "End the time range earlier by the delay (latest=-10m@m with earliest=-25m@m for a 15-minute schedule), or search a longer window and remove duplicates; or fix the forwarding delay itself.",
    spl: () => `| tstats max(_indextime) as indexed max(_time) as newest where index=* by index, sourcetype | eval delay_minutes=round((indexed-newest)/60) | sort - delay_minutes`,
  },
  busyMinute: {
    why: "Many scheduled searches start in the same minute: they compete for search slots, so some start late or are skipped, even when the stack is quiet the rest of the hour.",
    fix: "Give searches a schedule window (schedule_window = auto) so the scheduler can move them, set allow_skew, or move some to another minute (for example 7,22,37,52 instead of */15).",
    spl: () => `| rest /servicesNS/-/-/saved/searches splunk_server=local search="is_scheduled=1" | eval minute=mvindex(split(cron_schedule, " "), 0) | stats count values(title) as searches by minute | sort - count`,
  },
  deferred: {
    why: "The scheduler put runs off to later, so their results come late.",
    fix: "The search head was busy when they were due: see Lagged runs and Busy minutes. A schedule window is meant to allow this; make it shorter if results are needed sooner.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} status=continued | table _time status reason window_time | sort - _time`,
  },
  realtimeScheduled: {
    why: "A real-time scheduled search runs all the time and holds a search slot on the search head and the indexers for good.",
    fix: "Turn it into a scheduled search over a short window (every 1-5 minutes) unless the seconds really matter.",
    spl: () => `| rest /servicesNS/-/-/saved/searches splunk_server=local search="is_scheduled=1" | search dispatch.earliest_time=rt* | table title eai:acl.app eai:acl.owner cron_schedule dispatch.earliest_time`,
  },
  allTime: {
    why: "With no earliest time each run reads everything the indexes hold, so it gets slower as data grows and uses far more than it needs.",
    fix: "Set dispatch.earliest_time to the window it needs (usually the schedule interval, for example -1h@h for an hourly search).",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} | timechart span=1d avg(run_time) as avg_run_time`,
  },
  neverFinds: {
    why: "An alert or detection that never returns anything may be broken (a renamed field, an index it can no longer read, a data model nobody fills), or there was simply nothing to find.",
    fix: "Run it over a longer period, check the data it needs is arriving (see Depends on), and test it with a known event. If it is fine, nothing to do.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} status=success | stats count sum(eval(if(result_count>0,1,0))) as runs_with_results max(result_count) as most_results`,
  },
  remoteDispatch: {
    why: "On a search head cluster the captain handed the run to another member, and it failed there: no results for that run.",
    fix: "Look at the member's scheduler and splunkd logs at that time; often a member that is down, out of disk, or missing an app or lookup the search needs.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} status=delegated_remote_error | table _time host status reason | sort - _time`,
  },
  notRunning: {
    why: "It is scheduled but the scheduler never ran it: whatever relies on it is not happening.",
    fix: "Check its owner still exists, the app is enabled, the cron schedule is valid, and the scheduler is enabled on this search head.",
    spl: (e) => `| rest /servicesNS/-/-/saved/searches splunk_server=local search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner disabled is_scheduled cron_schedule next_scheduled_time`,
  },
  fewerRuns: {
    why: "It runs far less often than its schedule says: the gaps are time it is not watching, and results built on it (summaries, lookups, alerts) are older than they look.",
    fix: "Look at its skipped runs and skip reasons, whether it was disabled for a while, and whether its runs outlast the time between them. A schedule window or lower priority can make the scheduler drop runs when it is busy.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)} earliest=-7d | timechart span=1h count by status`,
  },
  alertNoisy: {
    why: "An alert that fires many times a day trains people to ignore it; real problems get lost.",
    fix: "Tighten the condition, add throttling (suppression) per entity, or turn it into a report or a risk rule.",
    spl: (e) => `index=_audit action=alert_fired ss_name=${searchName(e)} | timechart span=1d count`,
  },
  alertVolumeChange: {
    why: "The alert fired far more yesterday than on its usual day: a new data source, a broken exclusion or lookup, or real activity. Either way, the people who handle it got a flood.",
    fix: "Compare yesterday's results with a usual day's: what new hosts, users or values fire it. Fix an exclusion that stopped matching, throttle per entity, or treat it as an incident if the activity is real.",
    spl: (e) => `index=_audit action=alert_fired ss_name=${searchName(e)} earliest=-30d | timechart span=1d count`,
  },
  alertWentSilent: {
    why: "The alert fired almost every day and then stopped. That can be good news, but more often its data stopped arriving, a field or sourcetype was renamed, a lookup emptied, or someone changed the search: it now stays quiet when it should fire.",
    fix: "Check the data it reads still arrives with the same fields, that its lookups and macros are intact, and what changed in the search (its history in the catalog). Run it by hand over the last days.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)} earliest=-14d | timechart span=1d count by status`,
  },
  lookbackBeyondData: {
    why: "The search's time range reaches further back than the index keeps (its retention) or holds (it is newer than that). Baselines, first-seen and rare-value searches then compare with much less history than they assume and fire on things that are not new.",
    fix: "Shorten the search's earliest time to what the index keeps, raise the index's retention (frozenTimePeriodInSecs) and size, or build the baseline into a summary index or lookup that keeps the longer history.",
    spl: () => `| rest /services/data/indexes splunk_server=* | eval retention_days=round(frozenTimePeriodInSecs/86400,1) | table splunk_server title retention_days minTime maxTotalDataSizeMB currentDBSizeMB`,
  },
  ownerCannotSearch: {
    why: "Scheduled searches run with their owner's access. When none of the owner's roles may search an index the search reads, Splunk silently leaves that index out: no error, no results, and a detection never fires.",
    fix: "Give one of the owner's roles access to the index (srchIndexesAllowed, and check srchIndexesDisallowed), or reassign the search to an owner or service account that may search it.",
    spl: (e) => `| rest /services/authentication/users splunk_server=local | search title=${q(String(e.owner ?? ""))} | table title roles | mvexpand roles | join type=left roles [| rest /services/authorization/roles splunk_server=local | rename title as roles | table roles srchIndexesAllowed imported_srchIndexesAllowed srchIndexesDisallowed]`,
  },
  ownerTimeWindowShort: {
    why: "Every role of the owner limits how far back a search may look (srchTimeWin), and the search asks for more. Splunk shortens its time range without saying so, so older events are never searched.",
    fix: "Shorten the search's earliest time to fit, raise srchTimeWin on one of the owner's roles, or reassign the search to an owner whose role allows the range.",
  },
  silent: {
    why: "Nothing from this forwarder reaches the indexers: every source on it has stopped.",
    fix: "Check the host is up, splunkd is running there, and it can reach the indexers (outputs.conf, network, certificates). A Stream forwarder (streamfwd) sends over the HTTP Event Collector instead: check streamfwd.log on the host and that its HEC token is enabled and accepted.",
    spl: (e) => e.type === "streamForwarder"
      ? `| tstats latest(_time) as last_seen count where index=* sourcetype=stream:* host=${q(e.name)} by host, sourcetype | eval last_seen=strftime(last_seen, "%F %T")`
      : `index=_internal source=*metrics.log group=tcpin_connections (hostname=${q(e.name)} OR sourceHost=${q(e.name)}) | stats latest(_time) as last_seen by hostname, sourceIp | eval last_seen=strftime(last_seen, "%F %T")`,
  },
  phoneHome: {
    why: "It no longer checks in with the deployment server, so it does not get app or configuration changes.",
    fix: "Check deploymentclient.conf (targetUri), the network to the deployment server, and that splunkd is running.",
    spl: (e) => `index=_internal sourcetype=splunkd component=DeploymentClient host=${q(e.name)} | table _time log_level message | sort - _time`,
  },
  deployment: {
    why: "Apps the deployment server sends did not install, so this client runs old or missing configuration.",
    fix: "Look at the client's splunkd.log for the install error (often permissions, disk space or a bad app).",
    spl: (e) => `index=_internal sourcetype=splunkd component=DeployedApplication host=${q(e.name)} log_level!=INFO | table _time log_level message | sort - _time`,
  },
  clientAppOutdated: {
    why: "The client still runs an older copy of an app than the deployment server has: it has not taken the change yet (it may be waiting for its next phone home or a restart), or someone changed the app on the client.",
    fix: "Check the client phones home and reloads (Forwarder Management shows when it last did), and that the app is not edited locally on it; reload the deployment server if the app changed on disk.",
    spl: (e) => `index=_internal sourcetype=splunkd component=DeployedApplication host=${q(e.displayName ?? e.name)} | table _time log_level message | sort - _time`,
  },
  deploymentAppWorkload: {
    why: "The app's own manifest says it is built for other Splunk roles (search heads, indexers), yet forwarders get it: it may do nothing there, or run searches, scripts or settings meant for elsewhere.",
    fix: "Take it out of the server classes that reach forwarders, or use the add-on built for forwarders (many apps ship a separate TA for them).",
  },
  scriptMissing: {
    why: "The input runs a script the app does not contain, so it fails on every client it reaches and collects nothing.",
    fix: "Add the script to the app's bin folder on the deployment server and reload it, or disable or remove the input.",
    spl: (e) => `index=_internal sourcetype=splunkd component=ExecProcessor ${q(String((e.properties as Record<string, unknown> | undefined)?.scriptMissing ?? e.name).split("/").pop() ?? "")} | stats count latest(_time) as last by host`,
  },
  versionEndOfSupport: {
    why: "Splunk supports each Splunk Enterprise and Universal Forwarder release for a fixed time (24 months from its first release). After that there are no fixes or security updates, and Splunk Support may ask for an upgrade before working a case.",
    fix: "Upgrade to a supported release: indexers and the cluster manager before search heads, forwarders last (a forwarder may not be newer than the indexers it sends to). The dates come from the support table this build used (see Help); a site can replace it with its own.",
    spl: () => `| rest splunk_server=* /services/server/info | table splunk_server version product_type server_roles`,
  },
  serverClassNoClients: {
    why: "The server class's allow and deny lists match no deployment client, so the apps it deploys reach no machine. A rename of hosts, or a copied class, often leaves this behind, and the data its apps should collect is not collected.",
    fix: "Fix the class's whitelist, blacklist and machine type filter so it matches the machines it is meant for (Forwarder management shows which clients match), or remove the class, then reload the deployment server.",
    spl: (e) => `| rest splunk_server=local /services/deployment/server/serverclasses/${encodeURIComponent(e.name)} | table title whitelist.* blacklist.* machineTypesFilter`,
  },
  deploymentAppUnused: {
    why: "The app is on the deployment server but in no server class and on no forwarder: it is left over, or a server class was removed by mistake.",
    fix: "Delete it from the deployment-apps folder if it is no longer needed, or add it to the server class that should deploy it, then reload the deployment server.",
  },
  relay: {
    why: "This client is a second-tier deployment server: it keeps the apps it gets in its deployment-apps folder to pass on, so it cannot enable them. Classes that send it apps to enable make the install fail at every phone home.",
    fix: "Set stateOnClient = noop on the server classes that send apps to it (or keep it out of them, for example by narrowing a whitelist of *), then reload the deployment server.",
    spl: (e) => `index=_internal sourcetype=splunkd component=DeployedApplication host=${q(e.name)} "Failed to install" | stats count latest(_time) as last by message | eval last=strftime(last, "%F %T")`,
  },
  ldapTls: {
    why: "Splunk sends the bind account's password, and every user's password at sign-in, to the LDAP server: without SSL anyone on the network path can read them; without a certificate check another server can pose as LDAP and collect them.",
    fix: "Turn on SSL (port 636) and certificate checking for the strategy (Settings > Authentication methods > LDAP, or SSLEnabled and sslVerifyServerCert in authentication.conf) with the directory's CA trusted.",
  },
  authGroupRole: {
    why: "The group is mapped to a role that does not exist, so its members do not get the access the mapping meant to give.",
    fix: "Map the group to an existing role, or create the role, in Settings > Authentication methods > LDAP > Map groups (roleMap in authentication.conf).",
  },
  authGroupNotFound: {
    why: "The mapping names a group the LDAP strategy does not find: its roles go to nobody, and a new group created later with that name would get them.",
    fix: "Update the mapping to the group's current name, or remove it.",
  },
  streamMissing: {
    why: "The group names a stream that no longer exists, so its forwarders do not capture what the group was set up for.",
    fix: "Remove the stream from the group in Stream (Distributed Forwarder Management), or create the stream again.",
  },
  streamExpired: {
    why: "An ephemeral capture (often started from Enterprise Security for an investigation) ran past its end date and captures nothing now.",
    fix: "Delete it in Stream if the investigation is over, or extend it if the capture is still needed.",
  },
  streamNoData: {
    why: "The stream is on and sends to Splunk, but no forwarder sent any of its data: it may be in no group, its groups may match no sensor, or the traffic is not seen.",
    fix: "Check which groups deploy it and that their rules match running sensors; then that the sensors see that traffic.",
    spl: (e) => `| tstats count max(_time) as last where index=* sourcetype=${q(`stream:${e.name}`)} by host | eval last=strftime(last, "%F %T")`,
  },
  federatedUnreachable: {
    why: "Splunk reports it cannot connect to the remote deployment or AWS account: every federated index on this provider returns nothing, and searches and dashboards using them come back empty.",
    fix: "Check the provider in Settings > Federated search: the remote host and port, the service account and its password, the certificates, and that the remote side allows this search head.",
  },
  federatedNoProvider: {
    why: "The federated index names a provider that is disabled or no longer exists, so searches of it return nothing.",
    fix: "Enable the provider, point the federated index at one that exists, or remove the index and the searches that use it.",
  },
  eaSourceStale: {
    why: "Exposure Analytics has had no data from this source within its compliance window, so the assets and identities it feeds are going stale.",
    fix: "Check the source's eventtype and the searches and inputs behind it, or widen its compliance window in Exposure Analytics (Data sources) if it reports less often.",
  },
  catalogDatasetUnhealthy: {
    why: "Data Management cannot discover this dataset's files, or found none it can use: federated searches of it return nothing or miss new data.",
    fix: "Open the dataset in Splunk Cloud's Data Management: check the connection, the bucket or container and its prefix, and the permissions (role, key policy, event notifications) that let Splunk read it.",
  },
  soarLabelNoPlaybook: {
    why: "Send to SOAR makes a container on this label, but no active playbook runs on it: the automation people expect never starts, and the container waits for an analyst.",
    fix: "In SOAR, activate a playbook on the label (or give an active playbook this label), or point the detection's Send to SOAR action at a label that has one. Check the SOAR server it sends to as well.",
  },
  soarMissingRef: {
    why: "The playbook names an asset, sub-playbook or custom function SOAR does not have: those blocks fail every time the playbook reaches them.",
    fix: "In the SOAR playbook editor, point the block at an asset, playbook or custom function that exists (by repository and name), or bring the missing one back (configure the asset, sync the repository).",
  },
  soarAssetDisabled: {
    why: "An active playbook runs app actions on an asset that is disabled or failed its last connectivity test: those actions fail, and the playbook stops or goes on without their results.",
    fix: "In SOAR, open the asset: enable it, fix its settings or credentials, and run Test Connectivity again; or change the playbook to use a working asset.",
  },
  soarAssetUnused: {
    why: "An asset no playbook or automation rule uses and that does not poll still holds credentials and a connection: clutter, and something to keep secure.",
    fix: "If nothing will use it, delete the asset in SOAR (Apps > the app > its asset); otherwise note what it is for.",
  },
  soarAppMissing: {
    why: "The playbook runs app actions of an app that is not installed on this SOAR, or is disabled: those actions cannot run.",
    fix: "Install or enable the app in SOAR (Apps), configure an asset for it, or change the playbook's app actions to an installed app.",
  },
  soarPython2: {
    why: "SOAR no longer supports Python 2: playbooks and custom functions on it stop running when SOAR drops it, and get no fixes meanwhile.",
    fix: "Open it in SOAR and switch its Python version to 3 (then test it: string, dict and print differences can break it).",
  },
  soarPlaybookContradiction: {
    why: "An input playbook runs only when another playbook calls it, so its labels or trigger never start it: whoever set them expects automation that does not happen.",
    fix: "Remove the labels and trigger, or make it an automation playbook if it should start on its own.",
  },
  soarPlaybookIdle: {
    why: "The playbook is active on labels but did not run in the last 30 days: no containers reach those labels, or the playbook is not started for them, so the automation is not doing anything.",
    fix: "Check that events reach the labels (detections, polling assets) and that the playbook is active on the right labels; deactivate it if it is no longer needed.",
  },
  soarPlaybookFailing: {
    why: "A quarter or more of the playbook's runs failed in the last 30 days: containers it should handle are left half done.",
    fix: "Open the failed runs in SOAR (the container's playbook run log): usually an asset that cannot connect, an app action error or a changed data path. Fix it and run the playbook again on a test container.",
  },
  soarLabelIdle: {
    why: "Active playbooks run on this label, but no container was created on it in 30 days and nothing in the catalog sends to it: the playbooks wait for events that never come.",
    fix: "Check what should send to the label (a detection's Send to SOAR action, a polling asset); if nothing should, deactivate its playbooks or remove the label.",
  },
  soarWebhookOpen: {
    why: "Anyone who can reach SOAR can call this asset's webhook without authenticating, from any address: it can start the actions the webhook serves.",
    fix: "In SOAR, open the asset's Webhook settings: turn on authentication, list only the addresses that should call it, or turn the webhook off if nothing uses it.",
  },
  pipelineNotApplied: {
    why: "The pipeline is not applied (Splunk Cloud reports its status), so the data it should filter, mask or route passes as it is, or not at all.",
    fix: "Open the pipeline in Splunk Cloud's Data Management (Edge Processor or Ingest Processor) and apply it, or delete it if it is no longer wanted.",
  },
  pipelineNotRunning: {
    why: "The pipeline is applied, but on these processors it is not running: data through them is not shaped or routed by it.",
    fix: "Check the processor's instances in Data Management (Edge Processor), their health and logs, and apply the pipeline again.",
  },
  streamsNotArriving: {
    why: "Its groups deploy these streams to it, but none of their data came from it: the sensor may not see that traffic, or a capture setting on it is wrong.",
    fix: "Check the sensor's network interfaces and capture settings in Stream, and whether that traffic passes it at all.",
    spl: (e) => `| tstats count max(_time) as last where index=* sourcetype=stream:* host=${q(e.name)} by sourcetype | eval last=strftime(last, "%F %T")`,
  },
  dbMissing: {
    why: "DB Connect cannot open the connection, so every input, output and lookup on it fails, and no data arrives.",
    fix: "Create or enable the identity or connection it names in DB Connect (Configuration > Databases), or point it at one that exists.",
  },
  dbFailed: {
    why: "Runs of this DB Connect job fail: an input misses rows from the database, an output does not write them.",
    fix: "Look at DB Connect's server log for the error (sign-in, network, SQL, a changed table), fix it, then check the next run.",
    spl: (e) => `index=_internal sourcetype=dbx_job_metrics (input_name=${q(e.name)} OR output_name=${q(e.name)}) | table _time status read_count write_count error_count duration | sort - _time`,
  },
  dbNotRunning: {
    why: "DB Connect records runs of other jobs but none of this one: it is not scheduled, or DB Connect stopped running it.",
    fix: "Check its interval and that it is enabled in DB Connect, and look for errors about it in DB Connect's server log.",
    spl: (e) => `index=_internal sourcetype=dbx_server ${q(e.name)} | table _time log_level message | sort - _time`,
  },
  hecOff: {
    why: "HTTP Event Collector is off: every HEC token on this instance refuses data.",
    fix: "Enable it under Settings > Data inputs > HTTP Event Collector > Global Settings, if senders still need it.",
  },
  hecRejected: {
    why: "Senders use this token but their requests are refused: that data is lost.",
    fix: "Check the token value the senders use, the indexes the token allows, and its default index.",
    spl: (e) => `index=_internal sourcetype=splunkd component=HttpInputDataHandler (token_name=${q(e.name)} OR name=${q(e.name)}) | stats count by reason, message | sort - count`,
  },
  hecIndexMissing: {
    why: "The token sends to an index this stack does not define: Splunk drops those events, or puts them in lastChanceIndex where one is set, where nobody looks for them.",
    fix: "Create the index (on the indexers, for a cluster through the manager's bundle), or point the token at an index that exists. If the index exists only on the indexers, this stack cannot see it: check it is there.",
    spl: () => `| rest splunk_server=* /services/data/indexes | stats values(splunk_server) as servers by title`,
  },
  hecErrors: {
    why: "Requests to this token fail, so some events never arrive.",
    fix: "Look at the error reasons: bad formatting, oversized events, or an index the token may not write to.",
    spl: (e) => `index=_introspection component=HttpEventCollector data.token_name=${q(e.name)} | stats sum(data.num_of_errors) as errors sum(data.num_of_parser_errors) as parser_errors by data.token_name`,
  },
  hecDisabledInUse: {
    why: "The token is disabled but something still sends to it: those events are dropped.",
    fix: "Find the sender (by source IP) and move it to an enabled token, or enable this one again.",
    spl: (e) => `index=_internal sourcetype=splunkd component=HttpInputDataHandler "disabled" ${q(e.name)} | stats count by host, message`,
  },
  retentionBySize: {
    why: "The index is close to its size limit, so data is frozen by size, before the retention period you set: deleted, or, where the index archives frozen buckets (coldToFrozenDir or a script), kept but no longer searchable. maxTotalDataSizeMB is per indexer: on a cluster, look at each peer.",
    fix: "Raise maxTotalDataSizeMB (or the volume's size), lower the incoming volume, or accept the shorter retention and write it down. Run the search on the search head: it lists the index on every indexer.",
    spl: (e) => `| rest /services/data/indexes splunk_server=* | search title=${q(e.name)} | table splunk_server currentDBSizeMB maxTotalDataSizeMB homePath.maxDataSizeMB coldPath.maxDataSizeMB frozenTimePeriodInSecs coldToFrozenDir minTime`,
  },
  routeToMissingIndex: {
    why: "A transform sends events to an index that does not exist here: they are dropped, or go to the last-chance index.",
    fix: "Create the index, or fix the transform's FORMAT / DEST_KEY.",
  },
  summaryLeftBehind: {
    why: "Its data model is no longer accelerated, so the summary is not kept up to date, yet it still takes disk on every indexer, and summariesonly searches (tstats) read its stale results without saying so.",
    fix: "Turn the acceleration back on if searches need it; otherwise let Splunk remove the summary (it does after the acceleration has been off a while), or delete it from Settings, Data models (Edit acceleration, Rebuild).",
    spl: (e) => `| rest /services/admin/summarization by_tstats=t splunk_server=local | search summary.id=${q(e.name)} | table summary.id summary.size summary.complete summary.last_sid`,
  },
  searchHeadIndexes: {
    why: "A search head that forwards and also indexes keeps part of its own data (_internal, _audit, summary indexes) on itself: it is split from the indexers', kept to different retention, and lost with the search head.",
    fix: "Forward everything: in outputs.conf set [indexAndForward] index = false (or indexAndForward = false under [tcpout]) on the search head, and restart.",
    spl: () => `| rest splunk_server=local /services/configs/conf-outputs | search title IN ("tcpout", "indexAndForward") | table title indexAndForward index defaultGroup`,
  },
  summaryError: {
    why: "The acceleration summary does not build, so searches that use it fall back to slow raw searches, or show partial results.",
    fix: "Open the data model or report and look at its acceleration status; rebuild after fixing the search or permissions.",
    spl: () => `index=_internal sourcetype=scheduler savedsearch_name="_ACCELERATE_*" status!=success | stats count by savedsearch_name, status, reason`,
  },
  orphaned: {
    why: "Its owner no longer exists in Splunk. A scheduled search owned by a removed user does not run, and nobody can change a private object any more; shared ones stay but nobody is answerable for them.",
    fix: "Reassign it to a current user or team account (Settings > All configurations > Reassign Knowledge Objects), or delete it if it is no longer needed. Reassign before removing users next time.",
    spl: (e) => `| rest /servicesNS/-/-/saved/searches splunk_server=local count=0 | search eai:acl.owner=${q(e.owner ?? "")} | table title eai:acl.app eai:acl.sharing is_scheduled disabled`,
  },
  riskyCapability: {
    why: "A custom role grants capabilities that change who may do what, read secrets, run code, delete data or change the platform. Everyone holding the role, or a role that imports it, can do so.",
    fix: "Check each capability is needed; move it to a separate role given only to the people who need it, or remove it.",
  },
  workloadPoolMissing: {
    why: "A search, role or data model acceleration names a workload pool the stack does not have, often after a pool was renamed or removed, or a search was copied from another stack: Splunk runs its searches where the workload rules or the default pool put them, not where the setting says.",
    fix: "Set workload_pool to a pool that exists (Settings > Workload management lists them), or clear it to use the default pool.",
    spl: () => `| rest /services/workloads/pools splunk_server=local count=0 | table title category cpu_weight mem_weight default_category_pool`,
  },
  workloadRulePoolMissing: {
    why: "A workload rule places or moves matching searches into a pool the stack does not have: the rule does not do what it says, and those searches stay where they are.",
    fix: "Point the rule at a pool that exists, make the pool, or remove the rule (Settings > Workload management > Workload rules).",
    spl: () => `| rest /services/workloads/rules splunk_server=local count=0 | table title predicate workload_pool action order`,
  },
  workloadManagementOff: {
    why: "Workload management is turned off, so no pool limits CPU or memory and no rule applies, yet searches, roles or rules name this pool: whoever set them expects a limit or a priority that is not there.",
    fix: "Turn workload management on (Settings > Workload management, where the host supports cgroups), or clear the pool settings that no longer apply.",
    spl: () => `| rest /services/workloads/config splunk_server=local count=0 | table title enabled default_pool ingest_pool`,
  },
  workloadAbortsDetections: {
    why: "An abort rule can match correlation searches (it names their app, or no app, and does not leave out scheduled searches): a detection the rule stops part-way finds nothing and raises no finding, with no error an analyst sees.",
    fix: "Narrow the rule's predicate (search_type=adhoc, a runtime limit, a role) so scheduled detections are not matched, or move them to another pool instead of aborting.",
    spl: () => `| rest /services/workloads/rules splunk_server=local count=0 | search action=abort | table title predicate order`,
  },
  fieldFilterOnBuilder: {
    why: "Field filters apply to the account that builds the catalog unless one of its roles is exempt: the build's searches see filtered data, and Splunk restricts commands such as tstats and mstats for it, so objects and data can be missing from the catalog.",
    fix: "Exempt one of the building account's roles from the filter (field filter settings, role exemptions), then build again.",
  },
  riskyCommand: {
    why: "The search deletes events, runs a program or script on the search head, runs a search for every result, or sends data out of Splunk. A mistake, or a change by someone who can edit it, has effects beyond its results.",
    fix: "Check the search is still wanted and that only the right roles can edit and run it; for delete, run it by hand rather than on a schedule. Splunk asks users to confirm risky commands unless it is turned off.",
  },
  sensitiveRestEndpoint: {
    why: "The search reads a REST endpoint that returns credentials, tokens, users and roles, or server and authentication settings. Anyone who can see its results (a shared report, a dashboard panel, a scheduled email) sees what the endpoint returns to the search's owner, who may be allowed far more.",
    fix: "Check the search is still wanted, keep it private or limit who can read it, and table only the fields it needs. For stored credentials, read them in a script or alert action that holds list_storage_passwords, never in a search's results.",
    spl: () => `| rest /servicesNS/-/-/saved/searches splunk_server=local count=0 | search search="*| rest *" | table title eai:acl.app eai:acl.owner eai:acl.sharing search`,
  },
  secretInSearch: {
    why: "A password, token, key or session key is written into the search's text. Everyone who can read the search, its app's configuration or this catalog can read it, and it stays in the search history and audit log of every run.",
    fix: "Change the credential, then take it out of the search: keep it in a stored credential (storage/passwords) read by an alert action or script, or pass it as a $token$. The catalog shows the search with the value masked.",
  },
  blindSearch: {
    why: "A detection or scheduled search that names a data model, index, macro or lookup the stack does not have, or data that never arrives, runs without error and finds nothing: it stays quiet exactly when it should fire.",
    fix: "Install or share what it names (the add-on with the data model, the macro's app), fix the name, or onboard the data it expects. If the data is gone for good, retire the search.",
    spl: (e) => `| rest /servicesNS/-/-/saved/searches splunk_server=local search=${q(`title=${e.name}`)} | table title eai:acl.app search`,
  },
  summariesOnlyUnaccelerated: {
    why: "summariesonly=true reads only the data model's acceleration summary. With acceleration off there is no summary, so the search returns nothing, every time, without an error.",
    fix: "Turn on acceleration for the data model (Settings > Data models > Edit acceleration), or remove summariesonly=true (or the summariesonly macro) from the search.",
    spl: () => `| rest /services/admin/summarization by_tstats=true splunk_server=local | table title summary.complete summary.latest_time summary.is_inprogress`,
  },
  python2: {
    why: "Python 2 is end of life and is being removed from Splunk: a script that asks for it fails on a Splunk version without it.",
    fix: "Update the app or add-on to a version made for Python 3, then set python.version = python3 (or remove the setting).",
    spl: () => `index=_internal sourcetype=splunkd python2 OR "python.version" | stats count by component, log_level | sort - count`,
  },
  indexUnwritten: {
    why: "Inputs send to this index, or searches read it, yet it holds no events: the inputs are failing or sending somewhere else, and the searches find nothing.",
    fix: "Check the inputs' status and errors (Settings > Data inputs) and their index setting, and whether a transform routes the events elsewhere. If the data is no longer wanted, remove the inputs and searches.",
    spl: (e) => `index=_internal sourcetype=splunkd log_level=ERROR OR log_level=WARN ${q(e.name)} | stats count by component, log_level | sort - count`,
  },
  inactivePrivileged: {
    why: "An account nobody uses that can do more than an ordinary user is a target: if its password or token leaks, nobody notices it being used.",
    fix: "Remove the high-risk role from the user, or the account itself if the person no longer needs Splunk; use separate admin accounts for admin work.",
    spl: (e) => `index=_audit action=search user=${q(e.name)} | stats latest(_time) as last_search count | eval last_search=strftime(last_search, "%F %T")`,
  },
  futureEvents: {
    why: "Events stamped later than now sit where searches of the last minutes or hours do not look: alerts miss them until that time comes, and dashboards show them in the wrong place.",
    fix: "Fix the time zone (TZ in props.conf for this sourcetype, or on the forwarder) or the clock of the hosts sending it; check TIME_FORMAT and TIME_PREFIX.",
    spl: (e) => `index=* sourcetype=${q(e.name)} earliest=+5m latest=+10y | eval ahead_mins=round((_time-now())/60) | stats count max(ahead_mins) as max_ahead_mins by host, source | sort - max_ahead_mins`,
  },
  splunkdHealth: {
    why: "splunkd's own health report says part of Splunk is struggling: blocked queues, disk space, search lag, forwarder connections. What depends on it degrades or stops.",
    fix: "Open the health report (the icon next to your name in Splunk Web) for the feature's reasons and follow its suggestions.",
    spl: () => `| rest /services/server/health/splunkd/details splunk_server=local | table health features*`,
  },
  license: {
    why: "Each day a pool goes over its quota is a license warning. Too many warnings in the rolling 30-day window (5 for most licenses) make a violation, and during a violation a license under 100 GB a day blocks searching (larger licenses keep searching but stay out of compliance).",
    fix: "Find the indexes and sourcetypes using most license (License Usage report), reduce noisy data or buy more, and clear the cause of each message. Count this month's warnings in the license manager's Licensing page.",
    spl: () => `index=_internal source=*license_usage.log type=Usage earliest=@d | stats sum(b) as bytes by idx, st | eval GB=round(bytes/1024/1024/1024,2) | sort - GB`,
  },
  linksToMissingPage: {
    why: "A menu entry or workflow action that leads to a page that is not there shows an error to whoever uses it. After an ES 8 upgrade this is often a link to the retired Investigation Workbench or investigation dashboards, now replaced by Mission Control pages.",
    fix: "Point the link at the page that replaced it (in ES 8, the Mission Control finding and investigation pages), install the app that has the page, or remove the entry.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/data/ui/nav | table title eai:acl.app eai:data`,
  },
  kvStoreNotMigrated: {
    why: "Splunk 10.6 moves the KV store from MongoDB to PostgreSQL when it upgrades. A KV store still on MongoDB means the move was postponed or failed; postponing does not delete data, but the move is still to come.",
    fix: "Run splunk show kvstore-postgres-migration-status on the instance, read splunkd.log for the migration's errors, and plan the move (ITSI 5.0 and older needs it postponed).",
    spl: () => `| rest splunk_server=local /services/kvstore/status | table current.status current.storageEngine`,
  },
  defaultCertificate: {
    why: "Certificates from Splunk's default certificate authority are the same in every installation, and Splunk asks for them to be replaced by 1 March 2027 (the default authority expires). Connections using them can be intercepted.",
    fix: "Issue certificates from your own certificate authority for splunkd, Splunk Web and forwarding, configure them in server.conf, web.conf, inputs.conf and outputs.conf, and restart each instance.",
    spl: () => `index=_internal sourcetype=splunkd component=X509Verify "default Certificate Authority" earliest=-7d | stats count latest(_time) as last by host`,
  },
  kvStore: {
    why: "With the KV store not ready, KV store lookups fail and apps that keep their state there (Enterprise Security, this app's acknowledgements) stop working.",
    fix: "Check mongod.log and splunkd.log for the KV store's error, the disk space and the KV store's certificate; restart Splunk once fixed.",
    spl: () => `index=_internal (sourcetype=mongod OR (sourcetype=splunkd component=KVStore*)) log_level=ERROR OR log_level=WARN | stats count latest(_raw) as latest by sourcetype, component | sort - count`,
  },
  summaryBehind: {
    why: "Searches of the time the summary does not cover read raw events (slower), and searches with summariesonly=true miss that time altogether.",
    fix: "Check why the summary builds fall behind: its build searches being skipped (Scheduler health), a summary range too long, or acceleration suspended; give it more time (max_time) or concurrency, or shorten its range.",
    spl: (e) => `| rest /services/admin/summarization by_tstats=true splunk_server=local | search summary.id=${q(e.name)} | table summary.id summary.complete summary.latest_time summary.is_inprogress summary.is_suspended summary.last_error`,
  },
  lookupLarge: {
    why: "Larger than Splunk keeps in memory (max_memtable_bytes), the lookup is indexed on disk and every search that uses it is slower; it is copied to every search peer, and an automatic lookup applies it to every search of its sourcetype.",
    fix: "Trim it to the columns and rows searches need, move it to a KV store collection, or turn the automatic lookup into an explicit one where it is needed.",
    spl: (e) => `| inputlookup ${q(e.name)} | stats count`,
  },
  summaryUnused: {
    why: "It costs disk and indexer CPU to keep it up to date, and no search uses it.",
    fix: "Turn its acceleration off, or shorten the summary range.",
  },
  suppressionExpired: {
    why: "The suppression's end date has passed: it does nothing now and only clutters the list.",
    fix: "Delete it, or extend it if the suppression is still wanted.",
  },
  suppressesWholeDetection: {
    why: "It hides every finding from a detection, not just the noisy ones: that detection is effectively off.",
    fix: "Narrow it to the fields that make the noise (host, user, signature), or tune the detection itself.",
  },
  appUpdate: {
    why: "Splunkbase has a later release of this app: fixes, security updates and support for newer Splunk versions are in it, and an old version may stop working after a Splunk upgrade.",
    fix: "Read the release notes on the app's Splunkbase page (linked on its page here), try the new version on a test instance, then upgrade it the way it was installed (Apps > Manage Apps, your deployment server, or your Splunk Cloud app process).",
  },
  appArchived: {
    why: "The app is archived on Splunkbase: nobody maintains it, so it gets no fixes or security updates and may not work with future Splunk versions.",
    fix: "Find its successor (its Splunkbase page often names one) or a supported alternative, and plan the move: what uses it is on its Lineage and Relationships tabs.",
  },
  importStale: {
    why: "An imported stack changes here only when a newer copy of it is taken: this one is days old, so what the catalog shows of it (its objects, findings and usage) may no longer be true there.",
    fix: "From an index: check that the sending stack's scheduled build still runs with Then send, that its forwarding carries the index here, and that builds (Refresh stacks imported from index) or the scheduled import refresh from it. From a file or another stack: import it again.",
    page: () => ["/build?tab=imports&section=build-transfer", "Open the imported stacks"],
  },
  splunkbaseStale: {
    why: "The Splunkbase Version Catalog app refreshes its catalogue once a day; it has not for days, so releases published since are missing and the version findings may be out of date.",
    fix: "In that app's Setup & Troubleshoot page, check its input is enabled, its run time, and that this Splunk can reach splunkbase.splunk.com (or the proxy it is set to use).",
  },
  tokenExpired: {
    why: "The token no longer works; whatever used it is failing.",
    fix: "Issue a new token for the integration and delete this one.",
  },
  tokenExpiring: {
    why: "The integration that uses this token stops working when it expires.",
    fix: "Issue a replacement now and switch the integration before the expiry date.",
  },
  tokenNoExpiry: {
    why: "A token that never expires stays valid if it leaks.",
    fix: "Issue a replacement with an expiry date, then disable this one.",
  },
  tokenStale: {
    why: "Unused for a long time: probably not needed, and still a way in.",
    fix: "Ask its owner; disable it, then delete it if nothing breaks.",
  },
  tokenNoOwner: {
    why: "Its user is not in Splunk's user list: deleted, or a SAML or LDAP user Splunk has not seen lately. If deleted, no one is responsible for it.",
    fix: "Find what uses it, issue a token for a current user, and delete this one.",
  },
  // --- data sources: parsing, names, the default index, inputs, queues, gaps, readers
  parsingSettings: {
    why: "Without its own line breaking and timestamp rules Splunk works out where every event ends and what time it has, event by event: indexing is slower, and events can be merged, split or given the wrong time.",
    fix: "Set the parsing settings in props.conf for the sourcetype where it is parsed (indexers or heavy forwarders): SHOULD_LINEMERGE = false with a LINE_BREAKER, TIME_PREFIX, TIME_FORMAT, MAX_TIMESTAMP_LOOKAHEAD and TRUNCATE (and EVENT_BREAKER on universal forwarders). If they are set on the indexers and this catalog was built elsewhere, accept the finding.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/configs/conf-props search=${q(`title=${e.name}`)} | table title eai:acl.app SHOULD_LINEMERGE LINE_BREAKER TIME_PREFIX TIME_FORMAT MAX_TIMESTAMP_LOOKAHEAD TRUNCATE`,
  },
  truncated: {
    why: "Lines longer than the truncate limit (TRUNCATE, 10,000 bytes by default) are cut when they are indexed: the rest of each event is gone, with the fields at its end.",
    fix: "Raise TRUNCATE for the sourcetype in props.conf (indexers or heavy forwarders) to fit its longest events; if events run together into one long line, fix LINE_BREAKER instead.",
    spl: (e) => `index=_internal sourcetype=splunkd component=LineBreakingProcessor "Truncating line" data_sourcetype=${q(e.name)} | stats count by data_host, data_source | sort - count`,
  },
  timestampFallback: {
    why: "Splunk found no timestamp it could read, so the events got the previous event's time or the time they were read: searches of a time range miss them or show them at the wrong time.",
    fix: "Set TIME_PREFIX, TIME_FORMAT and MAX_TIMESTAMP_LOOKAHEAD (and TZ where the source does not say its time zone) for the sourcetype in props.conf.",
    spl: (e) => `index=_internal sourcetype=splunkd component=DateParserVerbose data_sourcetype=${q(e.name)} | stats count by data_host, data_source | sort - count`,
  },
  eventBreaking: {
    why: "Line merging hit its limit (MAX_EVENTS lines): lines were joined into events they do not belong to, or a long event was split.",
    fix: "Turn line merging off (SHOULD_LINEMERGE = false) with a LINE_BREAKER that matches where events start; for events that really are long, raise MAX_EVENTS.",
    spl: (e) => `index=_internal sourcetype=splunkd component=AggregatorMiningProcessor data_sourcetype=${q(e.name)} | stats count by data_host, data_source | sort - count`,
  },
  unconfiguredSourcetype: {
    why: "The input sets no sourcetype, so Splunk named the data after the file (too_small, or a learned variant -N): no props apply, the name can change, and searches and dashboards cannot rely on it.",
    fix: "Set sourcetype = on the input (inputs.conf) to a sourcetype with its own props, then search the data by that name.",
    spl: (e) => `| tstats count where index=* sourcetype=${q(e.name)} by index, host, source | sort - count`,
  },
  azureToMain: {
    why: "Its Azure logs land in main with everything else: kept for main's retention, readable by every role that searches main, and hard to tell apart.",
    fix: "Set index = on the inputs that read its event hub (the Microsoft Cloud Services add-on's inputs) to an index for Azure data, with its own access and retention.",
  },
  sourcetypeUnmapped: {
    why: "Data models, Enterprise Security and most detections find data by its CIM tags (via event types), not by sourcetype: untagged data is collected and paid for but invisible to them.",
    fix: "Install the vendor's CIM-compliant add-on (Splunkbase), or add an event type for the sourcetype and tag it for the data model it belongs to (authentication, network, web...). Check with the CIM Validator or | datamodel.",
    spl: (e) => `| tstats count where index=* sourcetype=${q(e.name)} by index | append [| rest splunk_server=local /servicesNS/-/-/saved/eventtypes | search search=${q(`*${e.name.replace(/\*/g, "")}*`)} | table title search tags]`,
  },
  diskIngestMismatch: {
    why: "An index should hold about half of what it takes in a day times the days its events span (at most the days it keeps). Far more means data came in another way (restored or copied buckets, a retention made longer); far less means data is frozen early, or kept on indexers this build does not see.",
    fix: "Compare its buckets across the indexers (dbinspect), its retention and size settings with their history, and where its data is written.",
    spl: (e) => `| dbinspect index=${q(e.name)} | stats sum(sizeOnDiskMB) as mb min(startEpoch) as first max(endEpoch) as last count as buckets by splunk_server, state | convert ctime(first) ctime(last)`,
  },
  outputInsecure: {
    why: "Without TLS, events (and the forwarder's identity) cross the network in clear and anyone on the path can read or inject them. TLS without checking the indexers' certificates (or their names) lets a machine posing as an indexer take the data. Without indexer acknowledgement, events in flight are lost when an indexer restarts or fails.",
    fix: "In the output group (outputs.conf), turn on TLS (useSSL = true with a client certificate, and the indexers' receiving port on SSL), useACK = true, and sslVerifyServerCert = true with sslCommonNameToCheck or sslAltNameToCheck set to the indexers' certificate names.",
    spl: () => `| rest splunk_server=local /services/configs/conf-outputs | search title=tcpout* | table title server useACK useSSL clientCert sslVerifyServerCert sslCommonNameToCheck sslAltNameToCheck`,
  },
  inputSkipsData: {
    why: "followTail makes a file input start at the end of each file, and current_only makes a Windows event log input read only events logged while it runs: whatever was written before, or while Splunk was down or restarting, is never indexed, with no error to show it.",
    fix: "Remove followTail (it is meant only for a first start on large existing files) and current_only from the input (inputs.conf), so Splunk carries on from where it stopped.",
    spl: () => `| rest splunk_server=* /services/configs/conf-inputs | search followTail=1 OR current_only=1 | table splunk_server title followTail current_only`,
  },
  winEventAdLookup: {
    why: "With evt_resolve_ad_obj = 1 the forwarder asks Active Directory to name every security ID and GUID in every event: on busy servers, domain controllers above all, events queue up and the directory takes the load.",
    fix: "Set evt_resolve_ad_obj = 0 (and renderXml = true if you need the raw IDs); resolve names at search time with a lookup of your directory instead.",
    spl: () => `| rest splunk_server=* /services/configs/conf-inputs | search title=WinEventLog* evt_resolve_ad_obj=1 | table splunk_server title evt_resolve_ad_obj`,
  },
  outputDropsEvents: {
    why: "With dropEventsOnQueueFull set to 0 or more, a forwarder whose indexers are all unreachable or too slow throws events away once its output queue has been full that long, instead of waiting: the data is lost for good.",
    fix: "Remove dropEventsOnQueueFull (or set it to -1) in the output group or [tcpout] (outputs.conf); size maxQueueSize and the indexers for peaks instead.",
    spl: () => `| rest splunk_server=* /services/configs/conf-outputs | search dropEventsOnQueueFull=* | table splunk_server title dropEventsOnQueueFull maxQueueSize`,
  },
  inputSslWeak: {
    why: "Without client certificates, any machine that can reach a receiving port can send it events, under any host name; SSL 3, TLS 1.0 and TLS 1.1 have known weaknesses and are refused by current clients and auditors.",
    fix: "In inputs.conf [SSL] (TCP over SSL) or [http] (HEC): set requireClientCert = true with the forwarders' certificates signed by your authority, and sslVersions = tls1.2 (or leave it unset: TLS 1.2 and later).",
    spl: () => `| rest splunk_server=local /services/configs/conf-inputs | search title=SSL OR title=http | table title requireClientCert sslVersions cipherSuite`,
  },
  defaultIndex: {
    why: "Inputs that set no index send to the default index (main): their data is mixed with everything else there, kept for main's retention and readable by every role that can search main.",
    fix: "Set index = on each input (inputs.conf, or the HEC token's default index) to the index the data belongs in, with its own access and retention.",
    spl: (e) => `| tstats count where index=${e.type === "index" ? q(e.name) : "main"} by sourcetype, source, host | sort - count`,
  },
  duplicateMonitor: {
    why: "Two monitor inputs read the same files on the same machines: which one's index, sourcetype and other settings apply is not defined, and the same events can be indexed twice.",
    fix: "Keep one stanza for the files: remove the other, or narrow them so they do not meet (a more precise path, whitelist or blacklist).",
    // Monitor inputs live on the forwarders: their own logs say which stanzas watch a path.
    spl: (e) => `index=_internal sourcetype=splunkd component=TailingProcessor "Adding watch on path" ${q(e.name.replace(/^monitor:\/\//, ""))} | stats count latest(_time) as last by host | convert ctime(last)`,
  },
  queueBlocked: {
    why: "A blocked queue stops the data behind it: on a forwarder data waits (and is lost from sources that cannot wait, like network inputs); on an indexer everything sent to it slows down.",
    fix: "Queues are listed in pipeline order (parsing, aggregation, typing, index, output): a blocked queue backs up every one before it, so start with the last one blocked, which the finding names. Output queues (tcpout): the indexers or the network do not keep up. Parsing, aggregation, typing or index queues: slow index-time transforms, heavy parsing or slow disks on that host. Raising a queue's size only buys time.",
    spl: (e) => `index=_internal source=*metrics.log* group=queue host=${q(e.name)} | eval blocked=if(blocked=="true", 1, 0) | timechart span=1h sum(blocked) as blocked_samples by name`,
  },
  dataGaps: {
    why: "Data that comes in every hour stopped for hours and came back: events from those hours may be missing, and searches over that time came back short.",
    fix: "Look at the forwarders and hosts that send it at those times: restarts, blocked queues, network outages, or the source itself pausing. If the pause is planned (a maintenance window), accept the finding.",
    spl: (e) => `| tstats count where index=* sourcetype=${q(e.name)} by _time span=1h | timechart span=1h sum(count) as events`,
  },
  indexUnread: {
    why: "The index takes data every day, but no search, dashboard, detection or data model reads it and no one searched it: its license and storage buy nothing.",
    fix: "Ask whoever owns the data whether it is needed. If not, stop the inputs that send it; if it must be kept (compliance), shorten its retention or move it to cheaper storage and accept the finding.",
    spl: (e) => `index=_audit action=search info=completed search=${q(`*${e.name}*`)} | stats count latest(_time) as last by user | eval last=strftime(last, "%F %T")`,
  },
  addOnErrors: {
    why: "A Microsoft add-on input that cannot sign in or lacks permission collects nothing; throttling, Event Hub checkpoint and network errors leave gaps. The data looks quiet rather than broken, so detections stay silent.",
    fix: "Authentication: renew the client secret or certificate of the add-on's Entra ID app registration and update the account on the add-on's Configuration page. Permission: grant the API permissions the add-on's documentation lists and admin consent. Throttling: lengthen the input's interval or split it. Event Hub: give each input its own consumer group and check the checkpoint storage account.",
    // The input's own rows marked; an Event Hub input's problems are on the Event hubs tab.
    page: (e) => [`/microsoft-coverage?stack=${encodeURIComponent(e.instance)}&input=${encodeURIComponent(e.id)}${e.name.startsWith("mscs_azure_event_hub://") ? "&view=hubs" : "&state=issues"}`, "Open in Microsoft cloud logs"],
    spl: () => "index=_internal (source=*splunk*ta*microsoft*cloudservices* OR source=*splunk*ta*o365* OR source=*ta*ms*aad* OR source=*splunk*ta*ms*security* OR sourcetype=splunk:ta:o365:log) (level=ERROR OR level=CRITICAL OR log_level=ERROR OR log_level=CRITICAL OR \"ERROR pid=\") | rex \"\\bdatainput=\\\"?(?<input>[^\\\"|,\\s]+)\" | fillnull value=\"-\" input | stats count latest(_time) as last by source, input | convert ctime(last) | sort - count",
  },
  msLogGap: {
    why: "Logs Splunk does not collect from a Microsoft tenant leave its detections blind: sign-ins, audit and Defender data are what identity and cloud detections search.",
    fix: "Open Microsoft cloud logs (Security menu) for the tenant: each gap says which add-on input to add, or which diagnostic category to send to an event hub an input reads.",
    page: (e) => {
      const t = tenantIdOf(e) ?? "";
      // The finding is worked out per stack: the page opens on the same stack, so the numbers agree.
      return [`/microsoft-coverage?stack=${encodeURIComponent(e.instance)}${t ? `&tenant=${encodeURIComponent(t)}` : ""}`, "Open in Microsoft cloud logs"];
    },
  },
  azureEventHub: {
    why: "Azure sends this resource's logs to an event hub that no enabled Event Hub input of the Splunk Add-on for Microsoft Cloud Services reads (or to no event hub at all): they never reach Splunk, and the hub keeps them only for its retention period.",
    fix: "Add an Event Hub input for the setting's namespace and event hub (or enable the one there), or change the diagnostic setting to send to a hub an input reads. Then import the setting again on the Build page.",
    page: (e) => [`/microsoft-coverage?stack=${encodeURIComponent(e.instance)}&view=hubs`, "Open in Microsoft cloud logs"],
    spl: () => "| rest splunk_server=local /servicesNS/-/-/data/inputs/mscs_azure_event_hub | table title eai:acl.app disabled event_hub_namespace event_hub_name consumer_group index",
  },
  nullQueued: {
    why: "Every event of the sourcetype is sent to nullQueue at index time: it is still read, sent over the network and parsed, then thrown away.",
    fix: "Turn off the input (or stop sending it at the forwarder) instead of dropping it at the indexers. If only some events were meant to go, make the transform's REGEX match only those.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/configs/conf-props search=${q(`title=${e.name}`)} | table title eai:acl.app TRANSFORMS-*`,
  },
  // --- scheduled searches: actions, time ranges, duplicates, cost, results
  alertNoAction: {
    why: "The alert has nothing to do when it fires (no email, webhook, script or other action) and its firings are not listed in Triggered Alerts: nobody learns it fired.",
    fix: "Give it an action (email, a ticket, a webhook, a risk or notable event) or turn on alert.track; if only the results matter, make it a report.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner actions alert.track alert_type alert_comparator alert_threshold`,
  },
  metricAlertIndexMissing: {
    why: "A streaming metric alert names a metric index the stack does not have, one that is disabled, or an event index: Splunk has no metrics to evaluate there, so the alert never fires on it.",
    fix: "Point metric_indexes at the metric index the metrics really go to (create it if it is missing), or delete the alert if what it watched is gone.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/alerts/metric_alerts search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner disabled metric_indexes filter groupby condition actions`,
  },
  metricAlertNoData: {
    why: "The metric index a streaming metric alert reads has no data, or none recently: the alert keeps evaluating but has nothing to evaluate, so it stays quiet exactly when what it watches has stopped reporting.",
    fix: "Check the metrics still arrive (the collector, the HEC token or the input sending them, and the index they are routed to); if the source is gone on purpose, disable or delete the alert.",
    spl: (e) => `| mcatalog values(metric_name) WHERE index=${q(String(((e.properties as { metricIndexes?: string[] } | undefined)?.metricIndexes ?? [])[0] ?? "*"))} earliest=-24h`,
  },
  metricAlertNoAction: {
    why: "The streaming metric alert has no alert action: when its condition is met, nothing is sent and nobody is told.",
    fix: "Give it an action (email, a webhook, a ticket or SOAR), or delete it if nobody needs it.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/alerts/metric_alerts search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner disabled metric_indexes filter groupby condition actions`,
  },
  metricAlertDisabled: {
    why: "The streaming metric alert is disabled: Splunk does not evaluate it, so what it was meant to watch is not watched.",
    fix: "Enable it if it is still wanted; delete it if it was replaced, so nobody believes the metric is watched.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/alerts/metric_alerts search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner disabled metric_indexes filter groupby condition actions`,
  },
  notableTitleOther: {
    why: "Analysts read the finding's title first: a title naming another detection sends them to the wrong runbook and the wrong tuning, and hides that this detection fired.",
    fix: "Change the finding title (action.notable.param.rule_title) to name this detection, keeping the $field$ tokens it needs.",
    spl: (e) => `| rest /servicesNS/-/-/saved/searches splunk_server=local search=${q(`title=${e.name}`)} | table title action.notable.param.rule_title description`,
  },
  descriptionCopied: {
    why: "A description copied from another detection says what that one does: triage, tuning and coverage reviews then rely on the wrong text.",
    fix: "Write a description of what this detection looks for and why it matters, or remove whichever of the two is the leftover copy.",
  },
  filterDropsAll: {
    why: "ESCU detections end in their own _filter macro. One defined as search NOT *, where false() or search 1=0 drops every result, so the enabled detection runs and costs search time but can never make a finding, and nothing says so.",
    fix: "Put the macro back to search * and add the exclusions that were meant (search NOT user=svc_scanner, or a lookup of known good values). To stop the detection, disable it instead.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/admin/macros search=${q("title=*_filter")} | table title eai:acl.app definition`,
  },
  noisyUntuned: {
    why: "The detection fires (or makes risk events) more than anyone can act on, and its ESCU filter macro is still search * as shipped: nobody has added the exclusions ESCU expects each site to make.",
    fix: "Look at what fires it most (the top values of its results), and exclude the known good ones in its _filter macro, with a lookup when the list will grow. Throttle per entity if repeats are the noise.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title search`,
  },
  riskNoObject: {
    why: "The search's risk action is on but names no risk object (the field holding the user or system at risk), so its risk events belong to nobody: no risk score builds up and no risk incident rule fires from them.",
    fix: "In the search's Risk Analysis action, add a risk object: the field (src, dest, user...), its type (system, user or other) and a score. Or turn the risk action off if the search should not create risk.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title eai:acl.app action.risk action.risk.param._risk action.risk.param._risk_object action.risk.param._risk_score action.risk.param._risk_message`,
  },
  riskNoScore: {
    why: "A risk object has no score, or a score of 0: each risk event for it adds nothing to that user's or system's risk score, so risk incident rules never count it.",
    fix: "Give the risk object a score that reflects how much the finding matters (ES content often uses 10 to 100), or remove the risk object if it is only a threat object (then name it as a threat object).",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title eai:acl.app action.risk.param._risk action.risk.param._risk_score`,
  },
  riskFieldNotOutput: {
    why: "The risk action reads its risk and threat objects, and the $tokens$ of its risk message, from each result. A field the results do not have gives a risk event with an empty object, or a message with a gap, so the risk lands on nobody.",
    fix: "Make the search output the field (add it to the stats by clause, rename a data model field with drop_dm_object_name or rename), or change the risk action to name a field it does output.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title search action.risk.param._risk action.risk.param._risk_message`,
  },
  riskNotSurfaced: {
    why: "Risk events only help when an incident rule (such as Risk Threshold Exceeded) reads them and turns enough risk into a finding. With no enabled incident rule reading this risk, it builds up where no analyst sees it.",
    fix: "Enable an incident rule that reads the risk index or the Risk data model (ES ships several), or point the searches' risk action at the index the incident rules read.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/saved/searches search="action.notable=1" | search search="*Risk*" OR search="*index=risk*" | table title eai:acl.app disabled search`,
  },
  riskModelUnaccelerated: {
    why: "Incident rules mostly read risk with tstats summariesonly=true: with no acceleration they find nothing. Those without summariesonly search raw risk events on every run, which is slow.",
    fix: "Turn on acceleration for the Risk data model (Settings, Data models, Risk, Edit acceleration), with a summary range at least as long as the incident rules look back.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/data/models/Risk | table title acceleration acceleration.earliest_time`,
  },
  riskRetentionShort: {
    why: "Incident rules count risk over their look-back (often 7 days). Events older than the index keeps are gone, so a slow build-up of risk never crosses the threshold.",
    fix: "Keep the risk index at least as long as the longest incident rule looks back (frozenTimePeriodInSecs in indexes.conf), or shorten the rules' window.",
    spl: (e) => `| rest splunk_server=* /services/data/indexes/${encodeURIComponent(e.name)} | eval days=frozenTimePeriodInSecs/86400 | table splunk_server title days currentDBSizeMB maxTotalDataSizeMB`,
  },
  riskRuleSilent: {
    why: "The search runs but its risk action never made an event: either it never has results, or its results lack the risk object field, so it adds nothing to anyone's risk.",
    fix: "Run the search over the window to see if it has results; if it does, check the risk object field is in them. If it never finds anything, review whether it still fits the data.",
    spl: (e) => `index=risk search_name=${q(e.name)} earliest=-7d | stats count`,
  },
  riskRuleNoisy: {
    why: "A search making thousands of risk events a day pushes common users and systems over incident thresholds on volume alone, burying real build-ups.",
    fix: "Tune the search (narrow it, exclude known good), lower its score, or deduplicate risk with a throttle or stats before the risk action.",
    spl: (e) => `index=risk search_name=${q(e.name)} earliest=-7d | stats count sum(risk_score) as score by risk_object | sort - count | head 20`,
  },
  riskFactorNoSource: {
    why: "Asset and identity fields (user_category, dest_priority...) come from the asset and identity lookups. With no enabled source of that kind, the field is always empty and the factor never applies.",
    fix: "Add and enable an asset or identity source that fills the field (Configure, Data enrichment, Asset and Identity Management), or change the factor to test a field that exists.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/configs/conf-risk_factors | table title disabled conditions`,
  },
  riskFactorTypeUnused: {
    why: "A risk factor only changes risk events about its object type. When no search makes risk about that type, the factor never applies.",
    fix: "Change the factor's risk object type to one the searches make, or remove it if it is not needed.",
    spl: () => `index=risk earliest=-7d | stats count by risk_object_type`,
  },
  riskFactorOverlap: {
    why: "Two factors testing the same fields for the same objects both apply to the same risk events, so their effects add up or multiply, giving larger scores than either factor was meant to.",
    fix: "Merge the factors into one, or make their conditions exclusive.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/configs/conf-risk_factors | table title disabled conditions`,
  },
  drilldownTokenNotOutput: {
    why: "ES fills a drilldown's $tokens$ from the finding, which holds the fields the search outputs. A token for a field it does not output stays empty, so the drilldown finds the wrong events or none, just when an analyst needs them.",
    fix: "Add the field to the search's output (the stats by clause, or drop_dm_object_name for data model fields), or change the drilldown to use a field the search does output.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title search action.notable.param.drilldown_searches action.notable.param.drilldown_search`,
  },
  artifactFieldNotOutput: {
    why: "ES extracts a finding's artifacts (assets, identities and others) from the fields named in its artifact extraction, those the finding has. When the search outputs none of the fields of a kind, the investigation starts with no artifact of that kind: no asset, or no identity.",
    fix: "Add one of the kind's fields to the search's output, or change the artifact extraction to fields the search does output.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title action.notable.param.extract_artifacts`,
  },
  drilldownBroken: {
    why: "A drilldown that names a missing or disabled index, macro, lookup or data model fails, or finds nothing, when an analyst opens it from a finding.",
    fix: "Create, enable or share what the drilldown names (a macro must be shared with the detection's app), or change the drilldown's SPL.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title eai:acl.app action.notable.param.drilldown_searches action.notable.param.drilldown_search`,
  },
  drilldownNoTime: {
    why: "With no earliest offset and no time in its SPL, a drilldown may search all time: slow, and it mixes old events with those behind the finding.",
    fix: "Set the drilldown's earliest and latest offsets ($info_min_time$ and $info_max_time$ keep it to the finding's window), or add earliest= to its SPL.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title action.notable.param.drilldown_searches action.notable.param.drilldown_earliest_offset action.notable.param.drilldown_latest_offset`,
  },
  clusterFactorsNotMet: {
    why: "Some buckets have fewer copies than the replication factor, or fewer searchable copies than the search factor: losing one more peer can lose data, and searches can come back incomplete while copies are rebuilt.",
    fix: "On the cluster manager (Settings > Indexer clustering, or the Monitoring Console), look at the fix-up tasks: a peer that is down, a disk that is full, or bundle problems usually hold them back. Bring the peer back or add capacity; take the cluster out of maintenance mode once work is done.",
    spl: () => `| rest splunk_server=local /services/cluster/manager/fixup level=generation | stats count by reason | sort - count`,
  },
  peerVersionSkew: {
    why: "Splunk supports an indexer cluster with all peers on one version and the manager on the same or a later one. Mixed versions are only meant for the time of a rolling upgrade.",
    fix: "Finish the upgrade: bring every peer to one version, upgrading the manager first so it is never older than a peer.",
    spl: () => `| rest splunk_server=* /services/server/info | search server_roles=*cluster* | table splunk_server version server_roles`,
  },
  serverDown: {
    why: "A search peer that is down or disabled is left out of searches: results miss its data, with only a warning in the search. An indexer cluster peer that is down or not searchable leaves the cluster short of copies until it returns; a search head cluster member that is down runs no scheduled searches.",
    fix: "Check splunkd is running on the server and the management port is reachable from the stack (firewall, certificate, pass4SymmKey); then the peer or member's own splunkd.log. In the cluster manager or Monitoring Console, see whether the cluster is complete and searchable again.",
    spl: (e) => `index=_internal sourcetype=splunkd (component=DistributedPeerManager OR component=CMPeer OR component=SHCMaster) ${q(e.name)} log_level!=INFO | stats count latest(_time) as last by component log_level | convert ctime(last)`,
  },
  serverHealth: {
    why: "splunkd's own health report marks a feature yellow or red on this server: often ingestion latency, a blocked queue, disk space or a search scheduler behind.",
    fix: "Open the server's health report (Settings, Health report manager, or the health badge in Splunk Web on that server) for the feature that is not green, and the reason it gives.",
    spl: (e) => `| rest splunk_server=${q(e.name)} /services/server/health/splunkd/details | fields health features*`,
  },
  scriptErrors: {
    why: "The input's script wrote errors (or could not be started): it may collect only part of its data, or nothing. Splunk logs what a script writes to stderr at ERROR level; the scheduler of inputs does not stop it.",
    fix: "Read the script's errors in splunkd.log (component ExecProcessor) on the hosts that run it: often an expired account or key, a proxy, a certificate, a moved API, or a missing Python module. For a modular input, also check its add-on's own log in var/log/splunk.",
    spl: (e) => {
      const rows = ((e.properties as Record<string, unknown> | undefined)?.observed as Record<string, unknown> | undefined)?.scriptErrors as { script?: string }[] | undefined;
      const script = rows?.[0]?.script ?? e.name.split("/").pop() ?? e.name;
      return `index=_internal sourcetype=splunkd component=ExecProcessor log_level=ERROR ${q(script)} | stats count latest(_time) as last by host | convert ctime(last)`;
    },
  },
  fileErrors: {
    why: "Splunk could not read some files under the input's path: their events are missing. Files that start like a file already read (the same header, a copy or a renamed file) are skipped as already read; files the splunk user may not open are never read.",
    fix: "For files left unread as already read, set crcSalt = <SOURCE> on the input (or a larger initCrcLength, for files with a long common header). For permission denied, give the user Splunk runs as read access (group membership or an ACL), then restart the forwarder or let it retry.",
    spl: () => `index=_internal sourcetype=splunkd (component=TailReader OR component=WatchedFile OR component=TailingProcessor) (log_level=ERROR OR "Insufficient permissions") | stats count latest(_time) as last by host component | convert ctime(last)`,
  },
  lookupErrors: {
    why: "Runs that fail on a lookup stop, or go on without the fields it adds: results and alerts are wrong or missing, though the scheduler often counts the run as a success.",
    fix: "Check the lookup is there and shared with the search's app (Settings, Lookups): restore or re-upload its file, fix the definition's file name or collection, or change the search to the lookup's current name.",
    spl: () => `index=_internal sourcetype=splunk_search_messages sid="scheduler_*" (message_key="LOOKUP:*" OR message_key="INPUT_CSV:*") | rex field=message "lookup(?: table)? '(?<lookup>[^',]+)" | stats count dc(sid) as runs latest(_time) as last by message_key lookup | convert ctime(last)`,
  },
  lookupMissingFile: {
    why: "The definition names a file (or KV store collection) that is not there: every search and automatic lookup using it fails with \"The lookup table ... does not exist\".",
    fix: "Upload the file again (Settings, Lookups, Lookup table files), share it with the definition's app, or point the definition at the right file or collection; delete the definition if nothing needs it.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/data/transforms/lookups | search title=${q(e.name)} | table title eai:acl.app filename collection disabled`,
  },
  mltkModelMissing: {
    why: "The search applies (or shows the summary of) an MLTK model that is not there and that no search trains: it stops with \"model does not exist\" and gives no results, so an alert built on it stays quiet.",
    fix: "Run the training search (fit ... into the model) once, or point apply at the model's current name; a model saved without app: is private to its owner, so save it with into app:<model> to share it with the app.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/data/lookup-table-files | search title="__mlspl_*" | table title eai:acl.app eai:acl.owner eai:acl.sharing updated`,
  },
  mltkModelStale: {
    why: "No enabled search trains this model any more, yet searches still apply it: it keeps what it learned when last trained, so its predictions and outliers drift from today's data.",
    fix: "Enable the training search (or schedule a new one with fit ... into this model), or stop applying the model if it is no longer wanted.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches | search search=${q(`*into*${e.name}*`)} | table title eai:acl.app disabled is_scheduled cron_schedule`,
  },
  automaticLookupMissing: {
    why: "The automatic lookup names a lookup definition that is not there: every search of its sourcetype shows an error, and the fields it should add are missing.",
    fix: "Create the lookup definition it names (or share it with this app), point the automatic lookup at the right one, or disable the automatic lookup.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/data/props/lookups | search title=${q(e.name)} | table title eai:acl.app stanza transform disabled`,
  },
  alertActionFailed: {
    why: "The alert fired, but its action failed: the email, webhook or ticket never went out, so those who should act do not know.",
    fix: "Read the action's errors in splunkd.log (component sendmodalert) or python.log (sendemail): often a mail server, proxy or certificate setting, an expired account or token, or an endpoint that moved. Test the action again from the alert.",
    fixFor: (e) => {
      const soar = (name: string) => /phantom|soar/i.test(name);
      const failed = Object.keys(((e.usage ?? {}) as { alertActionFailures?: Record<string, number> }).alertActionFailures ?? {});
      if (!(e.type === "adaptiveResponseAction" ? soar(e.name) : failed.length && failed.every(soar))) return undefined;
      return "It sends to Splunk SOAR: check the SOAR server and its authorization token in the Splunk App for SOAR Export (Phantom server configuration), that the SOAR instance is reachable from the search head (proxy, firewall, certificate), and that the token's SOAR user may create containers. Its errors are in splunkd.log (component sendmodalert, action sendtophantom) and the app's own log (phantom_*.log). Send a test event from the app's configuration page.";
    },
    spl: (e) => e.type === "adaptiveResponseAction"
      ? `index=_internal sourcetype=splunkd component=sendmodalert action=${q(e.name)} | stats count by log_level | sort - count`
      : `index=_internal sourcetype=splunkd component=sendmodalert search=${searchName(e)} | table _time host log_level action sid`,
  },
  windowOverlap: {
    why: "Each run searches many times the time between runs: every event is searched over and over (costly), and an alert can fire again and again for the same events.",
    fix: "Make the time range match the schedule (every 15 minutes: earliest=-15m@m latest=@m). If a rolling window is meant (a count over the last day), throttle the alert on the fields that identify a finding, or summarise once and read the summary. A risk incident rule keeps its window: turn on throttling instead (in ES, Throttling with alert.suppress=1, alert.suppress.fields=risk_object, alert.suppress.period=24h, or its own window). A search that writes a summary index (summary indexing or collect) must cover each time span once: match the range to the schedule, or the summary counts events several times.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title cron_schedule dispatch.earliest_time dispatch.latest_time alert.suppress alert.suppress.fields alert.suppress.period action.summary_index action.summary_index._name`,
  },
  duplicateScheduled: {
    why: "Two scheduled searches do the same work on the same schedule: twice the search load, and an alert fires twice.",
    fix: "Keep one: disable the other after checking with both owners (one may be a copy made for testing, or kept for a different action).",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/saved/searches search="is_scheduled=1 disabled=0" | stats count values(title) as searches values(eai:acl.app) as apps by search, cron_schedule | where count > 1`,
  },
  costlySpl: {
    why: "The search does far more work than it needs on every run: terms starting with a wildcard cannot use the index, join and append run separate limited searches, transaction holds events in memory, and sorting or deduplicating before stats is wasted.",
    fix: "Drop the leading wildcard (search for whole terms or an indexed field), use stats instead of join, append or transaction, move a | search right after the base search into the base search, and remove dedup or sort before stats.",
    spl: (e) => `index=_internal sourcetype=scheduler savedsearch_name=${searchName(e)}${app(e)} | timechart span=1d avg(run_time) as avg_run_time max(run_time) as max_run_time`,
  },
  resultsUnread: {
    why: "Every run writes results to a summary index or lookup (collect, summary indexing, outputlookup) that nothing reads: the search and the storage are spent for nothing.",
    fix: "Ask the owner whether anyone still uses the results. If not, disable the search, or remove the collect, outputlookup or summary indexing action.",
    spl: (e) => `| rest splunk_server=local /servicesNS/-/-/saved/searches search=${q(`title=${e.name}`)} | table title eai:acl.app eai:acl.owner search action.summary_index action.summary_index._name`,
  },
  usesDisabledSearch: {
    why: "A dashboard panel or a search loads a saved search that is disabled: it shows nothing, or old results, without saying so.",
    fix: "Enable the saved search, point the panel or search at the one that replaced it, or remove the panel.",
    spl: () => `| rest splunk_server=local /servicesNS/-/-/saved/searches search="disabled=1" | table title eai:acl.app eai:acl.owner updated`,
  },
  rsyslogNotRead: {
    why: "The syslog server writes these files but no monitor input reads them, so the devices that log to them are not in Splunk: searches and detections that expect their events find nothing.",
    fix: "Add a monitor input on the folder (the forwarder on the syslog server usually gets it from a deployment server), with host_segment set to the folder named after the sender. If the files are kept only on the server on purpose, leave it.",
    spl: (e) => `| tstats count latest(_time) as last where index=* source=${q(String(props(e).globPath ?? `${String(props(e).directory ?? "")}/*`))} by index, sourcetype, host | convert ctime(last)`,
  },
  rsyslogHostSegment: {
    why: "Splunk's host for these events is not the sender's name (another folder, a whole file name, or the syslog server's own name), so searching or alerting by host misses them and every device looks like one.",
    fix: "Set host_segment on the input to the folder named after the sender (the path on this page marks it), or a host_regex whose first group is the sender's name. When the name is only part of a folder or file name (%HOSTNAME%.log, say), only a host_regex can take it.",
    spl: (e) => `| tstats count where index=* source=${q(String(props(e).globPath ?? `${String(props(e).directory ?? "")}/*`))} by host | sort - count`,
  },
  rsyslogRuleShadowed: {
    why: "An earlier rule takes the messages this rule was written for and stops, so they never reach its file: the devices it was meant for are filed elsewhere.",
    fix: "Move the rule above the one that catches its messages, or make the earlier rule's filter narrower (a regex anchored with ^ and $, dots written as [.]). Try a message on the configuration's page to see where it goes.",
  },
  rsyslogNoStop: {
    why: "A rule writes its messages and lets them go on, and a later rule writes them again: the same events are on disk twice, and indexed twice (and charged twice) if both folders are monitored.",
    fix: "Add stop after the action if the message should go to one file only; or make sure only one of the folders is monitored.",
  },
  rsyslogRegex: {
    why: "rsyslog's regex filters are not file name patterns and are not anchored: an unescaped dot or a letter followed by * matches far more names or addresses than written, so messages from other devices are filed here.",
    fix: "Write dots as [.], anchor the regex with ^ and $ where the whole value is meant, and write .* where 'anything' is meant. The examples on the destination's page show what it matches now.",
  },
  rsyslogTemplateMissing: {
    why: "rsyslog turns off an action whose template is not defined above it, so the rule writes nothing.",
    fix: "Define the template before the first rule that uses it (or in a file read earlier), or correct the template's name.",
  },
  rsyslogFilterInvalid: {
    why: "rsyslog does not know the property the filter tests or its compare operation, so it turns the rule off: the messages it was written for are filed by later rules, or not at all.",
    fix: "Use a property rsyslog knows (hostname, fromhost-ip, msg, programname and the like) and one of its compare operations (contains, isequal, startswith, endswith, regex, ereregex or isempty), then restart rsyslog and check its start-up messages.",
  },
  rsyslogPathFromMessage: {
    why: "The file name comes from the message text, which anyone who can send to the syslog server controls: a crafted message can write outside the folder or create a very large number of files and folders.",
    fix: "Add secpath-replace (or secpath-drop) to the property in the template, or take the folder name from the sender (FROMHOST) instead.",
  },
  rsyslogFileMode: {
    why: "Logs often hold passwords typed by mistake, internal addresses and user names: files every local user can read (or that are marked executable) give them away on the syslog server.",
    fix: "Set fileCreateMode to 0640 and dirCreateMode to 0750, with the files' group the one the forwarder runs as (splunk), and do not set the umask to 0000.",
  },
  dispatchTtlLong: {
    why: "Each run's results are kept for long, and the search runs often: many result sets sit on the search head's disk at once and count against the owner's disk quota, which makes searches wait or be skipped.",
    fix: "Lower dispatch.ttl (Splunk's default is 2p, two schedule periods). Alert actions can keep the results of runs that fired longer on their own (action.email.ttl and the like).",
    spl: (e) => `| rest splunk_server=local /services/search/jobs | search label=${searchName(e)} | stats count sum(diskUsage) as bytes`,
  },
};

export const remedy = (check: string): Remedy | undefined => REMEDIES[check];

/** A Splunk search link: the instance's Splunk Web when known, this Splunk Web inside the app. */
/** A link that opens the search in Splunk, over the last 24 hours unless the search sets its
 * own time (an earliest= in it wins). */
export function searchLink(spl: string, webUrl: string | undefined, inSplunk: boolean, prefix = "", earliest = "-24h"): string | undefined {
  const query = `q=${encodeURIComponent(spl.startsWith("|") ? spl : `search ${spl}`)}&earliest=${encodeURIComponent(earliest)}&latest=now`;
  if (webUrl) return `${webUrl.replace(/\/$/, "")}/app/search/search?${query}`;
  if (inSplunk) return `${prefix}/app/search/search?${query}`;
  return undefined;
}

// --- findings -------------------------------------------------------------------------

export interface Item {
  entity: Entity;
  check: string;
  status: Severity;
  message: string;
  since?: string;
  section: string;
  /** New since the previous build. */
  isNew: boolean;
  ack?: Ack;
  handled: boolean;
}

/** The owner or app filter for findings of objects with none. */
export const NONE = "(none)";

export interface Filters {
  status?: Severity | "";
  section?: string;
  check?: string;
  /** An owner, or NONE for objects without one. */
  owner?: string;
  /** An app, or NONE for objects without one. */
  app?: string;
  /** Instance (stack) id. */
  instance?: string;
  text?: string;
  /** One object's id: its findings only (from a link on another page). */
  object?: string;
  onlyNew?: boolean;
  showHandled?: boolean;

}

/** Whether the bundle can tell new findings from old: it has an earlier build to compare with
 * (one stack of a catalog has what the whole catalog has). */
export const hasPrevious = (bundle: CatalogBundle): boolean => (wholeCatalog(bundle).healthHistory?.length ?? 0) > 1;
/** When the build that "new" findings are compared with ran (the trend's point before this one). */
export function previousBuildAt(bundle: CatalogBundle): string | undefined {
  const h = wholeCatalog(bundle).healthHistory ?? [];
  return h.length > 1 ? h[h.length - 2].at : undefined;
}

type TrendPoint = NonNullable<CatalogBundle["healthHistory"]>[number];
/** The trend with its point for this build counted from `items`, the findings the page shows.
 * The build counted only its own checks; the web adds more as the catalog loads (Azure
 * diagnostics, Microsoft coverage), so the build's point said fewer than the tiles above it.
 * Acknowledged findings are counted too, as the build counted every finding. Only the point
 * written at `generatedAt` is changed: earlier builds are kept as they were. */
export function withThisBuild(trend: TrendPoint[], generatedAt: string, items: readonly Item[]): TrendPoint[] {
  const last = trend.at(-1);
  if (!last || last.at !== generatedAt) return trend;
  const critical = new Set<string>(), warning = new Set<string>();
  for (const x of items) (x.status === "critical" ? critical : warning).add(x.entity.id);
  for (const id of critical) warning.delete(id);
  return [...trend.slice(0, -1), { ...last, critical: critical.size, warning: warning.size, findings: items.length }];
}

/** The findings filters a Health tile or summary row shows: these, on the stack chosen (the
 * tiles count that stack's findings), every other filter cleared. */
export const focusFilters = (current: Filters, patch: Partial<Filters>): Filters => ({ instance: current.instance, ...patch });

/** Findings the previous build had and this one does not, on one stack (every one with none). */
export function resolvedOn(catalog: Catalog, stack?: string): NonNullable<CatalogBundle["resolvedFindings"]> {
  const all = catalog.bundle.resolvedFindings ?? [];
  return stack ? all.filter((r) => stackOf(catalog, r.id) === stack) : all;
}

export function items(entities: Entity[], bundle: CatalogBundle, acks: Map<string, Ack>, now: Date = new Date()): Item[] {
  const compare = hasPrevious(bundle);
  const out: Item[] = [];
  for (const entity of entities) {
    for (const c of entity.health?.checks ?? []) {
      if (c.status !== "warning" && c.status !== "critical") continue;
      const ack = acks.get(`${entity.id}\u0000${c.check}`);
      out.push({
        entity,
        check: c.check,
        status: c.status,
        message: c.message,
        since: c.since,
        section: sectionOf(c.check),
        isNew: compare && !!c.since && c.since === bundle.generatedAt,
        ack,
        handled: isHandled(ack, c.status, now),
      });
    }
  }
  return out;
}

/** Findings from `items` (read without acknowledgements) marked with them. Findings no
 * acknowledgement touches are kept as they are, so this is cheap to redo after each one. */
export function withAcks(raw: Item[], acks: Map<string, Ack>, now: Date = new Date()): Item[] {
  if (!acks.size) return raw;
  return raw.map((x) => {
    const ack = acks.get(`${x.entity.id}\u0000${x.check}`);
    return ack ? { ...x, ack, handled: isHandled(ack, x.status, now) } : x;
  });
}

export const ownerOf = (e: Entity): string => {
  const p = props(e);
  return e.owner ?? (typeof p.user === "string" ? p.user : "") ?? "";
};

/** `keep`: findings acknowledged during this visit ("entity\u0000check"), which stay in the
 * list showing what was done, with an Undo, until the filters change. */
// The text each finding is searched in, built once per finding rather than on every keystroke.
const haystacks = new WeakMap<Item, string>();
const haystack = (x: Item): string => {
  let h = haystacks.get(x);
  if (h === undefined) {
    // With the Splunk owner and the owning teams: the filter says it finds owners.
    h = `${x.entity.displayName ?? x.entity.name} ${x.entity.app ?? ""} ${x.message} ${checkTitle(x.check)} ${ownerOf(x.entity)} ${(x.entity.annotations?.owners ?? []).join(" ")}`.toLowerCase();
    haystacks.set(x, h);
  }
  return h;
};

export function filterItems(all: Item[], f: Filters, keep?: Set<string>): Item[] {
  const text = f.text?.trim().toLowerCase();
  return all.filter(
    (x) =>
      (f.showHandled || !x.handled || !!keep?.has(`${x.entity.id}\u0000${x.check}`)) &&
      (!f.status || x.status === f.status) &&
      (!f.section || x.section === f.section) &&
      (!f.check || x.check === f.check) &&
      (!f.owner || ownerOf(x.entity) === (f.owner === NONE ? "" : f.owner)) &&
      (!f.app || (x.entity.app ?? "") === (f.app === NONE ? "" : f.app)) &&
      (!f.instance || x.entity.instance === f.instance) &&
      (!f.object || x.entity.id === f.object) &&
      (!f.onlyNew || x.isNew) &&
      (!text ||
        haystack(x).includes(text)),
  );
}

export interface ObjectRow {
  entity: Entity;
  status: Severity;
  items: Item[];
}

const nameOf = (e: Entity) => e.displayName ?? e.name;

/** Findings in the order `objectRows` lists their objects, worst aside. */
export const byName = (list: Item[]): Item[] => sortedBy(list, (x) => nameOf(x.entity));

const named = new WeakMap<Catalog, Item[]>();

/** Every finding of a catalog in the order of byName, with no acknowledgements applied:
 * worked out once per catalog and shared by Health and Findings (a list of 100,000 takes
 * a few hundred ms to read and sort). Do not change the list. */
export function findingsByName(catalog: Catalog): Item[] {
  let list = named.get(catalog);
  if (!list) named.set(catalog, (list = byName(items(catalog.entities, catalog.bundle, new Map()))));
  return list;
}

/** findingsByName worked out while the browser is idle after loading, so the first visit to
 * Findings or Health does not wait for it. */
export function findingsLater(catalog: Catalog): Promise<void> {
  if (named.has(catalog)) return Promise.resolve();
  return runSliced(findingsSteps(catalog)).promise.then((list) => { if (!named.has(catalog)) named.set(catalog, list); });
}

/** findingsByName a step at a time: read a few thousand objects, then put in name order with
 * a sort that pauses (the same order: stable, by inOrder). */
function* findingsSteps(catalog: Catalog): Generator<void, Item[]> {
  const all: Item[] = [];
  const none = new Map();
  for (let i = 0; i < catalog.entities.length; i += 5000) {
    for (const x of items(catalog.entities.slice(i, i + 5000), catalog.bundle, none)) all.push(x);
    yield;
  }
  const keyed = all.map((x) => ({ x, name: nameOf(x.entity) }));
  return (yield* sortSteps(keyed, (a, b) => inOrder(a.name, b.name))).map((k) => k.x);
}

/** Items of one section, one row per object, worst first, then by name. `sortedByName`: the
 * items are already in name order (from `byName`), so only critical objects move up. */
export function objectRows(list: Item[], sortedByName = false): ObjectRow[] {
  // By the object itself (one per id): no string hashing for 100,000 findings.
  const by = new Map<Entity, ObjectRow>();
  for (const x of list) {
    let row = by.get(x.entity);
    if (!row) by.set(x.entity, (row = { entity: x.entity, status: "warning", items: [] }));
    row.items.push(x);
    if (x.status === "critical") row.status = "critical";
  }
  const rows = [...by.values()];
  if (sortedByName) return [...rows.filter((r) => r.status === "critical"), ...rows.filter((r) => r.status !== "critical")];
  return rows.sort((a, b) => (a.status === b.status ? 0 : a.status === "critical" ? -1 : 1) || inOrder(nameOf(a.entity), nameOf(b.entity)));
}

export interface CheckCount {
  check: string;
  section: string;
  critical: number;
  warning: number;
}

/** Findings per check, most first. */
export function checkCounts(list: Item[]): CheckCount[] {
  const by = new Map<string, CheckCount>();
  for (const x of list) {
    const c = by.get(x.check) ?? { check: x.check, section: x.section, critical: 0, warning: 0 };
    c[x.status] += 1;
    by.set(x.check, c);
  }
  // Checks with critical findings first, then by how many findings.
  return [...by.values()].sort((a, b) => b.critical - a.critical || b.critical + b.warning - (a.critical + a.warning) || inOrder(checkTitle(a.check), checkTitle(b.check)));
}

export interface GroupRow {
  key: string;
  objects: number;
  critical: number;
  warning: number;
  newFindings: number;
  /** Most common checks, for the summary. */
  top: string[];
}

/** Who needs to act: findings per owner (or per app). */
export function groupRows(list: Item[], by: "owner" | "app"): GroupRow[] {
  const groups = new Map<string, { objects: Set<string>; critical: number; warning: number; newFindings: number; checks: Map<string, number> }>();
  for (const x of list) {
    const key = (by === "owner" ? ownerOf(x.entity) : x.entity.app) || "";
    const g = groups.get(key) ?? { objects: new Set(), critical: 0, warning: 0, newFindings: 0, checks: new Map() };
    g.objects.add(x.entity.id);
    g[x.status] += 1;
    if (x.isNew) g.newFindings += 1;
    g.checks.set(x.check, (g.checks.get(x.check) ?? 0) + 1);
    groups.set(key, g);
  }
  return [...groups.entries()]
    .map(([key, g]) => ({
      key,
      objects: g.objects.size,
      critical: g.critical,
      warning: g.warning,
      newFindings: g.newFindings,
      top: [...g.checks.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([c, n]) => `${checkTitle(c)} (${n})`),
    }))
    .sort((a, b) => b.critical - a.critical || b.critical + b.warning - (a.critical + a.warning) || inOrder(a.key, b.key));
}

// --- thresholds ---------------------------------------------------------------------------

/** The thresholds a build uses unless told otherwise (ingestion health.py thresholds()). */
export const DEFAULT_THRESHOLDS: Record<string, number> = {
  staleWarningHours: 24,
  staleCriticalHours: 168,
  volumeLowRatio: 0.3,
  volumeHighRatio: 3.0,
  delayWarningSecs: 600,
  delayCriticalSecs: 3600,
  skipWarningRatio: 0.1,
  skipCriticalRatio: 0.5,
  skipPriorityWarningRatio: 0.01,
  skipPriorityCriticalRatio: 0.1,
  runtimeWarningSecs: 300,
  lagWarningSecs: 60,
  lagMaxWarningSecs: 300,
  deferredWarningRatio: 0.1,
  busyMinuteMin: 10,
  neverFindsMinRuns: 7,
  forwarderSilentHours: 0.25,
  tokenExpiryWarningDays: 14,
  tokenStaleDays: 90,
  summaryUnusedDays: 30,
  retentionSizeRatio: 0.9,
  retentionKeptCriticalRatio: 0.1,
  truncatedCriticalRatio: 0.01,
  alertNoisyPerDay: 24,
  alertSpikeRatio: 3,
  alertSpikeMinFires: 10,
  alertSilentDays: 2,
  alertSilentRegularRatio: 0.8,
  lookbackSlackSecs: 86400,
  riskNoisyPerDay: 1000,
  splunkbaseStaleDays: 3,
  importStaleDays: 7,
  inactiveUserDays: 90,
  futureCriticalSecs: 86400,
  summaryBehindHours: 6,
  summaryCompleteWarning: 95,
  lookupLargeMB: 25,
  licenseWarningRatio: 0.9,
  parsingMinEventsPerDay: 1000,
  queueBlockedWarningRatio: 0.05,
  queueBlockedCriticalRatio: 0.1,
  dataGapHours: 3,
  dataGapRegularRatio: 0.8,
  windowOverlapFactor: 3,
  dispatchTtlLongSecs: 86400,
  dispatchTtlMinRunsPerDay: 24,
  supportEndsWarningDays: 180,
  deploymentServerMaxClients: 25000,
};

const hours = (h: number) => (h % 24 === 0 && h >= 48 ? `${h / 24} days` : h === 1 ? "1 hour" : `${h} hours`);
const pct = (r: number) => `${Math.round(r * 100)}%`;
const mins = (s: number) => (s % 60 === 0 ? `${s / 60} minutes` : `${s} seconds`);

/** The thresholds in a sentence: from the build's health report, or the defaults for older catalogs. */
export function thresholdText(t: Record<string, number> | undefined): string {
  const v = { ...DEFAULT_THRESHOLDS, ...(t ?? {}) };
  return [
    `stale after ${hours(v.staleWarningHours)} (critical after ${hours(v.staleCriticalHours)})`,
    `volume below ${pct(v.volumeLowRatio)} or above ${pct(v.volumeHighRatio)} of the usual day`,
    `ingestion more than ${mins(v.delayWarningSecs)} behind`,
    `more than ${pct(v.skipWarningRatio)} of scheduled runs skipped`,
    `scheduled runs starting more than ${v.lagWarningSecs} seconds late on average`,
    `${v.busyMinuteMin} or more searches starting in the same minute`,
    `alerts firing more than ${v.alertNoisyPerDay} times a day`,
    `tokens expiring within ${v.tokenExpiryWarningDays} days or unused for ${v.tokenStaleDays}`,
    `users with high-risk roles idle for ${v.inactiveUserDays} days`,
    `lookup files over ${v.lookupLargeMB} MB`,
  ].join(", ");
}

// --- series -----------------------------------------------------------------------------

// problemSeries and alertSeries are in healthSeries.ts (the object page needs them).
export { alertSeries, problemSeries } from "./healthSeries";

// --- cleanup --------------------------------------------------------------------------

/** Objects that refer to this one (dependents), from the catalog's edges. */
export const DEPENDENT_EDGES = new Set(["uses", "reads", "feeds", "writes", "drillsInto"]);

/** Size on disk an unused index would free, in MB. */
export function reclaimableMB(e: Entity): number | undefined {
  if (e.type !== "index") return undefined;
  const mb = (props(e).observed as Record<string, unknown> | undefined)?.currentDBSizeMB;
  return typeof mb === "number" && mb > 0 ? mb : undefined;
}

export function sizeText(mb: number): string {
  if (mb >= 1024 * 1024) return `${(mb / 1024 / 1024).toFixed(1)} TB`;
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  return `${Math.round(mb).toLocaleString()} MB`;
}

// daysAgo is in healthSeries.ts (Home needs it), re-exported for the pages that use it here.
export { daysAgo };

/** "3 days ago", "today": how long since an ISO time, in calendar days. */
export function ago(iso: string | undefined, now: Date = new Date()): string {
  if (!iso) return "";
  const days = daysAgo(iso, now);
  if (Number.isNaN(days)) return "";
  if (days <= 0) return "today";
  if (days === 1) return "yesterday";
  if (days < 60) return `${days} days ago`;
  if (days < 730) return `${Math.round(days / 30)} months ago`;
  return `${Math.round(days / 365)} years ago`;
}

/** Splunk-authored and product apps (as the build judges "built-in" for cleanup). */
export function builtinApps(entities: Entity[]): Set<string> {
  return new Set(
    entities
      .filter((e) => {
        if (e.type !== "app") return false;
        const p = props(e);
        return String(p.author ?? "").toLowerCase().includes("splunk") || !!p.builtin || (e.product !== undefined && e.product !== "splunk");
      })
      .map((e) => e.name),
  );
}

/** Kinds of object it makes sense to delete when they are disabled. */
export const CLEANUP_TYPES = new Set([
  "savedSearch", "correlationSearch", "dashboard", "macro", "lookup", "eventtype", "tag", "dataModel",
  "kvCollection", "input", "authToken", "index", "transform", "fieldExtraction", "workflowAction", "scheduledView",
]);
