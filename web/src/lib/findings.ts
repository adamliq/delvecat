/**
 * Findings: every health check of every object in one list, most severe first. The
 * checks are computed at build time (ingestion health.py); this only flattens them.
 */
import type { Entity } from "../generated/catalog";
import { typeGroup } from "./labels";
import { inOrder } from "./order";

export interface Finding {
  entity: Entity;
  check: string;
  status: "warning" | "critical";
  message: string;
}

/** What each check is about, in words (unknown ones fall back to their id). */
export const CHECK_TITLES: Record<string, string> = {
  freshness: "No recent data",
  volume: "Unusual volume",
  ingestDelay: "Ingestion delay",
  parsing: "Parsing warnings",
  truncated: "Events truncated",
  timestampFallback: "Timestamps not found",
  eventBreaking: "Events cut at the line merge limit",
  parsingSettings: "Busy sourcetype without parsing rules",
  unconfiguredSourcetype: "Sourcetype name Splunk made up",
  nullQueued: "Every event thrown away",
  queueBlocked: "Blocked queues",
  dataGaps: "Gaps in hourly data",
  defaultIndex: "Data in the default index",
  sourcetypeUnmapped: "Data with no CIM tags",
  azureToMain: "Azure data in the main index",
  diskIngestMismatch: "Disk does not match ingest",
  outputInsecure: "Forwarding without TLS, acknowledgement or certificate checks",
  inputSslWeak: "Receiving over SSL without client certificates or with old TLS",
  inputSkipsData: "Input set to skip data (followTail, current_only)",
  winEventAdLookup: "Windows event log input looking up Active Directory",
  outputDropsEvents: "Forwarding that drops events when the queue is full",
  duplicateMonitor: "Monitor inputs reading the same files",
  indexUnread: "Index nothing reads",
  azureEventHub: "Azure logs no Event Hub input reads",
  msLogGap: "Microsoft cloud logs not collected",
  addOnErrors: "Microsoft add-on errors",
  skipped: "Skipped scheduled runs",
  failed: "Failed scheduled runs",
  runtime: "Long run time",
  lagged: "Scheduled runs start late",
  coverageGap: "Gaps between what runs search",
  lateData: "Late events never searched",
  busyMinute: "Starts in a crowded minute",
  deferred: "Runs put off by the scheduler",
  realtimeScheduled: "Real-time scheduled search",
  allTime: "Searches all time",
  neverFinds: "Alert never finds anything",
  remoteDispatch: "Run failed on another cluster member",
  notRunning: "Scheduled but not running",
  fewerRuns: "Runs fewer times than scheduled",
  windowOverlap: "Time range many times the schedule",
  alertNoAction: "Alert with no action",
  metricAlertIndexMissing: "Metric alert reads a missing metric index",
  metricAlertNoData: "Metric alert's index receives no data",
  metricAlertNoAction: "Metric alert with no action",
  metricAlertDisabled: "Metric alert disabled",
  riskNoObject: "Risk action with no risk object",
  notableTitleOther: "Finding title names another detection",
  descriptionCopied: "Description copied from another detection",
  filterDropsAll: "Filter macro drops everything",
  noisyUntuned: "Noisy and never tuned",
  riskNoScore: "Risk object with no score",
  drilldownTokenNotOutput: "Drilldown token the search does not output",
  artifactFieldNotOutput: "Artifact field the search does not output",
  drilldownBroken: "Drilldown uses something missing or disabled",
  drilldownNoTime: "Drilldown with no time range",
  riskFieldNotOutput: "Risk field the search does not output",
  riskNotSurfaced: "Risk no incident rule reads",
  riskModelUnaccelerated: "Risk data model not accelerated",
  riskRetentionShort: "Risk index kept less than incident rules look back",
  riskRuleSilent: "Risk rule makes no risk events",
  riskRuleNoisy: "Risk rule makes too many risk events",
  riskFactorNoSource: "Risk factor tests asset or identity fields with no source",
  riskFactorTypeUnused: "Risk factor for an object type no search makes",
  riskFactorOverlap: "Risk factors that overlap",
  alertActionFailed: "Alert action failed",
  lookupErrors: "Runs failed on a lookup",
  scriptErrors: "Input script errors",
  serverDown: "Splunk server down or not searchable",
  clusterFactorsNotMet: "Cluster replication or search factor not met",
  peerVersionSkew: "Cluster peers on different versions",
  serverHealth: "splunkd health of a peer or member",
  fileErrors: "Files an input could not read",
  lookupMissingFile: "Lookup file missing",
  automaticLookupMissing: "Automatic lookup's definition missing",
  mltkModelMissing: "MLTK model missing",
  mltkModelStale: "MLTK model no longer retrained",
  duplicateScheduled: "Duplicate scheduled search",
  costlySpl: "Costly SPL",
  resultsUnread: "Results nothing reads",
  usesDisabledSearch: "Loads a disabled saved search",
  dispatchTtlLong: "Results kept long",
  silent: "Forwarder silent",
  phoneHome: "Deployment client not phoning home",
  clientAppOutdated: "Client runs an older copy of a deployment app",
  deployment: "App deployment failed",
  deploymentAppUnused: "Deployment app nothing deploys",
  serverClassNoClients: "Server class that matches no client",
  versionEndOfSupport: "Splunk release out of support (or soon)",
  deploymentAppWorkload: "Deployment app not meant for forwarders",
  scriptMissing: "Scripted input whose script is missing",
  relay: "Second-tier deployment server sent apps to enable",
  ldapTls: "LDAP without SSL or certificate check",
  authGroupRole: "Group mapped to a missing role",
  authGroupNotFound: "Mapped group not found in LDAP",
  streamMissing: "Stream group names a missing stream",
  streamExpired: "Expired Stream capture",
  streamNoData: "Stream with no data",
  streamsNotArriving: "Stream sensor not sending its streams",
  pipelineNotApplied: "Pipeline not applied",
  catalogDatasetUnhealthy: "Catalogued dataset not found or not healthy",
  eaSourceStale: "Exposure Analytics source past its compliance window",
  soarWebhookOpen: "SOAR webhook open without authentication",
  soarLabelNoPlaybook: "SOAR label with no active playbook",
  soarMissingRef: "Playbook names something SOAR lacks",
  soarAssetDisabled: "Playbook uses a disabled or unreachable asset",
  soarAssetUnused: "SOAR asset nothing uses",
  soarAppMissing: "Playbook uses a missing or disabled app",
  soarPython2: "SOAR code on Python 2",
  soarPlaybookContradiction: "Input playbook with labels or trigger",
  soarPlaybookIdle: "Active playbook did not run",
  soarPlaybookFailing: "Playbook runs failing",
  soarLabelIdle: "SOAR label with no events",
  federatedUnreachable: "Federated provider not reachable",
  federatedNoProvider: "Federated index without a working provider",
  pipelineNotRunning: "Pipeline not running on a processor",
  dbMissing: "DB Connect identity or connection missing",
  dbFailed: "DB Connect runs failed",
  dbNotRunning: "DB Connect job not running",
  hecOff: "HTTP Event Collector off",
  hecRejected: "HEC requests rejected",
  hecErrors: "HEC errors",
  hecIndexMissing: "HEC token sends to a missing index",
  hecDisabledInUse: "Disabled HEC token still used",
  alertNoisy: "Noisy alert",
  alertVolumeChange: "Alert fired far more than usual",
  alertWentSilent: "Steady alert stopped firing",
  lookbackBeyondData: "Looks back further than its data is kept",
  ownerCannotSearch: "Owner may not search what it reads",
  ownerTimeWindowShort: "Time range longer than its owner may search",
  tokenExpired: "Token expired",
  tokenExpiring: "Token expiring soon",
  tokenNoExpiry: "Token never expires",
  tokenStale: "Token unused",
  tokenNoOwner: "Token without a user",
  retentionBySize: "Losing data by size",
  routeToMissingIndex: "Routing to a missing index",
  summaryError: "Acceleration build failed",
  summaryUnused: "Acceleration not used",
  summaryBehind: "Acceleration behind its data",
  summaryLeftBehind: "Summary left after acceleration was turned off",
  searchHeadIndexes: "Search head indexes locally",
  blindSearch: "Search can't see its data",
  summariesOnlyUnaccelerated: "summariesonly on an unaccelerated data model",
  python2: "Asks for Python 2",
  indexUnwritten: "Empty index something writes to or reads",
  inactivePrivileged: "Idle user with high-risk capabilities",
  futureEvents: "Events stamped in the future",
  splunkdHealth: "splunkd health report",
  license: "License warnings or quota",
  kvStore: "KV store not ready",
  linksToMissingPage: "Links to a page that is not here",
  kvStoreNotMigrated: "KV store not moved to PostgreSQL",
  defaultCertificate: "Splunk's default certificate in use",
  lookupLarge: "Lookup file too large",
  riskyCommand: "Runs a risky command",
  sensitiveRestEndpoint: "Reads a sensitive REST endpoint",
  secretInSearch: "Credential written in the search",
  fieldFilterOnBuilder: "Field filter limits the catalog build",
  workloadPoolMissing: "Workload pool not found",
  workloadRulePoolMissing: "Workload rule's pool not found",
  workloadManagementOff: "Workload management off, pools in use",
  workloadAbortsDetections: "Workload rule aborts detections",
  riskyCapability: "Role grants high-risk capabilities",
  orphaned: "Owner no longer exists",
  suppressionExpired: "Suppression ended",
  suppressesWholeDetection: "Suppression hides a whole detection",
  appUpdate: "Newer version on Splunkbase",
  appArchived: "Archived on Splunkbase",
  splunkbaseStale: "Splunkbase catalogue not refreshed",
  importStale: "Imported stack not refreshed",
  rsyslogRuleShadowed: "rsyslog rule that never gets its messages",
  rsyslogRegex: "rsyslog regex that matches more than meant",
  rsyslogPathFromMessage: "rsyslog file name taken from the message",
  rsyslogFileMode: "rsyslog log files open to every local user",
  rsyslogTemplateMissing: "rsyslog rule using a template not defined before it",
  rsyslogFilterInvalid: "rsyslog filter with an unknown compare operation",
  rsyslogNoStop: "rsyslog messages kept twice",
  rsyslogNotRead: "rsyslog files no input reads",
  rsyslogHostSegment: "rsyslog files indexed with the wrong host",
};

export const checkTitle = (check: string): string => CHECK_TITLES[check] ?? check;

/** @internal Exported for its tests: production code does not call it (knip --production). */
export function findings(entities: Entity[]): Finding[] {
  const out: Finding[] = [];
  for (const entity of entities) {
    for (const c of entity.health?.checks ?? []) {
      if (c.status !== "warning" && c.status !== "critical") continue;
      out.push({ entity, check: c.check, status: c.status, message: c.message });
    }
  }
  return sortFindings(out);
}

/**
 * How many findings there are, without listing and sorting them.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function countFindings(entities: Entity[]): number {
  let n = 0;
  for (const entity of entities) for (const c of entity.health?.checks ?? []) if (c.status === "warning" || c.status === "critical") n += 1;
  return n;
}

/** The menu's counts (findings, and objects in a critical state), yielding every 50,000
 * objects: useSliced, so they do not hold up the first page drawn. */
export function* menuCountSteps(entities: Entity[]): Generator<void, { findings: number; critical: number }> {
  let findings = 0, critical = 0;
  for (let i = 0; i < entities.length; i++) {
    const h = entities[i].health;
    if (h) {
      if (h.status === "critical") critical++;
      for (const c of h.checks ?? []) if (c.status === "warning" || c.status === "critical") findings++;
    }
    if (i % 50_000 === 49_999) yield;
  }
  return { findings, critical };
}

/** Most severe first, then by finding, then by object. Each finding's title is ranked once
 * (there are few checks), so a list of 160,000 compares numbers and names only.
 * ``inNameOrder``: the list is already in object-name order (findingsByName), so findings
 * are only put in their severity and title groups, in one pass and with no comparing. */
export function sortFindings<T extends Finding>(list: readonly T[], inNameOrder = false): T[] {
  const titles = [...new Set(list.map((x) => x.check))].sort((a, b) => inOrder(checkTitle(a), checkTitle(b)));
  const titleRank = new Map(titles.map((c, i) => [c, i]));
  const rank = (x: T) => (x.status === "critical" ? 0 : 1) * titles.length + titleRank.get(x.check)!;
  if (inNameOrder) {
    const groups: T[][] = Array.from({ length: titles.length * 2 }, () => []);
    for (const x of list) groups[rank(x)].push(x);
    return groups.flat();
  }
  const keyed = list.map((x) => ({ x, k: rank(x), name: x.entity.displayName ?? x.entity.name }));
  keyed.sort((a, b) => a.k - b.k || inOrder(a.name, b.name));
  return keyed.map((y) => y.x);
}

/** Everyone a finding's object belongs to: the owners annotated in the catalog, else its Splunk owner. */
export const findingOwners = (e: Entity): string[] => (e.annotations?.owners?.length ? e.annotations.owners : e.owner ? [e.owner] : []);

/** The teams the catalog's annotations name as owning it (not Splunk's owner). */
export const findingTeams = (e: Entity): string[] => e.annotations?.owners ?? [];
/** The Splunk user that owns it. */
export const splunkOwner = (e: Entity): string => e.owner ?? "";

/** Filter value for objects without an owner. */
export const NO_OWNER = "(none)";

export interface FindingFilters {
  status?: string;
  check?: string;
  /** Object type group (Searches, Data, ...). */
  area?: string;
  /** An app, or NO_OWNER for objects in none. */
  app?: string;
  /** An owner (annotated team, else Splunk owner), or NO_OWNER: the older, combined filter. */
  owner?: string;
  /** A Splunk owner (user), or NO_OWNER. */
  splunkOwner?: string;
  /** An owning team from the catalog's annotations, or NO_OWNER. */
  team?: string;
  /** Instance (stack) id. */
  instance?: string;
  text?: string;
}

// The text each finding is searched in: built once per finding, not on every keystroke.
const haystacks = new WeakMap<Finding, string>();
const haystack = (x: Finding): string => {
  let h = haystacks.get(x);
  if (h === undefined) {
    h = [x.message, checkTitle(x.check), x.entity.name, x.entity.displayName, x.entity.app, ...findingOwners(x.entity)]
      .filter(Boolean).join("\n").toLowerCase();
    haystacks.set(x, h);
  }
  return h;
};

/** Works out the text each finding is searched in, a slice at a time (yielding), so the
 * first letter typed in the filter does not do it for every finding at once. */
export function* prepareFindingText(list: readonly Finding[]): Generator<void, void> {
  for (let i = 0; i < list.length; i++) {
    haystack(list[i]);
    if (i % 5000 === 4999) yield;
  }
}

export function filterFindings<T extends Finding>(all: T[], f: FindingFilters): T[] {
  const text = f.text?.trim().toLowerCase();
  return all.filter(
    (x) =>
      (!f.status || x.status === f.status) &&
      (!f.check || x.check === f.check) &&
      (!f.area || typeGroup(x.entity.type) === f.area) &&
      (!f.app || (x.entity.app ?? "") === (f.app === NO_OWNER ? "" : f.app)) &&
      (!f.instance || x.entity.instance === f.instance) &&
      (!f.owner || (f.owner === NO_OWNER ? !findingOwners(x.entity).length : findingOwners(x.entity).includes(f.owner))) &&
      (!f.splunkOwner || splunkOwner(x.entity) === (f.splunkOwner === NO_OWNER ? "" : f.splunkOwner)) &&
      (!f.team || (f.team === NO_OWNER ? !findingTeams(x.entity).length : findingTeams(x.entity).includes(f.team))) &&
      (!text || haystack(x).includes(text)),
  );
}
