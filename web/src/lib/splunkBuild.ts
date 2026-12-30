/**
 * Building the catalog from the Splunk app's Build page: dispatches `| delvecatbuild` as a
 * search job with the viewer's session and follows it through the "build" status
 * document the command keeps in the app's collection.
 */
import type { Instance } from "../generated/catalog";
import { APP, COLLECTION, splunkdUrl } from "./splunkSource";

export interface Part {
  id: string;
  label: string;
  /** Runs Splunk searches (time-limited), rather than only reading configuration. */
  searches?: boolean;
  /** Slow on a large Splunk. */
  slow?: boolean;
  /** Other parts it needs, selected with it. */
  needs?: string[];
  /** Reads files of the machine the build runs on (not Splunk's REST API). */
  files?: boolean;
}

export interface PartGroup {
  name: string;
  parts: Part[];
}

/**
 * Every part a build can run, as `| delvecatbuild parts=...` names them (the ingestion's
 * splunk.EXTRACTORS and inapp.PRODUCTS; a test there checks this list matches).
 */
export const PART_GROUPS: PartGroup[] = [
  {
    name: "Platform",
    parts: [
      { id: "serverInfo", label: "Server information" },
      { id: "servers", label: "Splunk servers this one reaches (search peers, cluster and license peers: roles, version, resources, state)" },
      { id: "apps", label: "Apps" },
      { id: "users", label: "Users" },
      { id: "roles", label: "Roles" },
      { id: "authGroups", label: "LDAP strategies, SAML configuration, and their group mappings to roles" },
      { id: "capabilities", label: "Capabilities (what roles may do)", needs: ["roles"] },
      { id: "authTokens", label: "Authentication tokens (never their values)" },
      { id: "restExposure", label: "REST definitions (restmap.conf) and Splunk Web exposure rules (web.conf expose)" },
      { id: "aiAssistant", label: "Splunk AI Assistant settings (versions, features switched on, context sources)" },
      { id: "workloads", label: "Workload management: pools, rules and whether it is on (Splunk Enterprise; skipped on Splunk Cloud)" },
    ],
  },
  {
    name: "Data",
    parts: [
      { id: "indexes", label: "Indexes" },
      { id: "sourcetypes", label: "Sourcetype definitions" },
      { id: "inventory", label: "Data inventory (sourcetypes per index)", searches: true },
      { id: "hosts", label: "Hosts", searches: true },
      { id: "hostSourcetypes", label: "Which hosts send which sourcetypes", searches: true, needs: ["inventory", "hosts"] },
      { id: "sources", label: "Sources", searches: true },
      { id: "streams", label: "Which index, sourcetype, source and host each input's events carry (confirms input links)", searches: true, needs: ["sources"] },
      { id: "inputs", label: "Inputs" },
      { id: "otherInputs", label: "Batch, Windows and other inputs (inputs.conf)" },
      { id: "modularInputs", label: "Modular inputs (add-ons)" },
      { id: "microsoftAccounts", label: "Microsoft add-on accounts and tenants (never secrets)" },
      { id: "forwarders", label: "Forwarders", searches: true },
      { id: "outputs", label: "Forwarding outputs (outputs.conf)" },
      { id: "rsyslog", label: "rsyslog configuration (this machine's own /etc/rsyslog.conf and /etc/rsyslog.d files)", files: true },
      { id: "acsAllowlists", label: "Splunk Cloud IP allow lists (reads ACS as you; makes a 5-minute token for your account and deletes it)" },
      { id: "federated", label: "Federated search (providers, federated indexes)" },
      { id: "fields", label: "Discover fields by sampling events", searches: true, slow: true, needs: ["inventory"] },
    ],
  },
  {
    name: "Knowledge objects",
    parts: [
      { id: "savedSearches", label: "Saved searches and alerts" },
      { id: "metricAlerts", label: "Streaming metric alerts (metric_alerts.conf: indexes, condition, trigger; actions by name only)" },
      { id: "dashboards", label: "Dashboards" },
      { id: "scheduledViews", label: "Scheduled views (dashboard PDFs by email)" },
      { id: "macros", label: "Macros" },
      { id: "searchCommands", label: "Custom search commands" },
      { id: "eventtypes", label: "Event types" },
      { id: "tags", label: "Tags" },
      { id: "fieldExtractions", label: "Field extractions" },
      { id: "fieldAliases", label: "Field aliases" },
      { id: "calculatedFields", label: "Calculated fields" },
      { id: "automaticLookups", label: "Automatic lookups" },
      { id: "transforms", label: "Transforms" },
      { id: "indexTimeRules", label: "Index-time routing, filtering and masking (incl. Ingest Actions rulesets)", needs: ["transforms"] },
      { id: "sourcetypeRenames", label: "Sourcetype renames" },
      { id: "fieldFilters", label: "Field filters (Splunk 9.4+)" },
      { id: "fieldDefinitions", label: "Indexed field settings (fields.conf)" },
      { id: "lookupFiles", label: "Lookup files" },
      { id: "lookupDefinitions", label: "Lookup definitions" },
      { id: "mltkModels", label: "MLTK models (names, app, owner, algorithm; never the model files)" },
      { id: "kvCollections", label: "KV store collections" },
      { id: "dataModels", label: "Data models" },
      { id: "accelerationSummaries", label: "Acceleration summaries (data models, reports)" },
      { id: "alertActions", label: "Alert actions" },
      { id: "workflowActions", label: "Workflow actions" },
      { id: "navigation", label: "App navigation menus" },
      { id: "timeRanges", label: "Time range presets" },
      { id: "panels", label: "Prebuilt dashboard panels" },
      { id: "visualizations", label: "Visualizations" },
      { id: "multikv", label: "Multikv table rules" },
      { id: "segmenters", label: "Segmenters" },
      { id: "spl2", label: "SPL2 modules, datasets and connections (Splunk 10+)" },
      { id: "dataManagementCatalog", label: "Data Management catalog (Splunk Cloud)" },
    ],
  },
  {
    name: "Usage and health",
    parts: [
      { id: "usageSavedSearches", label: "Scheduled search runs", searches: true },
      { id: "usageRisk", label: "Risk events per search (counts and scores only)", searches: true },
      { id: "usageCertificates", label: "Hosts on Splunk's default certificate (host names and counts only)", searches: true },
      { id: "usageAdhocSearches", label: "Ad-hoc searches", searches: true, slow: true },
      { id: "usageUsers", label: "User activity", searches: true },
      { id: "usageDashboardViews", label: "Dashboard views", searches: true },
      { id: "healthPlatform", label: "Platform health (splunkd health report, license, KV store)" },
      { id: "healthScheduler", label: "Scheduler health", searches: true },
      { id: "healthLicense", label: "License usage", searches: true },
      { id: "healthDailyVolume", label: "Daily volume", searches: true },
      { id: "healthIngestDelay", label: "Ingestion delay", searches: true },
      { id: "healthParsing", label: "Parsing warnings (timestamps, line breaking, truncation)", searches: true },
      { id: "healthQueues", label: "Blocked queues (forwarders and indexers)", searches: true },
      { id: "healthDataGaps", label: "Hourly gaps in data", searches: true },
      { id: "healthAlertActions", label: "Failed alert actions", searches: true },
      { id: "healthLookupErrors", label: "Lookup errors in scheduled runs (names and counts only)", searches: true },
      { id: "healthScriptErrors", label: "Scripted and modular input errors (script names and counts only)", searches: true },
      { id: "healthMicrosoftAddOnErrors", label: "Microsoft add-on errors: authentication, permission, throttling, Event Hub (kinds and counts only)", searches: true },
      { id: "healthEventHubData", label: "Events per Azure event hub, by the source Event Hub inputs give them (counts per day only)", searches: true },
      { id: "healthFileErrors", label: "Files monitor inputs could not read (per input; file names are not kept)", searches: true },
      { id: "usageHec", label: "HTTP Event Collector token use", searches: true },
      { id: "usageRestApi", label: "REST API calls per endpoint (counts only, never who called)", searches: true },
      { id: "usageAlerts", label: "Fired alerts", searches: true },
    ],
  },
  {
    name: "Products",
    parts: [
      { id: "enterpriseSecurity", label: "Enterprise Security (incl. suppressions, review statuses, ES 8 automation and queues)" },
      { id: "soar", label: "SOAR through Enterprise Security (apps, assets and their settings, playbooks)" },
      { id: "dbConnect", label: "DB Connect (incl. run status of inputs and outputs)", searches: true },
      { id: "stream", label: "Stream" },
      { id: "deploymentServer", label: "Deployment Server" },
      { id: "exposureAnalytics", label: "Exposure Analytics data sources (ES 8: inventories fed, priorities, compliance window, health)", searches: true },
      { id: "splunkbase", label: "Splunkbase versions of installed apps (Splunkbase Version Catalog app)" },
    ],
  },
];

export const ALL_PARTS: string[] = PART_GROUPS.flatMap((g) => g.parts.map((p) => p.id));
/** Parts a build runs only when they are ticked: the slow field discovery, rsyslog (it reads
 * local files), and the Splunk Cloud IP allow lists (they make a short-lived token). */
export const OPTIONAL_PARTS: string[] = ["fields", "rsyslog", "acsAllowlists"];
/** What a build runs unless told otherwise: everything but the optional parts. */
export const DEFAULT_PARTS: string[] = ALL_PARTS.filter((id) => !OPTIONAL_PARTS.includes(id));
export const DEFAULT_SEARCH_TIMEOUT = 300;

/** Add what the chosen parts need (field discovery needs the data inventory). */
export function withNeeds(parts: string[]): string[] {
  const all = PART_GROUPS.flatMap((g) => g.parts);
  const out = new Set(parts);
  for (const p of all) if (out.has(p.id)) for (const n of p.needs ?? []) out.add(n);
  return ALL_PARTS.filter((id) => out.has(id));
}

const INDEX_NAME = /^[A-Za-z0-9_*-]+$/;

/** "web, app_* ,web" -> ["web", "app_*"]. */
export function parseIndexList(text: string): string[] {
  return [...new Set(text.split(",").map((s) => s.trim()).filter(Boolean))];
}

/** Index names that are not valid (letters, digits, _ - and * only). */
export function invalidIndexes(text: string): string[] {
  return parseIndexList(text).filter((n) => !INDEX_NAME.test(n));
}

/** The rsyslog files the Splunk app reads when none are named. */
export const DEFAULT_RSYSLOG_PATH = "/etc/rsyslog.d/remote.conf";
/** The rsyslog files a build in the Splunk app may read: /etc/rsyslog.conf and
 * /etc/rsyslog.d/<name>.conf, with * allowed in the name (the ingestion's RSYSLOG_PATH, which
 * the app's delvecatbuild command checks again; a test there keeps the two the same). */
export const RSYSLOG_PATH = /^\/etc\/rsyslog(?:\.conf|\.d\/[A-Za-z0-9_.*-]+\.conf)$/;
/** rsyslog files one build reads at most. */
export const MAX_RSYSLOG_FILES = 50;

/** "/etc/rsyslog.conf, /etc/rsyslog.d/*.conf ,/etc/rsyslog.conf" -> the two files, in order. */
export function parseRsyslogPaths(text: string): string[] {
  return [...new Set(text.split(",").map((s) => s.trim()).filter(Boolean))];
}

/** The rsyslog files named that the app may not read (not /etc/rsyslog.conf or
 * /etc/rsyslog.d/<name>.conf). */
export function invalidRsyslogPaths(text: string): string[] {
  return parseRsyslogPaths(text).filter((p) => !RSYSLOG_PATH.test(p));
}

/** Why the rsyslog files to read cannot be used, or "" when they can (empty means the default
 * file). Only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf, at most 50 of them. */
/** Why a Splunk Cloud stack name cannot be used (DNS labels joined by dots); "" when it can, or is empty. */
export function acsStackProblem(text: string): string {
  const t = text.trim().toLowerCase();
  if (!t) return "";
  return t.length <= 253 && t.split(".").every((p) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))
    ? ""
    : "Not a stack name: letters, digits and hyphens, parts joined by dots (the name in https://<stack>.splunkcloud.com).";
}

export function rsyslogPathsProblem(text: string): string {
  const paths = parseRsyslogPaths(text);
  const bad = invalidRsyslogPaths(text);
  if (bad.length) return `Not files the app may read: ${bad.join(", ")}. Only /etc/rsyslog.conf and /etc/rsyslog.d/<name>.conf (* allowed in the name).`;
  if (paths.length > MAX_RSYSLOG_FILES) return `At most ${MAX_RSYSLOG_FILES} files, not ${paths.length}.`;
  return "";
}

/** An index name as the app's endpoints accept one (1 to 80 characters), for importindex. */
const IMPORT_INDEX = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$/;
export const isImportIndex = (name: string) => IMPORT_INDEX.test(name);

/** "es-sh, idx.example.com ,es-sh" -> ["es-sh", "idx.example.com"]. */
export function parseHostList(text: string): string[] {
  return [...new Set(text.split(",").map((s) => s.trim()).filter(Boolean))];
}

/** Host names that are not valid (letters, digits, dots, - and _ only). */
export function invalidHosts(text: string): string[] {
  return parseHostList(text).filter((h) => !isHostName(h));
}

/** Redaction as the build takes it: none or internal, nothing else. */
export const redactOption = (value: unknown): BuildOptions["redact"] => (value === "internal" ? "internal" : "none");

import { delvecatIdentity, isHostName, type DelvecatRole } from "./delvecatIdentity";
export { delvecatIdentity, isHostName, type DelvecatRole };

export interface BuildOptions {
  /** Part ids to run (see PART_GROUPS). */
  parts: string[];
  /** Seconds a single search may run before it is cancelled; 0 for no limit. */
  searchTimeout: number;
  /** Field discovery only in these indexes: comma-separated, * wildcards; empty for all. */
  fieldIndexes?: string;
  /** The rsyslog files the rsyslog part reads: comma-separated; empty for the default file. */
  rsyslogPaths?: string;
  /** The Splunk Cloud stack name ACS knows this one by (acsAllowlists part); empty to work it out. */
  acsStack?: string;
  redact: "none" | "internal";
  instance: string;
  instanceName: string;
  /** This Delvecat's role: master (other stacks send their catalogs to it) or slave (it
   * sends its catalog to a master); empty for neither. Shown in the top bar. */
  delvecatRole?: DelvecatRole | "";
  /** The host name shown with the role in the top bar. */
  hostName?: string;
  webUrl?: string;
  /** Publish even if much smaller than the current catalog. */
  replaceSmaller?: boolean;
  /** Refresh the stacks imported from this index (other stacks send their catalogs
   * there) with their newest copy, from the same host only. */
  importIndex?: string;
  /** With importIndex: also import the stacks not in the catalog yet sent there. Unset:
   * as importHosts says (older options). */
  importNew?: boolean;
  /** With importNew: only from these hosts (comma-separated, as the copies' host field
   * says them); empty for any. */
  importHosts?: string;
  /** With importIndex: the size limits for copies read from the index (CopyLimits). */
  maxParts?: number;
  maxSizeMb?: number;
}

/** The size limits for copies read from the exchange index, as | delvecatbuild and
 * | delvecatimport take them (maxparts=, maxsize= in MB). Unset: the commands' defaults. */
export interface CopyLimits {
  maxParts?: number;
  maxSizeMb?: number;
}
export const DEFAULT_MAX_PARTS = 8192;
export const DEFAULT_MAX_SIZE_MB = 1500;
const LIMITS = [
  { key: "maxParts", arg: "maxparts", top: 1_000_000, fallback: DEFAULT_MAX_PARTS },
  { key: "maxSizeMb", arg: "maxsize", top: 100_000, fallback: DEFAULT_MAX_SIZE_MB },
] as const;

/** Why these limits cannot be saved, or "" (whole numbers in the commands' ranges). */
export function limitsProblem(l: CopyLimits): string {
  for (const { key, top } of LIMITS) {
    const v = l[key];
    if (v !== undefined && !(Number.isInteger(v) && v >= 1 && v <= top)) return `${key === "maxParts" ? "Most parts" : "Most size (MB)"} must be a whole number from 1 to ${top.toLocaleString("en")}.`;
  }
  return "";
}

/** The options for these limits, written only when they are not the defaults (as the
 * app's schedule endpoint writes them). */
export function limitArgs(l: CopyLimits): string[] {
  if (limitsProblem(l)) return [];
  return LIMITS.flatMap(({ key, arg, fallback }) => (l[key] !== undefined && l[key] !== fallback ? [`${arg}=${l[key]}`] : []));
}

/** The limits a saved search was written with, so saving it again from the page keeps
 * those set by hand. */
export function limitsOf(search: string | undefined): CopyLimits {
  const out: CopyLimits = {};
  for (const { key, arg } of LIMITS) {
    const m = new RegExp(String.raw`\b${arg}=("?)(\d{1,7})\1(?=\s|\||$)`).exec(search ?? "");
    if (m) out[key] = Number(m[2]);
  }
  return out;
}

export interface BuildStatus {
  /** "importing", "publishing": an import, a removal or a publish from outside holds the
   * status while it writes the catalog (builds wait); ``last`` is the build it replaced. */
  state: "running" | "done" | "failed" | "importing" | "publishing";
  last?: BuildStatus;
  sid: string;
  user: string;
  startedAt: string;
  updatedAt: string;
  finishedAt?: string;
  step: string;
  /** How far an import has got (0-100) and the step it is on, while it holds the status. */
  progress?: { percent: number; stage: string };
  message?: string;
  /** "smaller": built but not published, being much smaller than the current catalog. */
  reason?: "smaller" | "error";
  previousEntities?: number;
  /** The catalog was smaller because only some parts were selected. */
  partial?: boolean;
  dryRun?: boolean;
  entities?: number;
  edges?: number;
  instance?: string;
  options?: Partial<BuildOptions>;
  problems?: { connector: string; status: string; message: string }[];
}

export interface JobState {
  dispatchState: string;
  isDone: boolean;
  isFailed: boolean;
  messages: string[];
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
const defaultFetch: Fetch = (u, i) => fetch(u, i);

/** The port this page was loaded from (Splunk Web's), with the scheme's default spelled out. */
function pagePort(loc: Pick<Location, "port" | "protocol"> | undefined = globalThis.location): string {
  if (!loc) return "";
  return loc.port || (loc.protocol === "https:" ? "443" : loc.protocol === "http:" ? "80" : "");
}

/** Splunk Web wants its CSRF token (a cookie) back in a header on every POST. The cookie is
 * named after Splunk Web's port, and cookies are shared by every port of a host: with two
 * Splunk Webs on one host take this one's, else the only one (the first, as a last guess). */
export function formKey(cookie: string = globalThis.document?.cookie ?? "", port: string = pagePort()): string | null {
  const tokens = [...cookie.matchAll(/(?:^|;\s*)splunkweb_csrf_token_(\d+)=([^;]+)/g)];
  const m = tokens.find((t) => t[1] === port) ?? tokens[0];
  if (!m) return null;
  try {
    return decodeURIComponent(m[2]);
  } catch {
    return m[2];
  }
}

/** Quote a value for SPL: double quotes, with backslashes and quotes escaped. */
export function splQuote(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export function buildSearch(o: BuildOptions): string {
  const args = [
    `parts=${splQuote(withNeeds(o.parts).join(","))}`,
    `searchtimeout=${Math.max(0, Math.round(o.searchTimeout))}`,
    // Never written as given: the Build page fills it from the build status.
    `redact=${redactOption(o.redact)}`,
  ];
  const indexes = parseIndexList(o.fieldIndexes ?? "");
  if (o.parts.includes("fields") && indexes.length) args.push(`fieldindexes=${splQuote(indexes.join(","))}`);
  // Only with the rsyslog part, and (the Build page does not start a build otherwise) valid.
  const rsyslogPaths = parseRsyslogPaths(o.rsyslogPaths ?? "");
  if (o.parts.includes("rsyslog") && rsyslogPaths.length && !rsyslogPathsProblem(o.rsyslogPaths ?? "")) {
    args.push(`rsyslogpaths=${splQuote(rsyslogPaths.join(","))}`);
  }
  // Only with the IP allow lists part, and only a stack name.
  const acsStack = (o.acsStack ?? "").trim().toLowerCase();
  if (o.parts.includes("acsAllowlists") && acsStack && !acsStackProblem(acsStack)) args.push(`acsstack=${acsStack}`);
  if (o.instance.trim()) args.push(`instance=${splQuote(o.instance.trim())}`);
  if (o.instanceName.trim()) args.push(`instancename=${splQuote(o.instanceName.trim())}`);
  if (o.delvecatRole === "master" || o.delvecatRole === "slave") args.push(`role=${o.delvecatRole}`);
  // The Build page does not start a build while the host name is not valid.
  const host = o.hostName?.trim();
  if (host && isHostName(host)) args.push(`hostname=${splQuote(host)}`);
  if (o.webUrl) args.push(`weburl=${splQuote(o.webUrl)}`);
  if (o.replaceSmaller) args.push("replacesmaller=true");
  // The Build page does not start a build while the name is not valid.
  const importIndex = o.importIndex?.trim();
  if (importIndex && isImportIndex(importIndex)) {
    args.push(`importindex=${importIndex}`);
    const hosts = parseHostList(o.importHosts ?? "");
    if (o.importNew ?? hosts.length > 0) {
      args.push("importnew=true");
      // The Build page does not start a build while a host name is not valid.
      if (hosts.length && hosts.every(isHostName)) args.push(`importhosts=${splQuote(hosts.join(","))}`);
    }
    args.push(...limitArgs(o));
  }
  return `| delvecatbuild ${args.join(" ")}`;
}

const SPLUNK_KINDS = new Set(["splunkEnterprise", "splunkCloud"]);

/**
 * What the last build chose, for the Build page to start from. Only values a build takes:
 * the status document is shared (publishers can write it), so anything else is left out.
 */
/** Parts split out of another (for builds that did not record the parts they offered). */
const SPLIT_FROM: Record<string, string> = { soar: "enterpriseSecurity", exposureAnalytics: "enterpriseSecurity" };

export function lastBuildOptions(status: BuildStatus | null | undefined): Partial<BuildOptions> {
  const o = (status?.options ?? {}) as Record<string, unknown>;
  const out: Partial<BuildOptions> = {};
  if (Array.isArray(o.parts)) {
    const parts = o.parts.filter((id): id is string => typeof id === "string" && ALL_PARTS.includes(id));
    // Parts added since that build start ticked (not the optional ones: field discovery,
    // rsyslog): the build records the parts it offered; an older one did not, so a part
    // split out of another is ticked when that one was.
    const offered = Array.isArray(o.offered) ? new Set(o.offered as unknown[]) : undefined;
    for (const id of DEFAULT_PARTS) {
      if (parts.includes(id)) continue;
      if (offered ? !offered.has(id) : SPLIT_FROM[id] !== undefined && parts.includes(SPLIT_FROM[id])) parts.push(id);
    }
    if (parts.length) out.parts = parts;
  } else if (o.fields === true) {
    // Every default part (none named), with field discovery; never rsyslog, which a build
    // runs only when parts names it.
    out.parts = ALL_PARTS.filter((id) => DEFAULT_PARTS.includes(id) || id === "fields");
  }
  if (typeof o.searchTimeout === "number" && Number.isFinite(o.searchTimeout) && o.searchTimeout >= 0) out.searchTimeout = o.searchTimeout;
  if (typeof o.fieldIndexes === "string") out.fieldIndexes = o.fieldIndexes;
  if (typeof o.rsyslogPaths === "string" && !rsyslogPathsProblem(o.rsyslogPaths)) out.rsyslogPaths = o.rsyslogPaths;
  if (typeof o.acsStack === "string" && !acsStackProblem(o.acsStack)) out.acsStack = o.acsStack;
  if (o.redact !== undefined && o.redact !== null) out.redact = redactOption(o.redact);
  if (typeof o.importIndex === "string" && isImportIndex(o.importIndex)) out.importIndex = o.importIndex;
  if (typeof o.importNew === "boolean") out.importNew = o.importNew;
  if (Array.isArray(o.importHosts)) {
    const hosts = o.importHosts.filter((h): h is string => typeof h === "string" && isHostName(h));
    if (hosts.length) out.importHosts = hosts.join(", ");
  }
  if (o.role === "master" || o.role === "slave") out.delvecatRole = o.role;
  if (typeof o.hostName === "string" && isHostName(o.hostName)) out.hostName = o.hostName;
  return out;
}

/**
 * The instance a build here replaces, so versions and "first seen" carry over: the one the
 * last build made, else this catalog's own Splunk; never a stack imported from elsewhere
 * (a build keeps those). Its id and name come from the same instance.
 */
export function buildInstance(
  instances: Instance[],
  status: BuildStatus | null | undefined,
): Pick<BuildOptions, "instance" | "instanceName"> {
  const last = typeof status?.instance === "string" && status.instance ? status.instance : undefined;
  const own = last
    ? instances.find((i) => i.id === last && !i.imported)
    : instances.find((i) => SPLUNK_KINDS.has(String(i.kind)) && !i.imported);
  return { instance: last ?? own?.id ?? "", instanceName: own?.name && own.name !== own.id ? own.name : "" };
}

/**
 * What the Build page's form starts from, given the build status as first read: the last
 * build's options and instance. Under an import or a publish holding the status, that is
 * the build it replaced (the claim itself has no options).
 */
export function startingOptions(
  instances: Instance[],
  status: BuildStatus | null | undefined,
): Partial<BuildOptions> & Pick<BuildOptions, "instance" | "instanceName"> {
  const last = lastBuild(status ?? null);
  const inst = buildInstance(instances, last);
  // The role and host name the catalog's own instance carries, when the status has none.
  const own = delvecatIdentity(instances.filter((i) => i.id === inst.instance));
  return { ...(own ? { delvecatRole: own.role ?? "", hostName: own.hostName ?? "" } : {}), ...lastBuildOptions(last), ...inst };
}

async function getJson<T>(path: string, fetchFn: Fetch): Promise<T | null> {
  const sep = path.includes("?") ? "&" : "?";
  const resp = await fetchFn(splunkdUrl(`${path}${sep}output_mode=json`), {
    credentials: "same-origin",
    cache: "no-store",
  });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Splunk answered HTTP ${resp.status} for ${path}`);
  return (await resp.json()) as T;
}

async function post(path: string, body: Record<string, string>, fetchFn: Fetch): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Requested-With": "XMLHttpRequest",
  };
  const key = formKey();
  if (key) headers["X-Splunk-Form-Key"] = key;
  return fetchFn(splunkdUrl(path), {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: new URLSearchParams({ ...body, output_mode: "json" }).toString(),
  });
}

/** Whether the viewer may build: the command is visible only to delvecat_publisher and admins. */
export async function canBuild(fetchFn: Fetch = defaultFetch): Promise<boolean> {
  try {
    return !!(await getJson(`/servicesNS/-/${APP}/configs/conf-commands/delvecatbuild`, fetchFn));
  } catch {
    return false;
  }
}

export async function currentUser(fetchFn: Fetch = defaultFetch): Promise<string> {
  const ctx = await getJson<{ entry: { content: { username: string } }[] }>(
    "/services/authentication/current-context",
    fetchFn,
  );
  return ctx?.entry[0]?.content.username ?? "nobody";
}

export async function readBuildStatus(fetchFn: Fetch = defaultFetch): Promise<BuildStatus | null> {
  return getJson<BuildStatus>(`/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}/build`, fetchFn);
}

/** Start a build; returns the search id. */
export async function startBuild(o: BuildOptions, fetchFn: Fetch = defaultFetch): Promise<string> {
  return startSearch(buildSearch(o), "the build", fetchFn);
}

/** Start one of the app's commands as a search job of the viewer's (``what`` names it in an
 * error); returns the search id. */
export async function startSearch(search: string, what: string, fetchFn: Fetch = defaultFetch): Promise<string> {
  const user = await currentUser(fetchFn);
  const resp = await post(
    `/servicesNS/${encodeURIComponent(user)}/${APP}/search/jobs`,
    { search, exec_mode: "normal", earliest_time: "-1m", latest_time: "now" },
    fetchFn,
  );
  const body = (await resp.json().catch(() => ({}))) as { sid?: string; messages?: { text: string }[] };
  if (!resp.ok || !body.sid) {
    throw new Error(body.messages?.map((m) => m.text).join("; ") || `Could not start ${what} (HTTP ${resp.status}).`);
  }
  return body.sid;
}

export async function jobState(sid: string, fetchFn: Fetch = defaultFetch): Promise<JobState | null> {
  type Job = {
    entry: {
      content: {
        dispatchState: string;
        isDone: boolean;
        isFailed: boolean;
        messages?: { type: string; text: string }[];
      };
    }[];
  };
  const job = await getJson<Job>(`/services/search/jobs/${encodeURIComponent(sid)}`, fetchFn);
  const c = job?.entry[0]?.content;
  if (!c) return null;
  const messages = (c.messages ?? []).filter((m) => /^(fatal|error)$/i.test(m.type)).map((m) => m.text);
  return { dispatchState: c.dispatchState, isDone: !!c.isDone, isFailed: !!c.isFailed, messages };
}

/**
 * A build's search as the Build page follows it: its state; null when it is gone (Splunk
 * answers 404); "hidden" when Splunk does not say, taken as still running: 403 for another
 * account's search (only admins see those), or an error that may pass.
 */
export async function buildJobState(sid: string, fetchFn: Fetch = defaultFetch): Promise<JobState | null | "hidden"> {
  try {
    return await jobState(sid, fetchFn);
  } catch {
    return "hidden";
  }
}

/** How long a "running" status may go without an update before the build command takes the
 * build for dead and lets another one start (its STALE_SECONDS). */
export const STALE_BUILD_MS = 15 * 60 * 1000;

/** The import, removal or publish from outside that holds the status now, if any: one with
 * no news for 15 minutes is taken for dead (as builds and imports do: they take over). */
export function heldBy(s: BuildStatus | null, now: number = Date.now()): BuildStatus | null {
  if (!s || (s.state !== "importing" && s.state !== "publishing")) return null;
  return now - (Date.parse(s.updatedAt || s.startedAt) || 0) > STALE_BUILD_MS ? null : s;
}

/** The build to show as the last one: under an import or publish holding the status, the
 * build it replaced. */
export const lastBuild = (s: BuildStatus | null): BuildStatus | null =>
  s && (s.state === "importing" || s.state === "publishing") ? (s.last ?? null) : s;

/**
 * A "running" status as the Build page shows it, given the state of its search: failed when
 * the search is gone or has ended; still running when Splunk does not show the search to this
 * viewer, unless the status has not moved for so long that a new build may start.
 */
export function settleRunning(s: BuildStatus, job: JobState | null | "hidden", now: number = Date.now()): BuildStatus {
  if (s.state !== "running") return s;
  if (job === "hidden") {
    const updated = Date.parse(s.updatedAt || s.startedAt);
    if (!(now - updated > STALE_BUILD_MS)) return s;
    return { ...s, state: "failed", message: "The build has not reported for 15 minutes and its search is not visible to you: it probably stopped." };
  }
  if (job && !job.isDone && !job.isFailed) return s;
  return { ...s, state: "failed", message: job?.messages.join("; ") || "The build's search ended before it finished (cancelled?)." };
}

/** Cancel a build's search. Splunk lets only the account that started it (or an admin) do
 * so: a refusal says that; a search already gone (404) needs no cancelling. */
export async function cancelBuild(sid: string, fetchFn: Fetch = defaultFetch): Promise<void> {
  const resp = await post(`/services/search/jobs/${encodeURIComponent(sid)}/control`, { action: "cancel" }, fetchFn);
  if (resp.ok || resp.status === 404) return;
  if (resp.status === 403) {
    throw new Error("Only the user who started this build, or an admin, can cancel its search.");
  }
  const msg = await resp.json().then((b: { messages?: { text: string }[] }) => b.messages?.map((m) => m.text).join("; ")).catch(() => "");
  throw new Error(msg || `Could not cancel the build (HTTP ${resp.status}).`);
}
