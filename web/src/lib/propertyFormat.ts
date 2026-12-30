/**
 * Readable property names and values for object pages: "retentionDays" -> "Retention
 * (days)", ISO dates in local time, sizes in MB/GB, durations, percentages. Splunk's own
 * setting names (DEST_KEY, action.email.to, TRANSFORMS-route) are left as they are:
 * admins know them by those names.
 */

/** Names whose label is not just the words of the key. */
const LABELS: Record<string, string> = {
  packageId: "Splunkbase package id",
  resourceGraphTables: "Resource Graph tables read",
  timSubscriptions: "TIM subscriptions",
  threatlist: "Intelligence download",
  taxii2Version: "TAXII 2 version",
  isThreatIntel: "Threat intelligence",
  siteUser: "Site user",
  siteUserRealm: "Site user realm (stored credential)",
  timSubscribed: "Subscribed in TIM",
  enclaveIds: "Enclave ids",
  enclaveId: "Enclave id",
  enclaveType: "Enclave type",
  workflowId: "Workflow id",
  workflowType: "Workflow type",
  sourceEnclaves: "Source enclaves",
  destinationType: "Destination type",
  installState: "Installed on clients as",
  isConfigured: "Marked as set up",
  reloadTriggers: "Reload on change (by .conf)",
  confFiles: "Configuration files",
  localConfFiles: "Changed in local/",
  scripts: "Scripts (bin)",
  lookupFiles: "Lookup files",
  hasReadme: "Has a README",
  redirectsClientsTo: "Sends its clients to deployment server",
  phoneHomeIntervalSecs: "Phone-home interval set (s)",
  maxKBps: "Forwarder throughput limit (KB/s)",
  parsesSourcetypes: "Parses on the forwarder (props.conf)",
  eventBreakers: "Event breakers for",
  manifest: "app.manifest",
  manifestUnreadable: "app.manifest unreadable",
  targetWorkloads: "Meant for",
  supportedDeployments: "Supported deployments",
  scriptMissing: "Script not in the app",
  mcpServer: "MCP server app",
  esTools: "ES tools registered (es_*)",
  riskIndex: "Risk index written",
  findingIndex: "Finding index written",
  currentDBSizeMB: "Current size",
  licenseMBPerDay: "License use per day",
  totalEventCount: "Events",
  retentionDays: "Retention (days)",
  maxTotalDataSizeMB: "Size limit",
  maxGlobalDataSizeMB: "Size limit (SmartStore, cluster)",
  maxGlobalRawDataSizeMB: "Raw data limit (SmartStore, cluster)",
  frozenTimePeriodInSecs: "Retention (frozenTimePeriodInSecs)",
  frozenAction: "When data freezes",
  homePath: "Hot/warm path",
  coldPath: "Cold path",
  remotePath: "SmartStore remote path",
  coldToFrozenDir: "Frozen archive directory",
  datatype: "Data type",
  sizeMB: "Size",
  completePercent: "Complete",
  timeRangeSecs: "Time range",
  lastRunSecs: "Last build took",
  accessCount: "Uses",
  lastAccess: "Last used",
  lastBuilt: "Last built",
  isScheduled: "Scheduled",
  cronSchedule: "Schedule (cron)",
  earliestTime: "Earliest time",
  latestTime: "Latest time",
  interval: "Runs every (s) or cron",
  matchSource: "Match source",
  ipPipelines: "ip_pipelines",
  ports: "Ports",
  databaseTypes: "Database types",
  connections: "Connections",
  datasets: "Data model objects searched",
  maxAggregateValues: "Most values kept per field",
  soarRoleId: "SOAR role ID",
  viaMissionControl: "Via Mission Control",
  missionControl: "Mission Control",
  configuredInES: "Configured in ES",
  pollIntervalMinutes: "Poll every",
  pollIntervalMins: "Poll every",
  pollIntervalSecs: "Poll every",
  pollIntervalSeconds: "Poll every",
  interval_mins: "Poll every",
  pollLabel: "Polls into label",
  polls: "Polls for data",
  runsOnAllLabels: "Runs on every label",
  soarServer: "SOAR server",
  soarAssets: "SOAR assets",
  soarInstance: "SOAR stack",
  immutable: "Built in (cannot change)",
  dispatchAs: "Runs as",
  uiDispatchApp: "Opens in app",
  alertSeverity: "Alert severity",
  alertSuppress: "Throttled",
  realtime: "Real-time",
  isEval: "Eval macro",
  useAck: "Indexer acknowledgement",
  requireClientCert: "Requires a client certificate",
  sslVersions: "SSL/TLS versions (sslVersions)",
  cipherSuite: "Cipher suite",
  verifyServerCert: "Checks the indexers' certificates",
  checksServerName: "Checks the certificate name",
  queueSize: "In-memory queue size",
  persistentQueueSize: "Persistent (disk) queue size",
  ignoreOlderThan: "Ignores files older than",
  followTail: "Starts at the end of files (followTail)",
  crcSalt: "CRC salt",
  initCrcLength: "Initial CRC length",
  currentOnly: "Only events while running (current_only)",
  startFrom: "Reads from (start_from)",
  evtResolveAdObj: "Looks up Active Directory (evt_resolve_ad_obj)",
  checkpointInterval: "Checkpoint interval (seconds)",
  autoLBFrequency: "Switches indexer every (seconds)",
  forceTimebasedAutoLB: "Switches indexer on time even mid-stream",
  maxQueueSize: "Output queue size",
  dropEventsOnQueueFull: "Drops events after a full queue for (seconds)",
  sendsRaw: "Sends raw data (sendCookedData = false)",
  hecEnabled: "HTTP Event Collector on",
  allowedIndexes: "Allowed indexes",
  outputGroup: "Output group",
  settingNames: "Own settings (names only)",
  modularInputTitle: "Input type",
  streamAppLocation: "Stream app location",
  calculated_source: "Calculated source (eventhub://namespace/hub;)",
  supportedPlatforms: "Platforms",
  uddVersion: "Class version",
  ocsfClass: "OCSF class",
  ocsfClassUid: "OCSF class ID",
  ocsfCategory: "OCSF category",
  ocsfVersion: "OCSF version",
  profiles: "OCSF profiles",
  attributes: "Attributes (name, requirement, type)",
  requiredAttributes: "Required attributes",
  recommendedAttributes: "Recommended attributes",
  pipelineId: "Pipeline ID",
  uddClass: "Detection class",
  sourceMacro: "Source macro",
  macro: "Pipeline macro",
  validMapping: "Valid mapping",
  materializedSearches: "Materializing searches",
  spl: "Pipeline SPL",
  splNotKept: "SPL not kept (it holds a credential-like value)",
  mappedFields: "Fields mapped",
  nullFields: "Fields set to null",
  requiredMapped: "Required attributes mapped",
  requiredTotal: "Required attributes in the class",
  requiredMissing: "Required attributes not mapped",
  datasetName: "Dataset",
  parentDataset: "Inherits from",
  baseObject: "Built on",
  calculatedFields: "Calculated fields",
  streamServer: "Stream server",
  eventFilters: "Event filters (whitelist, blacklist)",
  whitelist: "File whitelist",
  blacklist: "File blacklist",
  srchIndexesAllowed: "Searchable indexes",
  srchIndexesDefault: "Default indexes",
  importedSrchIndexesAllowed: "Searchable indexes (inherited)",
  importedRoles: "Inherits roles",
  importedCapabilities: "Capabilities (inherited)",
  srchFilter: "Search filter",
  srchTimeWin: "Search time window",
  srchJobsQuota: "Search jobs quota",
  srchDiskQuota: "Search disk quota",
  neverExpires: "Never expires",
  restrictedRoles: "Limited to roles",
  identityProvider: "Identity provider",
  issuedAt: "Issued",
  expiresAt: "Expires",
  notBefore: "Valid from",
  passAuth: "Passes the user's session",
  requiresSearchInfo: "Needs search info",
  pythonRequired: "Python",
  retainsEvents: "Keeps events",
  scriptType: "Script type",
  closes: "Closes the finding",
  statusType: "For",
  wholeDetection: "Hides the whole detection",
  dataSource: "Data source",
  connectionType: "Connection type",
  supportedCapabilities: "Capabilities",
  accessLevel: "Access level",
  authMethods: "Authentication",
  azureTenantId: "Azure tenant ID",
  subscriptionId: "Subscription ID",
  subscriptionIds: "Subscription IDs",
  subscriptionName: "Subscription name",
  subscriptionNameImportedBy: "Subscription name imported by",
  subscriptionNameImportedAt: "Subscription name imported at",
  pipelineCreatedBy: "Created by",
  pipelineUpdatedBy: "Changed by",
  tenantId: "Tenant ID",
  tenantName: "Tenant name",
  tenantNames: "Azure tenant",
  sentBy: "Sent to by (diagnostic settings)",
  diagnosticSettings: "Diagnostic settings",
  tenantIds: "Azure tenant ID",
  tenantNameImportedBy: "Tenant name imported by",
  tenantNameImportedAt: "Tenant name imported at",
  overviewTitle: "Title in the pipeline overview",
  overviewName: "Name in the pipeline overview",
  publishedAt: "Published",
  changedSincePublished: "Changed after it was published",
  overviewImportedBy: "Pipeline overview imported by",
  overviewImportedAt: "Pipeline overview imported at",
  overviewDescription: "Description from the pipeline overview",
  importedFrom: "Imported from",
  clientId: "Client (application) ID",
  cloudEnvironment: "Cloud",
  tenantSubdomain: "Tenant subdomain",
  tenantDataCenter: "Tenant data center",
  accountKind: "Account type",
  addOn: "Add-on",
  objectType: "Object type",
  resourceName: "Resource name",
  catalogId: "Catalog ID",
  planId: "Plan ID",
  templateId: "Template ID",
  summaryId: "Summary ID",
  definedIn: "Defined in apps",
  storageAccount: "Storage account",
  filePrefix: "File prefix",
  dataFormat: "Format",
  compressionType: "Compression",
  indexerDiscovery: "Indexer discovery",
  clusterManager: "Cluster manager",
  datasetType: "Remote dataset type",
  providerType: "Provider type",
  hostPort: "Host and port",
  serviceAccount: "Service account",
  appContext: "App context",
  indexesAllowed: "Indexes allowed",
  connectivityStatus: "Connectivity",
  awsRegion: "AWS region",
  awsAccountId: "AWS account",
  glueDatabase: "AWS Glue database",
  glueTablesAllowed: "AWS Glue tables allowed",
  s3PathsAllowed: "S3 paths allowed",
  hostCount: "Hosts sending it",
  fwdType: "Forwarder type",
  os: "Operating system",
  arch: "Architecture",
  kbReceived24h: "Received (last 24 hours)",
  declaredBy: "Declared by inputs",
  sourcetypeCount: "Sourcetypes it sends",
  // rsyslog configurations and the files they write (the rest are in their own panel).
  lines: "Lines in the file",
  unparsed: "Lines not understood",
  rulesetAtEnd: "Ruleset in force at the end of the file",
  modules: "Modules loaded",
  pathTemplate: "Path template",
  globPath: "Files it writes (as a wildcard path)",
  hostProperty: "Property naming the sender",
  dynamic: "Properties in the path",
  catchAll: "Catch-all",
};

const ACRONYMS: Record<string, string> = {
  id: "ID", ids: "IDs", url: "URL", uri: "URI", mb: "MB", gb: "GB", hec: "HEC", spl: "SPL",
  spl2: "SPL2", ssl: "SSL", tls: "TLS", kv: "KV", api: "API", aws: "AWS", es: "ES", ip: "IP",
  sql: "SQL", dm: "DM", db: "DB", ui: "UI", http: "HTTP", tcp: "TCP", udp: "UDP", csv: "CSV", json: "JSON",
  llm: "LLM", mcp: "MCP",
};

/** A Splunk setting name, kept verbatim: UPPER_CASE, dotted, dashed or "::"-scoped. */
const SPLUNK_NAME = /^[A-Z0-9_]+(-.*)?$|[.:]|^[A-Z]+-/;

export function propLabel(key: string): string {
  if (LABELS[key]) return LABELS[key];
  if (SPLUNK_NAME.test(key)) return key;
  // A unit at the end of the name goes in brackets: ingestDelaySecs -> "Ingest delay (seconds)".
  const unit = /^(.+?)(Secs|Seconds|Days|Mins|Minutes|Hours|Pct|MB|GB|KB)$/.exec(key);
  if (unit && /[a-z]$/.test(unit[1])) {
    const u = ({ Secs: "seconds", Seconds: "seconds", Days: "days", Mins: "minutes", Minutes: "minutes", Hours: "hours", Pct: "%", MB: "MB", GB: "GB", KB: "KB" } as Record<string, string>)[unit[2]];
    return `${propLabel(unit[1])} (${u})`;
  }
  const words = key
    .replace(/_/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .trim()
    .split(/\s+/)
    .map((w) => ACRONYMS[w.toLowerCase()] ?? w.toLowerCase());
  if (!words.length) return key;
  const first = words[0];
  words[0] = first === first.toUpperCase() ? first : first[0].toUpperCase() + first.slice(1);
  return words.join(" ");
}

const ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z| ?UTC|[+-]\d{2}:?\d{2})?$/;

/** Milliseconds for an ISO date-time, also Splunk's "2026-11-06 07:45:00 UTC". */
export const parseDate = (v: string): number => Date.parse(v.replace(/ ?UTC$/, "Z").replace(/^(\d{4}-\d{2}-\d{2}) /, "$1T"));

export const isIsoDate = (v: unknown): v is string => typeof v === "string" && ISO.test(v) && !Number.isNaN(parseDate(v));

/** "3 days ago", "in 5 hours". */
export function relative(iso: string, now: number = Date.now()): string {
  const secs = (parseDate(iso) - now) / 1000;
  const abs = Math.abs(secs);
  const [n, unit] =
    abs < 90 ? [Math.round(abs), "second"]
    : abs < 5400 ? [Math.round(abs / 60), "minute"]
    : abs < 129600 ? [Math.round(abs / 3600), "hour"]
    : abs < 86400 * 60 ? [Math.round(abs / 86400), "day"]
    : abs < 86400 * 730 ? [Math.round(abs / (86400 * 30.4)), "month"]
    : [Math.round(abs / (86400 * 365)), "year"];
  const text = `${n} ${unit}${n === 1 ? "" : "s"}`;
  return secs < 0 ? `${text} ago` : `in ${text}`;
}

export const fmtSizeMB = (mb: number) =>
  mb >= 1024 * 1024 ? `${(mb / 1024 / 1024).toFixed(1)} TB` : mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb.toLocaleString()} MB`;

export function fmtDuration(secs: number): string {
  if (secs < 120) return `${Math.round(secs * 10) / 10} s`;
  if (secs < 7200) return `${Math.round(secs / 60)} min`;
  if (secs < 172800) return `${Math.round(secs / 360) / 10} h`;
  return `${Math.round(secs / 8640) / 10} days`;
}

/** Identifiers and ports are codes, not amounts: shown without a thousands separator. */
export const isCodeNumber = (key: string): boolean => /^(id|ID|port|Port)s?$|[a-z0-9](Id|ID|Port)s?$/.test(key);

/** A number with the unit its key implies, or undefined if the key implies none. */
export function numberWithUnit(key: string, n: number): string | undefined {
  if (/(Minutes|Mins|_mins)$/.test(key)) return `${n.toLocaleString()} minute${n === 1 ? "" : "s"}`;
  if (key === "licenseMBPerDay") {
    const gb = n / 1024;
    const small = n < 1 ? `${Math.round(n * 1024).toLocaleString()} KB` : fmtSizeMB(n);
    return gb >= 0.01 ? `${gb.toLocaleString(undefined, { maximumFractionDigits: 2 })} GB a day` : `under 0.01 GB a day (${small})`;
  }
  if (/^kb[A-Z]/.test(key)) return n < 1024 ? `${n.toLocaleString()} KB` : fmtSizeMB(Math.round((n / 1024) * 10) / 10);
  if (/MBPerDay$/.test(key)) return `${n < 1 ? `${Math.round(n * 1024).toLocaleString()} KB` : fmtSizeMB(n)} a day`;
  if (/(SizeMB|sizeMB|MB)$/.test(key)) return fmtSizeMB(n);
  if (/(Secs|Seconds|InSecs)$/.test(key)) return fmtDuration(n);
  if (/Percent$/.test(key)) return `${n.toLocaleString()}%`;
  if (/Days$/.test(key)) return `${n.toLocaleString()} day${n === 1 ? "" : "s"}`;
  return undefined;
}

/** Keys whose string value names another catalogued object, and that object's type. */
export const REFERENCE_KEYS: Record<string, string> = {
  dashboard: "dashboard",
  dataModel: "dataModel",
  parentDataset: "dataModelDataset",
  connection: "spl2Connection",
  defaultDestination: "dmDestination",
  destination: "dmDestination",
  provider: "federatedProvider",
  user: "user",
  issuedBy: "user",
  account: "addOnAccount",
  indexerDiscovery: "",
  defaultApp: "app",
  uiDispatchApp: "app",
  sourcetype: "sourcetype",
  index: "index",
};

/** Coded values in words, per key. */
const VALUE_LABELS: Record<string, Record<string, string>> = {
  frozenAction: {
    delete: "Deleted",
    archiveDir: "Archived to a directory",
    archiveScript: "Archived by a script",
    activeArchive: "Kept in Splunk Cloud Active Archive (DDAA)",
    selfStorage: "Copied to Self Storage (DDSS)",
  },
  protocol: { v1: "v1 (legacy)", v2: "v2 (chunked)" },
  datatype: { event: "Events", metric: "Metrics" },
  fwdType: { uf: "Universal forwarder", hf: "Heavy forwarder", lwf: "Light forwarder" },
  model: { classic: "Local buckets", smartStore: "SmartStore" },
  ruleType: { aggregation: "Aggregation", suppression: "Suppression" },
  // Splunk's alert.severity: 1 debug to 6 critical.
  alertSeverity: { "1": "1 (debug)", "2": "2 (info)", "3": "3 (low)", "4": "4 (medium)", "5": "5 (high)", "6": "6 (critical)" },
};

export function valueLabel(key: string | undefined, value: string): string {
  return (key && VALUE_LABELS[key]?.[value]) ?? value;
}

/** Properties another tab or the header shows in full, left out of property lists: a data
 * model's datasets (its Datasets tab; hundreds of datasets of hundreds of fields made a
 * list of hundreds of thousands of elements), a dataset's path (the header) and fields
 * (its Fields tab). */
export const SHOWN_ELSEWHERE: Partial<Record<string, ReadonlySet<string>>> = {
  dataModel: new Set(["datasets"]),
  dataModelDataset: new Set(["path", "fields", "parent"]),
  // Shown by the metric alert panel.
  metricAlert: new Set(["metricIndexes", "filter", "groupby", "condition", "trigger", "actions", "truncated"]),
  // Shown by the MLTK model panel.
  mltkModel: new Set(["algorithm", "source"]),
};
