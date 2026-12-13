import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { AZURE_CATEGORY, AZURE_STATUS, checkInputs, hubInputs, namespaceName, type HubInput } from "./azureDiagnostics";
import { detectionsOf, isDetection } from "./coverage";
import { tenantIdOf } from "./azureTenants";
import { cimCoverage } from "./schema";

/**
 * Microsoft cloud log coverage (preview): for each key Microsoft cloud log, whether Splunk
 * collects it, through which input or Azure diagnostic category, whether data arrives, how
 * long it is kept, and which searches and detections use or need it.
 *
 * A log is collected through an input of a Microsoft add-on that reads its service (the
 * add-on's own API inputs), or through a diagnostic category streamed to an event hub that
 * an Event Hub input reads (imported on the Build page). Nothing here talks to Azure.
 */

export type MsGroup = "Entra ID" | "Microsoft 365" | "Defender" | "Azure";
export const MS_GROUPS: MsGroup[] = ["Entra ID", "Microsoft 365", "Defender", "Azure"];
export type MsPriority = "critical" | "high" | "medium";
export const MS_PRIORITY: Record<MsPriority, { label: string; weight: number }> = {
  critical: { label: "Critical", weight: 3 },
  high: { label: "High", weight: 2 },
  medium: { label: "Medium", weight: 1 },
};

export interface MsLog {
  id: string;
  group: MsGroup;
  name: string;
  /** Why it matters, in a line. */
  why: string;
  priority: MsPriority;
  /** Services of Microsoft add-on inputs (properties.microsoft.service) that collect it. */
  services: string[];
  /** Office 365 Management Activity content types it is (an input matches when its
   * content_type names one; an input naming none counts for the audit log). */
  contentTypes?: string[];
  /** Expected parts are these content types (all needed for the whole log). */
  expectContentTypes?: boolean;
  /** Storage blob containers that hold it (Azure Storage inputs). */
  containers?: RegExp;
  /** Azure diagnostic categories that carry it through Event Hubs. */
  categories?: string[];
  /** Categories starting with this (lower case), as Defender streams advanced hunting tables. */
  categoryPrefix?: string;
  /** The resource type (of the diagnostic setting) its categories come from, when they share names with others'. */
  resource?: RegExp;
  /** Any other log category of a diagnostic setting (resource logs). */
  otherCategories?: boolean;
  /** Metric categories. */
  metrics?: boolean;
  /** The sourcetypes the add-ons give it (to find searches when no input names one). */
  sourcetypes: string[];
  /** Words in a detection's search that show it needs this log (sourcetypes, ESCU macros). */
  spl?: RegExp;
  /** The CIM data models its data should map to, for Enterprise Security and detections. */
  cim?: string[];
  /** The shortest retention (days) investigations need. */
  minRetentionDays: number;
}

const AAD = /^microsoft\.aadiam$/i;
const UAL_TYPES = ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General"];

export const MS_LOGS: MsLog[] = [
  {
    id: "entra-signins", group: "Entra ID", name: "Entra ID sign-ins", priority: "critical",
    why: "Who signed in, from where, with which method: the base of identity detections.",
    services: ["Entra ID sign-ins"],
    categories: ["SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs"],
    resource: AAD,
    sourcetypes: ["azure:aad:signin", "azure:monitor:aad"],
    spl: /azure:aad:signin|azure_monitor_aad|azuread_signin|SignInLogs|signinlogs/i,
    cim: ["Authentication"], minRetentionDays: 90,
  },
  {
    id: "entra-audit", group: "Entra ID", name: "Entra ID audit logs", priority: "critical",
    why: "Changes to users, groups, roles, applications and consent.",
    services: ["Entra ID audit logs", "Entra ID audit logs (Graph)"],
    categories: ["AuditLogs"], resource: AAD,
    sourcetypes: ["azure:aad:audit"],
    spl: /azure:aad:audit|azure_monitor_aad|AuditLogs/i,
    cim: ["Change"], minRetentionDays: 90,
  },
  {
    id: "entra-risk", group: "Entra ID", name: "Identity Protection risk", priority: "high",
    why: "Risky users and risk detections (leaked credentials, impossible travel).",
    services: ["Entra ID Identity Protection"],
    categories: ["RiskyUsers", "UserRiskEvents", "RiskyServicePrincipals", "ServicePrincipalRiskEvents"], resource: AAD,
    sourcetypes: ["azure:aad:identity_protection:risky_user", "azure:aad:identity_protection:risk_detection"],
    spl: /identity_protection|UserRiskEvents|RiskyUsers/i,
    cim: ["Alerts"], minRetentionDays: 90,
  },
  {
    id: "entra-graph", group: "Entra ID", name: "Microsoft Graph activity logs", priority: "high",
    why: "Every Microsoft Graph API call in the tenant: token theft and app abuse show here.",
    services: [],
    categories: ["MicrosoftGraphActivityLogs"], resource: AAD,
    sourcetypes: [],
    spl: /MicrosoftGraphActivityLogs/i,
    minRetentionDays: 90,
  },
  {
    id: "entra-provisioning", group: "Entra ID", name: "Entra ID provisioning logs", priority: "medium",
    why: "Users and groups created in, or removed from, connected applications.",
    services: [],
    categories: ["ProvisioningLogs"], resource: AAD,
    sourcetypes: [],
    spl: /ProvisioningLogs/i,
    minRetentionDays: 90,
  },
  {
    id: "o365-audit", group: "Microsoft 365", name: "Unified audit log (Management Activity)", priority: "critical",
    why: "Exchange, SharePoint, OneDrive, Teams and admin activity.",
    services: ["Office 365 Management Activity (audit)"],
    contentTypes: UAL_TYPES, expectContentTypes: true,
    sourcetypes: ["o365:management:activity"],
    spl: /o365:management:activity|o365_management_activity/i,
    cim: ["Change", "Authentication"], minRetentionDays: 180,
  },
  {
    id: "o365-dlp", group: "Microsoft 365", name: "Purview DLP events", priority: "medium",
    why: "Data loss prevention matches: sensitive data shared or sent out.",
    services: ["Office 365 Management Activity (audit)"],
    contentTypes: ["DLP.All"],
    sourcetypes: [],
    spl: /DLP\.All|DlpRuleMatch/i,
    cim: ["Data Loss Prevention"], minRetentionDays: 180,
  },
  {
    id: "o365-trace", group: "Microsoft 365", name: "Exchange Online message trace", priority: "high",
    why: "Mail flow: senders, recipients and delivery, for phishing investigations.",
    services: ["Exchange Online message trace"],
    sourcetypes: ["o365:reporting:messagetrace"],
    spl: /o365:reporting:messagetrace|messagetrace/i,
    cim: ["Email"], minRetentionDays: 90,
  },
  {
    id: "o365-health", group: "Microsoft 365", name: "Service health", priority: "medium",
    why: "Microsoft 365 incidents and advisories that explain gaps in other logs.",
    services: ["Service health and communications"],
    sourcetypes: ["o365:service:healthIssue", "o365:service:updateMessage"],
    minRetentionDays: 30,
  },
  {
    id: "m365d-incidents", group: "Defender", name: "Microsoft 365 Defender incidents", priority: "critical",
    why: "Correlated incidents and alerts across the Defender products.",
    services: ["Microsoft 365 Defender incidents"],
    sourcetypes: ["ms365:defender:incident", "ms365:defender:incident:alerts"],
    spl: /ms365:defender:incident|ms365_defender_incident/i,
    cim: ["Alerts"], minRetentionDays: 180,
  },
  {
    id: "mde-alerts", group: "Defender", name: "Defender for Endpoint alerts", priority: "high",
    why: "Endpoint detections on Windows, macOS and Linux devices.",
    services: ["Defender for Endpoint alerts"],
    sourcetypes: ["ms:defender:atp:alerts"],
    spl: /ms:defender:atp:alerts|ms_defender_atp_alerts/i,
    cim: ["Alerts"], minRetentionDays: 180,
  },
  {
    id: "mde-events", group: "Defender", name: "Defender for Endpoint device events", priority: "high",
    why: "Raw process, network, file and logon events of devices (advanced hunting), for hunting and endpoint detections.",
    services: [],
    categoryPrefix: "advancedhunting-device",
    sourcetypes: [],
    spl: /DeviceProcessEvents|DeviceNetworkEvents|DeviceLogonEvents|DeviceFileEvents/i,
    cim: ["Endpoint"], minRetentionDays: 90,
  },
  {
    id: "mdo-email", group: "Defender", name: "Defender for Office 365 email events", priority: "high",
    why: "Email delivery, URLs, attachments and clicks (advanced hunting), for phishing detections.",
    services: [],
    categories: ["AdvancedHunting-EmailEvents", "AdvancedHunting-EmailUrlInfo", "AdvancedHunting-EmailAttachmentInfo", "AdvancedHunting-EmailPostDeliveryEvents", "AdvancedHunting-UrlClickEvents"],
    sourcetypes: [],
    spl: /EmailEvents|UrlClickEvents|EmailAttachmentInfo/i,
    cim: ["Email"], minRetentionDays: 90,
  },
  {
    id: "mdi", group: "Defender", name: "Defender for Identity events", priority: "high",
    why: "On-premises Active Directory logons, directory changes and queries (advanced hunting).",
    services: [],
    categories: ["AdvancedHunting-IdentityLogonEvents", "AdvancedHunting-IdentityDirectoryEvents", "AdvancedHunting-IdentityQueryEvents"],
    sourcetypes: [],
    spl: /IdentityLogonEvents|IdentityDirectoryEvents|IdentityQueryEvents/i,
    cim: ["Authentication"], minRetentionDays: 90,
  },
  {
    id: "mdca", group: "Defender", name: "Defender for Cloud Apps", priority: "medium",
    why: "SaaS activity and alerts: shadow IT, risky OAuth apps, data exfiltration.",
    services: ["Defender for Cloud Apps"],
    sourcetypes: [],
    spl: /cloudappsecurity|cloud_app_security/i,
    cim: ["Alerts"], minRetentionDays: 90,
  },
  {
    id: "mdc", group: "Defender", name: "Defender for Cloud alerts", priority: "high",
    why: "Threats to Azure workloads: VMs, storage, databases and containers.",
    services: ["Defender for Cloud"],
    sourcetypes: [],
    spl: /security_center|defender_for_cloud|SecurityAlert/i,
    cim: ["Alerts"], minRetentionDays: 90,
  },
  {
    id: "graph-alerts", group: "Defender", name: "Microsoft Graph security alerts", priority: "medium",
    why: "Alerts of every Microsoft security product through one API.",
    services: ["Microsoft Graph security alerts"],
    sourcetypes: [],
    spl: /ms_graph_security|GraphSecurityAlert/i,
    cim: ["Alerts"], minRetentionDays: 90,
  },
  {
    id: "intune", group: "Microsoft 365", name: "Intune audit and device logs", priority: "medium",
    why: "Device enrolment, compliance and changes to device policies.",
    services: [],
    categories: ["AuditLogs", "OperationalLogs", "DeviceComplianceOrg", "Devices"],
    resource: /^microsoft\.intune$/i,
    sourcetypes: [],
    spl: /intune/i,
    minRetentionDays: 90,
  },
  {
    id: "azure-activity", group: "Azure", name: "Azure activity log", priority: "critical",
    why: "Control-plane changes to subscriptions and resources: who created, changed or deleted what.",
    services: ["Azure activity log"],
    categories: ["Administrative", "Security", "Policy", "ServiceHealth", "Alert", "Recommendation", "Autoscale", "ResourceHealth"],
    resource: /^subscription$/i,
    sourcetypes: ["mscs:azure:audit", "azure:monitor:activity"],
    spl: /mscs:azure:audit|azure:monitor:activity|azure_audit|azure_monitor_activity/i,
    cim: ["Change"], minRetentionDays: 90,
  },
  {
    id: "azure-keyvault", group: "Azure", name: "Key Vault audit", priority: "high",
    why: "Every read of a secret, key or certificate, and changes to vault access.",
    services: [],
    categories: ["AuditEvent"], resource: /^microsoft\.keyvault\//i,
    sourcetypes: [],
    spl: /AuditEvent|keyvault/i,
    minRetentionDays: 90,
  },
  {
    id: "azure-firewall", group: "Azure", name: "Azure Firewall logs", priority: "high",
    why: "Allowed and denied connections, DNS queries and threat intelligence hits at the network edge.",
    services: [],
    categories: ["AzureFirewallApplicationRule", "AzureFirewallNetworkRule", "AzureFirewallDnsProxy", "AZFWNetworkRule", "AZFWApplicationRule", "AZFWDnsQuery", "AZFWThreatIntel", "AZFWIdpsSignature"],
    sourcetypes: [],
    spl: /AzureFirewall|AZFW/i,
    cim: ["Network Traffic"], minRetentionDays: 90,
  },
  {
    id: "azure-flow", group: "Azure", name: "Network flow logs (NSG and VNet)", priority: "medium",
    why: "Which addresses talked to which, on which ports: lateral movement and exfiltration.",
    services: ["Azure Storage (Blob)"],
    containers: /insights-logs-(networksecuritygroupflowevent|flowlogflowevent)/i,
    sourcetypes: ["mscs:nsg:flow", "mscs:vnet:flow"],
    spl: /nsg:flow|vnet:flow|networksecuritygroupflowevent|flowlogflowevent/i,
    cim: ["Network Traffic"], minRetentionDays: 30,
  },
  {
    id: "azure-aks", group: "Azure", name: "AKS (Kubernetes) audit", priority: "medium",
    why: "Calls to the Kubernetes API of AKS clusters: who ran, changed or exposed what.",
    services: [],
    categories: ["kube-audit", "kube-audit-admin", "guard"],
    sourcetypes: [],
    spl: /kube-audit|kube_audit/i,
    minRetentionDays: 90,
  },
  {
    id: "azure-resource", group: "Azure", name: "Other Azure resource logs", priority: "medium",
    why: "Data-plane logs of other resources (storage, databases, app services) via diagnostic settings.",
    services: [],
    otherCategories: true,
    sourcetypes: ["mscs:azure:eventhub", "azure:monitor:resource"],
    minRetentionDays: 30,
  },
  {
    id: "azure-la", group: "Azure", name: "Log Analytics workspace queries", priority: "medium",
    why: "Tables already in a Log Analytics workspace, read with KQL.",
    services: ["Log Analytics (KQL)"],
    sourcetypes: ["mscs:kql"],
    minRetentionDays: 30,
  },
  {
    id: "azure-metrics", group: "Azure", name: "Azure Monitor metrics", priority: "medium",
    why: "Performance and capacity of resources.",
    services: ["Azure Monitor metrics"],
    metrics: true,
    sourcetypes: ["mscs:azure:metrics"],
    minRetentionDays: 30,
  },
];

/** How late each log usually reaches Splunk (minutes, roughly): Microsoft's APIs and
 * Event Hubs publish events some time after they happen, and an input reads on an interval. */
export const TYPICAL_DELAY_MINS: Record<string, number> = {
  "entra-signins": 20, "entra-audit": 20, "entra-risk": 60, "entra-graph": 20, "entra-provisioning": 30,
  "o365-audit": 90, "o365-dlp": 90, "o365-trace": 60, "o365-health": 60, intune: 30,
  "m365d-incidents": 20, "mde-alerts": 20, "mde-events": 15, "mdo-email": 15, mdi: 15,
  mdca: 30, mdc: 30, "graph-alerts": 30,
  "azure-activity": 20, "azure-keyvault": 15, "azure-firewall": 15, "azure-flow": 30, "azure-aks": 15,
  "azure-resource": 15, "azure-la": 30, "azure-metrics": 15,
};

/** Seconds a relative time ("-15m@m", "-1h", "now", "") is before the run, when it can be
 * read; undefined for an absolute time or one not understood. A snap alone counts as 0. */
export function relativeSecs(v: unknown): number | undefined {
  const t = String(v ?? "").trim().toLowerCase();
  if (!t || t === "now" || /^@\w+$/.test(t) || /^[+-]?0[a-z]*(@\w+)?$/.test(t)) return 0;
  const m = /^-(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks)(@\w+)?$/.exec(t);
  if (!m) return undefined;
  const unit: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  return Number(m[1]) * unit[m[2][0]];
}

export type MsState = "collected" | "partly" | "notRead" | "disabled" | "missing";

/** What each state means, said in words with an icon (never colour alone). */
export const MS_STATE: Record<MsState, { label: string; icon: string; tone: "good" | "warning" | "critical"; fix: string }> = {
  collected: { label: "Collected", icon: "✓", tone: "good", fix: "" },
  partly: { label: "Partly collected", icon: "!", tone: "warning", fix: "Some of its categories or content types are not read, or some of its inputs are disabled: the Status and Collected through columns say which." },
  notRead: { label: "Not reaching Splunk", icon: "✕", tone: "critical", fix: "Diagnostic settings switch it on, but send it to no event hub an enabled Event Hub input reads: send it to one, or add an input for its event hub." },
  disabled: { label: "Input disabled", icon: "!", tone: "warning", fix: "The input that would collect it is disabled: enable it." },
  missing: { label: "Not collected", icon: "✕", tone: "critical", fix: "" },
};
const COLLECTING: ReadonlySet<MsState> = new Set(["collected", "partly"]);
/** A category an input of another stack reads: collected for the deployment, not by this stack. */
export const OTHER_STACK = "Read on another stack";
const OTHER_STACK_FIX = "An Event Hub input of another stack reads it: with all stacks it counts as collected. Add an input on this stack only if this stack must collect it too.";
export const isCollecting = (s: MsState): boolean => COLLECTING.has(s);

/** readerIds: the Event Hub inputs on the stacks shown that read it. */
export interface MsCategory { entity: Entity; name: string; read: boolean; status: string; readerIds: string[] }

/** One expected part of a log (a diagnostic category, or a content type) and whether it arrives. */
export interface MsPart { name: string; kind: "category" | "content type"; state: "read" | "notRead" | "absent" }

/** Problems with data a log already sends (item: is it working, not just set up). */
export type MsIssue = "silent" | "addOnErrors" | "late" | "searchesMissLate" | "duplicate" | "sharedConsumerGroup" | "shortRetention" | "noCim" | "retiredApi";

/** How bad each issue is (add-on errors: critical when they stop collection). The same
 * issue has the same tone in the Event hubs table. */
export const MS_ISSUE_TONE: Record<MsIssue, "warning" | "critical"> = {
  silent: "critical", addOnErrors: "warning", late: "warning", searchesMissLate: "warning", duplicate: "warning",
  sharedConsumerGroup: "critical", shortRetention: "warning", noCim: "warning", retiredApi: "warning",
};

export const MS_ISSUE: Record<MsIssue, string> = {
  silent: "No recent events",
  addOnErrors: "Add-on errors",
  late: "Arrives late",
  searchesMissLate: "Searches miss late events",
  duplicate: "Collected twice",
  sharedConsumerGroup: "Consumer group shared",
  shortRetention: "Retention too short",
  noCim: "Not mapped to CIM",
  retiredApi: "Retired API",
};

export interface MsLogRow {
  log: MsLog;
  state: MsState;
  /** Microsoft add-on inputs that read it, enabled first. */
  inputs: Entity[];
  /** Diagnostic categories that carry it (from imported settings). */
  categories: MsCategory[];
  /** Its expected categories or content types, each sent and read or not. */
  parts: MsPart[];
  /** Sourcetypes and indexes its data lands in. */
  sourcetypes: string[];
  indexes: string[];
  /** Events seen for those sourcetypes, when measured; the latest; a day, over the last week. */
  events?: number;
  latest?: string;
  perDay?: number;
  mbPerDay?: number;
  /** How late its newest data arrived (seconds, the worst of its sourcetypes), when measured. */
  delaySecs?: number;
  /** Scheduled searches reading it whose window ends less than that before they run. */
  lateSearches: Entity[];
  /** Errors its inputs' add-on logged, by kind (authentication, permission, ...). */
  addOnErrors: Record<string, number>;
  /** The shortest retention of its indexes, in days, when known. */
  retentionDays?: number;
  /** The CIM data models its sourcetypes map to. */
  dataModels: string[];
  /** Searches reading those sourcetypes, and how many are detections. */
  searches: Entity[];
  detections: number;
  /** Detections whose search names this log (its sourcetypes or macros), whether or not it is collected. */
  needing: Entity[];
  /** The sourcetype is shared by every log of an event hub: searches may be for other logs. */
  sharedSourcetype: boolean;
  /** Each with how bad it is: critical when the log is lost or half lost. */
  issues: { issue: MsIssue; tone: "warning" | "critical"; message: string }[];
  fix: string;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const msOf = (e: Entity) => (props(e).microsoft ?? {}) as { service?: string; addOn?: string; settings?: Record<string, unknown> };
const SEARCH_TYPES = new Set(["savedSearch", "correlationSearch"]);
const EVENT_HUB_ST = "mscs:azure:eventhub";
const DAY = 86_400_000;
/** No event for this long before the build: silent. */
export const SILENT_HOURS = 24;

const ERROR_WORD: Record<string, string> = {
  auth: "authentication", permission: "permission", throttled: "throttling", eventHub: "Event Hub checkpoint or partition", network: "network", other: "other",
};
const mins = (secs: number) => (secs >= 5400 ? `${Math.round(secs / 3600)} hours` : `${Math.max(1, Math.round(secs / 60))} minutes`);

/** The content types an Office 365 Management Activity input reads (none set: empty). */
export function contentTypesOf(i: Entity): string[] {
  const v = msOf(i).settings?.content_type;
  return typeof v === "string" ? v.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean) : [];
}

/** Does this input collect this log? */
export function inputCollects(log: MsLog, i: Entity): boolean {
  const ms = msOf(i);
  if (!log.services.includes(ms.service ?? "")) return false;
  if (log.containers) return log.containers.test(String(ms.settings?.container_name ?? ""));
  if (log.contentTypes) {
    const types = contentTypesOf(i).map((t) => t.toLowerCase());
    if (!types.length) return !!log.expectContentTypes;
    return log.contentTypes.some((t) => types.includes(t.toLowerCase()));
  }
  return true;
}

const lower = (xs: string[] | undefined) => (xs ?? []).map((x) => x.toLowerCase());
const CATEGORY_NAMES = new Map(MS_LOGS.map((l) => [l.id, new Set(lower(l.categories))]));

/** Does a diagnostic category (its name, kind, and its setting's resource type) carry this log? */
export function categoryCarries(log: MsLog, name: string, kind: string, resourceType: string | undefined): boolean {
  if (kind === "metric") return !!log.metrics;
  const n = name.toLowerCase();
  const resourceOk = !log.resource || !resourceType || log.resource.test(resourceType);
  if (CATEGORY_NAMES.get(log.id)!.has(n) && resourceOk) return true;
  if (log.categoryPrefix && n.startsWith(log.categoryPrefix)) return true;
  if (!log.otherCategories) return false;
  return !MS_LOGS.some((o) => o !== log && !o.otherCategories && !o.metrics && categoryCarries(o, name, kind, resourceType));
}

/** An Entra ID (Azure) tenant the Microsoft add-ons collect from, across stacks. */
export interface MsTenant {
  tenantId: string;
  /** The imported name, else the id. */
  label: string;
  /** Its azureTenant objects (one per stack). */
  entities: Entity[];
}

/** Lookups made once per catalog: tenants of inputs and settings, each category's setting,
 * sourcetypes and indexes by name, Event Hub inputs. */
interface Index {
  byObject: Map<string, Set<string>>;
  tenants: Map<string, MsTenant>;
  settingOf: Map<string, Entity>;
  sourcetypes: Map<string, Entity[]>;
  indexes: Map<string, Entity[]>;
  hubs: HubInput[];
  /** Event Hub input id -> other enabled inputs sharing its hub and consumer group. */
  sharedGroup: Map<string, HubInput[]>;
}
const indexes = new WeakMap<Catalog, Index>();
function indexOf(catalog: Catalog): Index {
  let x = indexes.get(catalog);
  if (x) return x;
  x = { byObject: new Map(), tenants: new Map(), settingOf: new Map(), sourcetypes: new Map(), indexes: new Map(), hubs: [], sharedGroup: new Map() };
  const add = (id: string, t: string) => (x!.byObject.get(id) ?? x!.byObject.set(id, new Set()).get(id)!).add(t);
  for (const t of catalog.ofType("azureTenant")) {
    const tid = tenantIdOf(t);
    if (!tid) continue;
    const name = (t.properties as { tenantName?: string } | undefined)?.tenantName;
    const known = x.tenants.get(tid);
    if (known) { known.entities.push(t); if (name) known.label = name; }
    else x.tenants.set(tid, { tenantId: tid, label: name || tid, entities: [t] });
  }
  const tenantsUsed = (id: string, depth: number): string[] => {
    const out: string[] = [];
    catalog.eachEdgeOfType(id, true, "uses", (_e, other) => {
      if (!other) return;
      const tid = tenantIdOf(other);
      if (tid) out.push(tid);
      else if (depth === 0 && other.type === "addOnAccount") out.push(...tenantsUsed(other.id, 1));
    });
    return out;
  };
  const inputs = catalog.ofType("input");
  for (const i of inputs) {
    if (!msOf(i).service) continue;
    for (const t of tenantsUsed(i.id, 0)) add(i.id, t);
  }
  for (const s of catalog.ofType("azureDiagnosticSetting")) {
    const ids = (s.properties as { tenantIds?: unknown } | undefined)?.tenantIds;
    if (Array.isArray(ids)) for (const t of ids) if (typeof t === "string") add(s.id, t.toLowerCase());
  }
  for (const c of catalog.ofType(AZURE_CATEGORY)) {
    catalog.eachEdgeOfType(c.id, true, "feeds", (_e, other) => {
      if (other?.type === "azureDiagnosticSetting") { x!.settingOf.set(c.id, other); return true; }
    });
  }
  const byName = (m: Map<string, Entity[]>, e: Entity) => (m.get(e.name) ?? m.set(e.name, []).get(e.name)!).push(e);
  for (const s of catalog.ofType("sourcetype")) byName(x.sourcetypes, s);
  for (const s of catalog.ofType("index")) byName(x.indexes, s);
  x.hubs = hubInputs(inputs);
  for (const c of checkInputs(x.hubs, [])) if (c.sharedWith.length) x.sharedGroup.set(c.input.id, c.sharedWith);
  indexes.set(catalog, x);
  return x;
}

/** Tenants the Microsoft add-ons collect from (on a stack, or all), by name then id. */
export function msTenants(catalog: Catalog, stack = ""): MsTenant[] {
  return [...indexOf(catalog).tenants.values()]
    .map((t) => ({ ...t, entities: t.entities.filter((e) => !stack || e.instance === stack) }))
    .filter((t) => t.entities.length)
    .sort((a, b) => a.label.localeCompare(b.label) || a.tenantId.localeCompare(b.tenantId));
}

/** The tenants an input or diagnostic category collects from (none known: empty). */
export function tenantsOf(catalog: Catalog, e: Entity): string[] {
  const idx = indexOf(catalog);
  const id = e.type === AZURE_CATEGORY ? idx.settingOf.get(e.id)?.id : e.id;
  return id ? [...(idx.byObject.get(id) ?? [])].sort() : [];
}

export interface MsCoverage {
  rows: MsLogRow[];
  /** Microsoft add-on inputs, all services. */
  inputs: Entity[];
  /** Event Hub inputs, and whether diagnostic settings were imported to say what they carry. */
  hubInputs: number;
  settingsImported: boolean;
  /** With a tenant asked for: Microsoft inputs whose tenant is not known (left out). */
  unknownTenant: number;
  /** With a tenant asked for: diagnostic categories whose tenant is not known (no input reads them; left out). */
  unknownTenantCategories: number;
}

export interface MsOptions {
  /** States only: no searches, detections, data models (for findings on every tenant). */
  light?: boolean;
}

const cache = new WeakMap<Catalog, Map<string, MsCoverage>>();

/** The coverage of the key Microsoft cloud logs on one stack ("" for all), for one Entra ID
 * tenant ("" for all): with a tenant, only the inputs and diagnostic categories known to
 * collect from it count. */
export function microsoftCoverage(catalog: Catalog, stack = "", tenant = "", opts: MsOptions = {}): MsCoverage {
  let byKey = cache.get(catalog);
  if (!byKey) cache.set(catalog, (byKey = new Map()));
  const key = `${stack}\n${tenant.toLowerCase()}\n${opts.light ? "light" : "full"}`;
  const hit = byKey.get(key) ?? (opts.light ? byKey.get(`${stack}\n${tenant.toLowerCase()}\nfull`) : undefined);
  if (hit) return hit;
  const idx = indexOf(catalog);
  const on = (e: Entity) => !stack || e.instance === stack;
  const forTenant = (e: Entity) => !tenant || tenantsOf(catalog, e).includes(tenant.toLowerCase());
  const allInputs = catalog.ofType("input").filter((e) => on(e) && msOf(e).service);
  const inputs = allInputs.filter(forTenant);
  // Diagnostic settings describe Azure, not a stack: wherever they were imported, they count for
  // every stack. A category is read on a stack only when an Event Hub input of that stack reads it.
  const allCategories = catalog.ofType(AZURE_CATEGORY);
  const categories = allCategories.filter(forTenant);
  const hubs = idx.hubs.filter((h) => !stack || h.instance === stack);
  // Readers by name and the hub they read: an input of the same name reading another hub does not count.
  const readerKeys = new Map<string, string[]>();
  for (const h of hubs) {
    const k = `${h.name}\n${namespaceName(h.namespace)}/${h.hub.toLowerCase()}`;
    readerKeys.set(k, [...(readerKeys.get(k) ?? []), h.id]);
  }
  const readersHere = (c: Entity): string[] => {
    const [ns, ...rest] = String(props(c).eventHub ?? "").split("/");
    const at = `${namespaceName(ns)}/${rest.join("/").toLowerCase()}`;
    return ((props(c).readBy as string[] | undefined) ?? []).flatMap((n) => readerKeys.get(`${n}\n${at}`) ?? []);
  };
  const readLabel = AZURE_STATUS.read.label;
  const disabledLabel = AZURE_STATUS.disabled.label;
  const stOn = (name: string) => (idx.sourcetypes.get(name) ?? []).filter(on);
  const built = Date.parse(catalog.bundle.generatedAt ?? "") || Date.now();
  const detections = opts.light ? [] : detectionsOf(catalog).filter(on);
  const rows = MS_LOGS.map((log): MsLogRow => {
    const mine = inputs.filter((i) => inputCollects(log, i))
      .sort((a, b) => Number(!!a.disabled) - Number(!!b.disabled) || a.name.localeCompare(b.name));
    const cats: MsCategory[] = categories.filter((c) => {
      const setting = idx.settingOf.get(c.id);
      return categoryCarries(log, c.name, String(props(c).categoryKind ?? "log"), setting ? String(props(setting).resourceType ?? "") : undefined);
    }).map((c) => {
      let status = String(props(c).azureStatus ?? "");
      // Read, but by no input of the stacks shown (a stack chosen here, or with the stack picker).
      const readerIds = readersHere(c);
      if (status === readLabel && !readerIds.length) status = OTHER_STACK;
      return { entity: c, name: c.name, read: status === readLabel, status, readerIds };
    });
    // Expected parts: categories (Event Hubs), or content types (Office 365 audit).
    const parts: MsPart[] = [];
    if (log.categories && (cats.length || !log.services.length)) {
      for (const name of log.categories) {
        const these = cats.filter((c) => c.name.toLowerCase() === name.toLowerCase());
        parts.push({ name, kind: "category", state: these.some((c) => c.read) ? "read" : these.length ? "notRead" : "absent" });
      }
    }
    if (log.expectContentTypes && mine.length) {
      for (const name of log.contentTypes ?? []) {
        const with_ = mine.filter((i) => { const t = lower(contentTypesOf(i)); return !t.length || t.includes(name.toLowerCase()); });
        parts.push({ name, kind: "content type", state: with_.some((i) => !i.disabled) ? "read" : with_.length ? "notRead" : "absent" });
      }
    }
    // Event Hub inputs give every category the same sourcetype.
    const readers = new Set(cats.filter((c) => c.read || c.status === disabledLabel).flatMap((c) => (props(c.entity).readBy as string[] | undefined) ?? []));
    const hubReaders = hubs.filter((h) => readers.has(h.name));
    const sts = new Set<string>();
    const idxNames = new Set<string>();
    for (const i of mine) {
      const p = props(i);
      if (typeof p.sourcetype === "string" && p.sourcetype) sts.add(p.sourcetype);
      idxNames.add(typeof p.index === "string" && p.index && p.index !== "default" ? p.index : "main");
    }
    for (const h of hubReaders) {
      sts.add(h.sourcetype || EVENT_HUB_ST);
      idxNames.add(h.index && h.index !== "default" ? h.index : "main");
    }
    // With no input naming one, the add-ons' usual sourcetypes (when the catalog has them).
    if (!sts.size && (mine.length || hubReaders.length)) for (const s of log.sourcetypes) if (stOn(s).length) sts.add(s);
    let events: number | undefined, latest: string | undefined, perDay: number | undefined, mbPerDay: number | undefined, delaySecs: number | undefined;
    const searches = new Map<string, Entity>();
    const models = new Set<string>();
    for (const name of sts) {
      for (const s of stOn(name)) {
        const o = (props(s).observed ?? {}) as { eventCount?: number; lastSeen?: string; licenseMBPerDay?: number; dailyEvents?: { counts?: number[] }; ingestDelaySecs?: number };
        if (typeof o.ingestDelaySecs === "number") delaySecs = Math.max(delaySecs ?? 0, o.ingestDelaySecs);
        if (typeof o.eventCount === "number") events = (events ?? 0) + o.eventCount;
        if (o.lastSeen && (!latest || o.lastSeen > latest)) latest = o.lastSeen;
        if (typeof o.licenseMBPerDay === "number") mbPerDay = (mbPerDay ?? 0) + o.licenseMBPerDay;
        const week = o.dailyEvents?.counts?.slice(-7);
        if (week?.length) perDay = (perDay ?? 0) + week.reduce((a, b) => a + b, 0) / week.length;
        if (opts.light) continue;
        catalog.eachEdgeOfType(s.id, false, "reads", (_e, other) => {
          if (other && SEARCH_TYPES.has(other.type)) searches.set(other.id, other);
        });
        for (const m of cimCoverage(catalog, s).models) models.add(m.displayName ?? m.name);
      }
    }
    let retentionDays: number | undefined;
    for (const n of idxNames) {
      for (const i of (idx.indexes.get(n) ?? []).filter(on)) {
        const p = props(i);
        const d = typeof p.retentionDays === "number" ? p.retentionDays
          : typeof p.frozenTimePeriodInSecs === "number" ? p.frozenTimePeriodInSecs / 86400 : undefined;
        if (d !== undefined && (retentionDays === undefined || d < retentionDays)) retentionDays = d;
      }
    }
    const list = [...searches.values()].sort((a, b) => Number(isDetection(b)) - Number(isDetection(a)) || (a.displayName ?? a.name).localeCompare(b.displayName ?? b.name));
    const needing = log.spl ? detections.filter((d) => { const q = props(d).search; return typeof q === "string" && log.spl!.test(q); }) : [];
    const anyInputOn = mine.some((i) => !i.disabled);
    const anyCatRead = cats.some((c) => c.read);
    const partsMissing = parts.some((p) => p.state !== "read");
    let state: MsState;
    if (anyInputOn || anyCatRead) state = cats.some((c) => !c.read) || mine.some((i) => i.disabled) || partsMissing ? "partly" : "collected";
    else if (mine.length || cats.some((c) => c.status === disabledLabel)) state = "disabled";
    else if (cats.length) state = "notRead";
    else state = "missing";
    const issues: { issue: MsIssue; message: string }[] = [];
    let errorsStop = false;
    if (isCollecting(state) && events !== undefined && (events === 0 || (latest && built - Date.parse(latest) > SILENT_HOURS * 3600_000))) {
      issues.push({ issue: "silent", message: latest ? `No events since ${latest.slice(0, 16).replace("T", " ")} UTC (over ${SILENT_HOURS} hours before the build).` : "No events in the window the build measured." });
    }
    // Errors the add-ons logged for the inputs that read it (the build matched them to inputs).
    const addOnErrors: Record<string, number> = {};
    const readerEntities = [...mine, ...hubReaders.map((h) => catalog.byId.get(h.id)).filter((e): e is Entity => !!e)];
    for (const i of readerEntities) {
      if (i.disabled) continue;
      const errs = ((props(i).observed ?? {}) as { addOnErrors?: Record<string, { errors?: number }> }).addOnErrors ?? {};
      for (const [k, a] of Object.entries(errs)) addOnErrors[k] = (addOnErrors[k] ?? 0) + (a.errors ?? 0);
    }
    if (Object.keys(addOnErrors).length) {
      const stops = (addOnErrors.auth ?? 0) + (addOnErrors.permission ?? 0) > 0;
      errorsStop = stops;
      const said = Object.entries(addOnErrors).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n.toLocaleString()} ${ERROR_WORD[k] ?? k}`).join(", ");
      issues.push({ issue: "addOnErrors", message: `Its inputs' add-on logged errors: ${said}.${stops ? " Authentication or permission errors stop collection: renew the app registration's secret or certificate, or grant the missing API permission." : ""}` });
    }
    const typical = (TYPICAL_DELAY_MINS[log.id] ?? 30) * 60;
    if (isCollecting(state) && delaySecs !== undefined && delaySecs > 2 * typical) {
      issues.push({ issue: "late", message: `Its newest events arrived ${mins(delaySecs)} after they happened; this log usually arrives within ${mins(typical)}. Check the input's interval, throttling and the indexing queues.` });
    }
    const lateSearches = delaySecs !== undefined && delaySecs >= 120 && !opts.light
      ? [...new Map([...list, ...needing].map((e) => [e.id, e])).values()].filter((e) => {
          const p = props(e);
          if (e.disabled || !p.isScheduled || p.realtime) return false;
          const end = relativeSecs(p.latestTime);
          return end !== undefined && end < delaySecs!;
        })
      : [];
    if (lateSearches.length) {
      issues.push({ issue: "searchesMissLate", message: `${lateSearches.length} scheduled search${lateSearches.length === 1 ? "" : "es"} reading it end${lateSearches.length === 1 ? "s" : ""} the window less than ${mins(delaySecs!)} before ${lateSearches.length === 1 ? "it runs" : "they run"}, so ${lateSearches.length === 1 ? "it misses" : "they miss"} events that arrive late (${lateSearches.slice(0, 3).map((e) => e.displayName ?? e.name).join(", ")}${lateSearches.length > 3 ? ", ..." : ""}). Set latest to -${Math.ceil(delaySecs! / 60)}m@m and move earliest back by as much.` });
    }
    if (mine.some((i) => !i.disabled) && cats.some((c) => c.read)) {
      issues.push({ issue: "duplicate", message: "Read both by an add-on input and through an event hub: the same events are indexed (and licensed) twice." });
    }
    const shared = hubReaders.filter((h) => !h.disabled && idx.sharedGroup.has(h.id));
    if (shared.length) {
      const names = [...new Set(shared.map((h) => `${h.name} (${h.instance})`))];
      issues.push({ issue: "sharedConsumerGroup", message: `${names.join(", ")} share${names.length === 1 ? "s" : ""} a consumer group with another enabled input reading the same event hub (on this or another stack): each event goes to only one of them. Give each input its own consumer group.` });
    }
    if (isCollecting(state) && retentionDays !== undefined && retentionDays < log.minRetentionDays) {
      issues.push({ issue: "shortRetention", message: `Kept ${Math.round(retentionDays)} days; investigations need at least ${log.minRetentionDays}.` });
    }
    if (!opts.light && isCollecting(state) && log.cim?.length && sts.size && !models.size) {
      issues.push({ issue: "noCim", message: `Its sourcetypes map to no CIM data model (${log.cim.join(" or ")} expected): data models and Enterprise Security do not see it.` });
    }
    for (const r of retiredInputs(mine, true)) issues.push({ issue: "retiredApi", message: r });
    return {
      log, state, inputs: mine, categories: cats, parts,
      sourcetypes: [...sts].sort(), indexes: [...idxNames].sort(),
      events, latest, perDay, mbPerDay, delaySecs, lateSearches, addOnErrors, retentionDays, dataModels: [...models].sort(),
      searches: list, detections: list.filter(isDetection).length, needing,
      sharedSourcetype: sts.has(EVENT_HUB_ST),
      issues: issues.map((i) => ({ ...i, tone: i.issue === "addOnErrors" && errorsStop ? "critical" : MS_ISSUE_TONE[i.issue] })),
      fix: state === "missing" ? missingFix(log)
        : state === "notRead" && cats.length && cats.every((c) => c.read || c.status === OTHER_STACK) ? OTHER_STACK_FIX
        : MS_STATE[state].fix,
    };
  });
  const out: MsCoverage = {
    rows,
    inputs,
    hubInputs: hubs.length,
    settingsImported: catalog.ofType("azureDiagnosticSetting").length > 0,
    unknownTenant: tenant ? allInputs.filter((e) => !tenantsOf(catalog, e).length).length : 0,
    unknownTenantCategories: tenant ? allCategories.filter((e) => !tenantsOf(catalog, e).length).length : 0,
  };
  byKey.set(key, out);
  return out;
}

function missingFix(log: MsLog): string {
  if (!log.services.length) {
    return log.categoryPrefix || log.id.startsWith("md")
      ? "Stream it to an event hub (Microsoft Defender XDR streaming API, or a diagnostic setting) that an Event Hub input of the Splunk Add-on for Microsoft Cloud Services reads, and import the settings on the Build page."
      : "Switch it on in an Azure diagnostic setting sending to an event hub that an Event Hub input of the Splunk Add-on for Microsoft Cloud Services reads, and import the settings on the Build page.";
  }
  if (log.containers) return "Add an Azure Storage Blob input of the Splunk Add-on for Microsoft Cloud Services for the container the flow logs are written to.";
  if (log.contentTypes && !log.expectContentTypes) return `Add an Office 365 Management Activity input for the content type ${log.contentTypes.join(", ")}.`;
  const addOn = log.group === "Microsoft 365" ? "the Splunk Add-on for Microsoft Office 365"
    : log.group === "Defender" ? "the Splunk Add-on for Microsoft Security"
    : "the Splunk Add-on for Microsoft Cloud Services";
  const diag = log.categories || log.otherCategories || log.metrics
    ? " Or send it with an Azure diagnostic setting to an event hub an Event Hub input reads, and import the settings on the Build page."
    : "";
  return `Add an input of ${addOn} for ${log.services[0]}.${diag}`;
}

/** Counts by state, for the tiles. */
export function msCounts(rows: MsLogRow[]): Record<MsState, number> {
  const c: Record<MsState, number> = { collected: 0, partly: 0, notRead: 0, disabled: 0, missing: 0 };
  for (const r of rows) c[r.state]++;
  return c;
}

/** Coverage weighted by priority (critical 3, high 2, medium 1; partly counts half), 0-100. */
export function msScore(rows: MsLogRow[]): number {
  let got = 0, all = 0;
  for (const r of rows) {
    const w = MS_PRIORITY[r.log.priority].weight;
    all += w;
    got += r.state === "collected" ? w : r.state === "partly" ? w / 2 : 0;
  }
  return all ? Math.round((got / all) * 100) : 0;
}

/** Gaps first: missing critical logs, then high, then the rest. */
export const gapOrder = (a: MsLogRow, b: MsLogRow): number =>
  MS_PRIORITY[b.log.priority].weight - MS_PRIORITY[a.log.priority].weight || a.log.name.localeCompare(b.log.name);

export interface MsTenantRow {
  tenant: MsTenant;
  rows: MsLogRow[];
  counts: Record<MsState, number>;
  score: number;
}

/** Each tenant's coverage of the key logs, for the tenant table. */
export function tenantCoverage(catalog: Catalog, stack = ""): MsTenantRow[] {
  return msTenants(catalog, stack).map((tenant) => {
    const rows = microsoftCoverage(catalog, stack, tenant.tenantId).rows;
    return { tenant, rows, counts: msCounts(rows), score: msScore(rows) };
  });
}

// --- Subscriptions --------------------------------------------------------------------------

export interface MsSubscription {
  entity: Entity;
  /** Tenant names (ids where unnamed), and ids. */
  tenants: string[];
  tenantIds: string[];
  /** Whether an enabled Azure activity log input reads it. */
  activityLog: "collected" | "disabled" | "missing";
  /** Services of the Microsoft inputs that name it. */
  services: string[];
  inputs: Entity[];
}

/** The Azure subscriptions Microsoft inputs name, and whether their activity log is collected
 * (subscription ids are not in a public catalog: then there are none). */
export function msSubscriptions(catalog: Catalog, stack = ""): MsSubscription[] {
  const idx = indexOf(catalog);
  return catalog.ofType("azureSubscription").filter((s) => !stack || s.instance === stack).map((s) => {
    const inputs: Entity[] = [];
    catalog.eachEdgeOfType(s.id, false, "uses", (_e, other) => { if (other?.type === "input" && msOf(other).service) inputs.push(other); });
    const tenants: string[] = [];
    const tenantIds: string[] = [];
    catalog.eachEdgeOfType(s.id, true, "memberOf", (_e, other) => {
      const t = other && tenantIdOf(other);
      if (t) { tenants.push(idx.tenants.get(t)?.label ?? t); tenantIds.push(t); }
    });
    const activity = inputs.filter((i) => msOf(i).service === "Azure activity log");
    return {
      entity: s,
      tenants: [...new Set(tenants)].sort(),
      tenantIds: [...new Set(tenantIds)].sort(),
      activityLog: activity.some((i) => !i.disabled) ? "collected" : activity.length ? "disabled" : "missing",
      services: [...new Set(inputs.map((i) => msOf(i).service!))].sort(),
      inputs,
    } as MsSubscription;
  }).sort((a, b) => a.entity.name.localeCompare(b.entity.name) || a.entity.instance.localeCompare(b.entity.instance));
}

// --- Add-ons --------------------------------------------------------------------------------

/** The Microsoft add-ons by app folder. */
export const MS_ADD_ONS: Record<string, { name: string; retired?: string }> = {
  "Splunk_TA_microsoft-cloudservices": { name: "Splunk Add-on for Microsoft Cloud Services" },
  splunk_ta_o365: { name: "Splunk Add-on for Microsoft Office 365" },
  Splunk_TA_MS_Security: { name: "Splunk Add-on for Microsoft Security" },
  "TA-MS-AAD": {
    name: "Splunk Add-on for Microsoft Azure",
    retired: "Not supported by Splunk: its inputs moved to the Microsoft Cloud Services, Microsoft Office 365 and Microsoft Security add-ons. Move each input to its new add-on, then remove this one (the Cloud Services add-on 4.1 and later cannot be installed next to it).",
  },
};

/** Microsoft retirements that stop inputs of these services, as known at this release. */
const RETIRED_SERVICES: Record<string, string> = {
  "Exchange Online message trace": "Microsoft retired message trace through the legacy Reporting Web Service from April 2026: check that the add-on version reads message trace through Microsoft Graph, and that events still arrive.",
  "Microsoft Graph security alerts": "Microsoft retired the legacy Graph security alerts API (/security/alerts) on 15 October 2026: read alerts and incidents with the Microsoft Security add-on's Defender inputs (alerts_v2) instead.",
};

/** Retirements that affect these enabled inputs: in full, or short (a log's row, which
 * points to the add-ons section for the rest). */
function retiredInputs(inputs: Entity[], short = false): string[] {
  const out = new Set<string>();
  for (const i of inputs) {
    if (i.disabled) continue;
    const ms = msOf(i);
    const r = RETIRED_SERVICES[ms.service ?? ""];
    if (r) out.add(r);
    if (ms.addOn === MS_ADD_ONS["TA-MS-AAD"].name) {
      out.add(short ? `Read by the ${ms.addOn}, which Splunk no longer supports: see the Add-ons tab.` : `${ms.addOn}: ${MS_ADD_ONS["TA-MS-AAD"].retired}`);
    }
  }
  return [...out];
}

export interface MsAddOnRow {
  folder: string;
  name: string;
  /** Version by stack (undefined: the app is not in the catalog, only its inputs). */
  versions: { stack: string; version?: string; app?: Entity; latest?: string }[];
  /** Enabled inputs of it. */
  inputs: number;
  problems: string[];
}

/** The Microsoft add-ons installed or used: versions on each stack, and what needs doing. */
export function msAddOns(catalog: Catalog, stack = ""): MsAddOnRow[] {
  const on = (e: Entity) => !stack || e.instance === stack;
  const rows = new Map<string, MsAddOnRow>();
  const row = (folder: string) => rows.get(folder) ?? rows.set(folder, { folder, name: MS_ADD_ONS[folder]?.name ?? folder, versions: [], inputs: 0, problems: [] }).get(folder)!;
  for (const a of catalog.ofType("app")) {
    if (!on(a) || !(a.name in MS_ADD_ONS)) continue;
    const v = props(a).version;
    const sb = (props(a).splunkbase ?? {}) as { latestVersion?: string; updateAvailable?: boolean; archived?: boolean };
    const r = row(a.name);
    r.versions.push({ stack: a.instance, version: typeof v === "string" ? v : undefined, app: a, latest: sb.updateAvailable ? sb.latestVersion : undefined });
    if (sb.archived && !r.problems.some((x) => x.startsWith("Archived"))) r.problems.push("Archived on Splunkbase: no longer maintained.");
  }
  const byName = new Map(Object.entries(MS_ADD_ONS).map(([f, a]) => [a.name, f]));
  for (const i of catalog.ofType("input")) {
    const ms = msOf(i);
    if (!on(i) || !ms.addOn) continue;
    const r = row(byName.get(ms.addOn) ?? i.app ?? ms.addOn);
    if (!i.disabled) r.inputs++;
    if (!r.versions.some((v) => v.stack === i.instance)) r.versions.push({ stack: i.instance });
  }
  for (const r of rows.values()) {
    const retired = MS_ADD_ONS[r.folder]?.retired;
    if (retired) r.problems.push(retired);
    const known = [...new Set(r.versions.map((v) => v.version).filter(Boolean))];
    const behind = r.versions.filter((v) => v.latest);
    if (behind.length) r.problems.push(`Splunkbase has version ${behind[0].latest}: ${behind.map((v) => `${v.version ?? "unknown"} on ${v.stack}`).join(", ")}.`);
    if (known.length > 1) r.problems.push(`Versions differ across stacks (${r.versions.filter((v) => v.version).map((v) => `${v.version} on ${v.stack}`).join(", ")}): upgrade them together so inputs, sourcetypes and fields match.`);
    r.versions.sort((a, b) => a.stack.localeCompare(b.stack));
  }
  return [...rows.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** Inputs reading through APIs or add-ons Microsoft or Splunk retired. */
export function msRetired(catalog: Catalog, stack = ""): { input: Entity; message: string }[] {
  return catalog.ofType("input")
    .filter((i) => (!stack || i.instance === stack) && msOf(i).service)
    .flatMap((i) => retiredInputs([i]).map((message) => ({ input: i, message })));
}

// --- Findings -------------------------------------------------------------------------------

export const MS_CHECK = "msLogGap";

/** Each Azure tenant's gaps as a finding on the tenant (critical: a critical log not collected;
 * warning: a high one, or a critical or high one silent), so Findings, Health and the badges
 * show them. Worked out as the catalog loads, with imported diagnostic settings counted. */
export function applyMicrosoftFindings(catalog: Catalog): number {
  let n = 0;
  for (const t of catalog.ofType("azureTenant")) {
    const tid = tenantIdOf(t);
    if (!tid) continue;
    const rows = microsoftCoverage(catalog, t.instance, tid, { light: true }).rows;
    const missing = rows.filter((r) => !isCollecting(r.state) && r.log.priority !== "medium").sort(gapOrder);
    const silent = rows.filter((r) => r.log.priority !== "medium" && r.issues.some((i) => i.issue === "silent"));
    const critical = missing.filter((r) => r.log.priority === "critical");
    const status = critical.length ? "critical" : missing.length || silent.length ? "warning" : "ok";
    const parts = [
      ...(missing.length ? [`Not collected: ${missing.map((r) => `${r.log.name} (${MS_PRIORITY[r.log.priority].label.toLowerCase()}, ${MS_STATE[r.state].label.toLowerCase()})`).join(", ")}.`] : []),
      ...(silent.length ? [`No recent events: ${silent.map((r) => r.log.name).join(", ")}.`] : []),
    ];
    const check = {
      check: MS_CHECK, status,
      message: parts.length ? `${parts.join(" ")} Coverage ${msScore(rows)}%.` : `Every critical and high Microsoft cloud log is collected. Coverage ${msScore(rows)}%.`,
    };
    const h = (t.health ?? { status: "ok", checks: [] }) as { status: string; checks: { check: string; status: string; message: string }[] };
    const checks = [...(h.checks ?? []).filter((c) => c.check !== MS_CHECK), check];
    const rank = (s: string) => (s === "critical" ? 2 : s === "warning" ? 1 : 0);
    const worst = checks.reduce((w, c) => (rank(c.status) > rank(w) ? c.status : w), "ok");
    (t as { health?: unknown }).health = { ...h, status: worst, checks };
    if (status !== "ok") n++;
  }
  return n;
}

// --- Audit report ---------------------------------------------------------------------------

export const REPORT_HEADER = [
  "Tenant", "Group", "Log", "Priority", "Status", "Collected through", "Parts not read", "Sourcetypes", "Indexes",
  "Latest event", "Events a day", "Delay minutes", "Add-on errors", "Retention days", "Minimum retention days", "Data models", "Searches", "Detections needing it", "Issues", "What to do",
];

/** One row a tenant (and "All tenants") and log: the coverage as a table to keep or send. */
export function msReport(catalog: Catalog, stack = ""): (string | number | undefined)[][] {
  const tenants: { label: string; id: string }[] = [{ label: "All tenants", id: "" }, ...msTenants(catalog, stack).map((t) => ({ label: t.label, id: t.tenantId }))];
  const out: (string | number | undefined)[][] = [REPORT_HEADER];
  for (const t of tenants) {
    for (const r of microsoftCoverage(catalog, stack, t.id).rows) {
      out.push([
        t.label, r.log.group, r.log.name, MS_PRIORITY[r.log.priority].label, MS_STATE[r.state].label,
        [...r.inputs.map((i) => `${i.name}${i.disabled ? " (disabled)" : ""} [${i.instance}]`), ...r.categories.map((c) => `${c.name} (${c.status})`)].join("; "),
        r.parts.filter((p) => p.state !== "read").map((p) => p.name).join("; "),
        r.sourcetypes.join(" "), r.indexes.join(" "),
        r.latest, r.perDay === undefined ? undefined : Math.round(r.perDay),
        r.delaySecs === undefined ? undefined : Math.round(r.delaySecs / 60),
        Object.entries(r.addOnErrors).map(([k, n]) => `${ERROR_WORD[k] ?? k} ${n}`).join("; "),
        r.retentionDays === undefined ? undefined : Math.round(r.retentionDays), r.log.minRetentionDays,
        r.dataModels.join("; "), r.searches.length, r.needing.length,
        r.issues.map((i) => `${MS_ISSUE[i.issue]}: ${i.message}`).join(" "), r.fix,
      ]);
    }
  }
  return out;
}

/** Days between two ISO times, for "x days ago". */
export const daysBetween = (from: string, to: string): number => Math.floor((Date.parse(to) - Date.parse(from)) / DAY);
