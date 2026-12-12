import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { AZURE_CATEGORY, AZURE_STATUS, hubInputs } from "./azureDiagnostics";
import { isDetection } from "./coverage";

/**
 * Microsoft cloud log coverage (preview): for each key Microsoft cloud log, whether Splunk
 * collects it, through which input or Azure diagnostic category, and which searches use it.
 *
 * A log is collected through an input of a Microsoft add-on that reads its service (the
 * add-on's own API inputs), or through a diagnostic category streamed to an event hub that
 * an Event Hub input reads (imported on the Build page). Nothing here talks to Azure.
 */

export type MsGroup = "Entra ID" | "Microsoft 365" | "Defender" | "Azure";
export const MS_GROUPS: MsGroup[] = ["Entra ID", "Microsoft 365", "Defender", "Azure"];

export interface MsLog {
  id: string;
  group: MsGroup;
  name: string;
  /** Why it matters, in a line. */
  why: string;
  /** Services of Microsoft add-on inputs (properties.microsoft.service) that collect it. */
  services: string[];
  /** Azure diagnostic categories (lower case) that carry it through Event Hubs. */
  categories?: string[];
  /** Any other log category of a diagnostic setting (resource logs). */
  otherCategories?: boolean;
  /** Metric categories. */
  metrics?: boolean;
  /** The sourcetypes the add-ons give it (to find searches when no input names one). */
  sourcetypes: string[];
}

export const MS_LOGS: MsLog[] = [
  {
    id: "entra-signins", group: "Entra ID", name: "Entra ID sign-ins",
    why: "Who signed in, from where, with which method: the base of identity detections.",
    services: ["Entra ID sign-ins"],
    categories: ["signinlogs", "noninteractiveusersigninlogs", "serviceprincipalsigninlogs", "managedidentitysigninlogs"],
    sourcetypes: ["azure:aad:signin", "azure:monitor:aad"],
  },
  {
    id: "entra-audit", group: "Entra ID", name: "Entra ID audit logs",
    why: "Changes to users, groups, roles, applications and consent.",
    services: ["Entra ID audit logs", "Entra ID audit logs (Graph)"],
    categories: ["auditlogs"],
    sourcetypes: ["azure:aad:audit"],
  },
  {
    id: "entra-risk", group: "Entra ID", name: "Identity Protection risk",
    why: "Risky users and risk detections (leaked credentials, impossible travel).",
    services: ["Entra ID Identity Protection"],
    categories: ["riskyusers", "userriskevents", "riskyserviceprincipals", "serviceprincipalriskevents"],
    sourcetypes: ["azure:aad:identity_protection:risky_user", "azure:aad:identity_protection:risk_detection"],
  },
  {
    id: "o365-audit", group: "Microsoft 365", name: "Unified audit log (Management Activity)",
    why: "Exchange, SharePoint, OneDrive, Teams and admin activity.",
    services: ["Office 365 Management Activity (audit)"],
    sourcetypes: ["o365:management:activity"],
  },
  {
    id: "o365-trace", group: "Microsoft 365", name: "Exchange Online message trace",
    why: "Mail flow: senders, recipients and delivery, for phishing investigations.",
    services: ["Exchange Online message trace"],
    sourcetypes: ["o365:reporting:messagetrace"],
  },
  {
    id: "o365-health", group: "Microsoft 365", name: "Service health",
    why: "Microsoft 365 incidents and advisories that explain gaps in other logs.",
    services: ["Service health and communications"],
    sourcetypes: ["o365:service:healthIssue", "o365:service:updateMessage"],
  },
  {
    id: "m365d-incidents", group: "Defender", name: "Microsoft 365 Defender incidents",
    why: "Correlated incidents and alerts across the Defender products.",
    services: ["Microsoft 365 Defender incidents"],
    sourcetypes: ["ms365:defender:incident", "ms365:defender:incident:alerts"],
  },
  {
    id: "mde-alerts", group: "Defender", name: "Defender for Endpoint alerts",
    why: "Endpoint detections on Windows, macOS and Linux devices.",
    services: ["Defender for Endpoint alerts"],
    sourcetypes: ["ms:defender:atp:alerts"],
  },
  {
    id: "mdca", group: "Defender", name: "Defender for Cloud Apps",
    why: "SaaS activity and alerts: shadow IT, risky OAuth apps, data exfiltration.",
    services: ["Defender for Cloud Apps"],
    sourcetypes: [],
  },
  {
    id: "mdc", group: "Defender", name: "Defender for Cloud alerts",
    why: "Threats to Azure workloads: VMs, storage, databases and containers.",
    services: ["Defender for Cloud"],
    sourcetypes: [],
  },
  {
    id: "graph-alerts", group: "Defender", name: "Microsoft Graph security alerts",
    why: "Alerts of every Microsoft security product through one API.",
    services: ["Microsoft Graph security alerts"],
    sourcetypes: [],
  },
  {
    id: "azure-activity", group: "Azure", name: "Azure activity log",
    why: "Control-plane changes to subscriptions and resources: who created, changed or deleted what.",
    services: ["Azure activity log"],
    categories: ["administrative", "security", "policy", "servicehealth", "alert", "recommendation", "autoscale", "resourcehealth"],
    sourcetypes: ["mscs:azure:audit", "azure:monitor:activity"],
  },
  {
    id: "azure-resource", group: "Azure", name: "Azure resource logs",
    why: "Data-plane logs of resources (Key Vault access, storage, firewalls) via diagnostic settings.",
    services: [],
    otherCategories: true,
    sourcetypes: ["mscs:azure:eventhub", "azure:monitor:resource"],
  },
  {
    id: "azure-la", group: "Azure", name: "Log Analytics workspace queries",
    why: "Tables already in a Log Analytics workspace, read with KQL.",
    services: ["Log Analytics (KQL)"],
    sourcetypes: ["mscs:kql"],
  },
  {
    id: "azure-metrics", group: "Azure", name: "Azure Monitor metrics",
    why: "Performance and capacity of resources.",
    services: ["Azure Monitor metrics"],
    metrics: true,
    sourcetypes: ["mscs:azure:metrics"],
  },
];

export type MsState = "collected" | "partly" | "notRead" | "disabled" | "missing";

/** What each state means, said in words with an icon (never colour alone). */
export const MS_STATE: Record<MsState, { label: string; icon: string; tone: "good" | "warning" | "critical"; fix: string }> = {
  collected: { label: "Collected", icon: "✓", tone: "good", fix: "" },
  partly: { label: "Partly collected", icon: "!", tone: "warning", fix: "Some of its categories are sent but not read, or some inputs are disabled: see the rows." },
  notRead: { label: "Not reaching Splunk", icon: "!", tone: "warning", fix: "Diagnostic settings switch it on, but send it to no event hub an enabled Event Hub input reads: send it to one, or add an input for its event hub." },
  disabled: { label: "Input disabled", icon: "!", tone: "warning", fix: "The input that would collect it is disabled: enable it." },
  missing: { label: "Not collected", icon: "✕", tone: "critical", fix: "" },
};

export interface MsCategory { entity: Entity; name: string; read: boolean; status: string }

export interface MsLogRow {
  log: MsLog;
  state: MsState;
  /** Microsoft add-on inputs that read its service, enabled first. */
  inputs: Entity[];
  /** Diagnostic categories that carry it (from imported settings). */
  categories: MsCategory[];
  /** Sourcetypes and indexes its data lands in. */
  sourcetypes: string[];
  indexes: string[];
  /** Events seen for those sourcetypes, when measured. */
  events?: number;
  /** Searches reading those sourcetypes, and how many are detections. */
  searches: Entity[];
  detections: number;
  /** The sourcetype is shared by every log of an event hub: searches may be for other logs. */
  sharedSourcetype: boolean;
  fix: string;
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const msOf = (e: Entity) => (props(e).microsoft ?? {}) as { service?: string; addOn?: string };
const SEARCH_TYPES = new Set(["savedSearch", "correlationSearch"]);
const EVENT_HUB_ST = "mscs:azure:eventhub";

export interface MsCoverage {
  rows: MsLogRow[];
  /** Microsoft add-on inputs, all services. */
  inputs: Entity[];
  /** Event Hub inputs, and whether diagnostic settings were imported to say what they carry. */
  hubInputs: number;
  settingsImported: boolean;
}

const cache = new WeakMap<Catalog, Map<string, MsCoverage>>();

/** The coverage of the key Microsoft cloud logs on one stack ("" for all). */
export function microsoftCoverage(catalog: Catalog, stack = ""): MsCoverage {
  let byStack = cache.get(catalog);
  if (!byStack) cache.set(catalog, (byStack = new Map()));
  const hit = byStack.get(stack);
  if (hit) return hit;
  const on = (e: Entity) => !stack || e.instance === stack;
  const inputs = catalog.ofType("input").filter((e) => on(e) && msOf(e).service);
  const categories = catalog.ofType(AZURE_CATEGORY).filter(on);
  const claimed = new Set(MS_LOGS.flatMap((l) => l.categories ?? []));
  const readLabel = AZURE_STATUS.read.label;
  const disabledLabel = AZURE_STATUS.disabled.label;
  // Sourcetypes by name (on the stack), to find the searches that read them.
  const sourcetypes = new Map<string, Entity[]>();
  for (const s of catalog.ofType("sourcetype")) {
    if (!on(s)) continue;
    (sourcetypes.get(s.name) ?? sourcetypes.set(s.name, []).get(s.name)!).push(s);
  }
  const rows = MS_LOGS.map((log): MsLogRow => {
    const mine = inputs.filter((i) => log.services.includes(msOf(i).service ?? ""))
      .sort((a, b) => Number(!!a.disabled) - Number(!!b.disabled) || a.name.localeCompare(b.name));
    const cats: MsCategory[] = categories.filter((c) => {
      const p = props(c);
      const name = c.name.toLowerCase();
      if (p.categoryKind === "metric") return !!log.metrics;
      if (log.categories?.includes(name)) return true;
      return !!log.otherCategories && !claimed.has(name);
    }).map((c) => {
      const status = String(props(c).azureStatus ?? "");
      return { entity: c, name: c.name, read: status === readLabel, status };
    });
    // Event Hub inputs give every category the same sourcetype.
    const viaHub = cats.some((c) => c.read || c.status === disabledLabel);
    const sts = new Set<string>();
    const idx = new Set<string>();
    for (const i of mine) {
      const p = props(i);
      if (typeof p.sourcetype === "string" && p.sourcetype) sts.add(p.sourcetype);
      if (typeof p.index === "string" && p.index) idx.add(p.index);
    }
    if (viaHub) {
      const readers = new Set(cats.flatMap((c) => (props(c.entity).readBy as string[] | undefined) ?? []));
      for (const h of hubInputs(catalog.ofType("input").filter(on))) {
        if (!readers.has(h.name)) continue;
        sts.add(h.sourcetype || EVENT_HUB_ST);
        if (h.index) idx.add(h.index);
      }
    }
    // With no input naming one, the add-ons' usual sourcetypes (when the catalog has them).
    if (!sts.size) for (const s of log.sourcetypes) if (sourcetypes.has(s) && (mine.length || viaHub)) sts.add(s);
    let events: number | undefined;
    const searches = new Map<string, Entity>();
    for (const name of sts) {
      for (const s of sourcetypes.get(name) ?? []) {
        const n = (props(s).observed as { eventCount?: number } | undefined)?.eventCount;
        if (typeof n === "number") events = (events ?? 0) + n;
        catalog.eachEdgeOfType(s.id, false, "reads", (_e, other) => {
          if (other && SEARCH_TYPES.has(other.type)) searches.set(other.id, other);
        });
      }
    }
    const list = [...searches.values()].sort((a, b) => Number(isDetection(b)) - Number(isDetection(a)) || (a.displayName ?? a.name).localeCompare(b.displayName ?? b.name));
    const anyInputOn = mine.some((i) => !i.disabled);
    const anyCatRead = cats.some((c) => c.read);
    const catsNotRead = cats.filter((c) => !c.read);
    let state: MsState;
    if (anyInputOn || anyCatRead) state = catsNotRead.length || mine.some((i) => i.disabled) ? "partly" : "collected";
    else if (mine.length || cats.some((c) => c.status === disabledLabel)) state = "disabled";
    else if (cats.length) state = "notRead";
    else state = "missing";
    return {
      log, state, inputs: mine, categories: cats,
      sourcetypes: [...sts].sort(), indexes: [...idx].sort(),
      events, searches: list, detections: list.filter(isDetection).length,
      sharedSourcetype: sts.has(EVENT_HUB_ST),
      fix: state === "missing" ? missingFix(log) : MS_STATE[state].fix,
    };
  });
  const out: MsCoverage = {
    rows,
    inputs,
    hubInputs: hubInputs(catalog.ofType("input").filter(on)).length,
    settingsImported: catalog.ofType("azureDiagnosticSetting").some(on),
  };
  byStack.set(stack, out);
  return out;
}

function missingFix(log: MsLog): string {
  const addOn = log.group === "Microsoft 365" ? "the Splunk Add-on for Microsoft Office 365"
    : log.group === "Defender" ? "the Splunk Add-on for Microsoft Security"
    : log.id === "azure-resource" ? "the Splunk Add-on for Microsoft Cloud Services (Event Hub input)"
    : "the Splunk Add-on for Microsoft Cloud Services";
  const diag = log.categories || log.otherCategories || log.metrics
    ? " Or send it with an Azure diagnostic setting to an event hub an Event Hub input reads, and import the settings on the Build page."
    : "";
  return `Add an input of ${addOn} for ${log.services[0] ?? log.name}.${diag}`;
}

/** Counts by state, for the tiles. */
export function msCounts(rows: MsLogRow[]): Record<MsState, number> {
  const c: Record<MsState, number> = { collected: 0, partly: 0, notRead: 0, disabled: 0, missing: 0 };
  for (const r of rows) c[r.state]++;
  return c;
}
