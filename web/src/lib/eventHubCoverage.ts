import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { AZURE_CATEGORY, AZURE_HUB, AZURE_KIND, AZURE_STATUS, hubInputs, namespaceName, type HubInput } from "./azureDiagnostics";
import { MS_LOGS, categoryCarries, tenantsOf, type MsLog } from "./microsoftCoverage";

/**
 * Event hub coverage: every Azure event hub the catalog knows (one an imported diagnostic
 * setting sends to, or one an Event Hub input of the Splunk Add-on for Microsoft Cloud
 * Services reads), who sends to it, which inputs read it with which consumer group, what
 * arrives, and what is wrong. From the catalog only; nothing is asked of Azure.
 */

export type HubState = "read" | "disabled" | "otherNamespace" | "unread" | "noSender" | "otherStack";

export const HUB_STATE: Record<HubState, { label: string; icon: string; tone: "good" | "warning" | "critical"; fix: string }> = {
  read: { label: "Sent and read", icon: "✓", tone: "good", fix: "" },
  noSender: {
    label: "Read, sender not known", icon: "?", tone: "warning",
    fix: "No imported diagnostic setting sends to it. It may be fed by something else (the Defender XDR streaming API, an export rule, an application), or by nothing: import the diagnostic settings that send to it on the Build page, or remove the input if nothing does.",
  },
  disabled: { label: "Input disabled", icon: "!", tone: "warning", fix: "The only inputs that read it are disabled: what is sent piles up in the hub until its retention ends, then is lost. Enable an input, or stop sending." },
  otherNamespace: { label: "Read in another namespace", icon: "!", tone: "warning", fix: "An input reads an event hub of this name in another Event Hubs namespace: check the namespace of the diagnostic setting or of the input." },
  otherStack: { label: "Read on another stack", icon: "✓", tone: "good", fix: "" },
  unread: { label: "Sent, not read", icon: "✕", tone: "critical", fix: "Diagnostic settings send to it but no Event Hub input reads it: add an input for this namespace and event hub (its own consumer group), or send the settings to a hub an input reads." },
};

export type HubIssue = "sharedConsumerGroup" | "addOnErrors" | "toMain" | "silent" | "nothingEnabled" | "defaultConsumerGroup" | "readTwice";

export const HUB_ISSUE: Record<HubIssue, string> = {
  sharedConsumerGroup: "Consumer group shared",
  defaultConsumerGroup: "$Default consumer group",
  addOnErrors: "Add-on errors",
  toMain: "Lands in main",
  silent: "No recent events",
  nothingEnabled: "Setting sends nothing",
  readTwice: "Read twice",
};

export interface HubRow {
  key: string;
  namespace: string;
  hub: string;
  state: HubState;
  /** The hub object made from imported settings (on each stack it is on). */
  entities: Entity[];
  /** Imported diagnostic settings sending to it (including ones with every category off). */
  settings: Entity[];
  /** Resources those settings are of: "Key Vault kv-prod", "Entra ID". */
  resources: string[];
  /** Categories switched on that go to it. */
  categories: string[];
  /** The key logs those categories carry. */
  logs: MsLog[];
  /** Inputs reading it (enabled first); for otherNamespace, inputs reading a hub of its name elsewhere. */
  readers: HubInput[];
  consumerGroups: string[];
  indexes: string[];
  sourcetypes: string[];
  /** What the readers measured: the build counts events by their source
   * (eventhub://<namespace>.servicebus.windows.net/<hub>;) and puts them on the inputs. */
  events?: number;
  perDay?: number;
  latest?: string;
  addOnErrors: Record<string, number>;
  issues: { issue: HubIssue; tone: "warning" | "critical"; message: string }[];
}

const props = (e: Entity) => (e.properties ?? {}) as Record<string, unknown>;
const keyOf = (namespace: string, hub: string) => `${namespaceName(namespace)}/${hub.toLowerCase()}`;
const cgOf = (i: HubInput) => i.consumerGroup || "$Default";
const idxOf = (i: HubInput) => (i.index && i.index !== "default" ? i.index : "main");
const SILENT_HOURS = 24;
const ERROR_WORD: Record<string, string> = {
  auth: "authentication", permission: "permission", throttled: "throttling", eventHub: "checkpoint or partition", network: "network", other: "other",
};

const inputsCache = new WeakMap<Catalog, HubInput[]>();
function allHubInputs(catalog: Catalog): HubInput[] {
  let x = inputsCache.get(catalog);
  if (!x) inputsCache.set(catalog, (x = hubInputs(catalog.ofType("input"))));
  return x;
}

const cache = new WeakMap<Catalog, Map<string, HubRow[]>>();

/** One row per event hub on a stack ("" for all), for one tenant ("" for all): worst first. */
export function eventHubCoverage(catalog: Catalog, stack = "", tenant = ""): HubRow[] {
  let byKey = cache.get(catalog);
  if (!byKey) cache.set(catalog, (byKey = new Map()));
  const ck = `${stack}\n${tenant.toLowerCase()}`;
  const hit = byKey.get(ck);
  if (hit) return hit;
  const on = (e: { instance: string }) => !stack || e.instance === stack;
  const t = tenant.toLowerCase();
  const inputs = allHubInputs(catalog).filter(on);
  const forTenant = (id: string): boolean => {
    if (!t) return true;
    const e = catalog.byId.get(id);
    return !!e && tenantsOf(catalog, e).includes(t);
  };
  const rows = new Map<string, HubRow>();
  const row = (namespace: string, hub: string): HubRow => {
    const k = keyOf(namespace, hub);
    let r = rows.get(k);
    if (!r) {
      rows.set(k, (r = {
        key: k, namespace: namespaceName(namespace), hub, state: "unread", entities: [], settings: [], resources: [], categories: [], logs: [],
        readers: [], consumerGroups: [], indexes: [], sourcetypes: [], addOnErrors: {}, issues: [],
      }));
    }
    return r;
  };
  // Diagnostic settings describe Azure, not a stack: wherever they were imported they count for
  // every stack. Only the readers are the stack's own.
  const settingsOn = catalog.ofType(AZURE_KIND).filter((s) => forTenant(s.id));
  const noCategory = new Set<string>();
  for (const s of settingsOn) {
    const p = props(s);
    const hubs = Array.isArray(p.eventHubs) ? (p.eventHubs as string[]) : [];
    const resource = [p.resource, p.resourceName].filter(Boolean).join(" ");
    const nothing = !(p.logCategories as string[] | undefined)?.length && !(p.metricCategories as string[] | undefined)?.length;
    for (const h of hubs) {
      const [ns, ...rest] = h.split("/");
      const r = row(ns, rest.join("/"));
      if (!r.settings.includes(s)) r.settings.push(s);
      if (resource && !r.resources.includes(resource)) r.resources.push(resource);
      if (nothing) noCategory.add(`${r.key}\n${s.name}`);
    }
  }
  for (const c of catalog.ofType(AZURE_CATEGORY)) {
    const p = props(c);
    const hub = typeof p.eventHub === "string" ? p.eventHub : "";
    if (!hub) continue;
    const [ns, ...rest] = hub.split("/");
    const r = rows.get(keyOf(ns, rest.join("/")));
    if (!r) continue; // its setting is for another tenant
    if (!r.categories.includes(c.name)) r.categories.push(c.name);
    const setting = r.settings.find((s) => s.name === p.diagnosticSetting);
    const rt = setting ? String(props(setting).resourceType ?? "") : undefined;
    const kind = String(p.categoryKind ?? "log");
    // A category group (allLogs, audit) carries the logs of its resource type.
    const carried = kind === "log category group"
      ? MS_LOGS.filter((l) => l.categories && l.resource && rt && l.resource.test(rt))
      : MS_LOGS.filter((l) => (l.categories || l.categoryPrefix || l.otherCategories || l.metrics) && categoryCarries(l, c.name, kind, rt));
    for (const log of carried) if (!r.logs.includes(log)) r.logs.push(log);
  }
  for (const h of catalog.ofType(AZURE_HUB)) {
    const r = rows.get(keyOf(String(props(h).eventHubNamespace ?? ""), String(props(h).eventHubName ?? "")));
    if (r) r.entities.push(h);
  }
  for (const i of inputs) {
    if (t && !forTenant(i.id)) {
      // An input of another tenant still reads a hub this tenant's settings send to.
      if (!rows.has(keyOf(i.namespace, i.hub))) continue;
    }
    row(i.namespace, i.hub).readers.push(i);
  }
  const byHubName = new Map<string, HubInput[]>();
  for (const i of inputs) {
    const n = i.hub.toLowerCase();
    (byHubName.get(n) ?? byHubName.set(n, []).get(n)!).push(i);
  }
  const built = Date.parse(catalog.bundle.generatedAt ?? "") || Date.now();
  const imported = settingsOn.length > 0;
  for (const r of rows.values()) {
    r.readers.sort((a, b) => Number(a.disabled) - Number(b.disabled) || a.name.localeCompare(b.name) || a.instance.localeCompare(b.instance));
    const live = r.readers.filter((i) => !i.disabled);
    if (live.length) r.state = r.settings.length || !imported ? "read" : "noSender";
    else if (r.readers.length) r.state = "disabled";
    else {
      const elsewhere = (byHubName.get(r.hub.toLowerCase()) ?? []).filter((i) => i.namespace !== r.namespace);
      // Read, but by an input of another stack (in this catalog, or, with the stack picker on
      // one stack, as the import found it): fine for the whole deployment.
      const otherStacks = stack ? allHubInputs(catalog).filter((i) => !on(i) && !i.disabled && keyOf(i.namespace, i.hub) === r.key) : [];
      const readElsewhere = otherStacks.length > 0 || r.entities.some((h) => props(h).azureStatus === AZURE_STATUS.read.label);
      r.state = readElsewhere ? "otherStack" : elsewhere.length ? "otherNamespace" : "unread";
      r.readers = readElsewhere ? otherStacks : elsewhere;
    }
    // With no settings imported, an input's hub is "read": nothing says who sends to it.
    if (!imported && r.state === "noSender") r.state = "read";
    const readers = r.state === "otherNamespace" || r.state === "otherStack" ? [] : r.readers;
    r.consumerGroups = [...new Set(readers.map(cgOf))].sort();
    r.indexes = [...new Set(readers.filter((i) => !i.disabled).map(idxOf))].sort();
    r.sourcetypes = [...new Set(readers.filter((i) => !i.disabled).map((i) => i.sourcetype || "mscs:azure:eventhub"))].sort();
    r.resources.sort();
    r.categories.sort((a, b) => a.localeCompare(b));
    r.logs.sort((a, b) => MS_LOGS.indexOf(a) - MS_LOGS.indexOf(b));
    // What the readers measured, and the errors their add-on logged for them.
    // Inputs of one stack the build could not tell apart (eventHubShared) have the same
    // counts: once per stack.
    let measured = false;
    const sharedCounted = new Set<string>();
    for (const i of readers) {
      if (i.disabled) continue;
      const e = catalog.byId.get(i.id);
      const o = (e ? props(e).observed ?? {} : {}) as { eventCount?: number; lastSeen?: string; dailyEvents?: { counts?: number[] }; eventHubShared?: boolean; addOnErrors?: Record<string, { errors?: number }> };
      for (const [k, a] of Object.entries(o.addOnErrors ?? {})) r.addOnErrors[k] = (r.addOnErrors[k] ?? 0) + (a.errors ?? 0);
      if (o.eventHubShared) {
        if (sharedCounted.has(i.instance)) continue;
        sharedCounted.add(i.instance);
      }
      if (typeof o.eventCount === "number") { measured = true; r.events = (r.events ?? 0) + o.eventCount; }
      if (o.lastSeen && (!r.latest || o.lastSeen > r.latest)) r.latest = o.lastSeen;
      const week = o.dailyEvents?.counts?.slice(-7);
      if (week?.length) r.perDay = (r.perDay ?? 0) + week.reduce((a, b) => a + b, 0) / week.length;
    }
    // Issues.
    const issue = (i: HubIssue, tone: "warning" | "critical", message: string) => r.issues.push({ issue: i, tone, message });
    const byGroup = new Map<string, HubInput[]>();
    for (const i of live) {
      const g = cgOf(i).toLowerCase();
      (byGroup.get(g) ?? byGroup.set(g, []).get(g)!).push(i);
    }
    for (const [g, these] of byGroup) {
      if (these.length > 1) {
        issue("sharedConsumerGroup", "critical", `${these.map((i) => `${i.name} (${i.instance})`).join(", ")} read it with the same consumer group ${these[0].consumerGroup || "$Default"}: each event goes to only one of them, so each misses part of the data. Give each input its own consumer group.`);
      } else if (g === "$default") {
        issue("defaultConsumerGroup", "warning", `${these[0].name} reads with the $Default consumer group, which other readers of the hub (Azure tools, other SIEMs) use too: create a consumer group for Splunk.`);
      }
    }
    if (byGroup.size > 1) {
      issue("readTwice", "warning", `Read by ${byGroup.size} consumer groups (${live.map((i) => `${i.name} on ${i.instance}`).join(", ")}): every event is indexed, and licensed, once for each. Keep one input, unless each stack needs its own copy.`);
    }
    if (Object.keys(r.addOnErrors).length) {
      const stops = (r.addOnErrors.auth ?? 0) + (r.addOnErrors.permission ?? 0) > 0;
      const said = Object.entries(r.addOnErrors).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n.toLocaleString()} ${ERROR_WORD[k] ?? k}`).join(", ");
      issue("addOnErrors", stops ? "critical" : "warning", `The add-on logged errors reading it: ${said}.${stops
        ? " Authentication or permission errors stop collection: check the input's account (its secret or certificate) and that it may listen on the namespace."
        : r.addOnErrors.eventHub ? " Checkpoint or partition errors: another reader with the same consumer group, or the checkpoint storage unreachable." : ""}`);
    }
    if (r.indexes.includes("main")) issue("toMain", "warning", "Read into the main index: mixed with everything else, at main's retention, readable by everyone who searches main. Give the input an index of its own.");
    if (live.length && measured && (!r.events || (r.latest && built - Date.parse(r.latest) > SILENT_HOURS * 3600_000))) {
      issue("silent", "critical", r.latest ? `Nothing since ${r.latest.slice(0, 16).replace("T", " ")} UTC, over ${SILENT_HOURS} hours before the build: the senders stopped, or the input cannot read.` : "No events in the window the build measured: the senders send nothing, or the input cannot read.");
    }
    for (const s of r.settings) {
      if (noCategory.has(`${r.key}\n${s.name}`)) issue("nothingEnabled", "warning", `The diagnostic setting ${s.name} sends to it with every category switched off.`);
    }
  }
  const order: HubState[] = ["unread", "disabled", "otherNamespace", "noSender", "read"];
  const worst = (r: HubRow) => (r.issues.some((i) => i.tone === "critical") ? 0 : r.issues.length ? 1 : 2);
  const out = [...rows.values()].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || worst(a) - worst(b) || a.key.localeCompare(b.key));
  byKey.set(ck, out);
  return out;
}

/** Counts for the tiles. */
export function hubCounts(rows: HubRow[]): { hubs: number; read: number; unread: number; withIssues: number; noSender: number } {
  return {
    hubs: rows.length,
    read: rows.filter((r) => r.state === "read" || r.state === "noSender" || r.state === "otherStack").length,
    unread: rows.filter((r) => r.state === "unread" || r.state === "disabled" || r.state === "otherNamespace").length,
    withIssues: rows.filter((r) => r.issues.length).length,
    noSender: rows.filter((r) => r.state === "noSender").length,
  };
}
