/**
 * Azure diagnostic settings, imported on the Build page, checked against the Event Hub
 * inputs of the Splunk Add-on for Microsoft Cloud Services in the catalog: does each
 * setting send its logs to an event hub (namespace and name) that an enabled input reads?
 *
 * A diagnostic setting is pasted or uploaded as JSON: one setting (the portal's JSON
 * view, `az monitor diagnostic-settings show`), a list of them, or `{ "value": [...] }`
 * (`az monitor diagnostic-settings list`, the REST API).
 *
 * Only names are kept: the resource (type, name, resource group), the setting, the event
 * hub namespace and name, the name of the authorization rule, and the log and metric
 * categories. Subscription ids, full resource ids and the ids of other destinations (Log
 * Analytics workspace, storage account) are not kept; a diagnostic setting holds no keys,
 * and text that holds one (a connection string) is refused.
 *
 * In the Splunk app they are kept in the app's own KV store collection `delvecat_catalog`
 * (documents of their own kind, next to the catalog's, never in the catalog itself).
 */
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { attachEdges, edgeStoreOf, rebundle } from "./edgeStore";
import { azureSettingSecret } from "./secretText";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser, formKey } from "./splunkBuild";
import { listKind, removeKind } from "./kvImports";

export const AZURE_KIND = "azureDiagnosticSetting";
/** A log or metric category a setting has switched on, as its own catalog object. */
export const AZURE_CATEGORY = "azureDiagnosticCategory";
/** The event hub a setting sends to, and its resource's group and type, as objects of their own. */
export const AZURE_HUB = "azureEventHub";
export const AZURE_GROUP = "azureResourceGroup";
export const AZURE_RTYPE = "azureResourceType";
const AZURE_TYPES = new Set<string>([AZURE_KIND, AZURE_CATEGORY, AZURE_HUB, AZURE_GROUP, AZURE_RTYPE]);
const isAzure = (e: Entity) => AZURE_TYPES.has(e.type);
const COLLECTION = "delvecat_catalog";
/** The most settings one import takes, and the largest text read. */
export const MAX_SETTINGS = 1000;
export const MAX_TEXT = 5_000_000;

export interface AzureDiagnostic {
  _key: string;
  kind: typeof AZURE_KIND;
  /** The diagnostic setting's name. */
  name: string;
  /** "Microsoft.KeyVault/vaults", "microsoft.aadiam" (Entra ID), "Subscription" (activity log). */
  resourceType: string;
  /** "kvmgt"; nested resources joined with "/" ("acct/default"). Empty for Entra ID and a subscription. */
  resourceName: string;
  resourceGroup?: string;
  /** Event hub namespace (short name), when the setting sends to Event Hubs. */
  eventHubNamespace?: string;
  /** Event hub name; none: Azure creates one hub per category (insights-logs-<category>). */
  eventHubName?: string;
  /** The namespace's authorization rule the setting sends with (its name only). */
  authorizationRule?: string;
  /** Log categories (or category groups such as allLogs) switched on (sent), and those switched off. */
  logs: string[];
  logsOff: string[];
  /** Which of those are category groups (allLogs, audit), not single categories. */
  logGroups?: string[];
  /** Metric categories (AllMetrics) switched on, and those switched off (absent in imports before 0.91). */
  metrics: string[];
  metricsOff?: string[];
  /** Other destinations of the same setting, by kind only. */
  otherDestinations: string[];
  by?: string;
  at: string;
}

export interface ParseResult {
  settings: Omit<AzureDiagnostic, "by" | "at">[];
  /** What could not be read, one line each. */
  problems: string[];
}

const RESOURCE_LABELS: Record<string, string> = {
  "microsoft.keyvault/vaults": "Key Vault",
  "microsoft.storage/storageaccounts": "Storage account",
  "microsoft.storage/storageaccounts/blobservices": "Storage account (blob)",
  "microsoft.storage/storageaccounts/queueservices": "Storage account (queue)",
  "microsoft.storage/storageaccounts/tableservices": "Storage account (table)",
  "microsoft.storage/storageaccounts/fileservices": "Storage account (file)",
  "microsoft.network/networksecuritygroups": "Network security group",
  "microsoft.network/azurefirewalls": "Azure Firewall",
  "microsoft.network/applicationgateways": "Application Gateway",
  "microsoft.network/frontdoors": "Front Door",
  "microsoft.cdn/profiles": "Front Door / CDN profile",
  "microsoft.network/publicipaddresses": "Public IP address",
  "microsoft.network/loadbalancers": "Load balancer",
  "microsoft.network/virtualnetworkgateways": "VPN gateway",
  "microsoft.sql/servers/databases": "SQL database",
  "microsoft.web/sites": "App Service",
  "microsoft.containerservice/managedclusters": "AKS cluster",
  "microsoft.compute/virtualmachines": "Virtual machine",
  "microsoft.apimanagement/service": "API Management",
  "microsoft.eventhub/namespaces": "Event Hubs namespace",
  "microsoft.servicebus/namespaces": "Service Bus namespace",
  "microsoft.logic/workflows": "Logic app",
  "microsoft.recoveryservices/vaults": "Recovery Services vault",
  "microsoft.documentdb/databaseaccounts": "Cosmos DB account",
  "microsoft.cognitiveservices/accounts": "Azure AI services",
  "microsoft.aadiam": "Entra ID (tenant)",
  subscription: "Activity log (subscription)",
};

/** "Key Vault" for Microsoft.KeyVault/vaults; the last part of the type otherwise. */
export function resourceLabel(type: string): string {
  return RESOURCE_LABELS[type.toLowerCase()] ?? type.split("/").pop() ?? type;
}

/** The resource a diagnostic setting belongs to, from its id, without the subscription id. */
export function parseSettingId(id: string): { resourceType: string; resourceName: string; resourceGroup?: string } | null {
  const parts = id.split("/").filter(Boolean);
  const at = parts.map((p) => p.toLowerCase()).lastIndexOf("diagnosticsettings");
  if (at < 1) return null;
  const owner = parts.slice(0, at);
  // The provider of the setting itself: microsoft.insights, or microsoft.aadiam for Entra ID.
  const settingNs = owner.pop()!;
  if (owner.at(-1)?.toLowerCase() === "providers") owner.pop();
  if (!owner.length && settingNs.toLowerCase() === "microsoft.aadiam") return { resourceType: "microsoft.aadiam", resourceName: "" };
  const low = owner.map((p) => p.toLowerCase());
  const rgAt = low.indexOf("resourcegroups");
  const resourceGroup = rgAt >= 0 ? owner[rgAt + 1] : undefined;
  const provAt = low.indexOf("providers");
  if (provAt < 0) {
    // On a subscription (the activity log), or a resource group.
    return low[0] === "subscriptions" ? { resourceType: rgAt >= 0 ? "ResourceGroup" : "Subscription", resourceName: "", resourceGroup } : null;
  }
  const [ns, ...rest] = owner.slice(provAt + 1);
  if (!ns || rest.length < 2) return null;
  const types: string[] = [];
  const names: string[] = [];
  for (let i = 0; i + 1 < rest.length; i += 2) {
    types.push(rest[i]);
    names.push(rest[i + 1]);
  }
  return { resourceType: [ns, ...types].join("/"), resourceName: names.join("/"), resourceGroup };
}

/** Namespace and rule from ".../Microsoft.EventHub/namespaces/<ns>/authorizationrules/<rule>". */
export function parseRuleId(id: string): { namespace?: string; rule?: string } {
  const parts = id.split("/").filter(Boolean);
  const low = parts.map((p) => p.toLowerCase());
  const n = low.indexOf("namespaces");
  const r = low.indexOf("authorizationrules");
  return { namespace: n >= 0 ? parts[n + 1] : undefined, rule: r >= 0 ? parts[r + 1] : undefined };
}

/** The short name of an event hub namespace: "acme-eh" for "sb://acme-eh.servicebus.windows.net/". */
export function namespaceName(v: string | undefined | null): string {
  return String(v ?? "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/.*$/, "").split(".")[0];
}

const fnv = (s: string, h: number) => {
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
};
/** One document per setting of a resource: importing it again replaces it. */
export function settingKey(s: Pick<AzureDiagnostic, "resourceType" | "resourceName" | "resourceGroup" | "name">): string {
  const text = [s.resourceType, s.resourceGroup ?? "", s.resourceName, s.name].join("\u0000").toLowerCase();
  return `azdiag-${fnv(text, 0x811c9dc5)}${fnv(text, 0x050c5d1f)}`;
}

// A connection string or a key: never part of a diagnostic setting.

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : undefined);

/** One diagnostic setting as kept, or why it cannot be read. */
function readSetting(raw: Json, at: string): Omit<AzureDiagnostic, "by" | "at"> | string {
  const p = isObj(raw.properties) ? raw.properties : raw;
  const name = str(raw.name);
  const id = str(raw.id);
  if (!Array.isArray(p.logs) && !Array.isArray(p.metrics)) return `${at}: not a diagnostic setting (no logs or metrics).`;
  if (!name) return `${at}: the setting has no name.`;
  const where = id ? parseSettingId(id) : null;
  if (!where) return `${at} (${name}): its id does not say which resource it belongs to. Use the JSON with its id (the portal's JSON view, or az monitor diagnostic-settings show).`;
  // Each category says whether it is on ("enabled": true or false; the CLI and some
  // exports write "true"/"false" as text). One with no "enabled" is on, as Azure takes it.
  const off = (v: Json) => v.enabled === false || (typeof v.enabled === "string" && v.enabled.trim().toLowerCase() === "false");
  const logs: string[] = [];
  const logsOff: string[] = [];
  const logGroups: string[] = [];
  for (const l of Array.isArray(p.logs) ? p.logs : []) {
    if (!isObj(l)) continue;
    const group = !str(l.category) && str(l.categoryGroup);
    const c = str(l.category) ?? str(l.categoryGroup);
    if (!c) continue;
    (off(l) ? logsOff : logs).push(c);
    if (group) logGroups.push(c);
  }
  const metrics: string[] = [];
  const metricsOff: string[] = [];
  for (const m of Array.isArray(p.metrics) ? p.metrics : []) {
    if (!isObj(m)) continue;
    (off(m) ? metricsOff : metrics).push(str(m.category) ?? str(m.timeGrain) ?? "metrics");
  }
  const rule = str(p.eventHubAuthorizationRuleId);
  const hub = rule ? parseRuleId(rule) : {};
  const otherDestinations = [
    str(p.workspaceId) && "Log Analytics workspace",
    str(p.storageAccountId) && "Storage account",
    str(p.marketplacePartnerId) && "Partner solution",
    str(p.serviceBusRuleId) && "Service Bus",
  ].filter((x): x is string => !!x);
  const s = {
    kind: AZURE_KIND,
    name,
    ...where,
    ...(hub.namespace ? { eventHubNamespace: hub.namespace } : {}),
    ...(rule && str(p.eventHubName) ? { eventHubName: str(p.eventHubName) } : {}),
    ...(hub.rule ? { authorizationRule: hub.rule } : {}),
    logs,
    logsOff,
    ...(logGroups.length ? { logGroups } : {}),
    metrics,
    metricsOff,
    otherDestinations,
  } as const;
  return { ...s, _key: settingKey(s) };
}

/** Diagnostic settings from pasted or uploaded JSON: one, a list, or { value: [...] }. */
export function parseDiagnosticSettings(text: string): ParseResult {
  if (text.length > MAX_TEXT) return { settings: [], problems: [`The text is larger than ${MAX_TEXT / 1e6} MB: import fewer settings at a time.`] };
  if (azureSettingSecret(text)) {
    return { settings: [], problems: ["This text holds a key or a connection string. Import the diagnostic setting only: it has the event hub's name, not its keys. Nothing was read."] };
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (e) {
    return { settings: [], problems: [`Not valid JSON: ${(e as Error).message}`] };
  }
  const list = Array.isArray(data) ? data : isObj(data) && Array.isArray(data.value) ? data.value : [data];
  const settings: ParseResult["settings"] = [];
  const problems: string[] = [];
  list.slice(0, MAX_SETTINGS).forEach((raw, i) => {
    const at = list.length > 1 ? `Setting ${i + 1}` : "The setting";
    const s = isObj(raw) ? readSetting(raw, at) : `${at}: not a JSON object.`;
    if (typeof s === "string") problems.push(s);
    else settings.push(s);
  });
  if (list.length > MAX_SETTINGS) problems.push(`Only the first ${MAX_SETTINGS} settings were read.`);
  return { settings, problems };
}

/** The file next to a published catalog (GitHub Pages, a web server) that holds its Azure
 * diagnostic settings, in the import format (one setting, a list, or { value: [...] }). */
export const STATIC_AZURE = "azure-diagnostics.json";

/**
 * The diagnostic settings a catalog served from a web server comes with: `azure-diagnostics.json`
 * next to its `catalog.json`, read as if imported on the Build page (none if there is no such
 * file, or it cannot be read: the same checks as an import, so a key in it refuses the file).
 */
export async function fetchStaticAzure(bundleUrl: string, at: string, fetchFn: (url: string, init?: RequestInit) => Promise<Response> = (u, i) => fetch(u, i)): Promise<AzureDiagnostic[]> {
  let url: string;
  try {
    url = new URL(STATIC_AZURE, new URL(bundleUrl, globalThis.location?.href ?? "http://localhost/")).href;
  } catch {
    return [];
  }
  try {
    const resp = await fetchFn(url, { cache: "no-cache" });
    if (!resp.ok) return [];
    const text = await resp.text();
    // A server that answers every path with its page (a dev server) has no such file.
    if (!/^\s*[[{]/.test(text)) return [];
    return parseDiagnosticSettings(text).settings.map((x) => ({ ...x, at }));
  } catch {
    return [];
  }
}

/** The event hubs a setting sends to: its own, or one per category when it names none. */
export function hubsOf(s: Pick<AzureDiagnostic, "eventHubNamespace" | "eventHubName" | "logs" | "metrics">): { namespace: string; hub: string; perCategory: boolean }[] {
  if (!s.eventHubNamespace) return [];
  if (s.eventHubName) return [{ namespace: s.eventHubNamespace, hub: s.eventHubName, perCategory: false }];
  // Azure names them insights-logs-<category> and insights-metrics-pt1m (lower case);
  // a category group (allLogs, audit) sends each of its categories to its own hub.
  return [
    ...s.logs.map((c) => ({ namespace: s.eventHubNamespace!, hub: `insights-logs-${c.toLowerCase()}`, perCategory: true })),
    ...(s.metrics.length ? [{ namespace: s.eventHubNamespace, hub: "insights-metrics-pt1m", perCategory: true }] : []),
  ];
}

/** An Event Hub input of the Splunk Add-on for Microsoft Cloud Services, as the catalog has it. */
export interface HubInput {
  id: string;
  name: string;
  namespace: string;
  hub: string;
  consumerGroup?: string;
  index?: string;
  sourcetype?: string;
  disabled: boolean;
  instance: string;
}

export function hubInputs(entities: Iterable<Entity>): HubInput[] {
  const out: HubInput[] = [];
  for (const e of entities) {
    if (e.type !== "input") continue;
    const p = (e.properties ?? {}) as Record<string, unknown>;
    const ms = (p.microsoft ?? {}) as { service?: string; settings?: Record<string, unknown> };
    const set = ms.settings ?? {};
    if (ms.service !== "Event Hubs" && !/event_hub/i.test(String(p.kind ?? ""))) continue;
    const ns = namespaceName(set.event_hub_namespace as string);
    const hub = String(set.event_hub_name ?? "").trim();
    if (!ns || !hub) continue;
    out.push({
      id: e.id,
      name: e.name.replace(/^[^:]+:\/\//, ""),
      namespace: ns,
      hub,
      consumerGroup: (set.consumer_group as string) || undefined,
      index: p.index as string | undefined,
      sourcetype: p.sourcetype as string | undefined,
      disabled: !!e.disabled,
      instance: e.instance,
    });
  }
  return out.sort((a, b) => a.namespace.localeCompare(b.namespace) || a.hub.localeCompare(b.hub) || a.name.localeCompare(b.name));
}

export type HubStatus = "read" | "disabled" | "otherNamespace" | "unread" | "noEventHub" | "nothingEnabled";

export interface HubCheck {
  namespace: string;
  hub: string;
  perCategory: boolean;
  status: HubStatus;
  /** Inputs that read this hub (enabled first), or that read a hub of this name elsewhere. */
  inputs: HubInput[];
}

const hubKey = (namespace: string, hub: string) => `${namespace.toLowerCase()}\n${hub.toLowerCase()}`;

/** The inputs by namespace and event hub, and by event hub alone (each in the inputs' order):
 * a thousand settings checked against thousands of inputs look each up rather than scan. */
interface HubIndex { size: number; exact: Map<string, HubInput[]>; byHub: Map<string, HubInput[]> }
const hubIndexes = new WeakMap<readonly HubInput[], HubIndex>();
function hubIndex(inputs: readonly HubInput[]): HubIndex {
  let x = hubIndexes.get(inputs);
  if (x && x.size === inputs.length) return x;
  x = { size: inputs.length, exact: new Map(), byHub: new Map() };
  for (const i of inputs) {
    const k = hubKey(i.namespace, i.hub);
    const h = i.hub.toLowerCase();
    (x.exact.get(k) ?? x.exact.set(k, []).get(k)!).push(i);
    (x.byHub.get(h) ?? x.byHub.set(h, []).get(h)!).push(i);
  }
  hubIndexes.set(inputs, x);
  return x;
}
/** Inputs reading this namespace's event hub of this name. */
const readersOf = (inputs: readonly HubInput[], namespace: string, hub: string): HubInput[] =>
  hubIndex(inputs).exact.get(hubKey(namespaceName(namespace), hub)) ?? [];

/** For each event hub a setting sends to: which inputs read it, and how well. */
export function checkSetting(s: AzureDiagnostic | ParseResult["settings"][number], inputs: HubInput[]): HubCheck[] {
  if (s.eventHubNamespace && !s.logs.length && !s.metrics.length) {
    // Every category switched off: it sends nothing, whichever input reads the hub.
    const hub = s.eventHubName ?? "";
    return [{ namespace: s.eventHubNamespace, hub, perCategory: !hub, status: "nothingEnabled", inputs: hub ? readersOf(inputs, s.eventHubNamespace, hub) : [] }];
  }
  const hubs = hubsOf(s);
  if (!hubs.length) return [{ namespace: "", hub: "", perCategory: false, status: "noEventHub", inputs: [] }];
  return hubs.map((h) => checkHub(h, inputs));
}

/** Which inputs read one event hub (namespace and name), whatever sends to it. */
export function checkHub<H extends { namespace: string; hub: string }>(h: H, inputs: HubInput[]): H & { status: HubStatus; inputs: HubInput[] } {
  const exact = readersOf(inputs, h.namespace, h.hub);
  const on = exact.filter((i) => !i.disabled);
  if (on.length) return { ...h, status: "read", inputs: [...on, ...exact.filter((i) => i.disabled)] };
  if (exact.length) return { ...h, status: "disabled", inputs: exact };
  const elsewhere = hubIndex(inputs).byHub.get(h.hub.toLowerCase()) ?? [];
  return { ...h, status: elsewhere.length ? "otherNamespace" : "unread", inputs: elsewhere };
}

/** The worst of a setting's hubs, for its row. */
export function settingStatus(checks: HubCheck[]): HubStatus {
  const order: HubStatus[] = ["noEventHub", "nothingEnabled", "unread", "otherNamespace", "disabled", "read"];
  return order.find((o) => checks.some((c) => c.status === o)) ?? "read";
}

export interface InputCheck {
  input: HubInput;
  /** Imported settings that send to the hub this input reads. */
  settings: AzureDiagnostic[];
  /** Other enabled inputs reading the same hub with the same consumer group: they share its events. */
  sharedWith: HubInput[];
}

/** For each Event Hub input: the imported settings that feed it, and consumer groups shared. */
export function checkInputs(inputs: HubInput[], settings: AzureDiagnostic[]): InputCheck[] {
  const cg = (i: HubInput) => (i.consumerGroup ?? "$Default").toLowerCase();
  // The settings sending to each namespace and event hub, in the settings' order, once each.
  const feeding = new Map<string, AzureDiagnostic[]>();
  for (const s of settings) {
    for (const k of new Set(hubsOf(s).map((h) => hubKey(namespaceName(h.namespace), h.hub)))) {
      (feeding.get(k) ?? feeding.set(k, []).get(k)!).push(s);
    }
  }
  return inputs.map((input) => {
    const k = hubKey(input.namespace, input.hub);
    return {
      input,
      settings: feeding.get(k) ?? [],
      sharedWith: input.disabled
        ? []
        : (hubIndex(inputs).exact.get(k) ?? []).filter((o) => o !== input && !o.disabled && cg(o) === cg(input)),
    };
  });
}

/** What each status means, and what to do about it. */
export const AZURE_STATUS: Record<HubStatus, { label: string; tone: "good" | "warning" | "critical"; fix: string }> = {
  read: { label: "Read by Splunk", tone: "good", fix: "" },
  disabled: { label: "Input disabled", tone: "warning", fix: "The input that reads this event hub is disabled: enable it, or the logs pile up in the hub unread." },
  otherNamespace: { label: "Other namespace", tone: "warning", fix: "An input reads an event hub of this name in another namespace: check the namespace of the setting or of the input." },
  unread: { label: "No input reads it", tone: "critical", fix: "No Event Hub input of the Splunk Add-on for Microsoft Cloud Services reads this event hub: add one for this namespace and event hub, or send the setting to a hub an input reads." },
  noEventHub: { label: "Not sent to an event hub", tone: "warning", fix: "This setting does not stream to Event Hubs, so the add-on's Event Hub inputs cannot read it." },
  nothingEnabled: { label: "No category enabled", tone: "warning", fix: "Every log and metric category of this setting is switched off, so it sends nothing to the event hub: switch on the categories Splunk needs." },
};

/** "Key Vault kvmgt"; "Entra ID (tenant)". */
export const azureResourceText = (s: Pick<AzureDiagnostic, "resourceType" | "resourceName">): string =>
  [resourceLabel(s.resourceType), s.resourceName].filter(Boolean).join(" ");

// --- in the catalog -------------------------------------------------------------------------

/** Imported settings as catalog objects, each linked to the Event Hub inputs that read its
 * hubs (feeds, inferred: matched by namespace and event hub name), so search, object pages,
 * the graph and lineage show them with everything else. A setting is put on the stack of
 * the inputs that read it; with none, on the stack with Event Hub inputs, else this one. */
export function azureEntities(
  bundle: Pick<CatalogBundle, "instances" | "entities"> & { edges?: Edge[] },
  settings: AzureDiagnostic[],
): { entities: Entity[]; edges: Edge[] } {
  if (!settings.length || !bundle.instances.length) return { entities: [], edges: [] };
  const inputs = hubInputs(bundle.entities);
  // The Azure tenant each input uses (directly, or through its account): the setting it reads
  // sends from that tenant.
  const tenantIds = new Map<string, string>();
  for (const e of bundle.entities) {
    if (e.type === "azureTenant") tenantIds.set(e.id, String((e.properties as { tenantId?: string } | undefined)?.tenantId ?? e.name).toLowerCase());
  }
  const tenantsOf = new Map<string, Set<string>>();
  const s = edgeStoreOf(bundle);
  const uses = s.typeNames.indexOf("uses");
  for (let p = 0; p < s.length; p++) {
    if (s.typeOf[p] !== uses) continue;
    const from = s.ids[s.from[p]], to = s.ids[s.to[p]];
    if (!tenantIds.has(to)) continue;
    if (!tenantsOf.has(from)) tenantsOf.set(from, new Set());
    tenantsOf.get(from)!.add(to);
  }
  const fallback = inputs.find((i) => !i.disabled)?.instance ?? inputs[0]?.instance
    ?? (bundle.instances.find((i) => !i.imported && /^splunk/.test(i.kind)) ?? bundle.instances.find((i) => !i.imported) ?? bundle.instances[0]).id;
  const used = new Set<string>();
  const entities: Entity[] = [];
  const edges: Edge[] = [];
  // Event hubs, resource groups and resource types: one object each, shared by the settings.
  const shared = new Map<string, Entity & { properties: Record<string, unknown> }>();
  const sharedObject = (type: string, key: string, instance: string, make: () => Omit<Entity, "id" | "type" | "instance" | "product">) => {
    const id = `${instance}:${type}:${key}`;
    const k = `${type}|${key.toLowerCase()}`;
    let e = shared.get(k);
    if (!e) {
      e = { id, type, instance, product: "splunk", ...make() } as Entity & { properties: Record<string, unknown> };
      shared.set(k, e);
    }
    return e;
  };
  const addTo = (e: { properties: Record<string, unknown> }, key: string, v: string) => {
    const list = (e.properties[key] as string[] | undefined) ?? [];
    if (!list.includes(v)) e.properties[key] = [...list, v].sort();
  };
  const linked = new Set<string>();
  const link = (x: Edge) => {
    const k = `${x.from}|${x.to}|${x.type}`;
    if (!linked.has(k)) { linked.add(k); edges.push(x); }
  };
  for (const s of [...settings].sort((a, b) => a._key.localeCompare(b._key))) {
    const checks = checkSetting(s, inputs);
    const status = settingStatus(checks);
    const readers = checks.filter((c) => c.status === "read" || c.status === "disabled").flatMap((c) => c.inputs);
    const metricsOff = s.metricsOff ?? [];
    const groups = new Set(s.logGroups ?? []);
    const named = (cs: string[]) => cs.map((c) => (groups.has(c) ? `${c} (group)` : c));
    const instance = readers[0]?.instance ?? fallback;
    const resource = s.resourceName || resourceLabel(s.resourceType);
    let id = `${instance}:${AZURE_KIND}:${[s.resourceGroup, resource, s.name].filter(Boolean).join("/")}`;
    if (used.has(id)) id = `${id}~${s._key.slice(-6)}`;
    used.add(id);
    const hubs = checks.filter((c) => c.hub).map((c) => `${c.namespace}/${c.hub}`);
    const what = [...named(s.logs), ...s.metrics].join(", ") || "no categories";
    const offText = [...named(s.logsOff), ...metricsOff];
    const tone = AZURE_STATUS[status].tone;
    const problems = checks.filter((c) => c.status !== "read");
    const tenants = [...new Set(readers.flatMap((r) => [...(tenantsOf.get(r.id) ?? [])]))].sort();
    entities.push({
      id,
      type: AZURE_KIND,
      name: s.name,
      displayName: `${s.name} (${resource})`,
      product: "splunk",
      instance,
      description: `Azure diagnostic setting of ${s.resourceName ? `the ${resourceLabel(s.resourceType)} ${s.resourceName}` : resourceLabel(s.resourceType)}`
        + `${s.resourceGroup ? ` (resource group ${s.resourceGroup})` : ""}: sends ${what} `
        + `${hubs.length ? `to the event hub${hubs.length === 1 ? "" : "s"} ${hubs.join(", ")}` : "to no event hub"}`
        + `${offText.length ? `; switched off: ${offText.join(", ")}` : ""}. ${AZURE_STATUS[status].label}.`,
      properties: {
        azureStatus: AZURE_STATUS[status].label,
        resourceType: s.resourceType,
        resource: resourceLabel(s.resourceType),
        ...(s.resourceName ? { resourceName: s.resourceName } : {}),
        ...(s.resourceGroup ? { resourceGroup: s.resourceGroup } : {}),
        ...(s.eventHubNamespace ? { eventHubNamespace: s.eventHubNamespace } : {}),
        ...(s.eventHubName ? { eventHubName: s.eventHubName } : {}),
        eventHubs: hubs,
        ...(s.authorizationRule ? { authorizationRule: s.authorizationRule } : {}),
        // Categories switched on (sent) and off, as the setting has them.
        logCategories: s.logs,
        logCategoriesOff: s.logsOff,
        ...(groups.size ? { logCategoryGroups: [...groups] } : {}),
        metricCategories: s.metrics,
        metricCategoriesOff: metricsOff,
        ...(s.otherDestinations.length ? { otherDestinations: s.otherDestinations } : {}),
        readBy: [...new Set(readers.map((i) => i.name))],
        ...(tenants.length ? { tenantIds: tenants.map((t) => tenantIds.get(t)!) } : {}),
        importedBy: s.by,
        importedAt: s.at,
      },
      // A finding like the build's own, so Findings, Health and the badges show it.
      health: (() => {
        const own = tone === "good" ? "ok" : tone;
        const list: { check: string; status: string; message: string }[] = [{
          check: "azureEventHub",
          status: own,
          message: tone === "good"
            ? `Read by ${[...new Set(readers.map((i) => i.name))].join(", ")}.`
            : `${AZURE_STATUS[status].label}${problems.some((c) => c.hub) ? `: ${problems.filter((c) => c.hub).map((c) => `${c.namespace}/${c.hub}`).join(", ")}` : ""}. ${AZURE_STATUS[status].fix}`,
        }];
        // Its data lands in main (inputs with no index of their own): mixed with
        // everything else there, at main's retention, readable by all who search main.
        const toMain = [...new Set(readers.filter((i) => !i.disabled && (i.index || "main").replace(/^default$/, "main") === "main").map((i) => i.name))];
        if (toMain.length) list.push({ check: "azureToMain", status: "warning", message: `Read by ${toMain.join(", ")} into the main index: give ${toMain.length === 1 ? "that input" : "those inputs"} an index of their own.` });
        const worst = list.some((c) => c.status === "critical") ? "critical" : list.some((c) => c.status === "warning") ? "warning" : own;
        return { status: worst, checks: list };
      })(),
    } as Entity);
    for (const i of new Set(readers.map((r) => r.id))) edges.push({ from: id, to: i, type: "feeds", origin: "inferred" });
    // The tenant of the inputs that read it (setting -> tenant, inferred).
    for (const t of tenants) edges.push({ from: id, to: t, type: "uses", origin: "inferred" });
    // The event hubs it sends to (setting -> event hub), each read by the inputs matched to it
    // (input reads event hub, inferred).
    for (const sent of checks) {
      if (!sent.hub) continue;
      // The hub's own status: which inputs read it, whatever this setting sends.
      const c = checkHub({ namespace: sent.namespace, hub: sent.hub }, inputs);
      const hub = sharedObject(AZURE_HUB, `${c.namespace}/${c.hub}`, instance, () => ({
        name: `${c.namespace}/${c.hub}`,
        displayName: `${c.namespace}/${c.hub}`,
        description: `Azure event hub ${c.hub} in the Event Hubs namespace ${c.namespace}, that imported diagnostic settings send to. ${AZURE_STATUS[c.status].label}.`,
        properties: {
          azureStatus: AZURE_STATUS[c.status].label,
          eventHubNamespace: c.namespace,
          eventHubName: c.hub,
          readBy: [...new Set(c.inputs.filter(() => c.status === "read" || c.status === "disabled").map((i) => i.name))].sort(),
        },
      }));
      addTo(hub, "sentBy", s.name);
      // A setting with every category off is set to send there but sends nothing.
      link({ from: id, to: hub.id, type: sent.status === "nothingEnabled" ? "uses" : "feeds" });
      if (c.status === "read" || c.status === "disabled") {
        for (const i of new Set(c.inputs.map((r) => r.id))) link({ from: i, to: hub.id, type: "reads", origin: "inferred" });
      }
    }
    // Its resource's group and type (setting member of each).
    if (s.resourceGroup) {
      const g = sharedObject(AZURE_GROUP, s.resourceGroup.toLowerCase(), instance, () => ({
        name: s.resourceGroup!,
        displayName: `${s.resourceGroup} (resource group)`,
        description: `Azure resource group ${s.resourceGroup}, with resources whose diagnostic settings were imported (by name: the subscription is not kept).`,
        properties: { resourceGroup: s.resourceGroup },
      }));
      addTo(g, "resources", resource);
      addTo(g, "diagnosticSettings", s.name);
      link({ from: id, to: g.id, type: "memberOf" });
    }
    const rt = sharedObject(AZURE_RTYPE, s.resourceType.toLowerCase(), instance, () => ({
      name: s.resourceType,
      displayName: `${resourceLabel(s.resourceType)} (${s.resourceType})`,
      description: `Azure resource type ${s.resourceType} (${resourceLabel(s.resourceType)}), of resources whose diagnostic settings were imported.`,
      properties: { resourceType: s.resourceType, resource: resourceLabel(s.resourceType) },
    }));
    if (s.resourceName) addTo(rt, "resources", s.resourceName);
    addTo(rt, "diagnosticSettings", s.name);
    link({ from: id, to: rt.id, type: "memberOf" });
    // Each category switched on feeds the setting (category -> setting -> input), with the
    // hub it goes to (the setting's hub, or its own insights-logs-<category> hub) and
    // whether an input reads it.
    const onCategories: [string, "log" | "metric"][] = [...s.logs.map((c) => [c, "log"] as [string, "log"]), ...s.metrics.map((c) => [c, "metric"] as [string, "metric"])];
    for (const [c, kind] of onCategories) {
      const hub = s.eventHubName ?? (kind === "metric" ? "insights-metrics-pt1m" : `insights-logs-${c.toLowerCase()}`);
      const check = s.eventHubNamespace ? checks.find((x) => x.hub === hub) : undefined;
      const cStatus: HubStatus = check?.status ?? "noEventHub";
      const feeds = check && (check.status === "read" || check.status === "disabled") ? check.inputs : [];
      const cid = `${id}/${kind}:${c}`;
      const group = kind === "log" && groups.has(c);
      entities.push({
        id: cid,
        type: AZURE_CATEGORY,
        name: c,
        displayName: `${c} (${resource})`,
        product: "splunk",
        instance,
        description: `${kind === "metric" ? "Metric category" : group ? "Log category group" : "Log category"} ${c} of the Azure diagnostic setting ${s.name} (${resource}), switched on`
          + `${check?.hub ? `: sent to the event hub ${check.namespace}/${check.hub}` : ": sent to no event hub"}. ${AZURE_STATUS[cStatus].label}.`,
        properties: {
          azureStatus: AZURE_STATUS[cStatus].label,
          categoryKind: kind === "metric" ? "metric" : group ? "log category group" : "log",
          enabled: true,
          diagnosticSetting: s.name,
          resource: resourceLabel(s.resourceType),
          ...(s.resourceName ? { resourceName: s.resourceName } : {}),
          ...(check?.hub ? { eventHub: `${check.namespace}/${check.hub}` } : {}),
          readBy: [...new Set(feeds.map((i) => i.name))],
        },
      } as Entity);
      edges.push({ from: cid, to: id, type: "feeds" });
    }
  }
  return { entities: [...entities, ...shared.values()], edges };
}

/** The catalog with the imported settings in it (any added before are replaced). */
export function withAzureSettings(bundle: CatalogBundle, settings: AzureDiagnostic[]): CatalogBundle {
  const had = bundle.entities.some(isAzure);
  if (!settings.length && !had) return bundle;
  const base = had ? bundle.entities.filter((e) => !isAzure(e)) : bundle.entities;
  const gone0 = had ? new Set(bundle.entities.filter(isAzure).map((e) => e.id)) : null;
  const all = edgeStoreOf(bundle);
  const out = gone0 ? Uint8Array.from(all.ids, (id) => (gone0.has(id) ? 1 : 0)) : null;
  const kept = out ? all.filter((p) => !out[all.from[p]]) : all;
  const { entities, edges } = azureEntities(attachEdges({ instances: bundle.instances, entities: base } as CatalogBundle, kept), settings);
  const merged = rebundle(bundle, { entities: entities.length ? [...base, ...entities] : base }, kept.concat(edges));
  // Saved SQL tables belong to one content: these settings are part of it.
  const key = contentKey(bundle);
  return withContentKey(merged, key && settings.length ? `${key}:az${azureSignature(settings)}` : key);
}

/** Changes when a setting is imported again or removed. */
export function azureSignature(settings: AzureDiagnostic[]): string {
  let h = 0x811c9dc5;
  for (const t of settings.map((s) => `${s._key}@${s.at}`).sort()) {
    for (let i = 0; i < t.length; i++) h = Math.imul(h ^ t.charCodeAt(i), 0x01000193);
  }
  return (h >>> 0).toString(16);
}

// --- kept in the Splunk app ---------------------------------------------------------------

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
const path = (rest = "") => `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}${rest}`;

function headers(json: boolean): Record<string, string> {
  const h: Record<string, string> = { "X-Requested-With": "XMLHttpRequest" };
  if (json) h["Content-Type"] = "application/json";
  const key = formKey();
  if (key) h["X-Splunk-Form-Key"] = key;
  return h;
}

export interface AzureStore {
  list(): Promise<AzureDiagnostic[]>;
  save(settings: ParseResult["settings"]): Promise<AzureDiagnostic[]>;
  remove(key: string): Promise<void>;
  /** Remove every one imported. */
  removeAll(): Promise<void>;
}

export function azureStore(fetchFn: Fetch = (u, i) => fetch(u, i)): AzureStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const rows = await listKind<AzureDiagnostic>(AZURE_KIND, "diagnostic settings", fetchFn);
      return rows.filter((r) => r.kind === AZURE_KIND && r.name).sort((a, b) =>
        resourceLabel(a.resourceType).localeCompare(resourceLabel(b.resourceType)) || a.resourceName.localeCompare(b.resourceName) || a.name.localeCompare(b.name));
    },
    async save(settings) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: AzureDiagnostic[] = settings.map((s) => ({ ...s, by, at }));
      for (let i = 0; i < docs.length; i += 100) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 100)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers (the delvecat_publisher role) and admins can import diagnostic settings.");
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    removeAll: () => removeKind(AZURE_KIND, "Only catalog publishers and admins can remove imported settings.", fetchFn),
    async remove(key) {
      if (!key.startsWith("azdiag-")) throw new Error("Not an imported diagnostic setting.");
      const resp = await fetchFn(splunkdUrl(`${path(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers and admins can remove imported settings.");
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}
