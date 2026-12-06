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
import type { Entity } from "../generated/catalog";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser, formKey } from "./splunkBuild";

export const AZURE_KIND = "azureDiagnosticSetting";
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
  /** Log categories (or category groups such as allLogs) sent, and those switched off. */
  logs: string[];
  logsOff: string[];
  /** Metric categories sent (AllMetrics). */
  metrics: string[];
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
const SECRET = /SharedAccessKey\s*=|"(primaryKey|secondaryKey|primaryConnectionString|secondaryConnectionString|accountKey|clientSecret|password)"\s*:/i;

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
  const logs: string[] = [];
  const logsOff: string[] = [];
  for (const l of Array.isArray(p.logs) ? p.logs : []) {
    if (!isObj(l)) continue;
    const c = str(l.category) ?? str(l.categoryGroup);
    if (c) (l.enabled === false ? logsOff : logs).push(c);
  }
  const metrics = (Array.isArray(p.metrics) ? p.metrics : [])
    .filter((m): m is Json => isObj(m) && m.enabled !== false)
    .map((m) => str(m.category) ?? str(m.timeGrain) ?? "metrics");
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
    metrics,
    otherDestinations,
  } as const;
  return { ...s, _key: settingKey(s) };
}

/** Diagnostic settings from pasted or uploaded JSON: one, a list, or { value: [...] }. */
export function parseDiagnosticSettings(text: string): ParseResult {
  if (text.length > MAX_TEXT) return { settings: [], problems: [`The text is larger than ${MAX_TEXT / 1e6} MB: import fewer settings at a time.`] };
  if (SECRET.test(text)) {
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

export type HubStatus = "read" | "disabled" | "otherNamespace" | "unread" | "noEventHub";

export interface HubCheck {
  namespace: string;
  hub: string;
  perCategory: boolean;
  status: HubStatus;
  /** Inputs that read this hub (enabled first), or that read a hub of this name elsewhere. */
  inputs: HubInput[];
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** For each event hub a setting sends to: which inputs read it, and how well. */
export function checkSetting(s: AzureDiagnostic | ParseResult["settings"][number], inputs: HubInput[]): HubCheck[] {
  const hubs = hubsOf(s);
  if (!hubs.length) return [{ namespace: "", hub: "", perCategory: false, status: "noEventHub", inputs: [] }];
  return hubs.map((h) => {
    const exact = inputs.filter((i) => same(i.namespace, namespaceName(h.namespace)) && same(i.hub, h.hub));
    const on = exact.filter((i) => !i.disabled);
    if (on.length) return { ...h, status: "read", inputs: [...on, ...exact.filter((i) => i.disabled)] };
    if (exact.length) return { ...h, status: "disabled", inputs: exact };
    const elsewhere = inputs.filter((i) => same(i.hub, h.hub));
    return { ...h, status: elsewhere.length ? "otherNamespace" : "unread", inputs: elsewhere };
  });
}

/** The worst of a setting's hubs, for its row. */
export function settingStatus(checks: HubCheck[]): HubStatus {
  const order: HubStatus[] = ["noEventHub", "unread", "otherNamespace", "disabled", "read"];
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
  return inputs.map((input) => ({
    input,
    settings: settings.filter((s) => hubsOf(s).some((h) => same(namespaceName(h.namespace), input.namespace) && same(h.hub, input.hub))),
    sharedWith: input.disabled
      ? []
      : inputs.filter((o) => o !== input && !o.disabled && same(o.namespace, input.namespace) && same(o.hub, input.hub) && cg(o) === cg(input)),
  }));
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
}

export function azureStore(fetchFn: Fetch = (u, i) => fetch(u, i)): AzureStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const q = encodeURIComponent(JSON.stringify({ kind: AZURE_KIND }));
      const resp = await fetchFn(splunkdUrl(`${path()}?output_mode=json&query=${q}`), { credentials: "same-origin", cache: "no-store" });
      if (resp.status === 404 || resp.status === 403) return [];
      if (!resp.ok) throw new Error(`Could not read the imported diagnostic settings (HTTP ${resp.status})`);
      const rows = (await resp.json()) as AzureDiagnostic[];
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
