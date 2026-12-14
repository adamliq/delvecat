/**
 * Names for Azure subscriptions, imported on the Build page as CSV: subscription id,
 * subscription name. The catalog knows a subscription only by its id (the Microsoft add-on
 * inputs name it); with a name, the subscription object shows and is found by that name.
 *
 * As with tenant names (azureTenants.ts): only the id and the name are kept, other columns
 * are not read, a name that holds an email address is refused, and text with a key or secret
 * is refused whole. In the Splunk app they are kept in the app's own KV store collection
 * `delvecat_catalog` (documents of their own kind, never in the catalog itself), and added
 * to the catalog as it loads.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { rebundle } from "./edgeStore";
import { azureTenantSecret, SECRET_KINDS } from "./secretText";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser } from "./splunkBuild";
import { listKind, removeKind } from "./kvImports";
import { cleanName, csvRows, EMAIL, GUID, headers, MAX_TENANTS, MAX_TEXT } from "./azureTenants";

export const SUBSCRIPTION_NAME_KIND = "azureSubscriptionName";
const SUBSCRIPTION_TYPE = "azureSubscription";
const COLLECTION = "delvecat_catalog";
const KEY_PREFIX = "azsub-";
export const MAX_SUBSCRIPTIONS = MAX_TENANTS;

export interface AzureSubscriptionName {
  _key: string;
  kind: typeof SUBSCRIPTION_NAME_KIND;
  /** Lower case, as the catalog has it. */
  subscriptionId: string;
  name: string;
  by?: string;
  at: string;
}

export interface SubscriptionParseResult {
  subscriptions: Omit<AzureSubscriptionName, "by" | "at">[];
  /** What could not be read, one line each. */
  problems: string[];
}

const subscriptionKey = (id: string) => `${KEY_PREFIX}${id}`;

/**
 * Read "subscription id, subscription name" CSV. A header row is optional: with one, the
 * columns are found by name (subscription id / subscriptionId / id, and subscription name /
 * name / display name), in any order; without one, the first column is the id and the second
 * the name. The Azure portal's subscription list export (Subscription name, Subscription ID,
 * …) reads as it is.
 */
export function parseSubscriptionCsv(text: string): SubscriptionParseResult {
  if (text.length > MAX_TEXT) return { subscriptions: [], problems: [`The text is too large (over ${MAX_TEXT.toLocaleString()} characters).`] };
  if (azureTenantSecret(text)) return { subscriptions: [], problems: [`The text holds ${SECRET_KINDS}: nothing was imported. Only subscription ids and names are needed.`] };
  const rows = csvRows(text);
  const problems: string[] = [];
  if (!rows.length) return { subscriptions: [], problems: ["No rows found."] };
  let idCol = 0;
  let nameCol = 1;
  let start = 0;
  const first = rows[0].map((c) => c.toLowerCase());
  if (!first.some((c) => GUID.test(c))) {
    start = 1;
    const norm = first.map((c) => c.replace(/[^a-z]/g, ""));
    const id = norm.findIndex((c) => ["subscriptionid", "id", "subscription", "azuresubscriptionid"].includes(c));
    const name = norm.findIndex((c, i) => i !== id && ["subscriptionname", "name", "displayname", "subscriptiondisplayname"].includes(c));
    if (id < 0 || name < 0) {
      return { subscriptions: [], problems: ["The header has no subscription id and subscription name columns (for example: subscription_id,subscription_name)."] };
    }
    idCol = id;
    nameCol = name;
  }
  const byId = new Map<string, Omit<AzureSubscriptionName, "by" | "at">>();
  for (let r = start; r < rows.length; r++) {
    const line = r + 1;
    const id = (rows[r][idCol] ?? "").toLowerCase().replace(/^\{|\}$/g, "");
    const name = cleanName(rows[r][nameCol] ?? "");
    if (!GUID.test(id)) { problems.push(`Line ${line}: "${id.slice(0, 40)}" is not a subscription id (a GUID).`); continue; }
    if (!name) { problems.push(`Line ${line}: subscription ${id} has no name.`); continue; }
    if (EMAIL.test(name)) { problems.push(`Line ${line}: the name of subscription ${id} holds an email address; not imported.`); continue; }
    if (byId.has(id) && byId.get(id)!.name !== name) problems.push(`Line ${line}: subscription ${id} is named twice; the last name is kept.`);
    byId.set(id, { _key: subscriptionKey(id), kind: SUBSCRIPTION_NAME_KIND, subscriptionId: id, name });
    if (byId.size > MAX_SUBSCRIPTIONS) {
      byId.delete(id);
      problems.push(`More than ${MAX_SUBSCRIPTIONS.toLocaleString()} subscriptions: line ${line} and later were not read.`);
      break;
    }
  }
  return { subscriptions: [...byId.values()], problems };
}

/** The subscription's id, for an azureSubscription object. */
export function subscriptionIdOf(e: Entity): string | undefined {
  if (e.type !== SUBSCRIPTION_TYPE) return undefined;
  const v = (e.properties as { subscriptionId?: unknown } | undefined)?.subscriptionId;
  return typeof v === "string" ? v.toLowerCase() : e.name.toLowerCase();
}

/** The catalog with its subscriptions named (names added before are replaced). */
export function withSubscriptionNames(bundle: CatalogBundle, names: AzureSubscriptionName[]): CatalogBundle {
  const byId = new Map(names.map((n) => [n.subscriptionId, n]));
  let changed = false;
  const entities = bundle.entities.map((e) => {
    const id = subscriptionIdOf(e);
    if (!id) return e;
    const props = { ...(e.properties ?? {}) } as Record<string, unknown>;
    const had = "subscriptionName" in props;
    const n = byId.get(id);
    if (!n && !had) return e;
    changed = true;
    delete props.subscriptionName;
    delete props.subscriptionNameImportedBy;
    delete props.subscriptionNameImportedAt;
    if (!n) return { ...e, displayName: `Azure subscription ${id}`, properties: props };
    return {
      ...e,
      displayName: `${n.name} (Azure subscription)`,
      properties: { ...props, subscriptionName: n.name, subscriptionNameImportedBy: n.by, subscriptionNameImportedAt: n.at },
    };
  });
  if (!changed) return bundle;
  const key = contentKey(bundle);
  return withContentKey(rebundle(bundle, { entities }), key && names.length ? `${key}:sn${subscriptionSignature(names)}` : key);
}

/** Changes when a name is imported again or removed. */
export function subscriptionSignature(names: AzureSubscriptionName[]): string {
  let h = 0x811c9dc5;
  for (const t of names.map((n) => `${n._key}@${n.at}=${n.name}`).sort()) {
    for (let i = 0; i < t.length; i++) h = Math.imul(h ^ t.charCodeAt(i), 0x01000193);
  }
  return (h >>> 0).toString(16);
}

// --- kept in the Splunk app ---------------------------------------------------------------

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
const path = (rest = "") => `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}${rest}`;

export interface SubscriptionStore {
  list(): Promise<AzureSubscriptionName[]>;
  save(subscriptions: SubscriptionParseResult["subscriptions"]): Promise<AzureSubscriptionName[]>;
  remove(key: string): Promise<void>;
  /** Remove every one imported. */
  removeAll(): Promise<void>;
}

const DENIED_SAVE = "Only catalog publishers (the delvecat_publisher role) and admins can import subscription names.";
const DENIED_REMOVE = "Only catalog publishers and admins can remove imported subscription names.";

export function subscriptionStore(fetchFn: Fetch = (u, i) => fetch(u, i)): SubscriptionStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const rows = await listKind<AzureSubscriptionName>(SUBSCRIPTION_NAME_KIND, "subscription names", fetchFn);
      return rows
        .filter((r) => r.kind === SUBSCRIPTION_NAME_KIND && typeof r.subscriptionId === "string" && GUID.test(r.subscriptionId) && r.name)
        .sort((a, b) => a.name.localeCompare(b.name) || a.subscriptionId.localeCompare(b.subscriptionId));
    },
    async save(subscriptions) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: AzureSubscriptionName[] = subscriptions.map((t) => ({ ...t, by, at }));
      for (let i = 0; i < docs.length; i += 500) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 500)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error(DENIED_SAVE);
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    removeAll: () => removeKind(SUBSCRIPTION_NAME_KIND, DENIED_REMOVE, fetchFn),
    async remove(key) {
      if (!key.startsWith(KEY_PREFIX)) throw new Error("Not an imported subscription name.");
      const resp = await fetchFn(splunkdUrl(`${path(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error(DENIED_REMOVE);
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}
