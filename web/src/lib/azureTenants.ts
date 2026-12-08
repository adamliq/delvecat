/**
 * Names for Azure (Microsoft Entra ID) tenants, imported on the Build page as CSV: tenant
 * id, tenant name. The catalog knows a tenant only by its id (the Microsoft add-on inputs
 * and accounts name it); with a name, the tenant object shows and is found by that name.
 *
 * Only the id and the name are kept. Other columns are not read; a name that holds an
 * email address is refused, and text with a key or secret is refused whole.
 *
 * In the Splunk app they are kept in the app's own KV store collection `delvecat_catalog`
 * (documents of their own kind, next to the catalog's, never in the catalog itself), and
 * added to the catalog as it loads.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { rebundle } from "./edgeStore";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser, formKey } from "./splunkBuild";

export const TENANT_NAME_KIND = "azureTenantName";
const TENANT_TYPE = "azureTenant";
const COLLECTION = "delvecat_catalog";
const KEY_PREFIX = "aztenant-";
/** The most rows one import takes, the longest name kept, and the largest text read. */
export const MAX_TENANTS = 10_000;
export const MAX_NAME = 200;
export const MAX_TEXT = 2_000_000;

const TENANT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EMAIL = /[^\s@<>"',;]+@[^\s@<>"',;]+\.[a-z]{2,}/i;
const SECRET = /SharedAccessKey=|AccountKey=|client[_ ]?secret|password|-----BEGIN /i;

export interface AzureTenantName {
  _key: string;
  kind: typeof TENANT_NAME_KIND;
  /** Lower case, as the catalog has it. */
  tenantId: string;
  name: string;
  by?: string;
  at: string;
}

export interface TenantParseResult {
  tenants: Omit<AzureTenantName, "by" | "at">[];
  /** What could not be read, one line each. */
  problems: string[];
}

/** The rows of CSV text (quoted values, "" inside quotes, CR LF or LF). */
export function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"' && !cell.trim()) { cell = ""; quoted = true; }
    else if (ch === "," || ch === ";" || ch === "\t") { row.push(cell); cell = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.map((r) => r.map((c) => c.trim())).filter((r) => r.some(Boolean));
}

const tenantKey = (id: string) => `${KEY_PREFIX}${id}`;
/** A name as kept: spaces collapsed, no leading formula characters, at most MAX_NAME. */
function cleanName(v: string): string {
  return v.replace(/\s+/g, " ").replace(/^['=+\-@]+/, "").trim().slice(0, MAX_NAME);
}

/**
 * Read "tenant id, tenant name" CSV. A header row is optional: with one, the columns are
 * found by name (tenant id / tenantId / id / directory id, and tenant name / name / display
 * name), in any order; without one, the first column is the id and the second the name.
 */
export function parseTenantCsv(text: string): TenantParseResult {
  if (text.length > MAX_TEXT) return { tenants: [], problems: [`The text is too large (over ${MAX_TEXT.toLocaleString()} characters).`] };
  if (SECRET.test(text)) return { tenants: [], problems: ["The text holds a key, secret or password: nothing was imported. Only tenant ids and names are needed."] };
  const rows = csvRows(text);
  const problems: string[] = [];
  if (!rows.length) return { tenants: [], problems: ["No rows found."] };
  let idCol = 0;
  let nameCol = 1;
  let start = 0;
  const first = rows[0].map((c) => c.toLowerCase());
  if (!first.some((c) => TENANT_ID.test(c))) {
    start = 1;
    const norm = first.map((c) => c.replace(/[^a-z]/g, ""));
    const id = norm.findIndex((c) => ["tenantid", "id", "directoryid", "tenant", "azuretenantid", "entratenantid"].includes(c));
    const name = norm.findIndex((c, i) => i !== id && ["tenantname", "name", "displayname", "tenantdisplayname", "directoryname", "organization", "organisation"].includes(c));
    if (id < 0 || name < 0) {
      return { tenants: [], problems: ["The header has no tenant id and tenant name columns (for example: tenant_id,tenant_name)."] };
    }
    idCol = id;
    nameCol = name;
  }
  const byId = new Map<string, Omit<AzureTenantName, "by" | "at">>();
  for (let r = start; r < rows.length; r++) {
    const line = r + 1;
    const id = (rows[r][idCol] ?? "").toLowerCase().replace(/^\{|\}$/g, "");
    const name = cleanName(rows[r][nameCol] ?? "");
    if (!TENANT_ID.test(id)) { problems.push(`Line ${line}: "${id.slice(0, 40)}" is not a tenant id (a GUID).`); continue; }
    if (!name) { problems.push(`Line ${line}: tenant ${id} has no name.`); continue; }
    if (EMAIL.test(name)) { problems.push(`Line ${line}: the name of tenant ${id} holds an email address; not imported.`); continue; }
    if (byId.has(id) && byId.get(id)!.name !== name) problems.push(`Line ${line}: tenant ${id} is named twice; the last name is kept.`);
    byId.set(id, { _key: tenantKey(id), kind: TENANT_NAME_KIND, tenantId: id, name });
    if (byId.size > MAX_TENANTS) {
      byId.delete(id);
      problems.push(`More than ${MAX_TENANTS.toLocaleString()} tenants: line ${line} and later were not read.`);
      break;
    }
  }
  return { tenants: [...byId.values()], problems };
}

/** The tenant's id, for an azureTenant object. */
export function tenantIdOf(e: Entity): string | undefined {
  if (e.type !== TENANT_TYPE) return undefined;
  const v = (e.properties as { tenantId?: unknown } | undefined)?.tenantId;
  return typeof v === "string" ? v.toLowerCase() : e.name.toLowerCase();
}

/** The catalog with its tenants named (names added before are replaced). */
export function withTenantNames(bundle: CatalogBundle, names: AzureTenantName[]): CatalogBundle {
  const byId = new Map(names.map((n) => [n.tenantId, n]));
  let changed = false;
  const entities = bundle.entities.map((e) => {
    if (e.type === "azureDiagnosticSetting") return namedSetting(e, byId, () => { changed = true; });
    const id = tenantIdOf(e);
    if (!id) return e;
    const props = { ...(e.properties ?? {}) } as Record<string, unknown>;
    const had = "tenantName" in props;
    const n = byId.get(id);
    if (!n && !had) return e;
    changed = true;
    delete props.tenantName;
    delete props.tenantNameImportedBy;
    delete props.tenantNameImportedAt;
    if (!n) return { ...e, displayName: `Azure tenant ${id}`, properties: props };
    return {
      ...e,
      displayName: `${n.name} (Azure tenant)`,
      properties: { ...props, tenantName: n.name, tenantNameImportedBy: n.by, tenantNameImportedAt: n.at },
    };
  });
  if (!changed) return bundle;
  const key = contentKey(bundle);
  return withContentKey(rebundle(bundle, { entities }), key && names.length ? `${key}:tn${tenantSignature(names)}` : key);
}

/** An imported diagnostic setting with the names of the tenants it sends from (found by them). */
function namedSetting(e: Entity, byId: Map<string, AzureTenantName>, changed: () => void): Entity {
  const props = (e.properties ?? {}) as Record<string, unknown>;
  const ids = Array.isArray(props.tenantIds) ? (props.tenantIds as string[]) : [];
  const names = ids.map((id) => byId.get(id)?.name).filter((n): n is string => !!n);
  const had = Array.isArray(props.tenantNames);
  if (!names.length && !had) return e;
  changed();
  const { tenantNames: _old, ...rest } = props;
  void _old;
  return { ...e, properties: names.length ? { ...rest, tenantNames: names } : rest };
}

/** Changes when a name is imported again or removed. */
export function tenantSignature(names: AzureTenantName[]): string {
  let h = 0x811c9dc5;
  for (const t of names.map((n) => `${n._key}@${n.at}=${n.name}`).sort()) {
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

export interface TenantStore {
  list(): Promise<AzureTenantName[]>;
  save(tenants: TenantParseResult["tenants"]): Promise<AzureTenantName[]>;
  remove(key: string): Promise<void>;
}

export function tenantStore(fetchFn: Fetch = (u, i) => fetch(u, i)): TenantStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const q = encodeURIComponent(JSON.stringify({ kind: TENANT_NAME_KIND }));
      const resp = await fetchFn(splunkdUrl(`${path()}?output_mode=json&query=${q}`), { credentials: "same-origin", cache: "no-store" });
      if (resp.status === 404 || resp.status === 403) return [];
      if (!resp.ok) throw new Error(`Could not read the imported tenant names (HTTP ${resp.status})`);
      const rows = (await resp.json()) as AzureTenantName[];
      return rows
        .filter((r) => r.kind === TENANT_NAME_KIND && typeof r.tenantId === "string" && TENANT_ID.test(r.tenantId) && r.name)
        .sort((a, b) => a.name.localeCompare(b.name) || a.tenantId.localeCompare(b.tenantId));
    },
    async save(tenants) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: AzureTenantName[] = tenants.map((t) => ({ ...t, by, at }));
      for (let i = 0; i < docs.length; i += 500) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 500)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers (the delvecat_publisher role) and admins can import tenant names.");
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    async remove(key) {
      if (!key.startsWith(KEY_PREFIX)) throw new Error("Not an imported tenant name.");
      const resp = await fetchFn(splunkdUrl(`${path(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers and admins can remove imported tenant names.");
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}
