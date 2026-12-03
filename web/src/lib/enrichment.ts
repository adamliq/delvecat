/**
 * Vendor, product, system ID and owner for inputs, sourcetypes, sources and hosts,
 * entered by hand.
 *
 * In the Splunk app they are kept in the app's own KV store collection
 * `delvecat_enrichment` (readable by everyone who can use the app, writable by catalog
 * publishers and admins), so a team shares them and they apply at once, without a new
 * build. Elsewhere (the demo, a catalog opened from files) they are kept in this browser.
 *
 * An entry names one object, or many with a pattern (`web-*`, `pan:*`), on one stack or
 * every stack. For each object and each value the most specific entry wins: an exact name
 * before a pattern, one stack before every stack, a longer pattern before a shorter one.
 * Inputs with no vendor or product of their own take them from the sourcetype they feed.
 *
 * Owners are team or person names: email addresses are refused, so none are stored.
 */
import type { Catalog } from "./catalog";
import type { Entity } from "../generated/catalog";
import { APP, IN_SPLUNK, splunkdUrl } from "./splunkSource";
import { canBuild, currentUser, formKey } from "./splunkBuild";

export const ENRICHMENT_COLLECTION = "delvecat_enrichment";
const LOCAL = "delvecat.enrichment";

/** The object types that can be enriched. */
export const ENRICHABLE = ["input", "sourcetype", "source", "host"] as const;
export type EnrichableType = (typeof ENRICHABLE)[number];
export const isEnrichable = (type: string): type is EnrichableType => (ENRICHABLE as readonly string[]).includes(type);

/** The values, in the order they are shown. */
export const VALUE_FIELDS = ["vendor", "product", "systemId", "owner"] as const;
export type ValueField = (typeof VALUE_FIELDS)[number];
export const VALUE_LABEL: Record<ValueField, string> = { vendor: "Vendor", product: "Product", systemId: "System ID", owner: "Owner" };

export interface EnrichmentInput {
  type: EnrichableType;
  /** One stack's name, or empty for every stack. */
  instance?: string;
  /** An object name, or a pattern with * and ?. Matched ignoring case. */
  pattern: string;
  vendor?: string;
  product?: string;
  systemId?: string;
  owner?: string;
  note?: string;
}

export interface Enrichment extends EnrichmentInput {
  _key: string;
  by?: string;
  at: string;
}

export const MAX_VALUE = 120;
export const MAX_PATTERN = 200;
export const MAX_NOTE = 500;
const EMAIL = /[^\s@]+@[^\s@]+\.[^\s@]+/;

const isPattern = (p: string) => /[*?]/.test(p);

/** Problems with an entry, in words; empty when it can be saved. */
export function validate(e: EnrichmentInput): string[] {
  const problems: string[] = [];
  if (!isEnrichable(e.type)) problems.push("Choose the kind of object: input, sourcetype, source or host.");
  const pattern = e.pattern?.trim() ?? "";
  if (!pattern) problems.push("Enter the object's name, or a pattern such as web-* for many.");
  else if (pattern.length > MAX_PATTERN) problems.push(`The name or pattern is longer than ${MAX_PATTERN} characters.`);
  else if (/^[*?]+$/.test(pattern)) problems.push("A pattern of only * or ? would match everything: name at least part of it.");
  if (!VALUE_FIELDS.some((f) => e[f]?.trim())) problems.push("Enter at least one of vendor, product, system ID or owner.");
  for (const f of VALUE_FIELDS) {
    const v = e[f]?.trim() ?? "";
    if (v.length > MAX_VALUE) problems.push(`${VALUE_LABEL[f]} is longer than ${MAX_VALUE} characters.`);
    if (EMAIL.test(v)) problems.push(`${VALUE_LABEL[f]} looks like an email address: enter a team or person name instead (email addresses are not stored).`);
  }
  if ((e.note?.length ?? 0) > MAX_NOTE) problems.push(`The note is longer than ${MAX_NOTE} characters.`);
  if (EMAIL.test(e.note ?? "")) problems.push("The note contains an email address: leave it out (email addresses are not stored).");
  return problems;
}

/** The entry as stored: trimmed, empty values left out. */
function clean(e: EnrichmentInput): EnrichmentInput {
  const out: EnrichmentInput = { type: e.type, pattern: e.pattern.trim() };
  if (e.instance?.trim()) out.instance = e.instance.trim();
  for (const f of [...VALUE_FIELDS, "note"] as const) {
    const v = e[f]?.trim();
    if (v) out[f] = v;
  }
  return out;
}

/** A stable key: entering the same object or pattern again replaces the entry. */
export function enrichmentKey(type: string, instance: string | undefined, pattern: string): string {
  const fnv = (s: string, h: number) => {
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
  };
  const text = `${type}\u0000${instance?.trim() ?? ""}\u0000${pattern.trim().toLowerCase()}`;
  return `en-${fnv(text, 0x811c9dc5)}${fnv(text, 0x050c5d1f)}`;
}

// --- resolving: which entry gives each object its values -----------------------------

export type How = "set" | "rule" | "inherited";

export interface ResolvedValue {
  value: string;
  how: How;
  /** The entry it came from. */
  entry: Enrichment;
  /** For an inherited value: the object it came from. */
  via?: string;
}

export type Resolved = Partial<Record<ValueField, ResolvedValue>>;

function globRegExp(pattern: string): RegExp {
  const body = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${body}$`, "i");
}

interface Compiled {
  entry: Enrichment;
  re: RegExp;
}

/** Entries for one type, in the order they win. */
export interface TypeRules {
  exact: Map<string, Enrichment[]>; // "instance\0name" and "\0name" (every stack)
  patterns: Compiled[];
}

function literalLength(p: string): number {
  return p.replace(/[*?]/g, "").length;
}

export function compile(entries: Enrichment[]): Map<string, TypeRules> {
  const byType = new Map<string, TypeRules>();
  for (const entry of entries) {
    if (!isEnrichable(entry.type) || !entry.pattern) continue;
    let rules = byType.get(entry.type);
    if (!rules) byType.set(entry.type, (rules = { exact: new Map(), patterns: [] }));
    if (isPattern(entry.pattern)) rules.patterns.push({ entry, re: globRegExp(entry.pattern) });
    else {
      const k = `${entry.instance ?? ""}\u0000${entry.pattern.toLowerCase()}`;
      const list = rules.exact.get(k);
      if (list) list.push(entry);
      else rules.exact.set(k, [entry]);
    }
  }
  const newer = (a: Enrichment, b: Enrichment) => (b.at ?? "").localeCompare(a.at ?? "");
  for (const rules of byType.values()) {
    rules.patterns.sort(
      (a, b) =>
        Number(!!b.entry.instance) - Number(!!a.entry.instance) ||
        literalLength(b.entry.pattern) - literalLength(a.entry.pattern) ||
        newer(a.entry, b.entry),
    );
    for (const list of rules.exact.values()) list.sort(newer);
  }
  return byType;
}

/** One object's own values (no inheritance). */
export function resolveOwn(entity: Pick<Entity, "type" | "name" | "instance">, rules: Map<string, TypeRules>): Resolved {
  const r = rules.get(entity.type);
  const out: Resolved = {};
  if (!r) return out;
  const name = entity.name.toLowerCase();
  let missing = VALUE_FIELDS.length;
  const take = (entry: Enrichment, how: How) => {
    for (const f of VALUE_FIELDS) {
      const v = entry[f];
      if (v && !out[f]) {
        out[f] = { value: v, how, entry };
        missing--;
      }
    }
  };
  for (const entry of r.exact.get(`${entity.instance}\u0000${name}`) ?? []) take(entry, "set");
  for (const entry of r.exact.get(`\u0000${name}`) ?? []) take(entry, "set");
  for (const c of r.patterns) {
    if (!missing) break;
    if (c.entry.instance && c.entry.instance !== entity.instance) continue;
    if (c.re.test(entity.name)) take(c.entry, "rule");
  }
  return out;
}

const INHERITED: ValueField[] = ["vendor", "product"];

/** One object's values, with vendor and product an input takes from the sourcetype it feeds. */
export function resolveEntity(catalog: Catalog, entity: Entity, rules: Map<string, TypeRules>): Resolved {
  const own = resolveOwn(entity, rules);
  if (entity.type !== "input" || INHERITED.every((f) => own[f])) return own;
  for (const edge of catalog.edgesFrom(entity.id)) {
    if (edge.type !== "feeds") continue;
    const st = catalog.byId.get(edge.to);
    if (st?.type !== "sourcetype") continue;
    const from = resolveOwn(st, rules);
    for (const f of INHERITED) {
      const v = from[f];
      if (!own[f] && v) own[f] = { value: v.value, how: "inherited", entry: v.entry, via: st.id };
    }
    if (INHERITED.every((f) => own[f])) break;
  }
  return own;
}

export interface EnrichedRow {
  entity: Entity;
  values: Resolved;
}

/** Every input, sourcetype, source and host with its values (empty when it has none). */
export function resolveAll(catalog: Catalog, entries: Enrichment[], types: readonly EnrichableType[] = ENRICHABLE): EnrichedRow[] {
  const rules = compile(entries);
  const rows: EnrichedRow[] = [];
  for (const type of types) for (const entity of catalog.ofType(type)) rows.push({ entity, values: resolveEntity(catalog, entity, rules) });
  return rows;
}

/** "set here", "rule web-*", "from sourcetype pan:traffic". */
export function howLabel(v: ResolvedValue, nameOf: (id: string) => string = (id) => id): string {
  if (v.how === "inherited") return `from sourcetype ${v.via ? nameOf(v.via) : ""}`.trim();
  if (v.how === "rule") return `rule ${v.entry.pattern}${v.entry.instance ? ` on ${v.entry.instance}` : ""}`;
  return "set here";
}

// --- storage ----------------------------------------------------------------------------

export interface EnrichmentStore {
  /** Where the entries are kept, in words. */
  where: string;
  list(): Promise<Enrichment[]>;
  canWrite(): Promise<boolean>;
  save(e: EnrichmentInput): Promise<Enrichment>;
  remove(key: string): Promise<void>;
}

class InvalidEntry extends Error {}

function prepare(e: EnrichmentInput, by?: string): Enrichment {
  const problems = validate(e);
  if (problems.length) throw new InvalidEntry(problems.join(" "));
  const c = clean(e);
  return { ...c, _key: enrichmentKey(c.type, c.instance, c.pattern), at: new Date().toISOString(), ...(by ? { by } : {}) };
}

const memory = new Map<string, string>();

function readLocal(): Enrichment[] {
  let raw: string | null | undefined;
  try {
    raw = globalThis.localStorage?.getItem(LOCAL);
  } catch {
    raw = undefined;
  }
  try {
    const v = JSON.parse(raw ?? memory.get(LOCAL) ?? "[]");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

function writeLocal(list: Enrichment[]): void {
  const text = JSON.stringify(list);
  memory.set(LOCAL, text);
  try {
    globalThis.localStorage?.setItem(LOCAL, text);
  } catch {
    // storage blocked: kept for this page session
  }
}

export const browserEnrichmentStore: EnrichmentStore = {
  where: "in this browser only",
  list: async () => readLocal(),
  canWrite: async () => true,
  async save(e) {
    const entry = prepare(e);
    writeLocal([...readLocal().filter((x) => x._key !== entry._key), entry]);
    return entry;
  },
  async remove(key) {
    writeLocal(readLocal().filter((x) => x._key !== key));
  },
};

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

const kvPath = (rest = "") => `/servicesNS/nobody/${APP}/storage/collections/data/${ENRICHMENT_COLLECTION}${rest}`;

function headers(json: boolean): Record<string, string> {
  const h: Record<string, string> = { "X-Requested-With": "XMLHttpRequest" };
  if (json) h["Content-Type"] = "application/json";
  const key = formKey();
  if (key) h["X-Splunk-Form-Key"] = key;
  return h;
}

/** Only the fields an entry has: anything else in a row is ignored. */
function fromRow(r: Record<string, unknown>): Enrichment | null {
  const str = (k: string) => (typeof r[k] === "string" && (r[k] as string).trim() ? (r[k] as string) : undefined);
  const type = str("type");
  const pattern = str("pattern");
  const key = str("_key");
  if (!type || !isEnrichable(type) || !pattern || !key) return null;
  const e: Enrichment = { _key: key, type, pattern, at: str("at") ?? "" };
  for (const f of ["instance", ...VALUE_FIELDS, "note", "by"] as const) {
    const v = str(f);
    if (v) e[f] = v;
  }
  return e;
}

export function splunkEnrichmentStore(fetchFn: Fetch = (u, i) => fetch(u, i)): EnrichmentStore {
  let user: Promise<string> | undefined;
  return {
    where: "in the Licoryx Delvecat app, for everyone who uses it",
    async list() {
      const resp = await fetchFn(splunkdUrl(`${kvPath()}?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
      if (resp.status === 404 || resp.status === 403) return []; // app not updated yet, or not readable
      if (!resp.ok) throw new Error(`Could not read vendors and systems (HTTP ${resp.status})`);
      const rows = (await resp.json()) as Record<string, unknown>[];
      return rows.map(fromRow).filter((e): e is Enrichment => !!e);
    },
    canWrite: () => canBuild(fetchFn),
    async save(e) {
      user ??= currentUser(fetchFn).catch(() => "");
      const entry = prepare(e, (await user) || undefined);
      const resp = await fetchFn(splunkdUrl(`${kvPath("/batch_save")}?output_mode=json`), {
        method: "POST",
        credentials: "same-origin",
        headers: headers(true),
        body: JSON.stringify([entry]),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers (the delvecat_publisher role) and admins can enter vendors and systems.");
      if (resp.status === 404) throw new Error("Entering vendors and systems needs the app updated on this Splunk (then restart it).");
      if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      return entry;
    },
    async remove(key) {
      const resp = await fetchFn(splunkdUrl(`${kvPath(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers and admins can remove entries.");
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}

export const enrichmentStore = (): EnrichmentStore => (IN_SPLUNK ? splunkEnrichmentStore() : browserEnrichmentStore);
