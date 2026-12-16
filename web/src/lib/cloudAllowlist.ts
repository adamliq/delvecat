/**
 * Splunk Cloud IP allowlists, imported on the Build page: each subnet a stack lets in (or,
 * for federated search, out), with the feature it is allowed for. Splunk's Admin Config
 * Service (ACS) lists them per feature (`acs ip-allowlist list`, or
 * GET /adminconfig/v2/access/{feature}/ipallowlists); the catalog's own ACS reading keeps
 * only how many there are, so the subnets themselves come from here.
 *
 * Kept per subnet: the feature, the subnet, the stack it belongs to (when one is chosen),
 * and who imported it. The use case, port and description come from the feature (FEATURES),
 * not from the text. Text with a key, secret or password is refused whole.
 *
 * In the Splunk app they are kept in the app's own KV store collection `delvecat_catalog`
 * (documents of their own kind, never in the catalog itself). A build with the
 * `acsAllowlists` part keeps the subnets it reads from ACS there too, with `source: "acs"`:
 * those this page shows but never removes (the next build replaces them).
 */
import { csvRows, headers } from "./azureTenants";
import { listKind, removeKind } from "./kvImports";
import { azureTenantSecret, SECRET_KINDS } from "./secretText";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser } from "./splunkBuild";

export const ALLOWLIST_KIND = "cloudIpAllowlist";
const COLLECTION = "delvecat_catalog";
const KEY_PREFIX = "ipallow-";
/** Keys of the subnets a build read from ACS (an import of feature acs is `ipallow-acs~…`). */
const ACS_KEY_PREFIX = "ipallow-acs-";
export const ACS_SOURCE = "acs";
/** The most subnets one import takes, and the largest text read. */
export const MAX_SUBNETS = 20_000;
export const MAX_TEXT = 2_000_000;

export interface AllowlistFeature {
  feature: string;
  useCase: string;
  port: string;
  description: string;
  /** Which address families ACS takes for it. */
  ip: "IPv4" | "IPv6" | "IPv4 and IPv6";
  /** Inbound to the stack, or out of it. */
  direction: "inbound" | "outbound";
}

/** The ACS IP allowlist features, as Splunk documents them. */
export const FEATURES: AllowlistFeature[] = [
  { feature: "acs", useCase: "ACS access", port: "none", ip: "IPv4", direction: "inbound",
    description: "Grants access for specified subnets to the Admin Config Service itself. (IPv4 only)" },
  { feature: "search-api", useCase: "Search head API access", port: "8089", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Grants access for specified subnets to the Splunk search head API (applies to automated interfaces)." },
  { feature: "hec", useCase: "HEC access for ingestion", port: "443", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Allows specified subnets to send HTTP data to Splunk indexers." },
  { feature: "s2s", useCase: "Indexer ingestion", port: "9997", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Allows subnets that include universal or heavy forwarders to send data to Splunk indexers." },
  { feature: "search-ui", useCase: "SH UI access", port: "80/443", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Grants explicit access to the search head UI in regulated customer environments." },
  { feature: "idm-ui", useCase: "IDM UI access", port: "443", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Grants explicit access to the IDM UI in regulated customer environments." },
  { feature: "idm-api", useCase: "IDM API", port: "8089", ip: "IPv4 and IPv6", direction: "inbound",
    description: "Grants access for add-ons that require an API. (Allows add-ons to send data to Splunk Cloud Platform.)" },
  { feature: "federated-search", useCase: "Federated search egress", port: "none", ip: "IPv6", direction: "outbound",
    description: "Allows outbound IPv6 egress to specified subnets for federated search connections. (ACS CLI only)" },
];

export const FEATURE_BY_NAME = new Map(FEATURES.map((f) => [f.feature, f]));
const norm = (v: string) => v.toLowerCase().replace(/[^a-z0-9]/g, "");
// A feature as written: its ACS name in any case or punctuation (search_api, S2S), or its use case.
const FEATURE_ALIASES = new Map<string, string>([
  ...FEATURES.map((f) => [norm(f.feature), f.feature] as [string, string]),
  ...FEATURES.map((f) => [norm(f.useCase), f.feature] as [string, string]),
  ["federated", "federated-search"],
  ["indexeringestion", "s2s"],
]);
export const featureOf = (v: string): string | undefined => FEATURE_ALIASES.get(norm(v));

export interface AllowlistEntry {
  _key: string;
  kind: typeof ALLOWLIST_KIND;
  feature: string;
  /** In CIDR form: an address with no prefix length is one address (/32, /128). */
  subnet: string;
  /** The Splunk Cloud stack (catalog instance id) it belongs to, when one was chosen. */
  stack?: string;
  by?: string;
  at: string;
  /** "acs" when a build read it from ACS; absent when imported here. */
  source?: typeof ACS_SOURCE;
  ipVersion?: 4 | 6;
  /** The stack's name in ACS (read from ACS only). */
  acsStack?: string;
}
export type NewEntry = Omit<AllowlistEntry, "by" | "at" | "source" | "ipVersion" | "acsStack">;
export const fromAcs = (r: Pick<AllowlistEntry, "source">): boolean => r.source === ACS_SOURCE;

export interface AllowlistParseResult {
  entries: NewEntry[];
  /** What could not be read, one line each. */
  problems: string[];
}

// --- addresses --------------------------------------------------------------------------

function ipv4(addr: string): number[] | undefined {
  const parts = addr.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p))) return undefined;
  const n = parts.map(Number);
  return n.every((x) => x <= 255) ? n : undefined;
}

function ipv6(addr: string): number[] | undefined {
  let a = addr.toLowerCase();
  // An IPv4 tail (::ffff:192.0.2.1) as two groups.
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (tail) {
    const v4 = ipv4(tail[1]);
    if (!v4) return undefined;
    a = a.slice(0, -tail[1].length) + `${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = a.split("::");
  if (halves.length > 2) return undefined;
  const groups = (s: string) => (s ? s.split(":") : []);
  const head = groups(halves[0]);
  const rest = halves.length === 2 ? groups(halves[1]) : [];
  if (![...head, ...rest].every((g) => /^[0-9a-f]{1,4}$/.test(g))) return undefined;
  const fill = 8 - head.length - rest.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return undefined;
  return [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...rest].map((g) => parseInt(g, 16));
}

/** IPv6 groups written the short way (RFC 5952: lower case, the longest run of zeros as ::). */
function v6Text(g: number[]): string {
  let best = -1, len = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(":");
  return `${hex.slice(0, best).join(":")}::${hex.slice(best + len).join(":")}`;
}

export interface Subnet {
  /** As kept: the network address and prefix length. */
  cidr: string;
  version: 4 | 6;
  prefix: number;
  /** Host bits set in the address as written (10.1.2.3/24): ACS would refuse it. */
  hostBits: boolean;
}

/** A subnet or single address in CIDR form, or undefined when it is neither. */
export function parseSubnet(text: string): Subnet | undefined {
  const t = text.trim().replace(/^\[|\]$/g, "");
  const m = /^([^/\s]+)(?:\/(\d{1,3}))?$/.exec(t);
  if (!m) return undefined;
  const v4 = ipv4(m[1]);
  const v6 = v4 ? undefined : ipv6(m[1]);
  if (!v4 && !v6) return undefined;
  const bits = v4 ? 32 : 128;
  const prefix = m[2] === undefined ? bits : Number(m[2]);
  if (prefix > bits) return undefined;
  // The network address: host bits cleared, per byte (IPv4) or 16-bit group (IPv6).
  const width = v4 ? 8 : 16;
  const parts = (v4 ?? v6)!;
  let hostBits = false;
  const net = parts.map((p, i) => {
    const keep = Math.max(0, Math.min(width, prefix - i * width));
    const mask = keep === 0 ? 0 : ((0xffff << (width - keep)) & ((1 << width) - 1));
    if ((p & ~mask & ((1 << width) - 1)) !== 0) hostBits = true;
    return p & mask;
  });
  return { cidr: `${v4 ? net.join(".") : v6Text(net)}/${prefix}`, version: v4 ? 4 : 6, prefix, hostBits };
}

/** How many addresses a subnet holds, in words (a /0 is everyone). */
export function subnetSize(s: Pick<Subnet, "version" | "prefix">): string {
  const free = (s.version === 4 ? 32 : 128) - s.prefix;
  if (s.prefix === 0) return "every address";
  if (free === 0) return "1 address";
  if (free <= 24) return `${(2 ** free).toLocaleString()} addresses`;
  return `2^${free} addresses`;
}

/** What to check about one subnet, given its feature: empty when nothing. */
export function entryNotes(feature: string, s: Subnet | undefined): string[] {
  if (!s) return ["not a subnet"];
  const f = FEATURE_BY_NAME.get(feature);
  const notes: string[] = [];
  if (f?.ip === "IPv4" && s.version === 6) notes.push(`${f.feature} takes IPv4 subnets only`);
  if (f?.ip === "IPv6" && s.version === 4) notes.push(`${f.feature} takes IPv6 subnets only`);
  if (s.prefix === 0) notes.push("open to every address");
  else if ((s.version === 4 && s.prefix < 8) || (s.version === 6 && s.prefix < 16)) notes.push("a very wide subnet");
  return notes;
}

// --- reading --------------------------------------------------------------------------

export const entryKey = (feature: string, cidr: string, stack?: string) =>
  `${KEY_PREFIX}${feature}~${(stack ?? "").replace(/[^A-Za-z0-9._-]/g, "_")}~${cidr.replace(/[/:]/g, "_")}`;

/** Subnets from ACS JSON, by feature: { "<feature>": { "subnets": [...] } }, { "<feature>": [...] },
 * [{ "feature": ..., "subnets"|"subnet": ... }], or a bare { "subnets": [...] } for `feature`. */
function fromJson(v: unknown, feature: string | undefined, add: (f: string | undefined, s: unknown, where: string) => void, problems: string[]) {
  const subnetsOf = (x: unknown): unknown[] | undefined => {
    if (Array.isArray(x)) return x;
    if (x && typeof x === "object") {
      const o = x as Record<string, unknown>;
      for (const k of ["subnets", "ipallowlists", "ipAllowlists", "allowlist", "ipv4", "ipv6"]) if (Array.isArray(o[k])) return o[k] as unknown[];
    }
    return undefined;
  };
  if (Array.isArray(v)) {
    v.forEach((row, i) => {
      if (typeof row === "string") return add(feature, row, `item ${i + 1}`);
      const o = (row ?? {}) as Record<string, unknown>;
      const f = typeof o.feature === "string" ? o.feature : feature;
      const list = subnetsOf(o) ?? (o.subnet !== undefined ? [o.subnet] : undefined);
      if (!list) problems.push(`Item ${i + 1}: no subnet in it.`);
      else for (const s of list) add(f, s, `item ${i + 1}`);
    });
    return;
  }
  if (!v || typeof v !== "object") { problems.push("The JSON holds no subnets."); return; }
  const o = v as Record<string, unknown>;
  const direct = subnetsOf(o);
  if (direct) { for (const s of direct) add(feature, s, "the subnets"); return; }
  let found = false;
  for (const [k, val] of Object.entries(o)) {
    const list = subnetsOf(val);
    if (!list) continue;
    found = true;
    for (const s of list) add(k, s, `"${k}"`);
  }
  if (!found) problems.push("The JSON holds no subnets (for example {\"s2s\": {\"subnets\": [\"198.51.100.0/24\"]}}).");
}

/**
 * Read an IP allowlist: ACS JSON, or CSV of feature and subnet (a header is optional; with
 * one, the columns are found by name: feature / use case, and subnet / ip / address / cidr).
 * A row or list with no feature takes `feature`; one with no stack takes `stack`.
 */
export function parseAllowlist(text: string, opts: { feature?: string; stack?: string } = {}): AllowlistParseResult {
  if (text.length > MAX_TEXT) return { entries: [], problems: [`The text is too large (over ${MAX_TEXT.toLocaleString()} characters).`] };
  if (azureTenantSecret(text) || /token|api[_ -]?key/i.test(text)) {
    return { entries: [], problems: [`The text holds ${SECRET_KINDS}: nothing was imported. Only features and subnets are needed.`] };
  }
  const problems: string[] = [];
  const byKey = new Map<string, NewEntry>();
  let full = false;
  const add = (rawFeature: string | undefined, rawSubnet: unknown, where: string) => {
    if (full) return;
    const feature = rawFeature ? featureOf(rawFeature) : undefined;
    if (!rawFeature) { problems.push(`${where}: no feature (choose one, or add a feature column).`); return; }
    if (!feature) { problems.push(`${where}: "${String(rawFeature).slice(0, 40)}" is not an IP allowlist feature.`); return; }
    const s = typeof rawSubnet === "string" ? parseSubnet(rawSubnet) : undefined;
    if (!s) { problems.push(`${where}: "${String(rawSubnet).slice(0, 50)}" is not an IP address or subnet.`); return; }
    if (s.hostBits) problems.push(`${where}: ${String(rawSubnet).trim()} has host bits set; kept as ${s.cidr}.`);
    const key = entryKey(feature, s.cidr, opts.stack);
    byKey.set(key, { _key: key, kind: ALLOWLIST_KIND, feature, subnet: s.cidr, ...(opts.stack ? { stack: opts.stack } : {}) });
    if (byKey.size >= MAX_SUBNETS) { full = true; problems.push(`More than ${MAX_SUBNETS.toLocaleString()} subnets: the rest were not read.`); }
  };
  const trimmed = text.trim();
  if (!trimmed) return { entries: [], problems: ["Nothing to import."] };
  if (/^[[{]/.test(trimmed)) {
    let v: unknown;
    try { v = JSON.parse(trimmed); } catch { return { entries: [], problems: ["The text starts like JSON but is not valid JSON."] }; }
    fromJson(v, opts.feature, add, problems);
    return { entries: [...byKey.values()], problems };
  }
  // CSV (commas, semicolons or tabs); without any, values separated by spaces ("s2s 198.51.100.0/24").
  const rows = csvRows(/[,;\t]/.test(trimmed) ? trimmed : trimmed.replace(/[ ]+/g, ","));
  let featureCol = -1;
  let subnetCol = 0;
  let start = 0;
  const first = rows[0].map(norm);
  if (!rows[0].some((_c, i) => parseSubnet(rows[0][i]) !== undefined)) {
    start = 1;
    subnetCol = first.findIndex((c) => ["subnet", "subnets", "ip", "ipaddress", "address", "cidr", "network", "range", "iprange"].includes(c));
    featureCol = first.findIndex((c) => ["feature", "usecase", "service", "type"].includes(c));
    if (subnetCol < 0) return { entries: [], problems: ["The header has no subnet column (for example: feature,subnet)."] };
  } else if (rows[0].length > 1) {
    // No header: feature, subnet (or subnet, feature).
    featureCol = parseSubnet(rows[0][0]) ? 1 : 0;
    subnetCol = featureCol === 0 ? 1 : 0;
  }
  for (let r = start; r < rows.length; r++) {
    const row = rows[r];
    const f = featureCol >= 0 && row[featureCol] ? row[featureCol] : opts.feature;
    // A cell may hold several subnets, separated by spaces.
    for (const s of (row[subnetCol] ?? "").split(/\s+/).filter(Boolean)) add(f, s, `Line ${r + 1}`);
  }
  return { entries: [...byKey.values()], problems };
}

/** Imported subnets in the features' order, then by subnet. */
export function sortEntries<T extends Pick<AllowlistEntry, "feature" | "subnet" | "stack">>(rows: T[]): T[] {
  const order = new Map(FEATURES.map((f, i) => [f.feature, i]));
  return [...rows].sort((a, b) => (a.stack ?? "").localeCompare(b.stack ?? "") || (order.get(a.feature) ?? 99) - (order.get(b.feature) ?? 99) || a.subnet.localeCompare(b.subnet, undefined, { numeric: true }));
}

// --- allow list groups ------------------------------------------------------------------

export interface AllowlistGroup {
  group: string;
  features: string[];
  /** Subnets across all the group's features together. */
  limit: number;
  /** Applies only to single-instance stacks (their search head and indexer are one). */
  singleInstance?: boolean;
}

/** Splunk Cloud's IP allow list groups: each feature's allow list counts towards its group's limit. */
export const GROUPS: AllowlistGroup[] = [
  { group: "Search head", features: ["search-api", "search-ui"], limit: 230 },
  { group: "Indexer", features: ["hec", "s2s"], limit: 230 },
  { group: "IDM", features: ["idm-api", "idm-ui"], limit: 230 },
  { group: "Single Instance", features: ["search-api", "search-ui", "hec", "s2s"], limit: 230, singleInstance: true },
];
/** From this share of a group's limit on, it is near the limit. */
export const NEAR_LIMIT = 0.8;

/** The groups a feature counts towards (none for acs and federated-search). */
export const groupsOf = (feature: string): AllowlistGroup[] => GROUPS.filter((g) => g.features.includes(feature));
export const groupLabel = (feature: string): string => {
  const gs = groupsOf(feature);
  const main = gs.filter((g) => !g.singleInstance).map((g) => g.group);
  if (!gs.length) return "none";
  return gs.some((g) => g.singleInstance) ? `${main.join(", ")} (Single Instance on a single-instance stack)` : main.join(", ");
};

export interface GroupCount extends AllowlistGroup {
  count: number;
  level: "ok" | "near" | "over";
}

/** Subnets per group, from subnets per feature. */
export function groupCounts(perFeature: Record<string, number>): GroupCount[] {
  return GROUPS.map((g) => {
    const count = g.features.reduce((n, f) => n + (perFeature[f] ?? 0), 0);
    return { ...g, count, level: count > g.limit ? "over" : count >= Math.ceil(g.limit * NEAR_LIMIT) ? "near" : "ok" };
  });
}

/** What to say about a group's count; undefined when it is well within its limit. */
export function groupWarning(g: GroupCount): string | undefined {
  if (g.level === "ok") return undefined;
  const where = g.singleInstance ? " (if the stack is a single instance)" : "";
  return g.level === "over"
    ? `${g.group}${where}: ${g.count} subnets, over the limit of ${g.limit} for ${g.features.join(", ")} together`
    : `${g.group}${where}: ${g.count} of ${g.limit} subnets, near the limit (${g.limit - g.count} left for ${g.features.join(", ")} together)`;
}

/** Rows for a CSV of the imported subnets, with what each feature means. */
export function allowlistCsvRows(rows: AllowlistEntry[]): (string | undefined)[][] {
  return sortEntries(rows).map((r) => {
    const f = FEATURE_BY_NAME.get(r.feature);
    const s = parseSubnet(r.subnet);
    return [r.stack, r.feature, f?.useCase, r.subnet, s ? `IPv${s.version}` : undefined, f?.port, f?.direction, f?.description, groupLabel(r.feature), entryNotes(r.feature, s).join("; ") || undefined];
  });
}
export const ALLOWLIST_CSV_HEADER = ["stack", "feature", "use_case", "subnet", "ip_version", "port", "direction", "description", "allow_list_group", "notes"];

// --- kept in the Splunk app ---------------------------------------------------------------

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
const path = (rest = "") => `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}${rest}`;
const REFUSED = "Only catalog publishers (the delvecat_publisher role) and admins can import or remove IP allowlists.";

export interface AllowlistStore {
  list(): Promise<AllowlistEntry[]>;
  save(entries: NewEntry[]): Promise<AllowlistEntry[]>;
  remove(key: string): Promise<void>;
  /** Every imported subnet: never those a build read from ACS. */
  removeAll(): Promise<void>;
}

export function allowlistStore(fetchFn: Fetch = (u, i) => fetch(u, i)): AllowlistStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const rows = await listKind<AllowlistEntry>(ALLOWLIST_KIND, "IP allowlists", fetchFn);
      return sortEntries(rows.filter((r) => r.kind === ALLOWLIST_KIND && FEATURE_BY_NAME.has(r.feature) && typeof r.subnet === "string" && !!parseSubnet(r.subnet)));
    },
    async save(entries) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: AllowlistEntry[] = entries.map((e) => ({ ...e, by, at }));
      for (let i = 0; i < docs.length; i += 500) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 500)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error(REFUSED);
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    async removeAll() {
      const query = encodeURIComponent(JSON.stringify({ kind: ALLOWLIST_KIND, source: { $ne: ACS_SOURCE } }));
      const resp = await fetchFn(splunkdUrl(`${path()}?output_mode=json&query=${query}`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error(REFUSED);
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove them (HTTP ${resp.status})`);
    },
    async remove(key) {
      if (!key.startsWith(KEY_PREFIX) || key.startsWith(ACS_KEY_PREFIX)) throw new Error("Not an imported IP allowlist subnet.");
      const resp = await fetchFn(splunkdUrl(`${path(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error(REFUSED);
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}

// --- descriptions -------------------------------------------------------------------------

/** Descriptions imported for allow list entries: one per feature and subnet (whichever stack
 * has it), kept in the app's KV store as documents of their own kind. */
export const NOTE_KIND = "cloudIpAllowlistNote";
const NOTE_PREFIX = "ipnote-";
export const MAX_DESCRIPTION = 500;
const EMAIL = /[^\s@<>"',;()]+@[^\s@<>"',;()]+\.[a-z]{2,}/gi;

export interface AllowlistNote {
  _key: string;
  kind: typeof NOTE_KIND;
  feature: string;
  /** In CIDR form, as the allow list entries keep it. */
  subnet: string;
  description: string;
  by?: string;
  at: string;
}
export type NewNote = Omit<AllowlistNote, "by" | "at">;

export const noteKey = (feature: string, cidr: string) => `${NOTE_PREFIX}${feature}~${cidr.replace(/[/:]/g, "_")}`;
/** How an entry and a description find each other: the feature and the subnet. */
export const matchKey = (feature: string, cidr: string) => `${feature}|${cidr}`;

export interface NoteParseResult {
  notes: NewNote[];
  problems: string[];
  /** Rows naming a feature and subnet no allow list entry has. */
  unmatched: number;
}

/**
 * Read descriptions for allow list entries: CSV with three headings, the third
 * `description`; the other two the feature (ACS name or use case) and the subnet, found by
 * name (feature / use case, subnet / ip / address / cidr), else feature first. A row is kept
 * only when an entry in `entries` has that feature and subnet (a single address is the same
 * as its /32 or /128). Email addresses become `<user>`; text with a key, secret, token or
 * password is refused whole.
 */
export function parseDescriptions(text: string, entries: Pick<AllowlistEntry, "feature" | "subnet">[]): NoteParseResult {
  const none = (p: string): NoteParseResult => ({ notes: [], problems: [p], unmatched: 0 });
  if (text.length > MAX_TEXT) return none(`The text is too large (over ${MAX_TEXT.toLocaleString()} characters).`);
  if (azureTenantSecret(text) || /token|api[_ -]?key|secret/i.test(text)) {
    return none(`The text holds ${SECRET_KINDS}: nothing was imported. Only features, subnets and descriptions are needed.`);
  }
  const trimmed = text.trim();
  if (!trimmed) return none("Nothing to import.");
  const rows = csvRows(trimmed);
  const head = rows[0].map(norm);
  if (head.length !== 3 || head[2] !== "description") {
    return none("The first line must be three headings, the third called description (for example: feature,subnet,description).");
  }
  const subnetNames = ["subnet", "subnets", "ip", "ipsubnet", "ipaddress", "address", "cidr", "network", "range", "iprange"];
  const featureNames = ["feature", "usecase", "service", "type", "allowlist"];
  let subnetCol = head.slice(0, 2).findIndex((c) => subnetNames.includes(c));
  let featureCol = head.slice(0, 2).findIndex((c) => featureNames.includes(c));
  if (subnetCol < 0 && featureCol < 0) { featureCol = 0; subnetCol = 1; }
  else if (subnetCol < 0) subnetCol = 1 - featureCol;
  else if (featureCol < 0 || featureCol === subnetCol) featureCol = 1 - subnetCol;
  const known = new Set(entries.map((e) => matchKey(e.feature, e.subnet)));
  const problems: string[] = [];
  const byKey = new Map<string, NewNote>();
  let unmatched = 0;
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    if (row.every((c) => !c.trim())) continue;
    const where = `Line ${r + 1}`;
    const feature = featureOf(row[featureCol] ?? "");
    const s = parseSubnet(row[subnetCol] ?? "");
    const description = (row[2] ?? "").replace(/\s+/g, " ").trim().replace(EMAIL, "<user>").slice(0, MAX_DESCRIPTION);
    if (!feature) { problems.push(`${where}: "${(row[featureCol] ?? "").slice(0, 40)}" is not an IP allowlist feature.`); continue; }
    if (!s) { problems.push(`${where}: "${(row[subnetCol] ?? "").slice(0, 50)}" is not an IP address or subnet.`); continue; }
    if (!description) { problems.push(`${where}: no description.`); continue; }
    if (!known.has(matchKey(feature, s.cidr))) {
      unmatched++;
      if (unmatched <= 20) problems.push(`${where}: no ${feature} allow list entry has ${s.cidr}.`);
      continue;
    }
    const key = noteKey(feature, s.cidr);
    byKey.set(key, { _key: key, kind: NOTE_KIND, feature, subnet: s.cidr, description });
    if (byKey.size >= MAX_SUBNETS) { problems.push(`More than ${MAX_SUBNETS.toLocaleString()} descriptions: the rest were not read.`); break; }
  }
  if (unmatched > 20) problems.push(`…and ${(unmatched - 20).toLocaleString()} more rows that match no entry.`);
  return { notes: [...byKey.values()], problems, unmatched };
}

/** Each entry's description, by feature and subnet. */
export const notesByMatch = (notes: AllowlistNote[]): Map<string, AllowlistNote> =>
  new Map(notes.map((n) => [matchKey(n.feature, n.subnet), n]));

export interface NoteStore {
  list(): Promise<AllowlistNote[]>;
  save(notes: NewNote[]): Promise<AllowlistNote[]>;
  removeAll(): Promise<void>;
}

export function noteStore(fetchFn: Fetch = (u, i) => fetch(u, i)): NoteStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const rows = await listKind<AllowlistNote>(NOTE_KIND, "allow list descriptions", fetchFn);
      return rows.filter((r) => r.kind === NOTE_KIND && FEATURE_BY_NAME.has(r.feature) && typeof r.subnet === "string" && typeof r.description === "string");
    },
    async save(notes) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: AllowlistNote[] = notes.map((n) => ({ ...n, by, at }));
      for (let i = 0; i < docs.length; i += 500) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 500)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error(REFUSED);
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    removeAll: () => removeKind(NOTE_KIND, REFUSED, fetchFn),
  };
}
