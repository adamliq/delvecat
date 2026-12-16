/**
 * Splunk Cloud IP allow list entries as objects of the catalog (type ipAllowlistSubnet), added
 * as it loads, like the imported Azure diagnostic settings: from the subnets a build read
 * from ACS and those imported on the Build page (both kept in the app's KV store, never in
 * the published catalog), with the description imported for each (matched by feature and
 * subnet). One object per stack, feature and subnet, whichever way it came.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import {
  entryNotes, FEATURE_BY_NAME, fromAcs, groupLabel, matchKey, notesByMatch, parseAllowlist, parseDescriptions, parseSubnet, subnetSize,
  type AllowlistEntry, type AllowlistNote,
} from "./cloudAllowlist";
import { rebundle } from "./edgeStore";

export const ALLOWLIST_TYPE = "ipAllowlistSubnet";
const isEntry = (e: Entity) => e.type === ALLOWLIST_TYPE;

/** The stack (catalog instance) an entry belongs to: its own when the catalog has it, else
 * the only Splunk Cloud stack, else the first stack of this catalog. */
function instanceFor(bundle: Pick<CatalogBundle, "instances">, stack: string | undefined): string | undefined {
  const ids = new Set(bundle.instances.map((i) => i.id));
  if (stack && ids.has(stack)) return stack;
  const cloud = bundle.instances.filter((i) => i.kind === "splunkCloud");
  if (cloud.length === 1) return cloud[0].id;
  return (cloud[0] ?? bundle.instances.find((i) => !i.imported) ?? bundle.instances[0])?.id;
}

export function allowlistEntities(bundle: Pick<CatalogBundle, "instances">, rows: AllowlistEntry[], notes: AllowlistNote[]): Entity[] {
  if (!rows.length || !bundle.instances.length) return [];
  const described = notesByMatch(notes);
  const byId = new Map<string, Entity & { properties: Record<string, unknown> }>();
  for (const r of rows) {
    const instance = instanceFor(bundle, r.stack);
    const f = FEATURE_BY_NAME.get(r.feature);
    const s = parseSubnet(r.subnet);
    if (!instance || !f || !s) continue;
    const id = `${instance}:${ALLOWLIST_TYPE}:${r.feature}~${s.cidr}`;
    let e = byId.get(id);
    if (!e) {
      const note = described.get(matchKey(r.feature, s.cidr));
      const checks = entryNotes(r.feature, s);
      e = {
        id, type: ALLOWLIST_TYPE, instance, product: "splunk",
        name: s.cidr,
        displayName: `${s.cidr} (${r.feature})`,
        ...(note ? { description: note.description } : {}),
        properties: {
          feature: r.feature,
          useCase: f.useCase,
          subnet: s.cidr,
          ipVersion: s.version,
          addresses: subnetSize(s),
          port: f.port,
          direction: f.direction,
          allowListGroup: groupLabel(r.feature),
          featureDescription: f.description,
          from: [] as string[],
          ...(checks.length ? { check: checks.join("; ") } : {}),
          ...(note ? { descriptionBy: [note.by, note.at?.slice(0, 10)].filter(Boolean).join(", ") || undefined } : {}),
        },
      } as Entity & { properties: Record<string, unknown> };
      byId.set(id, e);
    }
    const p = e.properties;
    const from = p.from as string[];
    if (fromAcs(r)) {
      if (!from.includes("Read from ACS")) from.push("Read from ACS");
      if (r.at) p.readFromAcsAt = r.at.slice(0, 19);
      if (r.acsStack) p.acsStack = r.acsStack;
    } else {
      if (!from.includes("Imported")) from.push("Imported");
      p.importedBy = [r.by, r.at?.slice(0, 10)].filter(Boolean).join(", ") || undefined;
    }
  }
  return [...byId.values()];
}

/** The catalog with these entries (and none left from earlier ones). */
export function withAllowlists(bundle: CatalogBundle, rows: AllowlistEntry[], notes: AllowlistNote[]): CatalogBundle {
  const had = bundle.entities.some(isEntry);
  if (!rows.length && !had) return bundle;
  const base = had ? bundle.entities.filter((e) => !isEntry(e)) : bundle.entities;
  const made = allowlistEntities(bundle, rows, notes);
  const merged = rebundle(bundle, { entities: made.length ? [...base, ...made] : base });
  const key = contentKey(bundle);
  return withContentKey(merged, key && made.length ? `${key}:ip${allowlistSignature(rows, notes)}` : key);
}

/** Changes when an entry or a description is imported, read again or removed. */
export function allowlistSignature(rows: AllowlistEntry[], notes: AllowlistNote[]): string {
  let h = 0x811c9dc5;
  const parts = [...rows.map((r) => `${r._key}@${r.at}`), ...notes.map((n) => `${n._key}@${n.at}:${n.description}`)].sort();
  for (const t of parts) {
    for (let i = 0; i < t.length; i++) h = Math.imul(h ^ t.charCodeAt(i), 0x01000193);
  }
  return (h >>> 0).toString(16);
}

const STATIC_ENTRIES = "ip-allowlists.csv";
const STATIC_NOTES = "ip-allowlist-descriptions.csv";

async function staticText(name: string, bundleUrl: string, fetchFn: (url: string, init?: RequestInit) => Promise<Response>): Promise<string | undefined> {
  try {
    const url = new URL(name, new URL(bundleUrl, globalThis.location?.href ?? "http://localhost/")).href;
    const resp = await fetchFn(url, { cache: "no-cache" });
    if (!resp.ok) return undefined;
    const text = await resp.text();
    // A server that answers every path with its page (a dev server) has no such file.
    return /^\s*</.test(text) ? undefined : text;
  } catch {
    return undefined;
  }
}

/** Outside Splunk: allow list entries and their descriptions next to the catalog
 * (ip-allowlists.csv: stack,feature,subnet; ip-allowlist-descriptions.csv), as if imported. */
export async function fetchStaticAllowlists(
  bundleUrl: string, at: string, fetchFn: (url: string, init?: RequestInit) => Promise<Response> = (u, i) => fetch(u, i),
): Promise<{ rows: AllowlistEntry[]; notes: AllowlistNote[] }> {
  const [entriesText, notesText] = await Promise.all([staticText(STATIC_ENTRIES, bundleUrl, fetchFn), staticText(STATIC_NOTES, bundleUrl, fetchFn)]);
  if (!entriesText) return { rows: [], notes: [] };
  // One stack per line: "stack,feature,subnet" (a line with no stack has none).
  const byStack = new Map<string, string[]>();
  const lines = entriesText.trim().split(/\r?\n/);
  for (const line of lines.slice(1)) {
    const [stack, ...rest] = line.split(",");
    if (!rest.length) continue;
    byStack.set(stack.trim(), [...(byStack.get(stack.trim()) ?? []), rest.join(",")]);
  }
  const rows: AllowlistEntry[] = [];
  for (const [stack, body] of byStack) {
    const parsed = parseAllowlist(`feature,subnet\n${body.join("\n")}`, { stack: stack || undefined });
    rows.push(...parsed.entries.map((e) => ({ ...e, at })));
  }
  const notes = notesText ? parseDescriptions(notesText, rows).notes.map((n) => ({ ...n, at })) : [];
  return { rows, notes };
}
