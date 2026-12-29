/**
 * Moving a catalog between stacks: download this stack's catalog as a file, or import
 * one (a file, or read straight from another stack) into this stack's app. Imports run
 * in the app's endpoint on this Splunk; the other stack is only read, and its token is
 * sent once and not stored.
 */
import type { CatalogBundle } from "../generated/catalog";
import { edgeStoreOf } from "./edgeStore";
import { localDate } from "./health";
import { formKey } from "./splunkBuild";
import { readPointer, splunkdUrl, type Pointer } from "./splunkSource";

export type ImportMode = "combine" | "replace";

export interface ImportSummary {
  mode: ImportMode;
  before: number;
  after: number;
  importedInstances: string[];
  replacedInstances?: string[];
  keptInstances?: string[];
  instances: { id: string; name: string }[];
  source: string;
  /** The imported stacks' apps compared with this stack's Splunkbase catalogue. */
  splunkbase?: { apps: number; deploymentApps: number; updatesAvailable: number; archived: number };
  /** Of a copy from an index: what it said of other stacks, left out (see exchange._confine). */
  leftOut?: string[];
}

/** The notes of what was left out of an imported copy, as the server words them: text only,
 * a few and short, as they come from another stack's copy. */
export function leftOutOf(summary: unknown): string[] {
  const raw = summary && typeof summary === "object" ? (summary as { leftOut?: unknown }).leftOut : undefined;
  if (!Array.isArray(raw)) return [];
  return raw.filter((n): n is string => typeof n === "string" && n.trim() !== "").slice(0, 10).map((n) => n.trim().slice(0, 300));
}

/** One sentence per note, for the import message: "Left out 1 report line ... instances." */
export function leftOutWords(notes: string[]): string {
  return notes.map((n) => ` ${n.charAt(0).toUpperCase()}${n.slice(1)}.`).join("");
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** A file name that says what the catalog is: its instances and today's date (the reader's). */
export function exportName(bundle: Pick<CatalogBundle, "instances">, now = new Date()): string {
  const ids = bundle.instances.map((i) => i.id).join("+").replace(/[^A-Za-z0-9_+-]/g, "_").slice(0, 80) || "catalog";
  return `delvecat-${ids}-${localDate(now)}.json.gz`;
}

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** gzip of the catalog as JSON (shards, if any, already joined into the bundle). */
export async function gzipBundle(bundle: CatalogBundle): Promise<Blob> {
  // Stored form: relationships as an edge table (much smaller on large catalogs), made from
  // the relationships as held (reading bundle.edges would make an object of each).
  const stored: Record<string, unknown> = {};
  for (const k of Object.keys(bundle) as (keyof CatalogBundle)[]) if ((k as string) !== "shards") stored[k] = k === "edges" ? [] : bundle[k];
  Object.assign(stored, { schemaVersion: "0.2.0", modelVersion: bundle.schemaVersion, edges: [], edgeTable: edgeStoreOf(bundle).toTable() });
  const stream = new Blob(jsonPieces(stored)).stream().pipeThrough(new CompressionStream("gzip"));
  return new Response(stream).blob();
}

/** An object as JSON in pieces: large top-level lists a thousand items at a time, so no
 * single string holds the whole catalog (browsers cap a string at about 512 million
 * characters, which a merged catalog of several large stacks can exceed). */
export function jsonPieces(obj: Record<string, unknown>, chunk = 1000): string[] {
  const out: string[] = ["{"];
  Object.entries(obj).forEach(([k, v], i) => {
    if (v === undefined) return;
    out.push(`${i && out.length > 1 ? "," : ""}${JSON.stringify(k)}:`);
    if (Array.isArray(v) && v.length > chunk) {
      out.push("[");
      for (let j = 0; j < v.length; j += chunk) {
        out.push((j ? "," : "") + v.slice(j, j + chunk).map((x) => JSON.stringify(x) ?? "null").join(","));
      }
      out.push("]");
    } else {
      out.push(JSON.stringify(v));
    }
  });
  out.push("}");
  return out;
}

/** Download the catalog: in Splunk, the published bytes as stored (already gzipped). */
export async function exportCatalog(bundle: CatalogBundle, inSplunk: boolean, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<void> {
  if (inSplunk) {
    const pointer: Pointer | null = await readPointer(fetchFn);
    if (pointer?.encoding === "gzip+base64") {
      const parts = await Promise.all(Array.from({ length: pointer.parts }, async (_, n) => {
        const r = await fetchFn(splunkdUrl(`/servicesNS/nobody/delvecat/storage/collections/data/delvecat_catalog/${pointer.generation}-${n}?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
        if (!r.ok) throw new Error(`Could not read the catalog (HTTP ${r.status}).`);
        return ((await r.json()) as { data: string }).data;
      }));
      save(new Blob([base64ToBytes(parts.join(""))], { type: "application/gzip" }), exportName(bundle));
      return;
    }
  }
  save(await gzipBundle(bundle), exportName(bundle));
}

/** File bytes as base64, in chunks (large files overflow String.fromCharCode's arguments). */
export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** Stacks imported this long ago are flagged: they change only when imported again. */
export const STALE_IMPORT_DAYS = 7;

export function importAgeDays(at: string | undefined, now = Date.now()): number | undefined {
  const t = at ? Date.parse(at) : NaN;
  return Number.isNaN(t) ? undefined : Math.floor((now - t) / 86400000);
}

const STALE_KEY = "delvecat.staleImportDays";

/** The days after which an imported stack is flagged, as this browser was set (1-365). */
export function staleImportDays(): number {
  let v = NaN;
  try { v = Number(globalThis.localStorage?.getItem(STALE_KEY)); } catch { /* not allowed: the default */ }
  return Number.isInteger(v) && v >= 1 && v <= 365 ? v : STALE_IMPORT_DAYS;
}

export function setStaleImportDays(days: number): void {
  try { globalThis.localStorage?.setItem(STALE_KEY, String(Math.min(365, Math.max(1, Math.round(days))))); } catch { /* kept for this page only */ }
}

/** The badge of an imported stack whose copy is old, or null. Measured from when the copy was
 * sent (the sender's build), not from when it was imported: a scheduled refresh that takes
 * the same old copy again does not make it new. ``refreshIndex``: the index the scheduled
 * import or builds refresh from; a stack imported from it is old because its sender sent
 * nothing newer, so it says that, not "import it again". */
export function staleBadge(
  imported: { at?: string; sentAt?: string; confirmedAt?: string; index?: string; host?: string; origin?: { sentAt?: string; via?: string } } | undefined,
  threshold: number,
  refreshIndex?: string,
  now = Date.now(),
): { days: number; text: string; title: string } | null {
  const days = importAgeDays(copyTime(imported), now);
  if (days === undefined || days <= threshold) return null;
  if (imported?.origin?.sentAt) {
    const via = imported.origin.via || "another stack";
    return {
      days,
      text: `Made ${days} days ago, relayed through ${via}`,
      title: `This stack is relayed through ${via}: its own stack sent the catalog shown over ${threshold} days ago. Check that its own scheduled build still sends, and that the relay still takes it.`,
    };
  }
  if (refreshIndex && imported?.index === refreshIndex) {
    return {
      days,
      text: `No newer copy from ${imported.host || "its host"} in ${refreshIndex} for ${days} days`,
      title: `It is refreshed from index ${refreshIndex}, but ${imported.host || "its host"} has sent no newer copy there for over ${threshold} days: check that its scheduled build still runs and sends.`,
    };
  }
  return { days, text: `Not refreshed for ${days} days`, title: `Imported stacks change only when imported again; the copy of this one was sent over ${threshold} days ago` };
}

/** When what is shown of an imported stack was made (as the app's health check reads it):
 * for a stack relayed by another, when its own stack sent it; else when its copy was sent,
 * or sent again unchanged (it is alive, its catalog the same); else when it was imported. */
export function copyTime(imported: { at?: string; sentAt?: string; confirmedAt?: string; origin?: { sentAt?: string } } | undefined): string | undefined {
  if (imported?.origin?.sentAt) return imported.origin.sentAt;
  const sent = [imported?.sentAt, imported?.confirmedAt].filter((t): t is string => !!t && !Number.isNaN(Date.parse(t)));
  return sent.sort((a, b) => Date.parse(b) - Date.parse(a))[0] ?? imported?.at;
}

/** Publish this stack's catalog without an imported stack. The app also keeps it out of
 * builds and checks that add new stacks from an index (``declined``), until it is imported
 * again: otherwise the next one would bring it straight back. */
export async function removeImported(instance: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<{ removed: string; before: number; after: number; declined?: boolean }> {
  return post({ action: "remove", instance }, fetchFn) as Promise<{ removed: string; before: number; after: number; declined?: boolean }>;
}

/** A stack kept out of builds and checks that add new stacks: removed here, or ignored. */
export interface DeclinedStack {
  id: string;
  host?: string;
  at?: string;
  by?: string;
  how?: "removed" | "ignored" | string;
}

/** Keep a stack sent to the index out of builds and checks that add new stacks (Ignore). */
export async function ignoreStack(instance: string, host: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<void> {
  await post({ action: "ignore", instance, host }, fetchFn);
}

/** Let them add it again (an import of it does that too). */
export async function unignoreStack(instance: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<void> {
  await post({ action: "unignore", instance }, fetchFn);
}

/** A request to the app's transfer endpoint (publishers and admins), its JSON answer. */
export async function postTransfer(body: unknown, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<unknown> {
  return post(body, fetchFn);
}

async function post(body: unknown, fetchFn: Fetch): Promise<unknown> {
  const headers: Record<string, string> = { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" };
  const key = formKey();
  if (key) headers["X-Splunk-Form-Key"] = key;
  const resp = await fetchFn(splunkdUrl("/services/delvecat/transfer?output_mode=json"), {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: JSON.stringify(body),
  });
  let data: unknown = null;
  try {
    data = await resp.json();
  } catch {
    // an error page
  }
  if (resp.status === 404) throw new Error("The import endpoint is not available: update the app on this Splunk (0.23.0 or later), then restart Splunk.");
  if (!resp.ok) throw new Error((data as { error?: string })?.error ?? `The request failed (HTTP ${resp.status}).`);
  return data;
}

export async function importCatalog(
  body:
    | { source: "file"; data: string; filename?: string; mode: ImportMode }
    | { source: "stack"; url: string; token: string; verify: boolean; mode: ImportMode }
    | { source: "index"; index: string; generation: string; host: string; mode: ImportMode },
  fetchFn: Fetch = (u, i) => fetch(u, i),
  onUpload?: (sent: number, total: number) => void,
): Promise<ImportSummary> {
  // The browser reports how much of a request it has sent only through XMLHttpRequest.
  if (onUpload && typeof XMLHttpRequest !== "undefined") return postWatched(body, onUpload) as Promise<ImportSummary>;
  return post(body, fetchFn) as Promise<ImportSummary>;
}

/** As post(), telling ``onUpload`` how much of the body has been sent. */
function postWatched(body: unknown, onUpload: (sent: number, total: number) => void): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", splunkdUrl("/services/delvecat/transfer?output_mode=json"));
    xhr.withCredentials = true;
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    const key = formKey();
    if (key) xhr.setRequestHeader("X-Splunk-Form-Key", key);
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onUpload(e.loaded, e.total); };
    xhr.onerror = () => reject(new Error("The request failed (the connection to Splunk was lost)."));
    xhr.onload = () => {
      let data: unknown = null;
      try { data = JSON.parse(xhr.responseText); } catch { /* an error page */ }
      if (xhr.status === 404) reject(new Error("The import endpoint is not available: update the app on this Splunk (0.23.0 or later), then restart Splunk."));
      else if (xhr.status < 200 || xhr.status >= 300) reject(new Error((data as { error?: string })?.error ?? `The request failed (HTTP ${xhr.status}).`));
      else resolve(data);
    };
    xhr.send(JSON.stringify(body));
  });
}

// --- through an index ---------------------------------------------------------------------

/** The index stacks send their catalogs to, unless told otherwise. */
export const DEFAULT_EXCHANGE_INDEX = "delvecat_exchange";
const INDEX_NAME = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$/;
export const isIndexName = (s: string) => INDEX_NAME.test(s);

/**
 * The exchange index to start a form with when nothing was chosen there yet: the one the
 * scheduled import checks (when it is on), else the one builds refresh from (Options), else
 * the one most stacks here were imported from, else the default. Three places name it (Options,
 * the scheduled import, Look for catalogs) and they should not quietly differ.
 */
export function exchangeIndex(from: { schedule?: string; build?: string; imported?: (string | undefined)[] }): string {
  for (const s of [from.schedule, from.build]) if (s && isIndexName(s.trim())) return s.trim();
  const counts = new Map<string, number>();
  for (const i of from.imported ?? []) if (i && isIndexName(i)) counts.set(i, (counts.get(i) ?? 0) + 1);
  // The most used; on a tie the first by name, so the answer does not depend on order.
  const best = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
  return best?.[0] ?? DEFAULT_EXCHANGE_INDEX;
}

/** How long the shared index must stay the same before the From an index tab follows it. */
export const FOLLOW_MS = 800;

/** Whether the From an index tab follows the index the page now shares (``next``): only a
 * name Splunk takes, other than the one shown, and only until someone types one there; it
 * looks in it again when it had looked in the old one. */
export function followIndex(next: string | undefined, now: { index: string; typed: boolean; looked: boolean }): { follow: boolean; look: boolean } {
  const follow = !now.typed && !!next && isIndexName(next) && next !== now.index;
  return { follow, look: follow && now.looked };
}

/** A catalog another stack sent to the index: its newest complete copy from one host. */
export interface IndexOffer {
  generation: string;
  host: string;
  instances: { id: string; name: string }[];
  generatedAt?: string;
  sentAt?: string;
  objects?: number;
  relationships?: number;
  bytes?: number;
  parts: number;
  received: number;
  complete: boolean;
  importable: boolean;
  schemaVersion?: string;
  /** False: a catalog from a newer Licoryx Delvecat, which this one cannot read. */
  readable?: boolean;
  /** Larger than this stack reads (parts sent, or size): listed, never imported. */
  tooLarge?: boolean;
  /** When this stack indexed it: copies are ordered by the earlier of this and sentAt. */
  indexedAt?: string | null;
  newerIncomplete?: { generation: string; host: string; sentAt?: string; parts: number; received: number };
  /** A newer complete copy from a newer Licoryx Delvecat (this one is the newest it reads). */
  newerUnreadable?: { generation: string; host: string; sentAt?: string; schemaVersion?: string };
  /** A newer copy too large to read here. */
  newerTooLarge?: { generation: string; host: string; sentAt?: string; parts: number; bytes?: number };
  /** The sha256 of its content without what changes on every build: a copy sent again
   * unchanged has the same one. */
  contentSha?: string;
  /** The Licoryx Delvecat that sent it. */
  generator?: { name: string; version: string };
  /** Of each stack relayed through another: the relays, and when its own stack sent it. */
  provenance?: { id: string; via: string; originHost?: string; originSentAt?: string }[];
}

/** What other stacks sent to ``index`` (read with your own session), and, when there is
 * none, how many events the index holds (null: not there, or you cannot search it); and
 * the stacks kept out of builds that add new ones. */
export async function lookInIndex(index: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<{ offers: IndexOffer[]; indexEvents?: number | null; declined: DeclinedStack[] }> {
  const data = (await post({ source: "index", index, action: "list" }, fetchFn)) as { offers?: IndexOffer[]; indexEvents?: number | null; declined?: unknown };
  const declined = Array.isArray(data.declined) ? data.declined.filter((d): d is DeclinedStack => !!d && typeof (d as DeclinedStack).id === "string") : [];
  return { offers: data.offers ?? [], declined, ...("indexEvents" in data ? { indexEvents: data.indexEvents ?? null } : {}) };
}

/**
 * What other stacks sent to ``index`` (read with your own session).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export async function listIndexOffers(index: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<IndexOffer[]> {
  return (await lookInIndex(index, fetchFn)).offers;
}

/** Why the index has no catalog to show, from how many events it holds. */
export function emptyIndexText(index: string, events: number | null | undefined): string {
  if (events === undefined) return `No catalog in index ${index} from the last 30 days (or you cannot search that index).`;
  if (events === null) return `Index ${index} is not there, or your roles cannot search it: create it (on the indexers too), or ask for search access to it.`;
  if (events === 0) return `Index ${index} is empty: no stack has sent its catalog here yet (or its forwarding does not reach this stack).`;
  return `Index ${index} holds ${events.toLocaleString()} events, but no catalog sent in the last 30 days.`;
}

/** The copies "Import all new" takes: complete, readable, of stacks not imported yet or
 * newer than the copy imported from the same host (each stack once). */
export function newOffers(offers: IndexOffer[], bundle: Pick<CatalogBundle, "instances"> | null, declined: DeclinedStack[] = []): IndexOffer[] {
  const seen = new Set<string>();
  return offers.filter((o) => {
    const state = offerState(o, bundle, declined);
    if (state !== "new" && state !== "newer") return false;
    if (importedFromOtherHost(o, bundle) !== undefined) return false; // its host is a person's call
    const key = o.instances.map((i) => i.id).sort().join(",");
    if (seen.has(key)) return false; // one copy per stack (offers come newest first)
    seen.add(key);
    return true;
  });
}

/** The index the scheduled build refreshes imported stacks from (its importindex=). */
export function scheduledImportIndex(search: string | undefined): string | undefined {
  const m = /\bimportindex=("?)([A-Za-z0-9_][A-Za-z0-9_-]{0,79})\1(?=\s|\||$)/.exec(search ?? "");
  return m?.[2];
}

/** The hosts whose new stacks the scheduled build imports from that index (its
 * importhosts=, with importindex=): none when it has no importindex. */
export function scheduledImportHosts(search: string | undefined): string[] {
  if (!scheduledImportIndex(search)) return [];
  const m = /\bimporthosts=(?:"([^"]*)"|([^\s|"]+))/.exec(search ?? "");
  const text = m?.[1] ?? m?.[2] ?? "";
  return [...new Set(text.split(",").map((h) => h.trim()).filter((h) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/.test(h)))];
}

/** Whether the scheduled build imports new stacks from that index (importnew=true, or
 * importhosts=), with importindex=. */
export function scheduledImportNew(search: string | undefined): boolean {
  if (!scheduledImportIndex(search)) return false;
  return /\bimportnew=("?)(true|t|1|yes|y)\1(?=\s|\||$)/i.test(search ?? "") || scheduledImportHosts(search).length > 0;
}

export type OfferState = "own" | "current" | "resent" | "unchanged" | "newer" | "older" | "new" | "declined" | "incomplete" | "unreadable" | "tooLarge";

const time = (iso?: string) => Date.parse(iso ?? "") || 0;

/** How an offer stands against this stack's catalog: sent from here, the copy imported
 * already (from that host, or sent again from another), a newer or older copy of a stack
 * imported before (than when the copy imported was sent, or imported, for one from a file
 * or a stack), a stack not imported yet (or one a person removed or ignored: ``declined``),
 * still arriving, or too large to read here. */
export function offerState(offer: IndexOffer, bundle: Pick<CatalogBundle, "instances"> | null, declined: DeclinedStack[] = []): OfferState {
  if (offer.tooLarge) return "tooLarge";
  if (!offer.importable) return "incomplete";
  if (offer.readable === false) return "unreadable";
  const mine = new Map((bundle?.instances ?? []).map((i) => [i.id, i]));
  const here = offer.instances.map((i) => mine.get(i.id)).filter((i) => !!i);
  if (here.some((i) => !i.imported)) return "own";
  if (!here.length) return offer.instances.every((i) => declined.some((d) => d.id === i.id)) ? "declined" : "new";
  if (here.every((i) => i.imported?.generation === offer.generation)) {
    return here.every((i) => (i.imported?.host ?? "") === offer.host) ? "current" : "resent";
  }
  // Built again there with nothing changed: the same content as the copy imported, from the
  // same host (builds and checks do not read it again).
  if (offer.contentSha && here.every((i) => i.imported?.contentSha === offer.contentSha && (i.imported?.host ?? "") === offer.host)) return "unchanged";
  const since = Math.min(...here.map((i) => time(i.imported?.sentAt ?? i.imported?.at)));
  return time(offer.sentAt) > since ? "newer" : "older";
}

/** The host the imported copy of this offer's stack came from, when it is not this offer's. */
export function importedFromOtherHost(offer: IndexOffer, bundle: Pick<CatalogBundle, "instances"> | null): string | undefined {
  const ids = new Set(offer.instances.map((i) => i.id));
  const other = (bundle?.instances ?? []).find((i) => ids.has(i.id) && i.imported?.host !== undefined && i.imported.host !== offer.host);
  return other?.imported?.host;
}

/**
 * The SPL that sends this stack's catalog: alone, or after each scheduled build.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export function sendSearch(index: string, build?: string): string {
  return build ? `${build} send=true | collect index=${index}` : `| delvecatexport | collect index=${index}`;
}
