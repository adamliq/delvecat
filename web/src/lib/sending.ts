/**
 * The sending side of the exchange, for a slave (or a relay): what this stack sent last
 * (the app's "lastSent" document, written by | delvecatbuild send=true and | delvecatexport),
 * whether that copy reached the index, and what the master's scheduled import last said of
 * it. Builds send only when the catalog changed, or after a few days for the keep-alive.
 */
import { APP, COLLECTION, splunkdUrl } from "./splunkSource";
import { splQuote } from "./splunkBuild";
import { postTransfer } from "./transfer";
import type { ImportSender } from "./importSchedule";

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** Days a build may go without sending an unchanged catalog (sending.KEEP_ALIVE_DAYS). */
export const KEEP_ALIVE_DAYS = 3;
export const MAX_KEEP_ALIVE = 29;
/** Releases apart from which a version gap is worth a warning (sending.VERSION_GAP). */
export const VERSION_GAP = 10;

/** How a scheduled build sends (the schedule endpoint's "send"). */
export interface SendOptions {
  /** Imported stacks to send on too, by id, comma-separated. */
  relay?: string;
  /** Send even when nothing changed. */
  force?: boolean;
  keepAliveDays?: number;
}

export interface LastSent {
  generation: string;
  sentAt: string;
  contentSha?: string;
  index?: string;
  instances: string[];
  relay?: string[];
  parts?: number;
  bytes?: number;
  objects?: number;
  by?: string;
  /** build: a scheduled or started build; export: Send now (| delvecatexport). */
  how?: string;
  /** The last build that found nothing changed and sent nothing, and how many in a row. */
  unchangedAt?: string;
  unchangedRuns?: number;
}

const ID = /^[A-Za-z0-9_.-]{1,200}$/;
const INDEX = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,79}$/;
const GENERATION = /^x\d{8}T\d{6}Z-[0-9a-f]{12}$/;
const STAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?$/;

/** The lastSent document, field by field (publishers can write the collection), or null. */
export function lastSentOf(doc: unknown): LastSent | null {
  if (!doc || typeof doc !== "object") return null;
  const d = doc as Record<string, unknown>;
  const text = (v: unknown) => (typeof v === "string" ? v : undefined);
  const stamp = (v: unknown) => (typeof v === "string" && STAMP.test(v) ? v : undefined);
  const count = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 0 && v < 1e12 ? v : undefined);
  const ids = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && ID.test(x)).slice(0, 200) : []);
  const generation = text(d.generation);
  const sentAt = stamp(d.sentAt);
  if (!generation || !GENERATION.test(generation) || !sentAt) return null;
  const index = text(d.index);
  const relay = ids(d.relay);
  return {
    generation, sentAt, instances: ids(d.instances),
    ...(typeof d.contentSha === "string" && /^[0-9a-f]{64}$/.test(d.contentSha) ? { contentSha: d.contentSha } : {}),
    ...(index && INDEX.test(index) ? { index } : {}),
    ...(relay.length ? { relay } : {}),
    parts: count(d.parts), bytes: count(d.bytes), objects: count(d.objects),
    by: text(d.by)?.slice(0, 200), how: text(d.how)?.slice(0, 20),
    unchangedAt: stamp(d.unchangedAt), unchangedRuns: count(d.unchangedRuns),
  };
}

export async function readLastSent(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<LastSent | null> {
  const resp = await fetchFn(splunkdUrl(`/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}/lastSent?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Could not read what this stack sent last (HTTP ${resp.status})`);
  return lastSentOf(await resp.json());
}

/** Whether the copy sent last is in its index, whole, by the host that indexed it. */
export interface SentCheck {
  index: string;
  generation: string;
  found: boolean;
  complete: boolean;
  hosts: { host: string; parts: number; received: number; complete: boolean; indexedAt?: string }[];
}

/** Look for it in the index (read-only, with your session, through the app's endpoint). */
export async function verifySent(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<SentCheck> {
  const data = (await postTransfer({ action: "verifySent" }, fetchFn)) as { verify?: SentCheck };
  if (!data.verify) throw new Error("The app did not say whether the copy is there.");
  return data.verify;
}

/** What the master's scheduled import last said of this stack's copies. */
export interface MasterView {
  checked: boolean;
  state?: string;
  finishedAt?: string;
  index?: string;
  senders?: ImportSender[];
}

/** Ask the master, with a token used for this request only (never stored). */
export async function checkMaster(url: string, token: string, verify: boolean, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<MasterView> {
  const data = (await postTransfer({ action: "checkMaster", url, token, verify }, fetchFn)) as { master?: MasterView };
  return data.master ?? { checked: false };
}

/** What the master holds of the copy sent last, in words. */
export function masterWords(view: MasterView, last: LastSent | null): { text: string; ok: boolean } {
  if (!view.checked) return { text: "The master has no scheduled import record: it imports by builds or by hand, so its Build page says what it holds.", ok: false };
  const mine = view.senders ?? [];
  if (!mine.length) return { text: `The master's last check${view.finishedAt ? ` (${new Date(view.finishedAt).toLocaleString()})` : ""} did not see this stack in its index${view.index ? ` ${view.index}` : ""}: check this stack's forwarding of the index, and that the master imports it.`, ok: false };
  const s = mine[0];
  const held = s.heldGeneration;
  if (last && held === last.generation) return { text: `The master holds the copy sent last (${new Date(last.sentAt).toLocaleString()}).`, ok: true };
  if (held && s.unchanged) return { text: "The master holds a copy with the same content as the one sent last.", ok: true };
  if (held) return { text: `The master holds an earlier copy${s.heldSentAt ? `, sent ${new Date(s.heldSentAt).toLocaleString()}` : ""}; the last one may not be taken yet${s.newerIncomplete ? ` (${s.newerIncomplete.received} of ${s.newerIncomplete.parts} parts there)` : ""}.`, ok: false };
  return { text: "The master sees this stack's copies but has not imported it: import it once there (Imports, From an index), or let its scheduled import add new stacks.", ok: false };
}

const ids = (text: string | undefined) => [...new Set((text ?? "").split(",").map((s) => s.trim()).filter(Boolean))];

/** Why the relay list is not one the app takes, or "". */
export function relayProblem(text: string | undefined): string {
  const bad = ids(text).filter((i) => !ID.test(i));
  return bad.length ? `Not instance ids: ${bad.slice(0, 5).join(", ")}.` : "";
}

/** The arguments a scheduled build sends with, before ``send=true`` (as the schedule
 * endpoint's sending.send_args writes them): keepalive only when not the default. */
export function sendArgs(send: SendOptions | undefined): string[] {
  const out: string[] = [];
  const relay = ids(send?.relay);
  if (relay.length) out.push(`relay=${splQuote(relay.join(","))}`);
  if (send?.force) out.push("force=true");
  const days = send?.keepAliveDays;
  if (days !== undefined && days !== KEEP_ALIVE_DAYS) out.push(`keepalive=${days}`);
  return out;
}

/**
 * The end of a scheduled build's search that sends it to ``index``.
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export const sendSuffix = (index: string, send?: SendOptions) => [...sendArgs(send).map((a) => ` ${a}`), ` send=true | collect index=${index}`].join("");

/** How a saved build search sends, read back (for the form). */
export function sendOptionsOf(search: string | undefined): SendOptions {
  const s = search ?? "";
  const relay = /(?:^| )relay="((?:[^"\\]|\\.)*)"/.exec(s)?.[1];
  const days = /(?:^| )keepalive=(\d+)(?= |$)/.exec(s)?.[1];
  return {
    ...(relay ? { relay: relay.replace(/\\(.)/g, "$1") } : {}),
    ...(/(?:^| )force=true(?= |$)/.test(s) ? { force: true } : {}),
    ...(days ? { keepAliveDays: Number(days) } : {}),
  };
}

/** The search Send now runs as you: always sends, changed or not. */
export function sendNowSearch(index: string, relay?: string): string {
  const r = ids(relay);
  return `| delvecatexport${r.length ? ` relay=${splQuote(r.join(","))}` : ""} | collect index=${index}`;
}

/** Releases apart (the second number; a different first one counts as far apart). */
export function versionGap(theirs: string | undefined, ours: string | undefined): number | undefined {
  const rel = (v?: string) => /^(\d+)\.(\d+)/.exec(v ?? "");
  const a = rel(theirs), b = rel(ours);
  if (!a || !b) return undefined;
  return a[1] !== b[1] ? 1000 : Math.abs(Number(a[2]) - Number(b[2]));
}

/** "sent by Licoryx Delvecat X (this is Y)" when the two differ; with only X, "sent by X". */
export function versionWords(theirs: string | undefined, ours: string | undefined): string {
  if (!theirs) return "";
  if (!ours || ours === theirs) return `sent by Licoryx Delvecat ${theirs}`;
  return `sent by Licoryx Delvecat ${theirs} (this is ${ours})`;
}

/** This app's version on this Splunk (undefined when it cannot be read). */
export async function readAppVersion(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<string | undefined> {
  try {
    const resp = await fetchFn(splunkdUrl(`/services/apps/local/${APP}?output_mode=json`), { credentials: "same-origin", cache: "no-store" });
    if (!resp.ok) return undefined;
    const v = ((await resp.json()) as { entry?: { content?: { version?: unknown } }[] }).entry?.[0]?.content?.version;
    return typeof v === "string" && /^[0-9][0-9A-Za-z.+-]{0,39}$/.test(v) ? v : undefined;
  } catch {
    return undefined;
  }
}
