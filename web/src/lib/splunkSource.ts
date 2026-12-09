/**
 * Loading the catalog inside the Licoryx Delvecat Splunk app.
 *
 * `delvecat-ingest publish` stores the catalog in the app's KV store collection as
 * gzip-compressed JSON, base64-encoded and split into parts, plus a pointer document
 * ("current") naming the generation, the number of parts and the sha256 of the
 * compressed bytes. The page reads them through Splunk Web's splunkd proxy with the
 * viewer's own session, so the collection's permissions decide who can see it.
 */
import type { CatalogBundle } from "../generated/catalog";
import { BundleError, parseBundle, parseBundleBytesAsync, withContentKey } from "./catalog";
import { clearCachedCatalog, readCachedCatalog, writeCachedCatalog } from "./browserCache";

/** What loading is doing, for the loading screen. */
export type OnStage = (stage: string, share?: number) => void;

export const IN_SPLUNK = import.meta.env.MODE === "splunk";

export const APP = "delvecat";

/**
 * Where the app's static files are. In the Splunk app the page URL is the view's, not the
 * build folder's, so static files are found relative to this module (in delvecat.js, at
 * the root of the build folder). Elsewhere, Vite's relative base.
 */
export function staticBase(): string {
  if (!IN_SPLUNK) return import.meta.env.BASE_URL;
  const here = import.meta.url; // not inlined: Vite rewrites new URL("...", import.meta.url)
  // This module may be in the build's chunks/ folder (code split): the base is the build folder.
  return new URL("./", here).href.replace(/chunks\/$/, "");
}
export const COLLECTION = "delvecat_catalog";

export interface Pointer {
  publishedBy?: string;
  generation: string;
  parts: number;
  sha256: string;
  bytes: number;
  encoding: string;
  publishedAt?: string;
}

/**
 * Splunk Web's proxy to splunkd: `<root>/<locale>/splunkd/__raw<path>`, where the page is
 * `<root>/<locale>/app/<app>/<view>` (root is empty unless Splunk Web has a root_endpoint).
 */
export function splunkdUrl(path: string, loc: Pick<Location, "pathname"> = globalThis.location ?? { pathname: "" }): string {
  return `${splunkWebPrefix(loc)}/splunkd/__raw${path}`;
}

/** Splunk's home page (the app launcher), for the way back from Licoryx Delvecat. */
export function splunkHomeUrl(loc: Pick<Location, "pathname"> = globalThis.location ?? { pathname: "" }): string {
  return `${splunkWebPrefix(loc)}/app/launcher/home`;
}

function splunkWebPrefix(loc: Pick<Location, "pathname">): string {
  const m = /^(.*?)\/([^/]+)\/app\/[^/]+(\/|$)/.exec(loc.pathname);
  return m ? `${m[1]}/${m[2]}` : "/en-US";
}

const dataPath = (key: string) =>
  `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}/${encodeURIComponent(key)}?output_mode=json`;

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

async function getDoc<T>(key: string, fetchFn: Fetch): Promise<T | null> {
  const resp = await fetchFn(splunkdUrl(dataPath(key)), { credentials: "same-origin", cache: "no-store" });
  if (resp.status === 404) return null;
  if (resp.status === 401 || resp.status === 403) {
    throw new BundleError(
      "You do not have access to the Licoryx Delvecat catalog. Ask a Splunk admin for the delvecat_user role.",
    );
  }
  if (!resp.ok) throw new BundleError(`Could not read the catalog from Splunk (HTTP ${resp.status}).`);
  return (await resp.json()) as T;
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(data: Uint8Array<ArrayBuffer>): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The JSON's bytes, not its text: a million-object catalog is more than a browser
 * string can hold. */
async function gunzip(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

class StaleGeneration extends Error {}

async function readGeneration(pointer: Pointer, fetchFn: Fetch, onStage?: OnStage, useCache = true): Promise<CatalogBundle> {
  if (pointer.encoding !== "gzip+base64") {
    throw new BundleError(`Unsupported catalog encoding ${pointer.encoding}. Update the Licoryx Delvecat app.`);
  }
  // The copy kept in this browser, if it is still the published catalog.
  const cached = useCache ? await readCachedCatalog(pointer.generation, pointer.sha256) : null;
  if (cached) {
    onStage?.("Opening the copy saved in this browser…");
    try {
      if (cached.text) return parseBundle(cached.text); // kept by an earlier version
      return await parseBundleBytesAsync(cached.json ?? (await gunzip(cached.bytes!)));
    } catch {
      void clearCachedCatalog(); // damaged copy: fetch it again below
    }
  }
  const mb = (pointer.bytes / 1048576).toFixed(1);
  const downloading = (done: number) =>
    onStage?.(`Downloading the catalog (${mb} MB compressed, part ${done.toLocaleString()} of ${pointer.parts.toLocaleString()})…`, done / Math.max(1, pointer.parts));
  downloading(0);
  let got = 0;
  const parts = await Promise.all(
    Array.from({ length: pointer.parts }, (_, n) =>
      getDoc<{ data: string }>(`${pointer.generation}-${n}`, fetchFn).then((d) => { downloading(++got); return d; }),
    ),
  );
  // A part removed under us means a newer catalog was published meanwhile.
  if (parts.some((p) => !p)) throw new StaleGeneration();
  const bytes = base64ToBytes(parts.map((p) => p!.data).join(""));
  const hash = await sha256Hex(bytes);
  if (hash && hash !== pointer.sha256) throw new BundleError("The published catalog is corrupt (sha256 mismatch).");
  onStage?.("Reading the catalog…");
  const json = await gunzip(bytes);
  const bundle = await parseBundleBytesAsync(json); // a few MB at a time, so the page keeps responding
  void writeCachedCatalog({ generation: pointer.generation, sha256: pointer.sha256, json, bytes });
  return bundle;
}

/** The published catalog's pointer document (who published it, and when), or null. */
export async function readPointer(fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<Pointer | null> {
  return getDoc<Pointer>("current", fetchFn);
}

/** The catalog published to this Splunk, or null if none has been published yet. */
export async function fetchSplunkCatalog(
  fetchFn: Fetch = (u, i) => fetch(u, i),
  onStage?: OnStage,
): Promise<{ bundle: CatalogBundle; pointer: Pointer } | null> {
  for (let attempt = 0; ; attempt++) {
    onStage?.("Checking for the latest catalog…");
    let pointer: Pointer | null;
    try {
      pointer = await getDoc<Pointer>("current", fetchFn);
    } catch (err) {
      // No access any more: do not keep a copy this viewer may no longer read.
      if (err instanceof BundleError && /do not have access/.test(err.message)) void clearCachedCatalog();
      throw err;
    }
    if (!pointer) {
      void clearCachedCatalog();
      return null;
    }
    try {
      // The copy published: what the SQL console's saved tables are kept for (see contentKey).
      const bundle = withContentKey(await readGeneration(pointer, fetchFn, onStage, attempt === 0), `${pointer.generation}:${pointer.sha256}`);
      return { bundle, pointer };
    } catch (err) {
      if (!(err instanceof StaleGeneration) || attempt >= 2) {
        if (err instanceof StaleGeneration) throw new BundleError("The catalog changed while loading. Reload the page.");
        throw err;
      }
    }
  }
}
