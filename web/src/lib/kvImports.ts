/**
 * What the Build page imports (Azure diagnostic settings, tenant names, Ingest Processor
 * pipelines) is kept in the app's own KV collection, one document each, told apart by
 * `kind`. Read back a page at a time: Splunk answers at most 50,000 rows and 50 MB per
 * request by default, which ten thousand pipelines with their SPL2 can pass.
 */
import { APP, splunkdUrl } from "./splunkSource";
import { formKey } from "./splunkBuild";

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

const COLLECTION = "delvecat_catalog";
/** Rows per request: well under the default limits even for large documents. */
export const PAGE_ROWS = 500;

const base = () => `/servicesNS/nobody/${APP}/storage/collections/data/${COLLECTION}`;

function headers(json: boolean): Record<string, string> {
  const h: Record<string, string> = { "X-Requested-With": "XMLHttpRequest" };
  if (json) h["Content-Type"] = "application/json";
  const key = formKey();
  if (key) h["X-Splunk-Form-Key"] = key;
  return h;
}

/** Every document of one kind, in pages (sorted by key so the pages do not overlap).
 * No access, or no collection: none. `what` names them in an error. */
export async function listKind<T>(kind: string, what: string, fetchFn: Fetch): Promise<T[]> {
  if (!kind) throw new Error("No kind given.");
  const query = encodeURIComponent(JSON.stringify({ kind }));
  const out: T[] = [];
  for (let skip = 0; ; skip += PAGE_ROWS) {
    const resp = await fetchFn(
      splunkdUrl(`${base()}?output_mode=json&query=${query}&sort=_key&limit=${PAGE_ROWS}&skip=${skip}`),
      { credentials: "same-origin", cache: "no-store" },
    );
    if (resp.status === 404 || resp.status === 403) return out;
    if (!resp.ok) throw new Error(`Could not read the imported ${what} (HTTP ${resp.status})`);
    const rows = (await resp.json()) as T[];
    out.push(...rows);
    if (rows.length < PAGE_ROWS) return out;
  }
}

/** Remove every document of one kind, in one request. Never without a kind: the same
 * collection holds the published catalog. */
export async function removeKind(kind: string, refused: string, fetchFn: Fetch): Promise<void> {
  if (!kind) throw new Error("No kind given.");
  const query = encodeURIComponent(JSON.stringify({ kind }));
  const resp = await fetchFn(splunkdUrl(`${base()}?output_mode=json&query=${query}`), {
    method: "DELETE",
    credentials: "same-origin",
    headers: headers(false),
  });
  if (resp.status === 401 || resp.status === 403) throw new Error(refused);
  if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove them (HTTP ${resp.status})`);
}
