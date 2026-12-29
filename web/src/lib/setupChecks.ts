/**
 * The Build page's Setup card: what the app needs on this Splunk, checked read-only with
 * the viewer's own session, so that a missing role, a KV store turned off, endpoints not
 * loaded yet (no restart after an install or upgrade) or a missing exchange index show
 * before a build or an import fails on them.
 */
import { formKey } from "./splunkBuild";
import { splunkdUrl } from "./splunkSource";

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

export type SetupState = "ok" | "problem" | "unknown";

export interface SetupCheck {
  id: "roles" | "kvstore" | "endpoints" | "index";
  label: string;
  state: SetupState;
  detail: string;
}

const ROLES = ["delvecat_user", "delvecat_publisher"] as const;

async function status(fetchFn: Fetch, path: string, init?: RequestInit): Promise<{ code: number; body: unknown }> {
  const sep = path.includes("?") ? "&" : "?";
  const resp = await fetchFn(splunkdUrl(`${path}${sep}output_mode=json`), { credentials: "same-origin", cache: "no-store", ...init });
  const body: unknown = await resp.json().catch(() => null);
  return { code: resp.status, body };
}

async function roles(fetchFn: Fetch): Promise<SetupCheck> {
  const label = "Roles delvecat_user and delvecat_publisher";
  const codes = await Promise.all(ROLES.map((r) => status(fetchFn, `/services/authorization/roles/${r}`).then((s) => s.code, () => 0)));
  const missing = ROLES.filter((_, i) => codes[i] === 404);
  if (missing.length) {
    return { id: "roles", label, state: "problem", detail: `${missing.join(" and ")} ${missing.length === 1 ? "does" : "do"} not exist: create ${missing.length === 1 ? "it" : "them"} in Settings > Roles (until then only admins see the app).` };
  }
  if (codes.every((c) => c === 200)) return { id: "roles", label, state: "ok", detail: "Both exist." };
  return { id: "roles", label, state: "unknown", detail: "Your roles may not read the list of roles: an admin can check Settings > Roles." };
}

/** The KV store's status as the Python side reads it (delvecat_ingest/kvstore.py). */
export function kvStoreState(body: unknown): string | null {
  const current = (body as { entry?: { content?: { current?: { status?: unknown; disabled?: unknown } } }[] } | null)?.entry?.[0]?.content?.current;
  if (!current) return null;
  if (current.disabled === true || ["1", "true"].includes(String(current.disabled).toLowerCase())) return "disabled";
  return typeof current.status === "string" && current.status ? current.status.toLowerCase() : null;
}

async function kvstore(fetchFn: Fetch): Promise<SetupCheck> {
  const label = "KV store";
  const got = await status(fetchFn, "/services/kvstore/status").catch(() => null);
  const state = got && got.code === 200 ? kvStoreState(got.body) : null;
  if (state === "ready") return { id: "kvstore", label, state: "ok", detail: "Ready: the catalog is kept there." };
  if (state === "disabled") return { id: "kvstore", label, state: "problem", detail: "Turned off on this Splunk ([kvstore] disabled = true in server.conf): the app keeps its catalog there, so builds stop. Turn it on and restart." };
  if (state) return { id: "kvstore", label, state: "problem", detail: `Not ready (Splunk reports it as ${state}): builds and imports stop until it is.` };
  return { id: "kvstore", label, state: "unknown", detail: "Your roles may not read the KV store's status." };
}

async function endpoints(fetchFn: Fetch): Promise<SetupCheck> {
  const label = "The app's endpoints (imports, tests, schedule)";
  const headers: Record<string, string> = { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" };
  const key = formKey();
  if (key) headers["X-Splunk-Form-Key"] = key;
  // {"probe": true} writes nothing: the schedule endpoint only answers whether it is there
  // and lets you in.
  const got = await status(fetchFn, "/services/delvecat/schedule", { method: "POST", headers, body: JSON.stringify({ probe: true }) }).catch(() => null);
  if (got?.code === 200) return { id: "endpoints", label, state: "ok", detail: "Loaded, and they let you in." };
  if (got?.code === 404) return { id: "endpoints", label, state: "problem", detail: "Not loaded yet: restart Splunk after installing or upgrading the app." };
  if (got?.code === 403) {
    return { id: "endpoints", label, state: "problem", detail: "Loaded, but they refuse you: give your account delvecat_publisher (or a role that imports it), or the delvecat_publish capability." };
  }
  return { id: "endpoints", label, state: "unknown", detail: got ? `Splunk answered HTTP ${got.code}.` : "Splunk did not answer." };
}

async function exchange(fetchFn: Fetch, index: string): Promise<SetupCheck> {
  const label = `Exchange index ${index}`;
  const got = await status(fetchFn, `/services/data/indexes/${encodeURIComponent(index)}`).catch(() => null);
  if (got?.code === 200) return { id: "index", label, state: "ok", detail: "Defined on this Splunk." };
  if (got?.code === 404) {
    // Often right on a search head whose indexers hold it: said, not flagged.
    return { id: "index", label, state: "unknown", detail: "Not defined on this Splunk. Needed here only to send catalogs through it (| collect); to import from it, the indexers must hold it." };
  }
  return { id: "index", label, state: "unknown", detail: "Your roles may not read this index's settings." };
}

/** Every check, each read-only (the endpoints' probe writes nothing either). */
export async function runSetupChecks(index: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<SetupCheck[]> {
  return Promise.all([roles(fetchFn), kvstore(fetchFn), endpoints(fetchFn), exchange(fetchFn, index)]);
}
