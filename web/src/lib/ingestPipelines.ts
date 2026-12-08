/**
 * Splunk Ingest Processor pipelines, imported on the Build page from the pipeline overview
 * (the JSON list Splunk Cloud's Data Management gives: `{"items": [...], "nextLink": ...}`).
 *
 * Each pipeline becomes a Pipeline object (`dmPipeline`, the type the build makes from the
 * Data Management API), or adds what the overview says to the one the build found (matched by
 * pipeline id, else by name). Kept per pipeline: its id, title, name, description, runtime,
 * when it was created, changed and published, and who created and last changed it
 * (`createdBy`, `updatedBy`, as Splunk gives them: often an email address and realm). The
 * folder it is in (`parent`) and the importer's permissions are not read. An email address in
 * a title or description is replaced with `<user>`, and a description holding a key, secret or
 * password is not kept.
 *
 * In the Splunk app they are kept in the app's own KV store collection `delvecat_catalog`
 * (documents of their own kind, never in the catalog itself), and added to the catalog as it
 * loads.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { edgeStoreOf, rebundle } from "./edgeStore";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser, formKey } from "./splunkBuild";

export const PIPELINE_KIND = "ingestPipelineOverview";
const PIPELINE_TYPE = "dmPipeline";
/** What a pipeline added from the overview says it was imported from. */
export const PIPELINE_OVERVIEW = "Ingest Processor pipeline overview (Build page)";
const COLLECTION = "delvecat_catalog";
const KEY_PREFIX = "ippipe-";
/** The most pipelines one import takes, the longest text kept, and the largest file read. */
export const MAX_PIPELINES = 10_000;
export const MAX_TEXT = 2_000;
export const MAX_FILE = 20_000_000;

const EMAIL = /[^\s@<>"',;()]+@[^\s@<>"',;()]+\.[a-z]{2,}(?:@@[^\s"',;()]+)?/gi;
const SECRET = /SharedAccessKey=|AccountKey=|client[_ ]?secret|password|passwd|api[_ -]?key|token=|-----BEGIN /i;
const DATE = /^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?$/;

export interface IngestPipeline {
  _key: string;
  kind: typeof PIPELINE_KIND;
  /** Splunk's id for the pipeline. */
  pipelineId: string;
  /** As shown in Splunk ("f5:filter:nessus_scanning"). */
  title: string;
  /** Splunk's name for it, without punctuation ("f5filternessus_scanning"). */
  name?: string;
  description?: string;
  /** INGEST (Ingest Processor, "runtime=cloud") or EDGE (Edge Processor). */
  runtime?: string;
  createdAt?: string;
  updatedAt?: string;
  publishedAt?: string;
  /** Who created it and who changed it last, as the overview says. */
  createdBy?: string;
  updatedBy?: string;
  by?: string;
  at: string;
}

export type PipelineDraft = Omit<IngestPipeline, "by" | "at">;

export interface PipelineParseResult {
  pipelines: PipelineDraft[];
  /** What could not be read, one line each. */
  problems: string[];
  /** The overview says there are more pages (nextLink): import them too. */
  more?: boolean;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const scrub = (v: string) => v.replace(EMAIL, "<user>");
function text(v: unknown, max = MAX_TEXT): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = scrub(v.replace(/\s+/g, " ").trim()).slice(0, max);
  return s || undefined;
}
/** Who created or changed it: kept as given (one line, at most 300 characters). */
const who = (v: unknown) => (typeof v === "string" && v.trim() && !SECRET.test(v) ? v.replace(/\s+/g, " ").trim().slice(0, 300) : undefined);
const date = (v: unknown) => (typeof v === "string" && DATE.test(v.trim()) ? v.trim() : undefined);
const safeKey = (id: string) => `${KEY_PREFIX}${id.toLowerCase().replace(/[^a-z0-9._-]/g, "_").slice(0, 120)}`;

/** INGEST for Ingest Processor (`runtime=cloud`), EDGE for Edge Processor, else what it says. */
export function runtimeOf(item: Record<string, unknown>): string | undefined {
  const media = [item.mediaType, item.mimeType].find((v) => typeof v === "string") as string | undefined;
  const m = media && /runtime\s*=\s*([\w-]+)/i.exec(media);
  const r = (m?.[1] ?? (typeof item.runtime === "string" ? item.runtime : "")).toLowerCase();
  if (!r) return undefined;
  if (r === "cloud" || r === "ingest" || r === "ingest_processor") return "INGEST";
  if (r === "edge" || r === "edge_processor") return "EDGE";
  return r.toUpperCase().slice(0, 40);
}

/** Read the pipeline overview: `{"items": [...]}`, a list, or one pipeline. */
export function parsePipelineOverview(raw: string): PipelineParseResult {
  if (raw.length > MAX_FILE) return { pipelines: [], problems: [`The file is too large (over ${MAX_FILE.toLocaleString()} characters).`] };
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    return { pipelines: [], problems: ["This is not JSON: export the pipeline overview as JSON (items, nextLink)."] };
  }
  const items: unknown[] = Array.isArray(body) ? body : isObj(body) && Array.isArray(body.items) ? body.items : isObj(body) && body.id ? [body] : [];
  if (!items.length) return { pipelines: [], problems: ["No pipelines found (expected a list under items)."] };
  const problems: string[] = [];
  const byId = new Map<string, PipelineDraft>();
  items.forEach((it, i) => {
    const n = i + 1;
    if (!isObj(it)) { problems.push(`Item ${n} is not an object.`); return; }
    const id = typeof it.id === "string" ? it.id.trim() : "";
    const title = text(it.title, 300) ?? text(it.name, 300);
    if (!id || id.length > 200) { problems.push(`Item ${n}${title ? ` (${title})` : ""} has no id.`); return; }
    if (!title) { problems.push(`Item ${n} (${id}) has no title or name.`); return; }
    const media = [it.mediaType, it.mimeType].find((v) => typeof v === "string") as string | undefined;
    if (media && !/pipeline/i.test(media)) { problems.push(`Item ${n} (${title}) is not a pipeline (${media.slice(0, 80)}).`); return; }
    let description = text(it.description);
    if (description && SECRET.test(description)) {
      problems.push(`Item ${n} (${title}): the description holds a key, secret or password; it was not kept.`);
      description = undefined;
    }
    const name = text(it.name, 300);
    const p: PipelineDraft = {
      _key: safeKey(id),
      kind: PIPELINE_KIND,
      pipelineId: id,
      title,
      ...(name && name !== title ? { name } : {}),
      ...(description ? { description } : {}),
      ...(runtimeOf(it) ? { runtime: runtimeOf(it) } : {}),
      ...(date(it.createdAt) ? { createdAt: date(it.createdAt) } : {}),
      ...(date(it.updatedAt) ? { updatedAt: date(it.updatedAt) } : {}),
      ...(date(it.publishedAt) ? { publishedAt: date(it.publishedAt) } : {}),
      ...(who(it.createdBy) ? { createdBy: who(it.createdBy) } : {}),
      ...(who(it.updatedBy) ? { updatedBy: who(it.updatedBy) } : {}),
    };
    if (byId.has(p._key)) problems.push(`Item ${n} (${title}): the same pipeline twice; the last is kept.`);
    byId.set(p._key, p);
  });
  if (byId.size > MAX_PIPELINES) {
    problems.push(`More than ${MAX_PIPELINES.toLocaleString()} pipelines: only the first ${MAX_PIPELINES.toLocaleString()} were read.`);
  }
  const more = isObj(body) && typeof body.nextLink === "string" && !!body.nextLink.trim();
  return { pipelines: [...byId.values()].slice(0, MAX_PIPELINES), problems, ...(more ? { more } : {}) };
}

/** Changed after it was last published: what runs is not what was saved. */
export function changedSincePublished(p: Pick<IngestPipeline, "updatedAt" | "publishedAt">): boolean {
  return !!p.updatedAt && !!p.publishedAt && Date.parse(p.updatedAt) > Date.parse(p.publishedAt);
}

const OVERVIEW_PROPS = [
  "overviewTitle", "overviewName", "pipelineCreatedBy", "pipelineUpdatedBy", "published", "publishedAt", "changedSincePublished", "overviewImportedBy", "overviewImportedAt",
] as const;
const lower = (s: unknown) => (typeof s === "string" ? s.toLowerCase() : "");

/** The catalog's pipeline that an imported one is: by pipeline id, else by title or name. */
export function matchPipeline(p: Pick<IngestPipeline, "pipelineId" | "title" | "name">, pipelines: Entity[]): Entity | undefined {
  const id = p.pipelineId.toLowerCase();
  const byId = pipelines.find((e) => lower((e.properties as { pipelineId?: unknown } | undefined)?.pipelineId) === id);
  if (byId) return byId;
  const names = new Set([lower(p.title), lower(p.name)].filter(Boolean));
  const byName = pipelines.filter((e) => names.has(e.name.toLowerCase()));
  return byName.length === 1 ? byName[0] : undefined;
}

const imported = (e: Entity) => e.type === PIPELINE_TYPE && (e.properties as { importedFrom?: unknown } | undefined)?.importedFrom === PIPELINE_OVERVIEW;

/** The catalog with the imported pipelines in it (any added before are replaced). */
export function withIngestPipelines(bundle: CatalogBundle, pipelines: IngestPipeline[]): CatalogBundle {
  const had = bundle.entities.some((e) => imported(e) || (e.type === PIPELINE_TYPE && (e.properties as Record<string, unknown> | undefined)?.overviewImportedAt));
  if (!pipelines.length && !had) return bundle;
  // Start from the catalog as built: objects added before go, what was added to others is taken off.
  const base: Entity[] = [];
  for (const e of bundle.entities) {
    if (imported(e)) continue;
    const props = e.properties as Record<string, unknown> | undefined;
    if (e.type === PIPELINE_TYPE && props && "overviewImportedAt" in props) {
      const rest = { ...props };
      for (const k of OVERVIEW_PROPS) delete rest[k];
      const { overviewDescription, ...clean } = rest as Record<string, unknown> & { overviewDescription?: unknown };
      base.push({ ...e, ...(overviewDescription ? { description: undefined } : {}), properties: clean });
    } else base.push(e);
  }
  const gone = new Set(bundle.entities.filter(imported).map((e) => e.id));
  const all = edgeStoreOf(bundle);
  const out = gone.size ? Uint8Array.from(all.ids, (id) => (gone.has(id) ? 1 : 0)) : null;
  const edges = out ? all.filter((p) => !out[all.from[p]] && !out[all.to[p]]) : all;
  const built = base.filter((e) => e.type === PIPELINE_TYPE);
  const instance = built[0]?.instance
    ?? (bundle.instances.find((i) => !i.imported && /^splunk/.test(i.kind)) ?? bundle.instances.find((i) => !i.imported) ?? bundle.instances[0])?.id;
  const index = new Map(base.map((e, i) => [e.id, i]));
  const added: Entity[] = [];
  for (const p of pipelines) {
    const facts: Record<string, unknown> = {
      ...(p.publishedAt ? { published: true, publishedAt: p.publishedAt } : { published: false }),
      ...(changedSincePublished(p) ? { changedSincePublished: true } : {}),
      // Not "createdBy": on other objects that lists the objects that made it.
      ...(p.createdBy ? { pipelineCreatedBy: p.createdBy } : {}),
      ...(p.updatedBy ? { pipelineUpdatedBy: p.updatedBy } : {}),
      overviewImportedBy: p.by,
      overviewImportedAt: p.at,
    };
    const match = matchPipeline(p, built);
    if (match) {
      const props = { ...(match.properties ?? {}) } as Record<string, unknown>;
      props.pipelineId ??= p.pipelineId;
      props.runtime ??= p.runtime;
      if (!props.created && p.createdAt) props.created = p.createdAt;
      if (p.title !== match.name) props.overviewTitle = p.title;
      if (p.name && p.name !== match.name) props.overviewName = p.name;
      const useDesc = !match.description && p.description;
      if (useDesc) props.overviewDescription = true;
      base[index.get(match.id)!] = {
        ...match,
        ...(useDesc ? { description: p.description } : {}),
        ...(!match.updatedAt && p.updatedAt ? { updatedAt: p.updatedAt } : {}),
        properties: { ...props, ...facts },
      };
      continue;
    }
    if (!instance) continue;
    let id = `${instance}:${PIPELINE_TYPE}:${p.title}`;
    if (index.has(id) || added.some((e) => e.id === id)) id = `${id}#${p.pipelineId}`;
    added.push({
      id,
      type: PIPELINE_TYPE,
      name: p.title,
      product: "splunk",
      instance,
      ...(p.description ? { description: p.description } : {}),
      ...(p.updatedAt ? { updatedAt: p.updatedAt } : {}),
      properties: {
        pipelineId: p.pipelineId,
        ...(p.name ? { overviewName: p.name } : {}),
        ...(p.runtime ? { runtime: p.runtime } : {}),
        ...(p.createdAt ? { created: p.createdAt } : {}),
        ...facts,
        importedFrom: PIPELINE_OVERVIEW,
      },
    } as Entity);
  }
  const merged = rebundle(bundle, { entities: added.length ? [...base, ...added] : base }, edges);
  const key = contentKey(bundle);
  return withContentKey(merged, key && pipelines.length ? `${key}:ip${pipelineSignature(pipelines)}` : key);
}

/** Changes when a pipeline is imported again or removed. */
export function pipelineSignature(pipelines: IngestPipeline[]): string {
  let h = 0x811c9dc5;
  for (const t of pipelines.map((p) => `${p._key}@${p.at}`).sort()) {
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

export interface PipelineStore {
  list(): Promise<IngestPipeline[]>;
  save(pipelines: PipelineDraft[]): Promise<IngestPipeline[]>;
  remove(key: string): Promise<void>;
}

export function pipelineStore(fetchFn: Fetch = (u, i) => fetch(u, i)): PipelineStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const q = encodeURIComponent(JSON.stringify({ kind: PIPELINE_KIND }));
      const resp = await fetchFn(splunkdUrl(`${path()}?output_mode=json&query=${q}`), { credentials: "same-origin", cache: "no-store" });
      if (resp.status === 404 || resp.status === 403) return [];
      if (!resp.ok) throw new Error(`Could not read the imported pipelines (HTTP ${resp.status})`);
      const rows = (await resp.json()) as IngestPipeline[];
      return rows
        .filter((r) => r.kind === PIPELINE_KIND && typeof r.pipelineId === "string" && typeof r.title === "string" && r._key?.startsWith(KEY_PREFIX))
        .sort((a, b) => a.title.localeCompare(b.title) || a.pipelineId.localeCompare(b.pipelineId));
    },
    async save(pipelines) {
      user ??= currentUser(fetchFn).catch(() => "");
      const by = (await user) || undefined;
      const at = new Date().toISOString();
      const docs: IngestPipeline[] = pipelines.map((p) => ({ ...p, by, at }));
      for (let i = 0; i < docs.length; i += 500) {
        const resp = await fetchFn(splunkdUrl(`${path("/batch_save")}?output_mode=json`), {
          method: "POST",
          credentials: "same-origin",
          headers: headers(true),
          body: JSON.stringify(docs.slice(i, i + 500)),
        });
        if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers (the delvecat_publisher role) and admins can import pipelines.");
        if (!resp.ok) throw new Error(`Could not save (HTTP ${resp.status})`);
      }
      return docs;
    },
    async remove(key) {
      if (!key.startsWith(KEY_PREFIX)) throw new Error("Not an imported pipeline.");
      const resp = await fetchFn(splunkdUrl(`${path(`/${encodeURIComponent(key)}`)}?output_mode=json`), {
        method: "DELETE",
        credentials: "same-origin",
        headers: headers(false),
      });
      if (resp.status === 401 || resp.status === 403) throw new Error("Only catalog publishers and admins can remove imported pipelines.");
      if (!resp.ok && resp.status !== 404) throw new Error(`Could not remove (HTTP ${resp.status})`);
    },
  };
}
