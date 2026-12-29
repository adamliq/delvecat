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
import type { CatalogBundle, Edge, Entity } from "../generated/catalog";
import { contentKey, withContentKey } from "./catalog";
import { edgeStoreOf, rebundle } from "./edgeStore";
import { MAX_TARGETS, METADATA_FIELDS, metadataChanges, type MetadataChanges } from "./spl2Metadata";
import { pipelineSecret, SECRET_KINDS } from "./secretText";
import { APP, splunkdUrl } from "./splunkSource";
import { currentUser, formKey } from "./splunkBuild";
import { listKind, removeKind } from "./kvImports";
import { partitionReads, type PartitionCatalog } from "./partition";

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
  /** From the pipeline detail export: its SPL2, what it reads and where it sends. */
  detail?: PipelineDetail;
  /** Only the detail export was imported for it (no overview): nothing said about publishing. */
  detailOnly?: boolean;
  by?: string;
  at: string;
}

/** One rule of what a pipeline reads (`production.source`): `sourcetype MATCH /^f5:.+$/`. */
export interface SourceRule {
  field: string;
  operator: string;
  values: string[];
}

/** A file of the pipeline detail export and how Splunk answered for it. */
export interface PipelineFile {
  /** pipeline, SPL2 module or module properties (else the file type as given). */
  file: string;
  /** Splunk's status for it: 0 or 2xx is read; 428 is "file has not been uploaded yet". */
  status: number;
  /** Splunk's message when it could not be read. */
  message?: string;
}

/** What the pipeline detail export says about one pipeline. */
export interface PipelineDetail {
  /** The pipeline's SPL2 (the search module), as written, comments and all. */
  spl2?: string;
  /** What it reads (the production source). */
  source?: SourceRule[];
  /** Where it sends (the production destination). */
  destination?: { name: string; namespace?: string };
  /** The module's parameters: destination, metrics_destination, source. */
  parameters?: Record<string, string>;
  runtimeProfile?: string;
  version?: string;
  /** The sample data the pipeline is previewed with. */
  preview?: { source?: string; kind?: string; partition?: string; maxEvents?: number; earliest?: string; latest?: string };
  files?: PipelineFile[];
  /** Relationships added from it (what it reads, the sourcetypes, indexes and hosts it sets, the destination): taken off when imported again. */
  linked?: { to: string; type: "reads" | "feeds" | "writes" }[];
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
const who = (v: unknown) => (typeof v === "string" && v.trim() && !pipelineSecret(v) ? v.replace(/\s+/g, " ").trim().slice(0, 300) : undefined);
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


export const MAX_SPL2 = 50_000;
const FILE_LABEL: [RegExp, string][] = [
  [/search-module-properties/i, "module properties"],
  [/search-module/i, "SPL2 module"],
  [/vnd\.splunk\.pipeline/i, "pipeline"],
];
const fileLabel = (t: string) => FILE_LABEL.find(([re]) => re.test(t))?.[1] ?? t.slice(0, 80);
const okStatus = (n: number) => n === 0 || (n >= 200 && n < 300);
const short = (v: unknown, max = 300) => (typeof v === "string" && v.trim() && !pipelineSecret(v) ? scrub(v.replace(/\s+/g, " ").trim()).slice(0, max) : undefined);
const parseMaybe = (v: unknown): unknown => {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v); } catch { return v; }
};

/** The same object with its keys in lower case (`RootId`, `fileType` as `rootid`, `filetype`). */
const lowerKeys = (o: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k.toLowerCase(), v]));
/** One file of a detail export: it names the pipeline it belongs to (`rootid` or `rootname`). */
const isDetailFile = (it: unknown): boolean => {
  if (!isObj(it)) return false;
  const o = lowerKeys(it);
  return typeof o.rootid === "string" || typeof o.rootname === "string";
};
/** An overview item: a pipeline with its title or media type, not one of its files. */
const isOverviewItem = (it: unknown): boolean =>
  isObj(it) && !isDetailFile(it) && ["title", "mediaType", "mimeType"].some((k) => k in it);

/**
 * A detail export: a list of files, each with the pipeline it belongs to (`rootid`, `rootname`).
 * Any key case; one odd item does not make it an overview.
 */
export const isDetailExport = (items: unknown[]): boolean =>
  items.some(isDetailFile) && !items.some(isOverviewItem);

function detailOf(files: Record<string, unknown>[], name: string, problems: string[]): { detail: PipelineDetail; runtime?: string } {
  const d: PipelineDetail = {};
  let runtime: string | undefined;
  const list: PipelineFile[] = [];
  for (const f of files) {
    const type = f.filetype as string;
    const status = typeof f.status === "number" ? f.status : Number(f.status) || 0;
    const body = parseMaybe(f.body);
    const entry: PipelineFile = { file: fileLabel(type), status };
    if (!okStatus(status)) {
      const msg = isObj(body) ? short([body.code, body.message].filter((x) => typeof x === "string").join(": ")) : short(body);
      if (msg) entry.message = msg;
    }
    list.push(entry);
    if (/vnd\.splunk\.pipeline/i.test(type)) runtime = runtimeOf({ mediaType: type }) ?? runtime;
    if (!okStatus(status)) continue;
    if (/search-module-properties/i.test(type) && isObj(body) && Object.values(body).some((v) => typeof v === "string" && v.startsWith("@{"))) {
      problems.push(`${name}: the module properties were cut short (text like "@{...}"): save the whole file again, every level deep (see Help).`);
    }
    if (/search-module-properties/i.test(type) && isObj(body)) {
      const conf = isObj(body.configuration) ? body.configuration : {};
      const prod = isObj(conf.production) ? conf.production : {};
      const prev = isObj(conf.preview) ? conf.preview : {};
      const rules = (Array.isArray(prod.source) ? prod.source : [])
        .filter(isObj)
        .map((r) => ({ field: short(r.field, 100), operator: short(r.operator, 40), values: (Array.isArray(r.values) ? r.values : []).map((v) => short(v, 500)).filter((v): v is string => !!v).slice(0, 50) }))
        .filter((r): r is SourceRule => !!r.field && !!r.operator && r.values.length > 0)
        .slice(0, 50);
      if (rules.length) d.source = rules;
      const dest = isObj(prod.destination) ? prod.destination : undefined;
      const destName = dest && short(dest.name, 200);
      if (destName) d.destination = { name: destName, ...(short(dest.namespace, 200) ? { namespace: short(dest.namespace, 200) } : {}) };
      if (isObj(body.parameters)) {
        const params = Object.entries(body.parameters)
          .map(([k, v]) => [short(k, 100), short(v, 200)] as const)
          .filter((kv): kv is readonly [string, string] => !!kv[0] && !!kv[1])
          .slice(0, 50);
        if (params.length) d.parameters = Object.fromEntries(params);
      }
      const rp = short(body.runtimeProfile, 100);
      if (rp) d.runtimeProfile = rp;
      const ver = short(typeof body.version === "number" ? String(body.version) : body.version, 40);
      if (ver) d.version = ver;
      const src = isObj(prev.source) ? prev.source : {};
      const meta = isObj(src.metadata) ? src.metadata : {};
      const range = isObj(body.globalTimeRange) ? body.globalTimeRange : {};
      const preview = {
        ...(short(src.id, 300) ? { source: short(src.id, 300) } : {}),
        ...(short(src.kind, 60) ? { kind: short(src.kind, 60) } : {}),
        ...(short(meta.partition, 500) ? { partition: short(meta.partition, 500) } : {}),
        ...(typeof meta.max_events === "number" ? { maxEvents: meta.max_events } : {}),
        ...(short(range.earliest, 60) ? { earliest: short(range.earliest, 60) } : {}),
        ...(short(range.latest, 60) ? { latest: short(range.latest, 60) } : {}),
      };
      if (Object.keys(preview).length) d.preview = preview;
    } else if (/search-module/i.test(type) && typeof body === "string" && body.trim()) {
      if (pipelineSecret(body)) {
        problems.push(`${name}: the SPL2 holds ${SECRET_KINDS}; it was not kept.`);
      } else {
        const spl2 = scrub(body.replace(/\r\n?/g, "\n").trim());
        d.spl2 = spl2.length > MAX_SPL2 ? `${spl2.slice(0, MAX_SPL2)}\n… (cut at ${MAX_SPL2.toLocaleString()} characters)` : spl2;
      }
    }
  }
  if (list.length) d.files = list;
  return { detail: d, runtime };
}

/** Read the pipeline detail export: its files (pipeline, SPL2 module, module properties), by pipeline. */
export function parsePipelineDetail(items: unknown[]): PipelineParseResult {
  const problems: string[] = [];
  const groups = new Map<string, { id: string; name?: string; files: Record<string, unknown>[] }>();
  items.forEach((raw, i) => {
    if (!isObj(raw)) { problems.push(`Item ${i + 1} is not an object.`); return; }
    const it = lowerKeys(raw);
    const name = text(it.rootname, 300);
    // Without a rootid, the pipeline is matched by its name.
    const id = typeof it.rootid === "string" && it.rootid.trim() && it.rootid.length <= 200 ? it.rootid.trim() : name ?? "";
    if (!id) { problems.push(`Item ${i + 1} names no pipeline (rootid or rootname).`); return; }
    if (typeof it.filetype !== "string" || !it.filetype.trim()) {
      problems.push(`Item ${i + 1}${name ? ` (${name})` : ""} has no filetype: skipped.`);
      return;
    }
    const g = groups.get(id) ?? { id, name, files: [] };
    g.name ??= name;
    g.files.push(it);
    groups.set(id, g);
  });
  const pipelines: PipelineDraft[] = [];
  for (const g of [...groups.values()].slice(0, MAX_PIPELINES)) {
    const title = g.name ?? g.id;
    const { detail, runtime } = detailOf(g.files, title, problems);
    const failed = (detail.files ?? []).filter((f) => !okStatus(f.status));
    for (const f of failed) problems.push(`${title}: the ${f.file} file could not be read (${f.status}${f.message ? `, ${f.message}` : ""}).`);
    pipelines.push({
      _key: safeKey(g.id),
      kind: PIPELINE_KIND,
      pipelineId: g.id,
      title,
      ...(runtime ? { runtime } : {}),
      detail,
      detailOnly: true,
    });
  }
  if (groups.size > MAX_PIPELINES) problems.push(`More than ${MAX_PIPELINES.toLocaleString()} pipelines: only the first ${MAX_PIPELINES.toLocaleString()} were read.`);
  return { pipelines, problems };
}

const exact = (v?: string) => (v ?? "").trim().toLowerCase();
/** Without punctuation: "f5:filter:nessus_scanning" is "f5filternessus_scanning", Splunk's name for it. */
const bare = (v?: string) => exact(v).replace(/[^a-z0-9_]/g, "");

/**
 * The one overview whose title (else name) is this detail export's `rootname`: exactly (any case),
 * else without punctuation. None when no overview, or more than one, has that name.
 */
export function overviewByName(rootname: string, overviews: Pick<PipelineDraft, "_key" | "title" | "name">[]): string | undefined {
  for (const norm of [exact, bare]) {
    const n = norm(rootname);
    if (!n) continue;
    for (const field of ["title", "name"] as const) {
      const hits = new Set(overviews.filter((o) => norm(o[field]) === n).map((o) => o._key));
      if (hits.size === 1) return [...hits][0];
      if (hits.size > 1) return undefined;
    }
  }
  return undefined;
}

/**
 * What to save, and the keys to remove, given the pipelines already imported. Details go to the
 * overview with the same id (`rootid`), else to the one whose title or name is their `rootname`;
 * they keep the overview's facts. An overview imported again keeps the details imported before,
 * also those first kept on their own under another key (that copy is removed).
 */
export function planImport(drafts: PipelineDraft[], stored: IngestPipeline[]): { save: PipelineDraft[]; remove: string[] } {
  const had = new Map(stored.map((p) => [p._key, p as PipelineDraft]));
  const out = new Map<string, PipelineDraft>();
  const remove = new Set<string>();
  const current = (key: string) => out.get(key) ?? (remove.has(key) ? undefined : had.get(key));
  const overviews = () => {
    const all = new Map<string, PipelineDraft>();
    for (const p of [...had.values(), ...out.values()]) if (!remove.has(p._key)) all.set(p._key, p);
    return [...all.values()].filter((p) => !p.detailOnly);
  };
  // The names details kept on their own can go by (theirs, or those they take): an overview
  // whose title and name are none of them has no such details to take, without looking.
  const detailNames = { exact: new Set<string>(), bare: new Set<string>() };
  for (const p of [...stored, ...drafts]) {
    if (!p.detailOnly) continue;
    detailNames.exact.add(exact(p.title));
    detailNames.bare.add(bare(p.title));
  }
  const mayHaveDetails = (d: PipelineDraft) =>
    [d.title, d.name].some((n) => detailNames.exact.has(exact(n)) || detailNames.bare.has(bare(n)));
  // Overviews first, so details in the same import find them.
  for (let d of [...drafts.filter((x) => !x.detailOnly), ...drafts.filter((x) => x.detailOnly)]) {
    if (d.detailOnly) {
      const same = current(d._key);
      if (!same || same.detailOnly) {
        const key = overviewByName(d.title, overviews());
        if (key && key !== d._key) {
          if (had.has(d._key)) remove.add(d._key);
          out.delete(d._key);
          d = { ...d, _key: key };
        }
      }
    } else if (!current(d._key)?.detail && mayHaveDetails(d)) {
      // Details kept on their own before, under another key, for the pipeline of this name.
      const all = overviews().filter((o) => o._key !== d._key).concat(d);
      const orphan = [...had.values(), ...out.values()].find(
        (p) => p.detailOnly && p._key !== d._key && !remove.has(p._key) && overviewByName(p.title, all) === d._key,
      );
      if (orphan) {
        d = { ...d, detail: orphan.detail };
        if (had.has(orphan._key)) remove.add(orphan._key);
        out.delete(orphan._key);
      }
    }
    const prev = current(d._key);
    const base = prev ? (({ by: _b, at: _a, ...rest }) => rest)(prev as IngestPipeline) : undefined;
    if (d.detailOnly && base) {
      out.set(d._key, { ...base, ...(d.runtime && !base.runtime ? { runtime: d.runtime } : {}), detail: d.detail, ...(base.detailOnly ? { detailOnly: true } : {}) });
    } else if (!d.detailOnly && !d.detail && base?.detail) {
      out.set(d._key, { ...d, detail: base.detail });
    } else out.set(d._key, d);
  }
  for (const k of out.keys()) remove.delete(k);
  return { save: [...out.values()], remove: [...remove] };
}

/**
 * The pipelines to save, given those already imported (see {@link planImport}).
 * @internal Exported for its tests: production code does not call it (knip --production).
 */
export const mergeImported = (drafts: PipelineDraft[], stored: IngestPipeline[]): PipelineDraft[] => planImport(drafts, stored).save;

/** Read the pipeline overview (`{"items": [...]}`, a list, or one pipeline) or the detail export. */
export function parsePipelineOverview(raw: string): PipelineParseResult {
  if (raw.length > MAX_FILE) return { pipelines: [], problems: [`The file is too large (over ${MAX_FILE.toLocaleString()} characters).`] };
  let body: unknown;
  try {
    body = JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch {
    return { pipelines: [], problems: ["This is not JSON: export the pipeline overview as JSON (items, nextLink)."] };
  }
  // A list, {"items": [...]}, Windows PowerShell's {"value": [...], "Count": n}, or one object.
  const items: unknown[] = Array.isArray(body) ? body
    : isObj(body) && Array.isArray(body.items) ? body.items
    : isObj(body) && Array.isArray(body.value) ? body.value
    : isObj(body) && (body.id || isDetailFile(body)) ? [body] : [];
  if (!items.length) return { pipelines: [], problems: ["No pipelines found (expected a list under items)."] };
  if (isDetailExport(items)) return parsePipelineDetail(items);
  const problems: string[] = [];
  const byId = new Map<string, PipelineDraft>();
  items.forEach((it, i) => {
    const n = i + 1;
    if (!isObj(it)) { problems.push(`Item ${n} is not an object.`); return; }
    const id = typeof it.id === "string" ? it.id.trim() : "";
    const title = text(it.title, 300) ?? text(it.name, 300);
    if (!id || id.length > 200) { problems.push(`Item ${n}${title ? ` (${title})` : ""} has no id.`); return; }
    if (!title) {
      problems.push(`Item ${n} (${id}) has no title or name. A pipeline's detail export needs rootid or rootname on each file.`);
      return;
    }
    const media = [it.mediaType, it.mimeType].find((v) => typeof v === "string") as string | undefined;
    if (media && !/pipeline/i.test(media)) { problems.push(`Item ${n} (${title}) is not a pipeline (${media.slice(0, 80)}).`); return; }
    let description = text(it.description);
    if (description && pipelineSecret(description)) {
      problems.push(`Item ${n} (${title}): the description holds ${SECRET_KINDS}; it was not kept.`);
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
  "overviewTitle", "overviewName", "pipelineCreatedBy", "pipelineUpdatedBy", "published", "publishedAt", "changedSincePublished", "overviewImportedBy", "overviewImportedAt", "pipelineDetail", "ipPipelines", "metadataChanges",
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

const imported = (e: Entity) => (e.type === PIPELINE_TYPE || e.type === IP_PIPELINES_TYPE) && (e.properties as { importedFrom?: unknown } | undefined)?.importedFrom === PIPELINE_OVERVIEW;

const IP_PIPELINES_TYPE = "ipPipelines";

/** The values a pipeline's SPL2 gives the ip_pipelines field (`eval ip_pipelines = "..."`). */
export function ipPipelinesValues(spl2: string | undefined): string[] {
  if (!spl2) return [];
  const out = new Set<string>();
  for (const m of spl2.matchAll(/\bip_pipelines\s*=\s*(?:"([^"\n]{1,200})"|'([^'\n]{1,200})')/g)) {
    const v = (m[1] ?? m[2]).trim();
    if (v) out.add(v);
  }
  return [...out];
}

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
  // Relationships the details added before (each pipeline lists them).
  const linked = new Set<string>();
  for (const e of bundle.entities) {
    const l = (e.properties as { pipelineDetail?: PipelineDetail } | undefined)?.pipelineDetail?.linked;
    if (e.type === PIPELINE_TYPE && Array.isArray(l)) for (const x of l) linked.add(`${e.id}\u0000${x.to}\u0000${x.type}`);
  }
  const all = edgeStoreOf(bundle);
  const out = gone.size ? Uint8Array.from(all.ids, (id) => (gone.has(id) ? 1 : 0)) : null;
  const edges = out || linked.size
    ? all.filter((p) => !(out && (out[all.from[p]] || out[all.to[p]]))
      && !(linked.size && all.originOf[p] >= 0 && all.originNames[all.originOf[p]] === "inferred"
        && linked.has(`${all.ids[all.from[p]]}\u0000${all.ids[all.to[p]]}\u0000${all.typeNames[all.typeOf[p]]}`)))
    : all;
  const built = base.filter((e) => e.type === PIPELINE_TYPE);
  // A pipeline not in the catalog goes on the stack the others imported with it are on (an
  // export is from one stack), else the stack the catalog's pipelines are on.
  const stacks = new Map<string, number>();
  for (const p of pipelines) {
    const m = matchPipeline(p, built);
    if (m) stacks.set(m.instance, (stacks.get(m.instance) ?? 0) + 1);
  }
  const instance = [...stacks].sort((a, b) => b[1] - a[1])[0]?.[0]
    ?? built[0]?.instance
    ?? (bundle.instances.find((i) => !i.imported && /^splunk/.test(i.kind)) ?? bundle.instances.find((i) => !i.imported) ?? bundle.instances[0])?.id;
  const index = new Map(base.map((e, i) => [e.id, i]));
  const added: Entity[] = [];
  for (const p of pipelines) {
    const match = matchPipeline(p, built);
    // Ingest Processor only: what its SPL2 sets the sourcetype, index and host to (Edge Processor pipelines are left out).
    const runtime = p.runtime ?? (match?.properties as { runtime?: unknown } | undefined)?.runtime;
    const changes = runtime === "EDGE" ? undefined : metadataChanges(p.detail?.spl2);
    const facts: Record<string, unknown> = {
      ...(p.detailOnly ? {} : p.publishedAt ? { published: true, publishedAt: p.publishedAt } : { published: false }),
      ...(changedSincePublished(p) ? { changedSincePublished: true } : {}),
      // Not "createdBy": on other objects that lists the objects that made it.
      ...(p.createdBy ? { pipelineCreatedBy: p.createdBy } : {}),
      ...(p.updatedBy ? { pipelineUpdatedBy: p.updatedBy } : {}),
      overviewImportedBy: p.by,
      overviewImportedAt: p.at,
      ...(p.detail && Object.keys(p.detail).length ? { pipelineDetail: { ...p.detail } } : {}),
      ...(ipPipelinesValues(p.detail?.spl2).length ? { ipPipelines: ipPipelinesValues(p.detail?.spl2) } : {}),
      ...(changes ? { metadataChanges: changes } : {}),
    };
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
  // Each ip_pipelines value a pipeline's SPL2 sets is an object of its own: the pipeline writes it.
  const tags = new Map<string, Entity>();
  const tagEdges: Edge[] = [];
  for (const e of [...base, ...added]) {
    const values = e.type === PIPELINE_TYPE ? (e.properties as { ipPipelines?: unknown } | undefined)?.ipPipelines : undefined;
    if (!Array.isArray(values)) continue;
    for (const v of values) {
      const id = `${e.instance}:${IP_PIPELINES_TYPE}:${v}`;
      if (index.has(id)) continue;
      if (!tags.has(id)) {
        tags.set(id, {
          id, type: IP_PIPELINES_TYPE, name: String(v), product: "splunk", instance: e.instance,
          description: `ip_pipelines = "${v}", set by Ingest Processor pipelines`,
          properties: { field: "ip_pipelines", importedFrom: PIPELINE_OVERVIEW },
        } as Entity);
      }
      tagEdges.push({ from: e.id, to: id, type: "writes", origin: "inferred" });
    }
  }
  const entities = added.length || tags.size ? [...base, ...added, ...tags.values()] : base;
  const links = linkDetails(entities, edges).concat(tagEdges);
  const merged = rebundle(bundle, { entities }, links.length ? edges.concat(links) : edges);
  const key = contentKey(bundle);
  return withContentKey(merged, key && pipelines.length ? `${key}:ip${pipelineSignature(pipelines)}` : key);
}

/** A pipeline source value as a test of names: `/re/flags` or a regular expression. */
export function sourceTest(operator: string, value: string): ((name: string) => boolean) | undefined {
  const op = operator.toUpperCase();
  if (op === "MATCH" || op === "MATCHES" || op === "REGEX") {
    const m = /^\/(.*)\/([a-z]*)$/s.exec(value);
    if (value.length > 500) return undefined;
    try {
      const re = new RegExp(m ? m[1] : value, (m?.[2] ?? "").replace(/[^ims]/g, ""));
      return (n) => re.test(n);
    } catch {
      return undefined;
    }
  }
  if (op === "EQUALS" || op === "EQ" || op === "=" || op === "==" || op === "IN" || op === "LIKE") {
    if (value.length > 500) return undefined;
    // A * (or LIKE's %) matches anything.
    const wild = op === "LIKE" ? /[%*]/ : /\*/;
    if (!wild.test(value)) return (n) => n.toLowerCase() === value.toLowerCase();
    const re = new RegExp(`^${value.split(wild).map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "i");
    return (n) => re.test(n);
  }
  return undefined;
}

/** The fields of a source rule the catalog has objects for: each is an object type of that name. */
export const RULE_FIELDS = ["sourcetype", "host", "index"] as const;
export type RuleField = (typeof RULE_FIELDS)[number];

/** Each source rule on a host, sourcetype or index as a test of names, with the field. */
export function ruleTests(rules: SourceRule[] | undefined): [RuleField, (name: string) => boolean][] {
  const out: [RuleField, (name: string) => boolean][] = [];
  for (const r of rules ?? []) {
    const field = r.field.toLowerCase() as RuleField;
    if (!RULE_FIELDS.includes(field)) continue;
    const tests = r.values.map((v) => sourceTest(r.operator, v)).filter((t): t is (n: string) => boolean => !!t);
    if (tests.length) out.push([field, (n) => tests.some((t) => t(n))]);
  }
  return out;
}

/**
 * Relationships the imported details give (each pipeline's `pipelineDetail.linked` lists them):
 * the hosts, sourcetypes, indexes and sources its preview partition matches are read by it (in a combination the
 * catalog knows on which the whole partition holds; with no partition it can match, what its source rules match),
 * and it feeds the destination of its name.
 * Only ones the catalog does not already have. Mutates the pipelines' `pipelineDetail`.
 */
function linkDetails(entities: Entity[], edges: ReturnType<typeof edgeStoreOf>): Edge[] {
  const pipes = entities.filter((e) => e.type === PIPELINE_TYPE && (e.properties as { pipelineDetail?: unknown } | undefined)?.pipelineDetail);
  if (!pipes.length) return [];
  const ids = new Set(pipes.map((e) => e.id));
  const have = new Set<string>();
  for (let i = 0; i < edges.length; i++) {
    const f = edges.ids[edges.from[i]];
    if (ids.has(f)) have.add(`${f}\u0000${edges.ids[edges.to[i]]}\u0000${edges.typeNames[edges.typeOf[i]]}`);
  }
  const byType = new Map<string, Entity[]>([...RULE_FIELDS, "source"].map((f) => [f, []]));
  for (const e of entities) byType.get(e.type)?.push(e);
  // The catalog's "feeds" relationships between those, made when a partition first needs them.
  let feeds: { out: Map<string, Entity[]>; in: Map<string, Entity[]> } | undefined;
  const feedsOf = () => {
    if (feeds) return feeds;
    feeds = { out: new Map(), in: new Map() };
    const byId = new Map<string, Entity>();
    for (const list of byType.values()) for (const e of list) byId.set(e.id, e);
    for (let i = 0; i < edges.length; i++) {
      if (edges.typeNames[edges.typeOf[i]] !== "feeds") continue;
      const f = byId.get(edges.ids[edges.from[i]]);
      const t = byId.get(edges.ids[edges.to[i]]);
      if (!f || !t) continue;
      (feeds.out.get(f.id) ?? feeds.out.set(f.id, []).get(f.id)!).push(t);
      (feeds.in.get(t.id) ?? feeds.in.set(t.id, []).get(t.id)!).push(f);
    }
    return feeds;
  };
  const catalog: PartitionCatalog = {
    ofType: (type) => byType.get(type) ?? [],
    eachEdgeOfType: (id, out, type, f) => {
      if (type !== "feeds") return true;
      for (const other of (out ? feedsOf().out : feedsOf().in).get(id) ?? []) {
        if (f(out ? { from: id, to: other.id, type } : { from: other.id, to: id, type }, other) === false) return false;
      }
      return true;
    },
  };
  const destinations = entities.filter((e) => e.type === "dmDestination");
  // Sourcetypes, indexes and hosts by name, and the stacks that have any, made when first needed.
  const named = new Map<string, { byName: Map<string, Entity[]>; instances: Set<string> }>();
  const namesOf = (type: string) => {
    let n = named.get(type);
    if (!n) {
      n = { byName: new Map(), instances: new Set() };
      for (const e of byType.get(type) ?? []) {
        (n.byName.get(e.name) ?? n.byName.set(e.name, []).get(e.name)!).push(e);
        n.instances.add(e.instance);
      }
      named.set(type, n);
    }
    return n;
  };
  const out: Edge[] = [];
  for (const p of pipes) {
    const d = (p.properties as { pipelineDetail: PipelineDetail }).pipelineDetail;
    const linkedHere: { to: string; type: "reads" | "feeds" | "writes" }[] = [];
    const add = (to: string, type: "reads" | "feeds" | "writes") => {
      const k = `${p.id}\u0000${to}\u0000${type}`;
      if (have.has(k)) return;
      have.add(k);
      linkedHere.push({ to, type });
      out.push({ from: p.id, to, type, origin: "inferred" });
    };
    const partition = partitionReads(catalog, d.preview?.partition, p.instance);
    if (partition) for (const e of partition) add(e.id, "reads");
    else for (const [field, test] of ruleTests(d.source)) {
      const of = byType.get(field)!;
      const own = of.filter((e) => e.instance === p.instance);
      let n = 0;
      for (const e of own.length ? own : of) if (test(e.name)) { add(e.id, "reads"); if (++n >= 500) break; }
    }
    const dest = d.destination && destinations.find((e) => e.name === d.destination!.name && e.instance === p.instance);
    if (dest) add(dest.id, "feeds");
    // The sourcetypes, indexes and hosts its SPL2 sets: it writes them (those the catalog has, on its stack first).
    // Only on its own stack when that stack has any of the kind (as for what it reads): an index or host of
    // another stack with the same name is not where its events go.
    const sets = (p.properties as { metadataChanges?: MetadataChanges } | undefined)?.metadataChanges;
    for (const field of METADATA_FIELDS) {
      const names = sets?.[field]?.to;
      if (!Array.isArray(names) || !names.length) continue;
      const named = namesOf(field);
      const own = named.instances.has(p.instance);
      for (const name of names.slice(0, MAX_TARGETS)) {
        const same = named.byName.get(name) ?? [];
        const hit = own ? same.find((e) => e.instance === p.instance) : same[0];
        if (hit) add(hit.id, "writes");
      }
    }
    if (linkedHere.length) d.linked = linkedHere;
    else delete d.linked;
  }
  return out;
}

/** Changes when a pipeline is imported again or removed. */
export function pipelineSignature(pipelines: IngestPipeline[]): string {
  let h = 0x811c9dc5;
  for (const t of pipelines.map((p) => `${p._key}@${p.at}`).sort()) {
    for (let i = 0; i < t.length; i++) h = Math.imul(h ^ t.charCodeAt(i), 0x01000193);
  }
  return (h >>> 0).toString(16);
}

// --- next to a published catalog (GitHub Pages, a web server) ---------------------------

/** The file next to a catalog that holds its imported pipelines (an overview or detail export). */
export const STATIC_PIPELINES = "ingest-pipelines.json";

/**
 * The pipelines a catalog served from a web server comes with: `ingest-pipelines.json` next to
 * its `catalog.json`, read as if imported on the Build page (none if there is no such file).
 */
export async function fetchStaticPipelines(bundleUrl: string, at: string, fetchFn: Fetch = (u, i) => fetch(u, i)): Promise<IngestPipeline[]> {
  let url: string;
  try {
    url = new URL(STATIC_PIPELINES, new URL(bundleUrl, globalThis.location?.href ?? "http://localhost/")).href;
  } catch {
    return [];
  }
  try {
    const resp = await fetchFn(url, { cache: "no-cache" });
    if (!resp.ok) return [];
    const text = await resp.text();
    // A server that answers every path with its page (a dev server) has no such file.
    if (!/^\s*[[{]/.test(text)) return [];
    return parsePipelineOverview(text).pipelines.map((p) => ({ ...p, at }));
  } catch {
    return [];
  }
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
  /** Remove every one imported. */
  removeAll(): Promise<void>;
}

export function pipelineStore(fetchFn: Fetch = (u, i) => fetch(u, i)): PipelineStore {
  let user: Promise<string> | undefined;
  return {
    async list() {
      const rows = await listKind<IngestPipeline>(PIPELINE_KIND, "pipelines", fetchFn);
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
    removeAll: () => removeKind(PIPELINE_KIND, "Only catalog publishers and admins can remove imported pipelines.", fetchFn),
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
