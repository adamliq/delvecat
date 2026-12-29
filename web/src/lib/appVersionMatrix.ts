/**
 * Which version of each app runs where: one row per app (matched across stacks by its
 * Splunkbase id where one is known, else by folder name), one column per Splunk stack (its
 * installed apps) and per deployment server or tier (the deployment apps it serves, from
 * the deployment page's apps-by-server model). A cell is flagged when its version differs
 * from the row's most common one, is behind Splunkbase's latest, or is not listed by
 * Splunkbase for that stack's Splunk version. Nothing new is collected.
 */
import type { CatalogBundle, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { appMatrix, cellState, serverLabel } from "./deploymentViews";
import { topology } from "./deploymentTopology";
import { splunkStacks } from "./fingerprints";
import { servers as serverRows } from "./servers";
import { wholeCatalog } from "./stacks";

export type CellFlag = "differs" | "behind" | "incompatible" | "failed" | "unused" | "duplicate";

export interface VersionColumn {
  id: string;
  label: string;
  kind: "stack" | "deployment";
  /** A tier, for deployment server columns. */
  tier?: number;
  /** The stack's Splunk version, for stack columns. */
  splunkVersion?: string;
  /** A stack column that is one machine's own apps, not a stack people search on: a deployment
   * server or a heavy forwarder built here. Left out of the row's most common version and of
   * an app page's other stacks. */
  machine?: "deployment server" | "heavy forwarder";
}

export interface VersionCell {
  version?: string;
  entity: Entity;
  flags: CellFlag[];
  /** Deployment server columns: clients that get it. */
  clients?: number;
  /** Other folders on the same stack that are the same app (same Splunkbase id). */
  others?: { entity: Entity; version?: string }[];
}

export interface VersionRow {
  key: string;
  /** The folder name(s) the app has (one, unless stacks name it differently). */
  names: string[];
  label: string;
  splunkbase?: { uid?: number; title?: string; latestVersion?: string; url?: string };
  /** Splunk's own apps (search, launcher...): hidden unless asked for. */
  builtIn: boolean;
  cells: Map<string, VersionCell>;
  /** The version most cells have (ties: the newest). */
  common?: string;
  flagged: boolean;
}

export interface VersionMatrix {
  columns: VersionColumn[];
  rows: VersionRow[];
}

/** Apps that ship with Splunk Enterprise or the forwarder: their version is Splunk's. */
export const SPLUNK_OWN_APPS = new Set([
  "alert_logevent", "alert_webhook", "appsbrowser", "introspection_generator_addon", "journald_input", "launcher", "learned",
  "legacy", "python_upgrade_readiness_app", "sample_app", "search", "splunk_archiver", "splunk_assist", "splunk_essentials_9_0",
  "splunk_gdi", "splunk_httpinput", "splunk_instrumentation", "splunk_internal_metrics", "splunk_metrics_workspace",
  "splunk_monitoring_console", "splunk_rapid_diag", "splunk_secure_gateway", "splunk-dashboard-studio", "SplunkDeploymentServerConfig",
  "SplunkForwarder", "SplunkLightForwarder", "framework", "gettingstarted", "user-prefs", "dmc", "splunk_ingest_actions",
  "splunk-visual-exporter", "splunk_product_guidance", "splunk_datasets_addon",
]);

/** The numbers of a version: "1.10.2" is [1, 10, 2]. */
export function versionKey(v: string | undefined): number[] | undefined {
  const nums = (v ?? "").match(/\d+/g);
  return nums ? nums.map(Number) : undefined;
}

/** a newer than b (1.10 after 1.9; 2.0 is 2.0.0); undefined when either has no number. */
export function isNewer(a: string | undefined, b: string | undefined): boolean | undefined {
  const x = versionKey(a), y = versionKey(b);
  if (!x || !y) return undefined;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d > 0;
  }
  return false;
}

type Sb = { uid?: number; title?: string; latestVersion?: string; url?: string; compatible?: boolean; updateAvailable?: boolean };
const sbOf = (e: Entity) => ((e.properties ?? {}) as { splunkbase?: Sb }).splunkbase;
const versionOf = (e: Entity) => {
  const v = ((e.properties ?? {}) as { version?: unknown }).version;
  return typeof v === "string" && v.trim() ? v : undefined;
};

const MATRICES = new WeakMap<CatalogBundle, VersionMatrix>();
/** Worked out once per catalog (per bundle shown: a one-stack view has its own deployment
 * server columns, read from the bundle it shows, so neither view fixes the other's). */
export function versionMatrix(catalog: Catalog): VersionMatrix {
  let m = MATRICES.get(catalog.bundle);
  if (!m) MATRICES.set(catalog.bundle, (m = buildMatrix(catalog, wholeCatalog(catalog.bundle))));
  return m;
}

/** Roles of a machine that people search or index on: a stack, not only a forwarder. */
const STACK_ROLES = new Set(["Splunk Cloud", "Search head", "SHC captain", "SHC member", "SHC deployer", "Indexer", "Cluster manager", "Cluster peer", "Monitoring console"]);

/** Which built instances are a deployment server's or a heavy forwarder's own apps. */
function machineKinds(catalog: Catalog, dsNodes: Set<string>): Map<string, VersionColumn["machine"]> {
  const out = new Map<string, VersionColumn["machine"]>();
  for (const id of dsNodes) out.set(id, "deployment server");
  for (const r of serverRows(catalog)) {
    if (!r.roles.some((x) => x === "Heavy forwarder" || x === "Light forwarder") || r.roles.some((x) => STACK_ROLES.has(x))) continue;
    for (const b of r.built) if (!out.has(b.id)) out.set(b.id, "heavy forwarder");
  }
  return out;
}

function buildMatrix(catalog: Catalog, whole: CatalogBundle): VersionMatrix {
  const stacks = splunkStacks(whole);
  const servers = topology(catalog);
  const machines = machineKinds(catalog, new Set(servers.flatMap((s) => s.nodes.map((n) => n.id))));
  const columns: VersionColumn[] = [
    ...stacks.map((i): VersionColumn => {
      const machine = machines.get(i.id);
      return { id: `stack:${i.id}`, label: i.name ?? i.id, kind: "stack", splunkVersion: i.version ?? undefined, ...(machine ? { machine } : {}) };
    }),
    ...servers.map((s): VersionColumn => ({ id: `ds:${s.id}`, label: `${serverLabel(s)} (deployment apps)`, kind: "deployment", tier: s.tier })),
  ];
  const stackIds = new Set(stacks.map((i) => i.id));
  const apps = whole.entities.filter((e) => e.type === "app" && stackIds.has(e.instance));
  // An app's Splunkbase id, from any copy matched to it: copies match across stacks by it.
  const uidOf = new Map<string, number>();
  for (const e of [...apps, ...whole.entities.filter((x) => x.type === "deploymentApp")]) {
    const uid = sbOf(e)?.uid;
    if (typeof uid === "number" && !uidOf.has(e.name.toLowerCase())) uidOf.set(e.name.toLowerCase(), uid);
  }
  const keyOf = (name: string) => {
    const uid = uidOf.get(name.toLowerCase());
    return uid !== undefined ? `sb:${uid}` : `app:${name.toLowerCase()}`;
  };
  const rows = new Map<string, VersionRow>();
  const row = (e: Entity): VersionRow => {
    const key = keyOf(e.name);
    let r = rows.get(key);
    if (!r) rows.set(key, (r = { key, names: [], label: e.displayName ?? e.name, builtIn: SPLUNK_OWN_APPS.has(e.name), cells: new Map(), flagged: false }));
    if (!r.names.includes(e.name)) r.names.push(e.name);
    const sb = sbOf(e);
    if (sb && !r.splunkbase) r.splunkbase = { uid: sb.uid, title: sb.title, latestVersion: sb.latestVersion, url: sb.url };
    return r;
  };
  for (const e of apps) {
    const r = row(e);
    const col = `stack:${e.instance}`;
    const had = r.cells.get(col);
    // Two folders on one stack that are the same app (same Splunkbase id): both kept, flagged.
    if (had) (had.others ??= []).push({ entity: e, version: versionOf(e) });
    else r.cells.set(col, { version: versionOf(e), entity: e, flags: [] });
  }
  const colById = new Map(columns.map((c) => [c.id, c]));
  // Deployment servers: the apps-by-server model (versions, clients, failures, unused).
  const byServer = appMatrix(servers);
  for (const m of byServer) {
    for (const s of servers) {
      const c = m.cells.get(s.id);
      if (!c) continue;
      const r = row(c.entity);
      const state = cellState(c, m.reference);
      const flags: CellFlag[] = state === "failed" ? ["failed"] : state === "unused" ? ["unused"] : [];
      r.cells.set(`ds:${s.id}`, { version: c.version, entity: c.entity, flags, clients: c.clients });
    }
  }
  for (const r of rows.values()) {
    // The most common version (ties: the newest).
    const counts = new Map<string, number>();
    // Stacks and deployment servers: not a deployment server's or heavy forwarder's own apps
    // (the same machine's deployment apps are counted already).
    for (const [col, c] of r.cells) if (c.version && !colById.get(col)?.machine) counts.set(c.version, (counts.get(c.version) ?? 0) + 1);
    r.common = [...counts.entries()].sort((a, b) => b[1] - a[1] || (isNewer(a[0], b[0]) ? -1 : isNewer(b[0], a[0]) ? 1 : 0))[0]?.[0];
    for (const [col, c] of r.cells) {
      if (c.version && r.common && c.version !== r.common) c.flags.push("differs");
      const sb = sbOf(c.entity);
      const latest = sb?.latestVersion ?? r.splunkbase?.latestVersion;
      if (sb?.updateAvailable === true || (c.version && latest && isNewer(latest, c.version))) c.flags.push("behind");
      // Splunkbase does not list the stack's Splunk version among the app's (as the build judged it).
      if (sb?.compatible === false && colById.get(col)?.kind === "stack") c.flags.push("incompatible");
      if (c.others?.length) c.flags.push("duplicate");
      c.flags = [...new Set(c.flags)];
    }
    r.flagged = [...r.cells.values()].some((c) => c.flags.length > 0);
  }
  const sorted = [...rows.values()].sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: "base" }));
  return { columns, rows: sorted };
}

export interface MatrixFilter {
  q?: string;
  /** Only rows with a flagged cell. */
  flagged?: boolean;
  /** "splunkbase" (matched to Splunkbase) or "private" (not). */
  source?: string;
  /** Include Splunk's own apps. */
  builtIn?: boolean;
}

export function filterRows(rows: VersionRow[], f: MatrixFilter): VersionRow[] {
  const q = (f.q ?? "").trim().toLowerCase();
  return rows.filter((r) =>
    (f.builtIn || !r.builtIn) &&
    (!f.flagged || r.flagged) &&
    (!f.source || (f.source === "splunkbase" ? !!r.splunkbase : !r.splunkbase)) &&
    (!q || [r.label, ...r.names, r.splunkbase?.title ?? ""].some((x) => x.toLowerCase().includes(q))));
}

export const FLAG_LABEL: Record<CellFlag, string> = {
  differs: "differs from the most common version",
  behind: "behind Splunkbase",
  incompatible: "not listed for this stack's Splunk version",
  failed: "failed to install on clients",
  unused: "no server class deploys it",
  duplicate: "another folder on this stack is the same app",
};

/** The CSV: one line per app, a column per stack or server (the version, then its flags). */
export function matrixCsv(m: VersionMatrix): { header: string[]; row: (r: VersionRow) => (string | number | undefined)[] } {
  return {
    header: ["App", "Folder", "Splunkbase", "Latest on Splunkbase", "Most common", ...m.columns.map((c) => c.label)],
    row: (r) => [
      r.label, r.names.join(" "), r.splunkbase ? (r.splunkbase.title ?? "yes") : "", r.splunkbase?.latestVersion, r.common,
      ...m.columns.map((c) => {
        const cell = r.cells.get(c.id);
        if (!cell) return "";
        const others = (cell.others ?? []).map((o) => `${o.entity.name} ${o.version ?? "?"}`);
        return [cell.version ?? "?", ...cell.flags.map((x) => `(${FLAG_LABEL[x]}${x === "duplicate" ? `: ${others.join(", ")}` : ""})`)].join(" ");
      }),
    ],
  };
}

/** The same app on the other stacks (by Splunkbase id, else folder name), with its version:
 * the OtherStacks section of an app's page. */
export function appOnOtherStacks(catalog: Catalog, e: Entity): { instance: string; name: string; entity?: Entity; version?: string; flags: CellFlag[] }[] {
  if (e.type !== "app") return [];
  const m = versionMatrix(catalog);
  const r = m.rows.find((x) => [...x.cells.values()].some((c) => isCellOf(c, e)));
  if (!r) return [];
  return m.columns
    .filter((c) => c.kind === "stack" && !c.machine && c.id !== `stack:${e.instance}`)
    .map((c) => {
      const cell = r.cells.get(c.id);
      return { instance: c.id.slice("stack:".length), name: c.label, entity: cell?.entity, version: cell?.version, flags: cell?.flags ?? [] };
    });
}

/** This app's own cell (its version and flags) in the matrix. */
export function ownCell(catalog: Catalog, e: Entity): VersionCell | undefined {
  const m = versionMatrix(catalog);
  for (const r of m.rows) for (const c of r.cells.values()) {
    if (c.entity.id === e.id) return c;
    // A second folder of the same app on this stack: its own version, the cell's flags.
    const o = c.others?.find((x) => x.entity.id === e.id);
    if (o) return { ...c, entity: o.entity, version: o.version };
  }
  return undefined;
}

const isCellOf = (c: VersionCell, e: Entity) => c.entity.id === e.id || !!c.others?.some((o) => o.entity.id === e.id);
