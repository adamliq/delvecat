import { useEffect, useState } from "react";
import type { EdgeType, Entity } from "../generated/catalog";
import type { Catalog } from "./catalog";
import { inOrder } from "./order";
import { finish } from "./sliced";
import { triggerDependency } from "./edgeSemantics";

/**
 * "At risk" objects depend, directly or through other objects, on something
 * with a problem: a health finding, a broken reference or a disabled object.
 *
 * Risk follows dependency, which mostly matches data flow (a search depends on
 * the index it reads; a summary index on the search that writes it). Triggers
 * are the exception: a detection depends on the alert action it triggers, not
 * the other way round, so a disabled detection does not put a shared action at
 * risk, but a broken action puts every detection that triggers it at risk.
 * Only the detection: what it writes (its notables, its risk events) does not go
 * through the action, so the risk stops there, unless the action is one that writes
 * the detection's results (notable, risk). A trigger that hands off to something
 * that runs on its own (a SOAR label, a SOAR playbook) is no dependency at all: a
 * playbook with a broken asset does not put the label or the detection at risk.
 *
 * When a target has several producers of the same kind (an index fed by many
 * sourcetypes, or written by many searches), one bad producer only partly
 * affects it: the target is flagged as a warning and the risk goes no further.
 * A disabled producer there is ignored, since disabling is usually deliberate.
 */
const DEPENDS: Partial<Record<EdgeType, "fromNeedsTo" | "toNeedsFrom">> = {
  reads: "fromNeedsTo",
  uses: "fromNeedsTo",
  mapsTo: "fromNeedsTo",
  triggers: "fromNeedsTo",
  readsField: "fromNeedsTo",
  definesField: "toNeedsFrom",
  feeds: "toNeedsFrom",
  writes: "toNeedsFrom",
  accelerates: "toNeedsFrom",
  deploys: "toNeedsFrom",
};

export type Severity = "warning" | "critical";

export interface Problem {
  kind: "health" | "brokenReference" | "disabled" | "quality";
  severity: Severity;
  summary: string;
}

export interface RiskCause {
  root: Entity;
  problems: Problem[];
  depth: number; // 1 = direct dependency
  partial?: boolean; // one of several producers of the object
  via?: Entity; // the dependency it comes through (depth > 1)
}

export interface Risk {
  severity: Severity;
  causes: RiskCause[];
}

const MAX_DEPTH = 10;
/** Must match RULES_VERSION in the ingestion's risk.py: a catalog written with other
 * rules has its riskTable ignored, and risk is worked out here instead. */
export const RISK_RULES_VERSION = 2;

/** An object's own problems, the ones that put what depends on it at risk. */
export function problems(e: Entity): Problem[] {
  const out: Problem[] = [];
  for (const c of e.health?.checks ?? []) {
    if (c.status !== "ok") out.push({ kind: "health", severity: c.status, summary: c.message || c.check });
  }
  const missing = e.lineage?.unresolved ?? [];
  if (missing.length) {
    out.push({ kind: "brokenReference", severity: "warning", summary: `missing ${missing.join(", ")}` });
  }
  if (e.disabled) out.push({ kind: "disabled", severity: "warning", summary: "disabled" });
  for (const t of e.quality?.tests ?? []) {
    // Freshness and volume failures are already health findings.
    if (t.status === "fail" && t.test !== "fresh" && t.test !== "volume") {
      out.push({ kind: "quality", severity: "warning", summary: `data quality: ${t.field ?? ""} ${t.result}`.replace(/\s+/g, " ") });
    }
  }
  return out;
}

const worst = (a: Severity, b: Severity): Severity => (a === "critical" || b === "critical" ? "critical" : "warning");

const cache = new WeakMap<Catalog, Map<string, Risk>>();
const pending = new WeakMap<Catalog, Promise<Map<string, Risk>>>();

/** Work out the risk map when the browser is idle (seconds on large catalogs), so the
 * first page does not wait for it. Pages that need it at once still get it at once. */
const kicks = new WeakMap<Catalog, () => void>();

export function riskLater(catalog: Catalog, soon = false): Promise<Map<string, Risk>> {
  const done = cache.get(catalog);
  if (done) return Promise.resolve(done);
  let p = pending.get(catalog);
  // Someone is waiting (Browse opened as the catalog loads): start now rather than when idle.
  if (p && soon) kicks.get(catalog)?.();
  if (!p) {
    const idle = (globalThis as { requestIdleCallback?: (cb: () => void, o?: { timeout: number }) => number }).requestIdleCallback;
    // A slice at a time (RISK_SLICE_MS each), so no single task holds the page.
    const run = riskSteps(catalog);
    p = new Promise((resolve) => {
      let started = false;
      const step = () => {
        started = true;
        const have = cache.get(catalog);
        if (have) return resolve(have); // worked out meanwhile by riskMap()
        const until = performance.now() + RISK_SLICE_MS;
        for (;;) {
          const r = run.next();
          if (r.done) { cache.set(catalog, r.value); return resolve(r.value); }
          if (performance.now() >= until) break;
        }
        setTimeout(step, 0);
      };
      kicks.set(catalog, () => { if (!started) { started = true; setTimeout(step, 0); } });
      if (soon) kicks.get(catalog)!();
      else if (idle) idle(() => { if (!started) step(); }, { timeout: 3000 });
      else setTimeout(() => { if (!started) step(); }, 50);
    });
    pending.set(catalog, p);
  }
  return p;
}

/** The risk map once it is ready (undefined until then); re-renders when it is. */
export function useRiskMap(catalog: Catalog | null): Map<string, Risk> | undefined {
  const [map, setMap] = useState(() => (catalog ? cache.get(catalog) : undefined));
  useEffect(() => {
    let live = true;
    setMap(catalog ? cache.get(catalog) : undefined);
    if (!catalog) return;
    void riskLater(catalog).then((m) => live && setMap(m));
    return () => {
      live = false;
    };
  }, [catalog]);
  return map;
}

/** Every at-risk object, with what puts it at risk. Read from the catalog's riskTable
 * (worked out when it was written) or, without one, worked out here; once per catalog. */
export function riskMap(catalog: Catalog): Map<string, Risk> {
  const cached = cache.get(catalog);
  if (cached) return cached;
  const out = finish(riskSteps(catalog));
  cache.set(catalog, out);
  return out;
}

const RISK_SLICE_MS = 30;
/** Objects (or risk rows) between the points riskLater may pause at. */
const STEP = 2000;


/** The risk map, yielding every few thousand objects (riskLater pauses there). */
function* riskSteps(catalog: Catalog): Generator<void, Map<string, Risk>> {
  const table = catalog.bundle.riskTable;
  const out = table?.version === RISK_RULES_VERSION ? yield* fromTableSteps(catalog, table) : yield* computeRiskSteps(catalog);
  let n = 0;
  for (const r of out.values()) {
    r.causes.sort(causeOrder);
    if (++n % STEP === 0) yield;
  }
  // What each object puts at risk (its page asks), indexed now rather than on the first page.
  rootIndex.set(out, yield* indexByRoot(catalog, out));
  return out;
}

/** The same order as localeCompare, without a collator per comparison. */
const names = new Intl.Collator();
const causeOrder = (a: RiskCause, b: RiskCause) =>
  a.depth - b.depth || (a.root === b.root ? 0 : names.compare(a.root.name, b.root.name) || (a.root.id < b.root.id ? -1 : a.root.id > b.root.id ? 1 : 0));

/** The risk map from a catalog's riskTable (see the catalog schema). */
export function fromTable(catalog: Catalog, table: { ids: string[]; rows: number[] }): Map<string, Risk> {
  return finish(fromTableSteps(catalog, table));
}

function* fromTableSteps(catalog: Catalog, table: { ids: string[]; rows: number[] }): Generator<void, Map<string, Risk>> {
  const { ids, rows } = table;
  const own = new Map<string, Problem[]>();
  const problemsOf = (e: Entity) => {
    let p = own.get(e.id);
    if (!p) own.set(e.id, (p = problems(e)));
    return p;
  };
  const out = new Map<string, Risk>();
  // Each id looked up once, not once for every row that names it.
  const at: (Entity | undefined)[] = new Array(ids.length);
  for (let k = 0; k < ids.length; k++) {
    at[k] = catalog.byId.get(ids[k]);
    if ((k + 1) % (STEP * 10) === 0) yield;
  }
  let count = 0;
  for (let i = 0; i < rows.length; ) {
    if (++count % STEP === 0) yield;
    const entity = at[rows[i]];
    const severity: Severity = rows[i + 1] ? "critical" : "warning";
    const n = rows[i + 2];
    i += 3;
    const causes: RiskCause[] = [];
    for (let j = 0; j < n; j++, i += 4) {
      const root = at[rows[i]];
      if (!root) continue;
      const via = rows[i + 2] >= 0 ? at[rows[i + 2]] : undefined;
      causes.push({ root, problems: problemsOf(root), depth: rows[i + 1], via, ...(rows[i + 3] ? { partial: true } : {}) });
    }
    if (entity && causes.length) out.set(entity.id, { severity, causes });
  }
  return out;
}

function* computeRiskSteps(catalog: Catalog): Generator<void, Map<string, Risk>> {

  // dependents: id -> objects that depend on it
  // stop: the dependent is at risk, but nothing that depends on it is (through this).
  const dependents = new Map<string, { dep: string; producerKey?: string; stop?: boolean }[]>();
  const producers = new Map<string, number>(); // "target|edge type" -> producer count
  const add = (dep: string, on: string, producerKey?: string, stop?: boolean) => {
    if (dep === on) return;
    const item = stop ? { dep, producerKey, stop } : { dep, producerKey };
    const list = dependents.get(on);
    if (list) list.push(item);
    else dependents.set(on, [item]);
  };
  const { ids, from, to, typeOf, typeNames, length } = catalog.edges;
  const kinds = typeNames.map((t) => DEPENDS[t]);
  const triggers = typeNames.indexOf("triggers");
  for (let p = 0; p < length; p++) {
    if ((p + 1) % (STEP * 25) === 0) yield;
    const d = kinds[typeOf[p]];
    if (typeOf[p] === triggers) {
      const how = triggerDependency(catalog.byId.get(ids[to[p]]));
      if (how !== "none") add(ids[from[p]], ids[to[p]], undefined, how === "only");
    } else if (d === "fromNeedsTo") add(ids[from[p]], ids[to[p]]);
    else if (d === "toNeedsFrom") {
      const key = `${ids[to[p]]}|${typeNames[typeOf[p]]}`;
      producers.set(key, (producers.get(key) ?? 0) + 1);
      add(ids[to[p]], ids[from[p]], key);
    }
  }
  const shared = (key?: string) => key !== undefined && (producers.get(key) ?? 0) > 1;

  const out = new Map<string, Risk>();
  let count = 0;
  for (const root of catalog.entities) {
    if (++count % STEP === 0) yield;
    const own = problems(root);
    if (!own.length || !dependents.has(root.id)) continue;
    const severity = own.reduce<Severity>((s, p) => worst(s, p.severity), "warning");
    const onlyDisabled = own.every((p) => p.kind === "disabled");
    const seen = new Map<string, string | undefined>([[root.id, undefined]]);
    let frontier = [root.id];
    for (let depth = 1; depth <= MAX_DEPTH && frontier.length; depth++) {
      const next: string[] = [];
      for (const id of frontier) {
        for (const { dep, producerKey, stop } of dependents.get(id) ?? []) {
          if (seen.has(dep)) continue;
          const partial = shared(producerKey);
          if (partial && onlyDisabled) continue;
          const entity = catalog.byId.get(dep);
          seen.set(dep, id);
          // A disabled object is a cause in its own right; nothing runs through it.
          if (!entity || entity.disabled) continue;
          const via = depth > 1 ? catalog.byId.get(id) : undefined;
          const level: Severity = partial ? "warning" : severity;
          const risk = out.get(dep) ?? { severity: level, causes: [] };
          risk.severity = worst(risk.severity, level);
          risk.causes.push({ root, problems: own, depth, via, ...(partial ? { partial } : {}) });
          out.set(dep, risk);
          if (!partial && !stop) next.push(dep);
        }
      }
      frontier = next;
    }
  }
  return out;
}

/** The at-risk objects by the root of each cause (the first cause from a root, as a scan for
 * it would find), a step at a time: made with the risk map, in slices. */
function* indexByRoot(catalog: Catalog, map: Map<string, Risk>): Generator<void, Map<string, { entity: Entity; cause: RiskCause }[]>> {
  const byRoot = new Map<string, { entity: Entity; cause: RiskCause }[]>();
  let n = 0;
  for (const [id, r] of map) {
    if (++n % STEP === 0) yield;
    const entity = catalog.byId.get(id);
    if (!entity) continue;
    const firsts = new Set<string>();
    for (const cause of r.causes) {
      if (firsts.has(cause.root.id)) continue;
      firsts.add(cause.root.id);
      const list = byRoot.get(cause.root.id);
      if (list) list.push({ entity, cause }); else byRoot.set(cause.root.id, [{ entity, cause }]);
    }
  }
  return byRoot;
}

const rootIndex = new WeakMap<Map<string, Risk>, Map<string, { entity: Entity; cause: RiskCause }[]>>();

/** Objects put at risk by one object's problems (its "blast radius"). */
export function atRiskFrom(catalog: Catalog, rootId: string, map = riskMap(catalog)): { entity: Entity; cause: RiskCause }[] {
  // Indexed by cause once per risk map: each object page asks, and a scan of every at-risk
  // object took tens of ms on large catalogs.
  let byRoot = rootIndex.get(map);
  if (!byRoot) rootIndex.set(map, (byRoot = finish(indexByRoot(catalog, map))));
  const out = [...(byRoot.get(rootId) ?? [])];
  return out.sort((a, b) => a.cause.depth - b.cause.depth || inOrder(a.entity.name, b.entity.name));
}
