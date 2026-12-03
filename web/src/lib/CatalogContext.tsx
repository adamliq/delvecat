import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { CatalogBundle, Entity } from "../generated/catalog";
import { bundleOverride, Catalog, contentKey, defaultBundleUrl, fetchBundle, openLocalFiles, withContentKey } from "./catalog";
import { latest } from "./latest";
import { riskLater, riskMap, useRiskMap, type Risk } from "./risk";
import { cutFrom, historyOn } from "./stacks";
import { IN_SPLUNK, fetchSplunkCatalog } from "./splunkSource";
import { lookupColumns } from "./lookups";
import { dataModelColumns } from "./dataModels";
import { schemaFields } from "./schema";
import { fieldName } from "./fieldLineage";
import { EntitySearch, isBuiltinSetting } from "./search";
import { isVendor } from "./insights";
import { roleCapabilities, userCapabilities } from "./capabilities";
import { propertyDefs, propertyFacets } from "./structured";

type State =
  | { status: "loading"; stage?: string }
  | { status: "error"; message: string }
  | { status: "ready"; catalog: Catalog; search: EntitySearch; origin: string };

interface Ctx {
  /** The catalog as the pages see it: limited to one stack when a scope is chosen. */
  state: State;
  /** The whole catalog, whatever the scope (Build page, export). */
  full: State;
  /** The stack every page is limited to, or "" for all of them. */
  scope: string;
  setScope: (instance: string) => void;
  openFiles: (files: File[]) => Promise<void>;
  /** Load the catalog again (after a build in the Splunk app). */
  reload: () => Promise<void>;
}

export const CatalogCtx = createContext<Ctx | null>(null);

const sourcetypeFieldNames = (catalog: Catalog, st: Entity) => schemaFields(catalog, st).map(fieldName);

function ready(bundle: CatalogBundle, origin: string, built?: Catalog, parentSearch?: EntitySearch): State {
  const catalog = built ?? new Catalog(bundle);
  // Worked out when the browser is idle after the page appears (seconds on large
  // catalogs); the "at risk" filter computes it at once if used before that.
  void riskLater(catalog);
  const stFields = new Map<string, string[]>();
  const serverRoles = new Map(bundle.instances.map((i) => [i.id, i.roles ?? []]));
  const search = new EntitySearch(bundle.entities, {
    ...propertyFacets(propertyDefs(bundle)),
    // Roles and users by what they may do (their own and inherited capabilities).
    capability: (e) => (e.type === "role" ? [...roleCapabilities(e).own, ...roleCapabilities(e).inherited]
      : e.type === "user" ? [...userCapabilities(catalog, e).keys()] : []),
    // Shipped with Splunk or a vendor app, or made here.
    origin: (e) => [isVendor(catalog, e) || (e.properties as { builtin?: boolean } | undefined)?.builtin === true ? "built-in" : "custom"],
    // Sourcetypes by the fields found on them; lookups, collections and data models by theirs.
    field: (e) => {
      if (e.type === "dataModel") return dataModelColumns(e);
      if (e.type !== "sourcetype") return lookupColumns(e);
      let names = stFields.get(e.id); // computed once: facets are counted on every query
      if (!names) stFields.set(e.id, (names = sourcetypeFieldNames(catalog, e)));
      return names;
    },
    risk: (e) => {
      const r = riskMap(catalog).get(e.id);
      return r ? [r.severity] : [];
    },
    // Objects by the roles of the server they are on (deployment_server, indexer...).
    serverRole: (e) => serverRoles.get(e.instance) ?? [],
  }, parentSearch);
  // The word index is built after the page appears (seconds on large catalogs); one stack's
  // search uses the whole catalog's.
  void search.indexInBackground().then(() => search.browseInBackground(isBuiltinSetting));
  return { status: "ready", catalog, search, origin };
}

const SCOPE_KEY = "delvecat.scope";

/** The catalog limited to one stack: its instance, objects, the relationships between them,
 * and its history (changes, findings fixed, build reports). The health trend, which builds
 * count for every stack together, is left out (it is not this stack's): see wholeCatalog. */
export function scopedBundle(b: CatalogBundle, instance: string): CatalogBundle {
  const entities = b.entities.filter((e) => e.instance === instance);
  const ids = new Set(entities.map((e) => e.id));
  // Risk of the whole catalog: worked out again for one stack.
  const { riskTable: _whole, healthHistory: _trend, ...rest } = b;
  void _whole;
  void _trend;
  const scoped: CatalogBundle = {
    ...rest,
    ...historyOn(b, instance, ids),
    instances: b.instances.filter((i) => i.id === instance),
    entities,
    edges: b.edges.filter((x) => ids.has(x.from) && ids.has(x.to)),
  };
  return withContentKey(cutFrom(scoped, b), contentKey(b));
}

export function CatalogProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: "loading" });
  // Loads can overlap (a slow default catalog and one opened from files, reloads): only the
  // one started last may show its result.
  const [startLoad] = useState(() => latest());

  // In the Splunk app: the catalog published to this Splunk's KV store; elsewhere a URL.
  const load = useCallback(() => {
    const current = startLoad();
    const show = (s: State) => {
      if (current()) setState(s);
    };
    const fail = (err: Error) => show({ status: "error", message: err.message });
    const stage = (s: string) => show({ status: "loading", stage: s });
    // Show "Preparing" before the synchronous set-up (seconds on large catalogs).
    const prepare = (b: CatalogBundle, origin: string) => {
      stage(`Preparing ${b.entities.length.toLocaleString()} objects and ${b.edges.length.toLocaleString()} relationships…`);
      return new Promise<void>((r) => setTimeout(r, 30)).then(() => {
        // Built a part at a time, so the page stays responsive on large catalogs.
        if (current()) return Catalog.load(b).then((c) => { if (current()) setState(ready(b, origin, c)); });
      });
    };
    const override = bundleOverride().url;
    if (IN_SPLUNK && !override) {
      return fetchSplunkCatalog(undefined, stage)
        .then((r) =>
          r
            ? prepare(r.bundle, `published to Splunk ${r.pointer.publishedAt ?? ""}`.trim())
            : fail(
                new Error(
                  "No catalog found. Either none has been published to this Splunk yet " +
                    "(build it on the Build page, or see the app's README), or you need the delvecat_user role.",
                ),
              ),
        )
        .catch(fail);
    }
    const url = defaultBundleUrl();
    return fetchBundle(url, stage)
      .then((b) => prepare(b, url))
      .catch(fail);
  }, [startLoad]);

  useEffect(() => {
    void load();
  }, [load]);

  // Local files are parsed in the browser and never uploaded anywhere.
  const openFiles = useCallback(async (files: File[]) => {
    const current = startLoad();
    try {
      const { bundle, label } = await openLocalFiles(files);
      const built = current() ? await Catalog.load(bundle) : undefined;
      if (built && current()) setState(ready(bundle, label, built));
    } catch (err) {
      if (current()) setState({ status: "error", message: (err as Error).message });
    }
  }, [startLoad]);

  // Limit every page to one stack (catalogs of several stacks); remembered per browser.
  const [scope, setScopeState] = useState<string>(() => {
    try { return localStorage.getItem(SCOPE_KEY) ?? ""; } catch { return ""; }
  });
  const setScope = useCallback((instance: string) => {
    setScopeState(instance);
    try { if (instance) localStorage.setItem(SCOPE_KEY, instance); else localStorage.removeItem(SCOPE_KEY); } catch { /* private mode */ }
  }, []);
  const scoped = useMemo<State>(() => {
    if (state.status !== "ready" || !scope) return state;
    const b = state.catalog.bundle;
    if (b.instances.length < 2 || !b.instances.some((i) => i.id === scope)) return state;
    return ready(scopedBundle(b, scope), state.origin, undefined, state.search);
  }, [state, scope]);
  const effectiveScope = scoped === state ? "" : scope;

  const value = useMemo(
    () => ({ state: scoped, full: state, scope: effectiveScope, setScope, openFiles, reload: load }),
    [scoped, state, effectiveScope, setScope, openFiles, load],
  );
  return <CatalogCtx.Provider value={value}>{children}</CatalogCtx.Provider>;
}

export function useCatalogState(): Ctx {
  const ctx = useContext(CatalogCtx);
  if (!ctx) throw new Error("useCatalogState must be used inside CatalogProvider");
  return ctx;
}

/** For pages rendered only once the catalog is ready. */
export function useCatalog() {
  const { state } = useCatalogState();
  if (state.status !== "ready") throw new Error("catalog not ready");
  return state;
}

/** Structured property definitions, or none when no catalog is loaded. */
export function usePropertyDefs() {
  const ctx = useContext(CatalogCtx);
  return ctx?.state.status === "ready" ? propertyDefs(ctx.state.catalog.bundle) : [];
}

/** What puts an object at risk, or undefined (also when no catalog is loaded). */
export function useRisk(id: string): Risk | undefined {
  // Worked out in the background (riskLater), not in the first render of a deep link.
  return useRiskMap(useCatalogOrNull())?.get(id);
}

function useCatalogOrNull(): Catalog | null {
  const ctx = useContext(CatalogCtx);
  return ctx?.state.status === "ready" ? ctx.state.catalog : null;
}
